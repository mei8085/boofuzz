"""Tests for the unified transport-event adjudication.

The send/receive handling of connection reset, connection aborted, SSL errors
and missing data used to be duplicated between the feature-check path
(``Session.feature_check`` -> ``transmit_normal``) and the fuzz path
(``Session.fuzz`` -> ``transmit_fuzz``), and the fuzz SSL receive branch could
log the same event twice.

These tests pin the refactored contract:

* both execution paths classify the same transport event through the same
  ``Session._transmit`` / ``Session._classify_transport_event`` policy and
  share the ``TransmitResult`` verdict;
* each transport event produces at most one failure record;
* all constructor flags keep their documented semantics;
* connection reuse, after-fuzz reception, per-case failure counting and the
  connection-type-agnostic exception mapping keep working.
"""

import socket
import threading
from unittest import mock

import pytest

from boofuzz import (
    exception,
    fuzz_logger,
    ifuzz_logger_backend,
    Session,
    Target,
    TCPSocketConnection,
)
from boofuzz.blocks import Request
from boofuzz.mutation_context import MutationContext
from boofuzz.primitives import Static, String
from boofuzz.sessions.session import TransmitResult

RESET = exception.BoofuzzTargetConnectionReset()
ABORTED = exception.BoofuzzTargetConnectionAborted(socket_errno=104, socket_errmsg="Connection reset by peer")
SSL_ERROR = exception.BoofuzzSSLError("SSL: SSLV3_ALERT_HANDSHAKE_FAILURE")


class FakeConnection:
    """Minimal ITargetConnection stand-in with scripted transport events."""

    def __init__(self, send_exc=None, recv_exc=None, recv_data=b""):
        self._send_exc = send_exc
        self._recv_exc = recv_exc
        self._recv_data = recv_data
        self.opens = 0
        self.closes = 0
        self.send_calls = 0
        self.recv_calls = 0
        self.sent = []

    @property
    def info(self):
        return "fake://unified-test"

    def open(self):
        self.opens += 1

    def close(self):
        self.closes += 1

    def send(self, data):
        self.send_calls += 1
        self.sent.append(data)
        if self._send_exc is not None:
            raise self._send_exc
        return len(data)

    def recv(self, max_bytes=10000):
        self.recv_calls += 1
        if self._recv_exc is not None:
            raise self._recv_exc
        return self._recv_data


def _make_request(name="unified-msg", multi_mutations=False):
    children = [String("str", default_value="A", fuzz_values=["a", "b"])]
    if not multi_mutations:
        # A plain static tail keeps rendering deterministic for direct calls.
        children.append(Static(name="crlf", default_value=b"\r\n"))
    return Request(name=name, children=tuple(children))


@pytest.fixture
def build_session(tmp_path):
    """Factory building a Session wired to a FakeConnection and mock logger."""

    def _build(conn=None, request=None, **session_kwargs):
        if conn is None:
            conn = FakeConnection()
        backend = mock.MagicMock(spec=ifuzz_logger_backend.IFuzzLoggerBackend)
        logger = fuzz_logger.FuzzLogger(fuzz_loggers=[backend])

        kwargs = dict(
            target=Target(connection=conn),
            fuzz_loggers=[logger],
            web_port=None,
            keep_web_open=False,
            db_filename=str(tmp_path / "unified_test.db"),
            index_start=1,
            index_end=1,
            restart_sleep_time=0,
        )
        kwargs.update(session_kwargs)
        session = Session(**kwargs)
        # Avoid real restart sleeps/process handling; counting is asserted via
        # failed_test_cases and the restart mock call count.
        session._restart_target = mock.Mock()

        if request is None:
            request = _make_request()
        session.connect(request)
        return session, backend, logger, conn

    return _build


def _failure_messages(logger):
    return [message for messages in logger.failed_test_cases.values() for message in messages]


def _backend_messages(backend, method):
    return [
        call.kwargs.get("description", call.args[0] if call.args else "")
        for call in getattr(backend, method).call_args_list
    ]


def _run_feature(session):
    # The unified per-case handling means classified transport failures are
    # recorded in the case and feature_check keeps going instead of escaping
    # as an "Unexpected exception".
    session.feature_check()


def _run_fuzz_one(session):
    session.fuzz()


class TestUnifiedClassificationPolicy:
    def test_classifier_table_matches_legacy_policy(self, build_session):
        session, _, _, _ = build_session()

        def verdict(exc, phase, profile):
            return session._classify_transport_event(exc, phase, profile)

        # Normal send profile: dedicated ignore flags per event type.
        assert verdict(RESET, "send", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.FAIL
        assert verdict(RESET, "send", Session._TRANSMIT_PROFILE_NORMAL).message == "Target connection reset."

        session._ignore_connection_reset = True
        assert verdict(RESET, "send", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.INFO
        session._ignore_connection_reset = False

        session._ignore_connection_aborted = True
        info = verdict(ABORTED, "send", Session._TRANSMIT_PROFILE_NORMAL)
        assert info.status == TransmitResult.INFO
        assert "104" in info.message and "Connection reset by peer" in info.message
        session._ignore_connection_aborted = False
        assert verdict(ABORTED, "send", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.FAIL

        # Fuzz send profile: one switch covers reset and aborted.
        session._ignore_connection_issues_when_sending_fuzz_data = False
        assert verdict(RESET, "send", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.FAIL
        assert verdict(ABORTED, "send", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.FAIL
        session._ignore_connection_issues_when_sending_fuzz_data = True
        assert verdict(RESET, "send", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.INFO
        assert verdict(ABORTED, "send", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.INFO

        # SSL errors always follow the SSL ignore flag in either phase.
        session._ignore_connection_ssl_errors = False
        assert verdict(SSL_ERROR, "send", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.FAIL
        assert verdict(SSL_ERROR, "recv", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.FAIL
        session._ignore_connection_ssl_errors = True
        assert verdict(SSL_ERROR, "send", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.INFO
        assert verdict(SSL_ERROR, "recv", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.INFO

        # Receive reset/aborted: strict data verification mode turns them into
        # failures; otherwise they are info.
        session._check_data_received_each_request = False
        assert verdict(RESET, "recv", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.INFO
        assert verdict(ABORTED, "recv", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.INFO
        session._check_data_received_each_request = True
        assert verdict(RESET, "recv", Session._TRANSMIT_PROFILE_NORMAL).status == TransmitResult.FAIL
        assert verdict(ABORTED, "recv", Session._TRANSMIT_PROFILE_FUZZ).status == TransmitResult.FAIL

    def test_transmit_result_helpers(self):
        assert TransmitResult().is_pass
        assert not bool(TransmitResult(status=TransmitResult.FAIL, message="x"))
        assert TransmitResult(status=TransmitResult.INFO).is_info


class TestSingleFailureRecordPerEvent:
    @pytest.mark.parametrize("run_path", [_run_feature, _run_fuzz_one])
    def test_ssl_recv_error_records_one_failure(self, build_session, run_path):
        conn = FakeConnection(recv_exc=SSL_ERROR)
        session, backend, logger, _ = build_session(
            conn=conn, receive_data_after_fuzz=True, ignore_connection_ssl_errors=False
        )

        run_path(session)

        assert _failure_messages(logger) == ["SSL: SSLV3_ALERT_HANDSHAKE_FAILURE"]
        assert _backend_messages(backend, "log_fail").count("SSL: SSLV3_ALERT_HANDSHAKE_FAILURE") == 1
        assert session._restart_target.call_count == 1

    @pytest.mark.parametrize("run_path", [_run_feature, _run_fuzz_one])
    def test_ssl_send_error_records_one_failure(self, build_session, run_path):
        conn = FakeConnection(send_exc=SSL_ERROR)
        session, backend, logger, _ = build_session(conn=conn, ignore_connection_ssl_errors=False)

        run_path(session)

        assert _failure_messages(logger) == ["SSL: SSLV3_ALERT_HANDSHAKE_FAILURE"]
        assert len(_backend_messages(backend, "log_fail")) == 1
        assert session._restart_target.call_count == 1

    def test_two_fuzz_cases_count_separately_without_duplicates(self, build_session):
        conn = FakeConnection(send_exc=SSL_ERROR)
        session, backend, logger, _ = build_session(conn=conn, ignore_connection_ssl_errors=False, index_end=2)

        _run_fuzz_one(session)

        messages = _failure_messages(logger)
        assert messages == ["SSL: SSLV3_ALERT_HANDSHAKE_FAILURE", "SSL: SSLV3_ALERT_HANDSHAKE_FAILURE"]
        assert len(logger.failed_test_cases) == 2
        assert all(len(entries) == 1 for entries in logger.failed_test_cases.values())
        assert backend.log_fail.call_count == 2
        assert session._restart_target.call_count == 2


class TestPathParityAndFlagSemantics:
    @pytest.mark.parametrize("check_data", [False, True])
    def test_recv_reset_same_verdict_both_paths(self, build_session, check_data):
        session_f, backend_f, logger_f, _ = build_session(
            conn=FakeConnection(recv_exc=RESET),
            check_data_received_each_request=check_data,
        )
        session_z, backend_z, logger_z, _ = build_session(
            conn=FakeConnection(recv_exc=RESET),
            check_data_received_each_request=check_data,
            receive_data_after_fuzz=True,
        )

        _run_feature(session_f)
        _run_fuzz_one(session_z)

        expected_failure = check_data
        for logger, backend in ((logger_f, backend_f), (logger_z, backend_z)):
            if expected_failure:
                assert _failure_messages(logger) == ["Target connection reset."]
                assert backend.log_fail.call_count == 1
            else:
                assert _failure_messages(logger) == []
                assert "Target connection reset." in _backend_messages(backend, "log_info")
                assert backend.log_fail.call_count == 0

    def test_feature_send_reset_default_is_failure_but_fuzz_send_reset_is_info(self, build_session):
        # Preserves the distinct, documented send profiles: feature/prep nodes
        # use ignore_connection_reset (default False); the fuzzed node uses
        # ignore_connection_issues_when_sending_fuzz_data (default True).
        session_f, _, logger_f, _ = build_session(conn=FakeConnection(send_exc=RESET))
        session_z, backend_z, logger_z, _ = build_session(conn=FakeConnection(send_exc=RESET))

        _run_feature(session_f)
        _run_fuzz_one(session_z)

        assert _failure_messages(logger_f) == ["Target connection reset."]
        assert _failure_messages(logger_z) == []
        assert "Target connection reset." in _backend_messages(backend_z, "log_info")

    def test_matching_strict_send_flags_give_parity(self, build_session):
        session_f, _, logger_f, _ = build_session(conn=FakeConnection(send_exc=RESET), ignore_connection_reset=False)
        session_z, _, logger_z, _ = build_session(
            conn=FakeConnection(send_exc=RESET),
            ignore_connection_issues_when_sending_fuzz_data=False,
        )

        _run_feature(session_f)
        _run_fuzz_one(session_z)

        assert _failure_messages(logger_f) == ["Target connection reset."]
        assert _failure_messages(logger_z) == ["Target connection reset."]

    @pytest.mark.parametrize(
        "flag,exc",
        [
            ("ignore_connection_reset", RESET),
            ("ignore_connection_aborted", ABORTED),
            ("ignore_connection_ssl_errors", SSL_ERROR),
        ],
    )
    def test_ignored_send_events_are_info_and_still_attempt_recv(self, build_session, flag, exc):
        conn = FakeConnection(send_exc=exc, recv_data=b"reply")
        session, backend, logger, _ = build_session(conn=conn, **{flag: True})

        _run_feature(session)

        assert _failure_messages(logger) == []
        assert backend.log_fail.call_count == 0
        assert conn.recv_calls == 1  # tolerated send error falls through to receive
        assert session.last_recv == b"reply"

    def test_no_data_check_failure_is_single_record(self, build_session):
        conn = FakeConnection(recv_data=b"")
        session, backend, logger, _ = build_session(conn=conn, check_data_received_each_request=True)

        _run_feature(session)

        assert _failure_messages(logger) == ["Nothing received from target."]
        assert backend.log_fail.call_count == 1
        assert "Verify some data was received from the target." in _backend_messages(backend, "log_check")
        assert "Some data received from target." not in _backend_messages(backend, "log_pass")
        assert session._restart_target.call_count == 1

    def test_received_data_check_passes(self, build_session):
        conn = FakeConnection(recv_data=b"abc")
        session, backend, logger, _ = build_session(conn=conn, check_data_received_each_request=True)

        _run_feature(session)

        assert _failure_messages(logger) == []
        assert "Some data received from target." in _backend_messages(backend, "log_pass")

    def test_receive_data_after_fuzz_controls_recv(self, build_session):
        # Default: no receive after the fuzzed message.
        conn_default = FakeConnection(recv_exc=RESET)
        session_default, _, logger_default, _ = build_session(conn=conn_default)
        _run_fuzz_one(session_default)
        assert conn_default.recv_calls == 0
        assert _failure_messages(logger_default) == []

        # Enabled: a receive is attempted and its event is adjudicated.
        conn_recv = FakeConnection(recv_exc=RESET)
        session_recv, backend_recv, logger_recv, _ = build_session(conn=conn_recv, receive_data_after_fuzz=True)
        _run_fuzz_one(session_recv)
        assert conn_recv.recv_calls == 1
        assert _failure_messages(logger_recv) == []  # check_data off -> info
        assert "Target connection reset." in _backend_messages(backend_recv, "log_info")


class TestConnectionReuseLifecycle:
    def test_fuzz_reuse_opens_once_and_closes_at_end(self, build_session):
        conn = FakeConnection()
        request = _make_request(name="reuse-fuzz", multi_mutations=True)
        session, _, _, _ = build_session(
            conn=conn, request=request, index_start=1, index_end=2, reuse_target_connection=True
        )

        _run_fuzz_one(session)

        assert conn.opens == 1
        assert conn.closes == 1
        assert conn.send_calls == 2

    def test_feature_check_reuse_opens_once_across_paths(self, build_session):
        conn = FakeConnection()
        request_a = Request(name="reuse-feature-a", children=(Static(name="a", default_value=b"A"),))
        request_b = Request(name="reuse-feature-b", children=(Static(name="b", default_value=b"B"),))
        session, _, _, conn = build_session(conn=conn, request=request_a, reuse_target_connection=True)
        session.connect(request_b)

        _run_feature(session)

        assert conn.opens == 1
        assert conn.closes == 1
        assert conn.send_calls == 2


class TestTransmitMethodsRemainCallable:
    def test_transmit_normal_returns_result_and_raises_failure(self, build_session):
        conn_ok = FakeConnection(recv_data=b"")
        session_ok, _, _, _ = build_session(conn=conn_ok)
        request = _make_request(name="direct-normal")
        session_ok.fuzz_node = request
        result = session_ok.transmit_normal(None, request, None, None, MutationContext())
        assert isinstance(result, TransmitResult)
        assert result.is_pass

        conn_bad = FakeConnection(send_exc=RESET)
        session_bad, _, _, _ = build_session(conn=conn_bad)
        session_bad._ignore_connection_reset = False
        session_bad.fuzz_node = request
        with pytest.raises(exception.BoofuzzFailure) as excinfo:
            session_bad.transmit_normal(None, request, None, None, MutationContext())
        # BoofuzzFailure stores the message on ``.message`` (its Exception
        # str is empty because it is an attr.s class).
        assert excinfo.value.message == "Target connection reset."

    def test_transmit_fuzz_uses_fuzz_profile_and_returns_result(self, build_session):
        conn_ok = FakeConnection()
        session_ok, _, _, _ = build_session(conn=conn_ok)
        request = _make_request(name="direct-fuzz")
        session_ok.fuzz_node = request
        result = session_ok.transmit_fuzz(None, request, None, None, MutationContext())
        assert isinstance(result, TransmitResult)
        assert result.is_pass

        # Default fuzz send tolerance: reset is info, no exception, result INFO.
        conn_reset = FakeConnection(send_exc=RESET)
        session_reset, backend, _, _ = build_session(conn=conn_reset)
        session_reset.fuzz_node = request
        result = session_reset.transmit_fuzz(None, request, None, None, MutationContext())
        assert result.is_info
        assert "Target connection reset." in _backend_messages(backend, "log_info")


class TestRealTcpFeatureCheckNoData:
    """End-to-end check with a real loopback TCP server that stays silent."""

    def test_feature_check_records_one_failure_and_restarts(self, tmp_path):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.bind(("127.0.0.1", 0))
        server_socket.listen(1)
        port = server_socket.getsockname()[1]
        server_socket.settimeout(10)
        events = {}

        def serve_once():
            try:
                client, _ = server_socket.accept()
                client.settimeout(10)
                events["received"] = client.recv(10000)
                # Stay silent, then close: client recv sees clean EOF (b"").
                client.close()
            finally:
                server_socket.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()

        backend = mock.MagicMock(spec=ifuzz_logger_backend.IFuzzLoggerBackend)
        logger = fuzz_logger.FuzzLogger(fuzz_loggers=[backend])
        session = Session(
            target=Target(connection=TCPSocketConnection("127.0.0.1", port)),
            fuzz_loggers=[logger],
            web_port=None,
            keep_web_open=False,
            db_filename=str(tmp_path / "real_tcp_feature.db"),
            check_data_received_each_request=True,
            restart_sleep_time=0,
        )
        restarts = [0]

        def mock_restart(target):
            restarts[0] += 1

        session._restart_target = mock_restart
        request = Request(
            name="real-tcp-feature",
            children=(String("s", default_value="x"), Static(name="crlf", default_value=b"\r\n")),
        )
        session.connect(request)

        session.feature_check()
        thread.join(10)

        assert not thread.is_alive()
        assert events.get("received") is not None
        assert _failure_messages(logger) == ["Nothing received from target."]
        assert backend.log_fail.call_count == 1
        assert restarts[0] == 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

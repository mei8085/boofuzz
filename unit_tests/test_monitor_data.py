"""Tests for collection, persistence and display of monitor additional data.

Covers the end-to-end contract described in the task:

* monitor ``retrieve_data()`` payloads are collected by the Session and stored
  in the result SQLite database (full BLOBs, no truncation);
* ``SessionInfo`` can read the data back from new databases and from databases
  created by older boofuzz versions (no ``monitor_data`` table);
* the crash/test-case details page (``/test-case/<id>``) renders the raw
  content, works without any monitor data, with large payloads and with
  existing result-library records;
* a raw download endpoint serves the exact bytes.
"""

import html
import socket
import sqlite3
import threading
from types import SimpleNamespace
from unittest import mock

import pytest

from boofuzz import (
    Session,
    Target,
    TCPSocketConnection,
    s_get,
    s_initialize,
    s_static,
    s_string,
)
from boofuzz.data_monitor_data import DataMonitorData
from boofuzz.fuzz_logger import FuzzLogger
from boofuzz.fuzz_logger_db import FuzzLoggerDb, FuzzLoggerDbReader
from boofuzz.ifuzz_logger_backend import IFuzzLoggerBackend
from boofuzz.monitors.base_monitor import BaseMonitor
from boofuzz.sessions.session_info import SessionInfo
from boofuzz.web.app import app


@pytest.fixture
def flask_client():
    original_session = app.session
    app.config["TESTING"] = True
    client = app.test_client()
    yield client
    app.session = original_session
    app.config["TESTING"] = False


def _write_crash_db(db_path, case_index=1, crash_text="ProcessMonitor detected crash: boom"):
    """Create a result database containing one crashing test case."""
    logger = FuzzLoggerDb(str(db_path))
    logger.open_test_case("{0}: crash-case".format(case_index), name="crash-case", index=case_index)
    logger.open_test_step("Contact target monitors")
    logger.log_fail(crash_text)
    logger.close_test_case()
    logger.close_test()
    return logger


class StubMonitor(BaseMonitor):
    """Monitor returning a fixed payload from retrieve_data()."""

    def __init__(self, payload=b"stub monitor data", name="StubMonitor"):
        super().__init__()
        self._payload = payload
        self._name = name
        self.retrieve_calls = 0

    def post_send(self, target=None, fuzz_data_logger=None, session=None):
        return True

    def retrieve_data(self):
        self.retrieve_calls += 1
        return self._payload

    def __repr__(self):
        return self._name


class RaisingMonitor(BaseMonitor):
    def retrieve_data(self):
        raise RuntimeError("monitor retrieval exploded")

    def __repr__(self):
        return "RaisingMonitor"


# ---------------------------------------------------------------------------
# Database persistence / read-back
# ---------------------------------------------------------------------------


def test_monitor_data_round_trip_with_text_unicode_and_binary(tmp_path):
    db_path = tmp_path / "run.db"
    logger = FuzzLoggerDb(str(db_path))

    text_payload = "附加诊断数据：\nline two <raw> & co".encode("utf-8")
    binary_payload = bytes(range(256)) * 10

    logger.log_monitor_data(1, "TextMonitor", text_payload)
    logger.log_monitor_data(1, "BinaryMonitor", binary_payload)
    logger.log_monitor_data(2, "TextMonitor", b"")  # empty is stored as-is at DB layer
    logger.close_test()

    reader = FuzzLoggerDbReader(str(db_path))

    data_map = reader.monitor_data_map
    assert data_map == {1: [text_payload, binary_payload], 2: [b""]}

    records = reader.get_monitor_data(1)
    assert len(records) == 2
    assert all(isinstance(record, DataMonitorData) for record in records)
    assert [record.monitor_name for record in records] == ["TextMonitor", "BinaryMonitor"]
    assert records[0].data == text_payload
    assert records[1].data == binary_payload
    assert records[0].test_case_index == 1
    assert records[0].timestamp is not None


def test_large_monitor_data_is_persisted_without_truncation(tmp_path):
    # The ordinary send/recv steps are truncated at 512 bytes; monitor data
    # must survive at full size, including a marker at the very end.
    payload = b"A" * 200_000 + b"TAIL-MARKER-12345"

    db_path = tmp_path / "large.db"
    logger = FuzzLoggerDb(str(db_path))
    logger.log_monitor_data(1, "BigMonitor", payload)
    logger.close_test()

    reader = FuzzLoggerDbReader(str(db_path))
    read_back = reader.get_monitor_data(1)[0].data
    assert read_back == payload
    assert len(read_back) == len(payload)
    assert read_back.endswith(b"TAIL-MARKER-12345")


def test_old_database_without_monitor_table_keeps_working(tmp_path):
    """A result library record created by an older boofuzz version has no
    monitor_data table; opening it must not raise and must report no data."""
    db_path = tmp_path / "old-run.db"
    connection = sqlite3.connect(str(db_path))
    connection.execute("CREATE TABLE cases (name text, number integer, timestamp TEXT)")
    connection.execute(
        "CREATE TABLE steps (test_case_index integer, type text, description text, data blob, "
        "timestamp TEXT, is_truncated BOOLEAN)"
    )
    connection.execute("INSERT INTO cases VALUES (?, ?, ?)", ("old crash", 7, "2020-01-01T00:00:00"))
    connection.execute(
        "INSERT INTO steps VALUES (?, ?, ?, ?, ?, ?)",
        (7, "fail", "Old process monitor synopsis", b"", "2020-01-01T00:00:01", False),
    )
    connection.execute(
        "INSERT INTO steps VALUES (?, ?, ?, ?, ?, ?)",
        (7, "send", "", b"\x00\x01\x02", "2020-01-01T00:00:02", False),
    )
    connection.commit()
    connection.close()

    reader = FuzzLoggerDbReader(str(db_path))
    assert reader.monitor_data_map == {}
    assert reader.get_monitor_data(7) == []
    assert reader.failure_map[7] == ["Old process monitor synopsis"]

    info = SessionInfo(str(db_path))
    assert info.monitor_data == {}
    assert info.get_monitor_data(7) == []
    assert info.monitor_results[7] == ["Old process monitor synopsis"]


def test_session_info_exposes_persisted_monitor_data(tmp_path):
    db_path = tmp_path / "session-info.db"
    logger = FuzzLoggerDb(str(db_path))
    logger.log_monitor_data(3, "NetMon", b"pcap-bytes")
    logger.close_test()

    info = SessionInfo(str(db_path))
    assert info.monitor_data == {3: [b"pcap-bytes"]}
    record = info.get_monitor_data(3)[0]
    assert record.monitor_name == "NetMon"
    assert record.data == b"pcap-bytes"


# ---------------------------------------------------------------------------
# Crash details page
# ---------------------------------------------------------------------------


def test_crash_detail_page_shows_raw_monitor_data(flask_client, tmp_path):
    db_path = tmp_path / "page.db"
    logger = _write_crash_db(db_path)
    raw = 'RAW EVIDENCE\nsecond line\n<tag> & "quote"'.encode("utf-8")
    logger.log_monitor_data(1, "EvidenceMonitor", raw)
    logger.close_test()

    app.session = SessionInfo(str(db_path))
    response = flask_client.get("/test-case/1")

    assert response.status_code == 200
    body = response.data.decode("utf-8")
    unescaped = html.unescape(body)

    # Raw content is displayed verbatim (newlines and text preserved)...
    assert "RAW EVIDENCE" in unescaped
    assert "second line" in unescaped
    assert '<tag> & "quote"' in unescaped
    # ...while HTML-significant characters are safely escaped by autoescape.
    assert "&lt;tag&gt;" in body
    assert "Additional Monitor Data" in body
    assert "EvidenceMonitor" in body
    assert "download raw" in body
    # The previously broken str crash synopsis now renders.
    assert "ProcessMonitor detected crash: boom" in body


def test_crash_detail_page_without_monitor_data_is_stable(flask_client, tmp_path):
    db_path = tmp_path / "no-data.db"
    _write_crash_db(db_path, crash_text="lonely crash")

    app.session = SessionInfo(str(db_path))
    response = flask_client.get("/test-case/1")

    assert response.status_code == 200
    body = response.data.decode("utf-8")
    assert "lonely crash" in body
    assert "Additional Monitor Data" not in body


def test_crash_detail_page_with_large_monitor_data(flask_client, tmp_path):
    db_path = tmp_path / "big-page.db"
    logger = _write_crash_db(db_path)
    payload = b"Z" * 500_000 + b"END-OF-BIG-EVIDENCE"
    logger.log_monitor_data(1, "BigMonitor", payload)
    logger.close_test()

    app.session = SessionInfo(str(db_path))
    response = flask_client.get("/test-case/1")

    assert response.status_code == 200
    assert b"END-OF-BIG-EVIDENCE" in response.data
    assert b"Z" * 500_000 in response.data


def test_crash_detail_page_handles_bytes_crash_synopsis(flask_client):
    """Live sessions may expose bytes synopses through lightweight doubles;
    the template filter must decode them instead of calling .decode on str."""

    class BytesSynopsisSession:
        monitor_results = {1: [b"byte-oriented crash synopsis"]}
        monitor_data = {}

        def test_case_data(self, index):
            return None

    app.session = BytesSynopsisSession()
    response = flask_client.get("/test-case/1")
    assert response.status_code == 200
    assert "byte-oriented crash synopsis" in response.data.decode("utf-8")


def test_monitor_data_raw_download_endpoint(flask_client, tmp_path):
    db_path = tmp_path / "download.db"
    logger = FuzzLoggerDb(str(db_path))
    payload = b"\x00\x01\x02BINARY\xfe\xff" * 100
    logger.log_monitor_data(1, "BinaryMonitor", payload)
    logger.close_test()

    app.session = SessionInfo(str(db_path))

    response = flask_client.get("/test-case/1/monitor-data/0")
    assert response.status_code == 200
    assert response.data == payload
    assert response.mimetype == "application/octet-stream"

    missing = flask_client.get("/test-case/1/monitor-data/5")
    assert missing.status_code == 404


def test_old_result_database_crash_page_renders(flask_client, tmp_path):
    db_path = tmp_path / "old-page.db"
    connection = sqlite3.connect(str(db_path))
    connection.execute("CREATE TABLE cases (name text, number integer, timestamp TEXT)")
    connection.execute(
        "CREATE TABLE steps (test_case_index integer, type text, description text, data blob, "
        "timestamp TEXT, is_truncated BOOLEAN)"
    )
    connection.execute("INSERT INTO cases VALUES (?, ?, ?)", ("old", 42, "2021-01-01T00:00:00"))
    connection.execute(
        "INSERT INTO steps VALUES (?, ?, ?, ?, ?, ?)",
        (42, "fail", "Legacy crash evidence", b"", "2021-01-01T00:00:01", False),
    )
    connection.commit()
    connection.close()

    app.session = SessionInfo(str(db_path))

    page = flask_client.get("/test-case/42")
    assert page.status_code == 200
    assert "Legacy crash evidence" in page.data.decode("utf-8")
    assert "Additional Monitor Data" not in page.data.decode("utf-8")

    assert flask_client.get("/").status_code == 200
    api = flask_client.get("/api/current-run")
    assert api.status_code == 200
    crashes = api.get_json()["session_info"]["crashes"]
    assert crashes == [{"key": 42, "reasons": ["Legacy crash evidence"], "status_bytes": "&nbsp;"}]


# ---------------------------------------------------------------------------
# Session collection
# ---------------------------------------------------------------------------


def _make_session(tmp_path):
    return Session(
        db_filename=str(tmp_path / "session.db"),
        web_port=None,
        fuzz_loggers=[mock.MagicMock(spec=IFuzzLoggerBackend)],
    )


def test_session_get_monitor_data_collects_persists_and_isolates_errors(tmp_path):
    session = _make_session(tmp_path)
    session.total_mutant_index = 5

    good = StubMonitor(b"session-captured-evidence", name="GoodMonitor")
    none_monitor = StubMonitor(payload=None, name="NoneMonitor")
    empty_monitor = StubMonitor(payload=b"", name="EmptyMonitor")
    raising = RaisingMonitor()
    target = SimpleNamespace(monitors=[good, none_monitor, empty_monitor, raising])

    # Must not raise even though one monitor raises and others return empty.
    session._get_monitor_data(target)

    assert good.retrieve_calls == 1
    assert session.monitor_data == {5: [b"session-captured-evidence"]}
    assert session._monitor_data_monitors == {5: ["GoodMonitor"]}

    records = session.get_monitor_data(5)
    assert len(records) == 1
    assert records[0].monitor_name == "GoodMonitor"
    assert records[0].data == b"session-captured-evidence"

    # Evidence was persisted to the result database.
    info = SessionInfo(str(tmp_path / "session.db"))
    assert info.monitor_data == {5: [b"session-captured-evidence"]}
    assert info.get_monitor_data(5)[0].monitor_name == "GoodMonitor"

    # The failing monitor was recorded as an error step.
    error_steps = list(
        FuzzLoggerDbReader(str(tmp_path / "session.db")).query('SELECT description FROM steps WHERE type="error"')
    )
    assert any("RaisingMonitor" in row[0] and "retrieval exploded" in row[0] for row in error_steps)


def test_session_fuzz_case_path_collects_monitor_data_end_to_end(flask_client, tmp_path):
    """Exercise the main fuzz loop (Session.fuzz_single_case ->
    _fuzz_current_case), which previously never called _get_monitor_data."""
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(("127.0.0.1", 0))
    server_socket.listen(1)
    server_socket.settimeout(10)
    port = server_socket.getsockname()[1]

    def serve_one_connection():
        try:
            client_socket, _ = server_socket.accept()
            client_socket.settimeout(5)
            try:
                client_socket.recv(65535)
            except OSError:
                pass
            client_socket.close()
        except OSError:
            pass
        finally:
            server_socket.close()

    server_thread = threading.Thread(target=serve_one_connection, daemon=True)
    server_thread.start()

    payload = b"E2E-MONITOR-EVIDENCE\npcap-like raw bytes\x00\xff"
    monitor = StubMonitor(payload=payload, name="E2EMonitor")

    session = Session(
        target=Target(
            connection=TCPSocketConnection("127.0.0.1", port),
            monitors=[monitor],
        ),
        db_filename=str(tmp_path / "e2e.db"),
        web_port=None,
        fuzz_loggers=[mock.MagicMock(spec=IFuzzLoggerBackend)],
        sleep_time=0,
    )

    s_initialize("monitor_data_e2e")
    s_string("mutation-value")
    s_static("\r\n")
    session.connect(s_get("monitor_data_e2e"))

    try:
        session.fuzz_single_case(1)
    finally:
        server_thread.join(timeout=10)

    assert not server_thread.is_alive()
    assert monitor.retrieve_calls >= 1
    assert session.monitor_data.get(1) == [payload]

    info = SessionInfo(str(tmp_path / "e2e.db"))
    assert info.monitor_data.get(1) == [payload]

    descriptions = [row[0] for row in info._db_reader.query("SELECT description FROM steps")]
    assert any(
        "E2EMonitor captured" in description and "bytes of additional data" in description
        for description in descriptions
    )

    app.session = info
    response = flask_client.get("/test-case/1")
    assert response.status_code == 200
    assert b"E2E-MONITOR-EVIDENCE" in response.data
    assert b"pcap-like raw bytes" in response.data


def test_fuzz_logger_fans_out_monitor_data(tmp_path):
    db_path = tmp_path / "fanout.db"
    db_logger = FuzzLoggerDb(str(db_path))
    other_backend = mock.MagicMock(spec=IFuzzLoggerBackend)
    logger = FuzzLogger(fuzz_loggers=[db_logger, other_backend])

    logger.log_monitor_data(test_case_index=7, monitor_name="FanMon", data=b"fanout-payload")
    # The DB backend also accepts the shorter (index, data) call form.
    db_logger.log_monitor_data(8, b"shorthand-payload")

    reader = FuzzLoggerDbReader(str(db_path))
    assert reader.monitor_data_map[7] == [b"fanout-payload"]
    assert reader.monitor_data_map[8] == [b"shorthand-payload"]
    assert reader.monitor_data[7] == [b"fanout-payload"]
    other_backend.log_monitor_data.assert_called_once_with(
        test_case_index=7, monitor_name="FanMon", data=b"fanout-payload"
    )


def test_builtin_text_logger_still_instantiable_with_new_interface_method():
    # The new IFuzzLogger.log_monitor_data is a concrete default, so existing
    # backends and third-party implementations remain constructible.
    from boofuzz.fuzz_logger_text import FuzzLoggerText

    text_logger = FuzzLoggerText()
    assert text_logger.log_monitor_data(1, "M", b"data") is None

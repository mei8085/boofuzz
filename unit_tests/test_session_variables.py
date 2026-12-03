import pytest

from boofuzz import Session, Target, s_byte, s_get, s_initialize, s_static
from boofuzz.connections import ITargetConnection
from boofuzz.mutation_context import MutationContext
from boofuzz.protocol_session_reference import ProtocolSessionReference


@pytest.fixture(autouse=True)
def clear_requests():
    from boofuzz import blocks

    yield
    blocks.REQUESTS = {}
    blocks.CURRENT = None


class RecordingConnection(ITargetConnection):
    """Target connection that records every payload sent to the target."""

    def __init__(self):
        self.sent = []

    def close(self):
        pass

    def open(self):
        pass

    def recv(self, max_bytes):
        return b""

    def send(self, data):
        self.sent.append(data)
        return len(data)

    @property
    def info(self):
        return "recording-connection"


def _session(connection):
    return Session(
        target=Target(connection=connection),
        fuzz_loggers=[],
        web_port=None,
        keep_web_open=False,
    )


def _build_chain(fuzzed=False):
    """Define msg1 (sets the variable) -> msg2 -> msg3 (all reference the variable)."""
    s_initialize("msg1")
    s_static("start:", name="preamble")
    s_static(ProtocolSessionReference(name="token", default_value="default"), name="msg1_token")

    s_initialize("msg2")
    s_static(ProtocolSessionReference(name="token", default_value="default"), name="msg2_token")

    s_initialize("msg3")
    s_static(ProtocolSessionReference(name="token", default_value="default"), name="msg3_token")
    if fuzzed:
        s_byte(0x41, name="msg3_byte")

    return s_get("msg1"), s_get("msg2"), s_get("msg3")


def _set_token(token):
    def callback(target, fuzz_data_logger, session, test_case_context, *args, **kwargs):
        test_case_context.session_variables["token"] = token

    return callback


def _wire(session, nodes, token):
    msg1, msg2, msg3 = nodes
    session.connect(msg1, callback=_set_token(token))
    session.connect(msg1, msg2)
    session.connect(msg2, msg3)
    edge_path = session._path_names_to_edges(node_names=["msg1", "msg2", "msg3"])
    session.fuzz_node = session.nodes[edge_path[-1].dst]
    return edge_path


def test_session_variables_propagate_through_message_chain():
    connection = RecordingConnection()
    session = _session(connection)
    edge_path = _wire(session, _build_chain(), b"T1")

    session._check_message(MutationContext(message_path=edge_path, mutations={}))

    assert connection.sent == [b"start:T1", b"T1", b"T1"]


def test_session_variables_propagate_when_fuzzing():
    connection = RecordingConnection()
    session = _session(connection)
    nodes = _build_chain(fuzzed=True)
    edge_path = _wire(session, nodes, b"T1")

    fuzzable = session.fuzz_node.resolve_name("", "msg3_byte")
    mutation = next(fuzzable.get_mutations())[0]
    session.fuzz_node.mutant = fuzzable
    session.total_num_mutations = 1

    session._fuzz_current_case(MutationContext(message_path=edge_path, mutations={mutation.qualified_name: mutation}))

    assert connection.sent[:2] == [b"start:T1", b"T1"]
    # The last message is the fuzzed one; the referenced variable must still be present in it.
    assert b"T1" in connection.sent[2]


def test_session_variables_propagate_when_replaying_test_case_by_name():
    connection = RecordingConnection()
    session = _session(connection)
    nodes = _build_chain(fuzzed=True)
    edge_path = _wire(session, nodes, b"T1")

    session.total_num_mutations = 1
    session.total_mutant_index = 1
    replay = session._generate_test_case_from_named_mutations(edge_path, ["msg3.msg3_byte:0"])
    session._main_fuzz_loop(replay)

    assert connection.sent[:2] == [b"start:T1", b"T1"]
    assert b"T1" in connection.sent[2]


def test_session_variables_are_reset_between_test_cases():
    connection = RecordingConnection()

    def increment(target, fuzz_data_logger, session, test_case_context, *args, **kwargs):
        count = test_case_context.session_variables.get("count", 0) + 1
        test_case_context.session_variables["count"] = "{0}".format(count)

    s_initialize("counter1")
    s_static(ProtocolSessionReference(name="count", default_value="0"), name="counter1_count")

    s_initialize("counter2")
    s_static(ProtocolSessionReference(name="count", default_value="0"), name="counter2_count")

    session = _session(connection)
    counter1 = s_get("counter1")
    counter2 = s_get("counter2")
    session.connect(counter1, callback=increment)
    session.connect(counter1, counter2)

    edge_path = session._path_names_to_edges(node_names=["counter1", "counter2"])
    session.fuzz_node = session.nodes[edge_path[-1].dst]

    session._check_message(MutationContext(message_path=edge_path, mutations={}))
    session._check_message(MutationContext(message_path=edge_path, mutations={}))

    # Each test case gets its own variable scope, so the counter is 1 in both test cases.
    assert connection.sent == [b"1", b"1", b"1", b"1"]


def test_session_variables_are_isolated_between_sessions():
    connection_a = RecordingConnection()
    connection_b = RecordingConnection()

    # Two sessions fuzzing the same protocol definition in parallel.
    nodes = _build_chain()
    session_a = _session(connection_a)
    session_b = _session(connection_b)
    path_a = _wire(session_a, nodes, b"session-a")
    path_b = _wire(session_b, nodes, b"session-b")

    session_a._check_message(MutationContext(message_path=path_a, mutations={}))
    session_b._check_message(MutationContext(message_path=path_b, mutations={}))

    assert connection_a.sent == [b"start:session-a", b"session-a", b"session-a"]
    assert connection_b.sent == [b"start:session-b", b"session-b", b"session-b"]


def test_plain_elements_keep_default_behavior_without_variables():
    """Normal statics unrelated to session variables render unchanged."""
    connection = RecordingConnection()

    s_initialize("plain1")
    s_static("hello:", name="plain1_static")

    s_initialize("plain2")
    s_static("world", name="plain2_static")

    session = _session(connection)
    plain1 = s_get("plain1")
    plain2 = s_get("plain2")
    session.connect(plain1)
    session.connect(plain1, plain2)

    edge_path = session._path_names_to_edges(node_names=["plain1", "plain2"])
    session.fuzz_node = session.nodes[edge_path[-1].dst]
    session._check_message(MutationContext(message_path=edge_path, mutations={}))

    assert connection.sent == [b"hello:", b"world"]


def test_reference_default_used_outside_test_case_context():
    """Outside a test case there is no session context, so the reference default applies."""
    s_initialize("ref_msg")
    primitive = s_static(ProtocolSessionReference(name="not_set", default_value="fallback"), name="ref_primitive")
    primitive = s_get("ref_msg").resolve_name("", "ref_primitive")

    assert primitive.original_value(test_case_context=None) == "fallback"

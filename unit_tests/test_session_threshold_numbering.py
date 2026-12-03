"""Regression tests for mutation numbering after a crash-threshold skip.

When an element (``crash_threshold_element``) or a request
(``crash_threshold_request``) reaches its crash threshold, boofuzz skips the
remaining mutations of that element/request. The global test-case numbering
must keep corresponding to the *complete* (un-skipped) mutation sequence so
that:

* replaying a case by its number (``index_start == index_end``) reproduces the
  payload recorded under that number;
* resuming from a ``session_filename`` continues at the canonical position;
* progress counters and the explicit ``index_end`` cutoff stay consistent with
  the full enumeration;
* request-level thresholds and the counting semantics of ``Block`` /
  ``Group`` / ``Repeat`` containers are preserved;
* combinatorial (multi-mutation) enumeration keeps the same numbering
  invariant.
"""

import sqlite3

from boofuzz import Session, Target
from boofuzz.blocks.block import Block
from boofuzz.blocks.repeat import Repeat
from boofuzz.blocks.request import Request
from boofuzz.connections.itarget_connection import ITargetConnection
from boofuzz.fuzzable import Fuzzable
from boofuzz.monitors.base_monitor import BaseMonitor
from boofuzz.mutation_context import MutationContext
from boofuzz.primitives.group import Group


class FixedPrimitive(Fuzzable):
    """Fuzzable with an exact, small, deterministic mutation list."""

    def __init__(self, name, values, default=b""):
        super(FixedPrimitive, self).__init__(name=name, default_value=default, fuzzable=True)
        self._fixed_values = [bytes(value) for value in values]

    def mutations(self, default_value):
        for value in self._fixed_values:
            yield value

    def num_mutations(self, default_value):
        return len(self._fixed_values)


class RecordingConnection(ITargetConnection):
    """In-process connection that records every transmitted payload."""

    def __init__(self):
        self.sent = []

    @property
    def info(self):
        return "mock://threshold-numbering"

    def open(self):
        pass

    def close(self):
        pass

    def send(self, data):
        self.sent.append(bytes(data))
        return len(data)

    def recv(self, max_bytes):
        return b""


class ScriptedCrashMonitor(BaseMonitor):
    """Monitor that records (global index, payload) and crashes on a predicate."""

    def __init__(self, crash_predicate=None):
        self._crash_predicate = crash_predicate or (lambda session, data: False)
        self.records = []

    def post_send(self, target=None, fuzz_data_logger=None, session=None):
        data = bytes(session.last_send or b"")
        self.records.append((session.total_mutant_index, data))
        if self._crash_predicate(session, data):
            fuzz_data_logger.log_fail("scripted crash for numbering test")
            return False
        return True

    def get_crash_synopsis(self):
        return "scripted crash synopsis"


def run_session(
    tmp_path,
    request,
    monitor=None,
    db_name="run.db",
    index_start=1,
    index_end=None,
    session_filename=None,
    crash_threshold_request=12,
    crash_threshold_element=3,
    max_depth=1,
):
    """Build and run a Session against an in-process recording connection."""
    connection = RecordingConnection()
    monitors = [monitor] if monitor is not None else []
    session = Session(
        session_filename=session_filename,
        db_filename=str(tmp_path / db_name),
        target=Target(connection=connection, monitors=monitors),
        fuzz_loggers=[],
        web_port=None,
        keep_web_open=False,
        crash_threshold_request=crash_threshold_request,
        crash_threshold_element=crash_threshold_element,
        restart_sleep_time=0,
        index_start=index_start,
        index_end=index_end,
    )
    # Avoid the default restart sleep / target restart machinery on simulated crashes.
    session.on_failure += lambda logger: None
    session.connect(request)
    session.fuzz(max_depth=max_depth)
    return session, connection


def canonical_cases(request):
    """Return the complete depth-1 enumeration as ``{position: rendered payload}``."""
    cases = {}
    for position, mutations in enumerate(request.get_mutations(), start=1):
        context = MutationContext(
            message_path=[],
            mutations={mutation.qualified_name: mutation for mutation in mutations},
        )
        cases[position] = request.render(mutation_context=context)
    return cases


def replay_by_index(tmp_path, request_factory, index, max_depth=1):
    """Replay a single canonical case number with a fresh, threshold-free session."""
    request = request_factory()
    _, connection = run_session(
        tmp_path,
        request,
        db_name="replay-depth{0}-{1}.db".format(max_depth, index),
        index_start=index,
        index_end=index,
        max_depth=max_depth,
    )
    return connection.sent[0] if connection.sent else None


def numbering_request():
    """Three flat elements; the middle one reaches the element threshold."""
    return Request(
        name="numreq",
        children=[
            FixedPrimitive("alpha", [b"A1", b"A2"], default=b"a0"),
            FixedPrimitive("beta", [b"B1", b"B2", b"B3", b"B4", b"B5"], default=b"b0"),
            FixedPrimitive("gamma", [b"G1", b"G2", b"G3", b"G4"], default=b"g0"),
        ],
    )


EXPECTED_CANONICAL = {
    1: b"A1b0g0",
    2: b"A2b0g0",
    3: b"a0B1g0",
    4: b"a0B2g0",
    5: b"a0B3g0",
    6: b"a0B4g0",
    7: b"a0B5g0",
    8: b"a0b0G1",
    9: b"a0b0G2",
    10: b"a0b0G3",
    11: b"a0b0G4",
}

BETA_CRASH_MARKERS = (b"B1", b"B2", b"B3")


def test_element_threshold_keeps_canonical_numbering_and_replay(tmp_path):
    monitor = ScriptedCrashMonitor(
        crash_predicate=lambda session, data: any(marker in data for marker in BETA_CRASH_MARKERS)
    )
    session, connection = run_session(
        tmp_path,
        numbering_request(),
        monitor=monitor,
        db_name="element-threshold.db",
        crash_threshold_element=3,
        crash_threshold_request=99,
    )

    # Crashes on canonical #3/#4/#5 (beta B1..B3); beta's B4/B5 (#6/#7) are skipped,
    # but the following gamma cases must keep their canonical numbers #8..#11.
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4, 5, 8, 9, 10, 11]
    for index, payload in monitor.records:
        assert payload == EXPECTED_CANONICAL[index]
    assert [payload for _, payload in monitor.records] == connection.sent

    # Progress counters reach the complete enumeration total despite the skips.
    assert session.total_num_mutations == 11
    assert session.total_mutant_index == 11
    assert session.mutant_index == 11

    # Replaying every used number through a fresh complete enumeration yields the same payload.
    for index, payload in monitor.records:
        assert replay_by_index(tmp_path, numbering_request, index) == payload

    # The persisted case numbers and the skip log reflect the canonical sequence.
    db = sqlite3.connect(str(tmp_path / "element-threshold.db"))
    try:
        case_numbers = [row[0] for row in db.execute("SELECT number FROM cases ORDER BY number")]
        assert case_numbers == [1, 2, 3, 4, 5, 8, 9, 10, 11]
        descriptions = [
            row[0] for row in db.execute("SELECT description FROM steps WHERE description LIKE '%exhausting%'")
        ]
        assert any("Crash threshold reached for this element, exhausting 2 mutants" in d for d in descriptions)
    finally:
        db.close()


def test_request_threshold_skips_whole_request_with_canonical_numbering(tmp_path):
    monitor = ScriptedCrashMonitor(
        crash_predicate=lambda session, data: any(marker in data for marker in BETA_CRASH_MARKERS)
    )
    session, _ = run_session(
        tmp_path,
        numbering_request(),
        monitor=monitor,
        db_name="request-threshold.db",
        crash_threshold_element=99,
        crash_threshold_request=3,
    )

    # Three request crashes at canonical #3/#4/#5 exhaust the rest of the request (#6..#11).
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4, 5]
    for index, payload in monitor.records:
        assert payload == EXPECTED_CANONICAL[index]
    assert session.total_mutant_index == 11
    assert session.mutant_index == 11

    for index, payload in monitor.records:
        assert replay_by_index(tmp_path, numbering_request, index) == payload

    db = sqlite3.connect(str(tmp_path / "request-threshold.db"))
    try:
        descriptions = [
            row[0] for row in db.execute("SELECT description FROM steps WHERE description LIKE '%exhausting%'")
        ]
        assert any("Crash threshold reached for this request, exhausting 6 mutants" in d for d in descriptions)
    finally:
        db.close()


def block_group_request():
    """A standalone Group plus a Block whose child is cross-multiplied by the Group."""
    group = Group(name="opcodes", values=[b"OP1", b"OP2", b"OP3"], default_value=b"OP0")
    length = FixedPrimitive("length", [b"L1", b"L2"], default=b"l0")
    header = Block(name="header", group="opcodes", children=[length])
    return Request(name="groupreq", children=[group, header])


BLOCK_GROUP_CANONICAL = {
    1: b"OP1l0",
    2: b"OP2l0",
    3: b"OP3l0",
    4: b"OP0L1",
    5: b"OP0L2",
    6: b"OP1L1",
    7: b"OP1L2",
    8: b"OP2L1",
    9: b"OP2L2",
    10: b"OP3L1",
    11: b"OP3L2",
}


def test_block_and_group_counting_and_numbering_after_element_skip(tmp_path):
    request = block_group_request()
    # Container counting semantics: standalone Group (3) + Block children (2) plus the
    # Block's group cross-product (2 * 3).
    assert request.get_num_mutations() == 3 + 2 + 2 * 3
    assert canonical_cases(request) == BLOCK_GROUP_CANONICAL

    monitor = ScriptedCrashMonitor(crash_predicate=lambda session, data: b"L1" in data or b"L2" in data)
    session, _ = run_session(
        tmp_path,
        block_group_request(),
        monitor=monitor,
        db_name="block-group-threshold.db",
        crash_threshold_element=3,
        crash_threshold_request=99,
    )

    # The length element reaches the threshold during the normal phase (#4/#5) and again in
    # each Group expansion; each localized skip removes the sibling length mutation for that
    # expansion. Every executed label must still name its canonical payload.
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4, 5, 6, 8, 10]
    for index, payload in monitor.records:
        assert payload == BLOCK_GROUP_CANONICAL[index]
    assert session.total_mutant_index == 11
    assert session.mutant_index == 11

    for index, payload in monitor.records:
        assert replay_by_index(tmp_path, block_group_request, index) == payload


def test_standalone_group_is_not_element_skipped(tmp_path):
    request = Request(
        name="grouponly",
        children=[Group(name="op", values=[b"V1", b"V2", b"V3", b"V4"], default_value=b"V0")],
    )
    monitor = ScriptedCrashMonitor(crash_predicate=lambda session, data: True)
    session, _ = run_session(
        tmp_path,
        request,
        monitor=monitor,
        db_name="group-no-element-skip.db",
        crash_threshold_element=1,
        crash_threshold_request=99,
    )

    # Group keeps its full enumeration even though the element threshold is exceeded on #1.
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4]
    assert session.total_mutant_index == 4


def repeat_request():
    request = Request(
        name="repeatreq",
        children=[Block(name="inner", children=[FixedPrimitive("tag", [b"X"], default=b"X")])],
    )
    repeat = Repeat(
        name="rep",
        block_name="inner",
        request=request,
        min_reps=0,
        max_reps=3,
        step=1,
    )
    request.push(repeat)
    return request


def test_repeat_is_not_element_skipped(tmp_path):
    monitor = ScriptedCrashMonitor(crash_predicate=lambda session, data: len(data) >= 2)
    session, _ = run_session(
        tmp_path,
        repeat_request(),
        monitor=monitor,
        db_name="repeat-no-element-skip.db",
        crash_threshold_element=2,
        crash_threshold_request=99,
    )

    # The referenced inner Block is itself a stack item (rendered once with its default
    # tag b"X") in addition to the Repeat's copies of it: reps 0..3 therefore yield
    # b"X", b"X" + 0/1/2/3 extra copies of b"X".
    expected = {1: b"X", 2: b"X", 3: b"XX", 4: b"XXX", 5: b"XXXX"}
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4, 5]
    for index, payload in monitor.records:
        assert payload == expected[index]
    assert session.total_mutant_index == 5


def test_index_end_cutoff_matches_complete_enumeration(tmp_path):
    canonical = EXPECTED_CANONICAL

    # Threshold run with an explicit end number inside the skipped suffix: the skip
    # advances the canonical cursor from #5 to #7, so the run stops after the threshold case.
    monitor = ScriptedCrashMonitor(
        crash_predicate=lambda session, data: any(marker in data for marker in BETA_CRASH_MARKERS)
    )
    session, _ = run_session(
        tmp_path,
        numbering_request(),
        monitor=monitor,
        db_name="index-end-threshold.db",
        crash_threshold_element=3,
        crash_threshold_request=99,
        index_end=7,
    )
    assert [index for index, _ in monitor.records] == [1, 2, 3, 4, 5]
    assert all(canonical[index] == payload for index, payload in monitor.records)
    assert session.total_mutant_index == 7

    # Without skips, index_end=7 runs exactly the canonical prefix #1..#7.
    plain_monitor = ScriptedCrashMonitor()
    plain_session, _ = run_session(
        tmp_path,
        numbering_request(),
        monitor=plain_monitor,
        db_name="index-end-plain.db",
        index_end=7,
    )
    assert [index for index, _ in plain_monitor.records] == [1, 2, 3, 4, 5, 6, 7]
    assert all(canonical[index] == payload for index, payload in plain_monitor.records)
    assert plain_session.total_mutant_index == 7

    # An explicit start/end range is numbered against the complete sequence too.
    range_monitor = ScriptedCrashMonitor(
        crash_predicate=lambda session, data: any(marker in data for marker in BETA_CRASH_MARKERS)
    )
    range_session, _ = run_session(
        tmp_path,
        numbering_request(),
        monitor=range_monitor,
        db_name="index-range-threshold.db",
        crash_threshold_element=3,
        crash_threshold_request=99,
        index_start=3,
        index_end=7,
    )
    assert [index for index, _ in range_monitor.records] == [3, 4, 5]
    assert all(canonical[index] == payload for index, payload in range_monitor.records)
    assert range_session.total_mutant_index == 7


def test_resume_from_session_file_uses_canonical_cursor(tmp_path):
    session_filename = str(tmp_path / "resume-session.pkl")
    monitor = ScriptedCrashMonitor(
        crash_predicate=lambda session, data: any(marker in data for marker in BETA_CRASH_MARKERS)
    )
    first_session, _ = run_session(
        tmp_path,
        numbering_request(),
        monitor=monitor,
        db_name="resume-first.db",
        session_filename=session_filename,
        crash_threshold_element=3,
        crash_threshold_request=99,
    )
    # The persisted cursor covers the whole canonical sequence, including skipped positions.
    assert first_session.total_mutant_index == 11

    # A fresh session resuming from the file fast-forwards to the canonical cursor and
    # executes the corresponding complete-enumeration case (#11).
    resume_monitor = ScriptedCrashMonitor()
    resumed_session, connection = run_session(
        tmp_path,
        numbering_request(),
        monitor=resume_monitor,
        db_name="resume-second.db",
        session_filename=session_filename,
    )
    assert resumed_session._index_start == 11
    assert connection.sent == [EXPECTED_CANONICAL[11]]
    assert resume_monitor.records == [(11, EXPECTED_CANONICAL[11])]


def combinatorial_request():
    return Request(
        name="combo",
        children=[
            FixedPrimitive("x", [b"X1", b"X2"], default=b"x0"),
            FixedPrimitive("y", [b"Y1", b"Y2"], default=b"y0"),
        ],
    )


def test_combinatorial_numbering_invariant_under_element_skip(tmp_path):
    # Reference: complete combinatorial enumeration without any threshold skips.
    reference_monitor = ScriptedCrashMonitor()
    reference_session, _ = run_session(
        tmp_path,
        combinatorial_request(),
        monitor=reference_monitor,
        db_name="combo-reference.db",
        max_depth=None,
    )
    reference_by_index = dict(reference_monitor.records)
    assert [index for index, _ in reference_monitor.records] == list(range(1, len(reference_monitor.records) + 1))
    reference_total = reference_session.total_mutant_index

    # Threshold run with multi-mutation cases; every executed label must still map to the
    # same payload as in the complete combinatorial enumeration.
    threshold_monitor = ScriptedCrashMonitor(crash_predicate=lambda session, data: b"Y1" in data)
    threshold_session, _ = run_session(
        tmp_path,
        combinatorial_request(),
        monitor=threshold_monitor,
        db_name="combo-threshold.db",
        crash_threshold_element=2,
        crash_threshold_request=99,
        max_depth=None,
    )
    for index, payload in threshold_monitor.records:
        assert reference_by_index[index] == payload

    # Skipped combinatorial positions are accounted for, so the cursor reaches the full length.
    assert threshold_session.total_mutant_index == reference_total

    # Number-based replay in combinatorial mode reproduces each recorded payload.
    for index, payload in threshold_monitor.records:
        assert replay_by_index(tmp_path, combinatorial_request, index, max_depth=None) == payload

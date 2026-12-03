"""Hierarchy-aware qualified-name contract for combinatorial mutations.

The combinatorial fuzzer names every mutation with a dot-delimited *qualified name* that
mirrors the protocol tree::

    <Request name>[.<Block name>...].<element name>

For example ``proto.frame.inner.barcode`` is the ``barcode`` field inside the ``inner``
Block inside the ``frame`` Block of the ``proto`` Request.

Two mutations may not be combined when their qualified names overlap as protocol-tree
nodes.  Overlap is a **path-segment** relation:

* equal qualified names identify the same element;
* one qualified name is a strict prefix of the other *when split on ``.``* -- the shorter
  name is an ancestor Block of the longer one.

Raw string adjacency must not be used: sibling elements whose names share a string prefix
(``foo``/``foobar``, ``bar``/``barcode``, ``len``/``length``, ``crc``/``crcseed`` or
``hdr``/``hdr2``) are distinct tree nodes and every combination of their mutations must
be generated.

These tests pin that contract through the real generation and replay machinery:

1. generated qualified names follow the tree paths;
2. the overlap predicate is segment-aware;
3. every index combination of same-prefix sibling pairs is generated at depth 2,
   including pairs that involve referenced ``Size`` and ``Checksum`` elements;
4. depth-3 combinations span multiple Block layers and keep same-prefix pairs together;
5. every generated case replays from its test-case name to the same mutations and the
   same rendered bytes;
6. depth runs are deterministic and form consistent increasing-depth prefixes, including
   the public ``Session.fuzz(max_depth=...)`` and ``Session.fuzz(name=...)`` entries;
7. referenced ``Size``/``Checksum`` render live against mutated payloads inside
   combination contexts.

No network or target connection is used: sessions are driven through their generator and
replay methods, and the public ``fuzz`` loop's send hook is replaced with a capture.
"""

import itertools
import struct
import zlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from boofuzz import Block, Checksum, Request, Session, Size, helpers
from boofuzz.fuzzable import Fuzzable
from boofuzz.mutation import Mutation
from boofuzz.mutation_context import MutationContext

REQUEST_NAME = "proto"
FRAME_BLOCK = "frame"
INNER_BLOCK = "inner"
DEEP_BLOCK = "deep"
PAYLOAD_BLOCK = "payload"

# Qualified names of the contract tree (see :func:`build_contract_request`).
Q_FOO = "proto.frame.foo"
Q_FOOBAR = "proto.frame.foobar"
Q_BAR = "proto.frame.inner.bar"
Q_BARCODE = "proto.frame.inner.barcode"
Q_LEAF = "proto.frame.inner.deep.leaf"
Q_BODY = "proto.frame.payload.body"
Q_SIZE = "proto.frame.len"
Q_LENGTH = "proto.frame.length"
Q_CRC = "proto.frame.crc"
Q_CRCSEED = "proto.frame.crcseed"

# Same-prefix sibling traps: (name_a, name_b, mutation indices of a, mutation indices of b).
SAME_PREFIX_PAIRS = [
    (Q_FOO, Q_FOOBAR, {0, 1}, {0, 1}),
    (Q_BAR, Q_BARCODE, {0}, {0, 1}),
    (Q_SIZE, Q_LENGTH, {0, 1}, {0, 1}),
    (Q_CRC, Q_CRCSEED, {0, 1}, {0}),
]


class ControlledField(Fuzzable):
    """Leaf fuzzable with a small, exactly known set of mutation values.

    Values may be ints (encoded as one byte) or raw bytes (passed through).  Using a
    deterministic double keeps the exhaustive combination/replay checks small while the
    tree structure and qualified-name paths are real.
    """

    def __init__(self, name, values):
        super(ControlledField, self).__init__(name=name, default_value=values[0])
        self._controlled_values = list(values)

    def mutations(self, default_value):
        for value in self._controlled_values:
            yield value

    def encode(self, value, mutation_context):
        if isinstance(value, bytes):
            return value
        return bytes([int(value)])


class ControlledSize(Size):
    """A real :class:`~boofuzz.blocks.size.Size` with a tiny deterministic mutation set.

    The Size reference resolution and length encoding (the behavior under test for
    referenced Size elements) is unchanged.
    """

    def mutations(self, default_value):
        for value in (0, 258):
            yield value


def build_contract_request():
    """Build the multi-layer protocol tree used by the contract tests.

    Tree::

        proto (Request)
        └── frame (Block)
            ├── foo (ControlledField, 2 mutations)
            ├── foobar (ControlledField, 2 mutations)          # same prefix as foo
            ├── inner (Block)
            │   ├── bar (ControlledField, 1 mutation)
            │   ├── barcode (ControlledField, 2 mutations)    # same prefix as bar
            │   └── deep (Block)
            │       └── leaf (ControlledField, 2 mutations)      # third Block layer
            ├── payload (Block)
            │   └── body (ControlledField, 2 byte values)       # referenced by Size/Checksum
            ├── len (ControlledSize, 2 mutations)               # Size -> frame.payload
            ├── length (ControlledField, 2 mutations)         # same prefix as len
            ├── crc (Checksum crc32, 2 controlled mutations)   # Checksum -> frame.payload
            └── crcseed (ControlledField, 1 mutation)           # same prefix as crc
    """
    request = Request(name=REQUEST_NAME)

    request.push(Block(name=FRAME_BLOCK))

    request.push(ControlledField(name="foo", values=[10, 20]))
    request.push(ControlledField(name="foobar", values=[30, 40]))

    request.push(Block(name=INNER_BLOCK))
    request.push(ControlledField(name="bar", values=[50]))
    request.push(ControlledField(name="barcode", values=[60, 70]))

    request.push(Block(name=DEEP_BLOCK))
    request.push(ControlledField(name="leaf", values=[7, 8]))
    request.pop()  # close deep

    request.pop()  # close inner

    request.push(Block(name=PAYLOAD_BLOCK))
    request.push(ControlledField(name="body", values=[b"ab", b"abcdef"]))
    request.pop()  # close payload

    request.push(ControlledSize(name="len", block_name="frame.payload", length=2))
    request.push(ControlledField(name="length", values=[1, 2]))

    crc = Checksum(name="crc", block_name="frame.payload", algorithm="crc32", length=4)
    # Keep the real Checksum rendering/reference logic but shrink its mutation library.
    crc._fuzz_library = [b"\x00\x00\x00\x00", b"\xde\xad\xbe\xef"]
    request.push(crc)
    request.push(ControlledField(name="crcseed", values=[9]))

    request.pop()  # close frame

    return request


def build_real_reference_request():
    """Tree with unmodified Size/Checksum mutation libraries.

    The payload is a deterministic byte field rendering exactly ``b"hello"`` so the
    real Size/Checksum reference calculations are exercised without the heavy
    long-string mutation library of :class:`~boofuzz.primitives.String` being
    re-enumerated by the combinatorial recursion.
    """
    request = Request(name="realproto")

    request.push(Block(name="frame"))

    request.push(Block(name="payload"))
    request.push(ControlledField(name="body", values=[b"hello"]))
    request.pop()  # close payload

    request.push(Size(name="len", block_name="frame.payload", length=2))
    request.push(ControlledField(name="length", values=[1, 2]))
    request.push(Checksum(name="crc", block_name="frame.payload", algorithm="crc32"))
    request.push(ControlledField(name="crcseed", values=[9]))

    request.pop()  # close frame

    return request


@pytest.fixture
def hierarchy_bundle(tmp_path):
    """A Session wired to the contract request without any network target.

    The combination generators only require a non-empty ``targets`` list; the dummy
    target is never used because these tests drive generators/replay directly (and patch
    the send loop where the public ``fuzz`` entry is exercised).
    """
    request = build_contract_request()
    session = Session(
        target=None,
        web_port=None,
        fuzz_loggers=[],
        db_filename=str(tmp_path / "combination_name_hierarchy.db"),
    )
    session.targets.append(object())
    edge = session.connect(request)
    return SimpleNamespace(session=session, request=request, path=[edge])


def cases_at_depth(bundle, depth):
    return list(bundle.session._generate_n_mutations(path=bundle.path, depth=depth))


def case_name(session, mutation_context):
    return session._test_case_name(mutation_context)


def replay_name(session, path, name):
    _message_path, mutation_names = helpers.parse_test_case_name(name)
    return next(iter(session._generate_test_case_from_named_mutations(path, mutation_names)))


def segment_path_prefix(qualified_a, qualified_b):
    """Reference oracle for the hierarchy containment contract (segment-wise)."""
    parts_a = qualified_a.split(".")
    parts_b = qualified_b.split(".")
    return parts_a == parts_b or (len(parts_a) < len(parts_b) and parts_b[: len(parts_a)] == parts_a)


def make_mutation(qualified_name, index=0):
    return Mutation(value=1, qualified_name=qualified_name, index=index)


# ---------------------------------------------------------------------------
# 1. Qualified names mirror the protocol tree hierarchy
# ---------------------------------------------------------------------------


def test_qualified_names_follow_protocol_tree_paths(hierarchy_bundle):
    request = hierarchy_bundle.request

    expected_names = {
        REQUEST_NAME,
        "proto.frame",
        Q_FOO,
        Q_FOOBAR,
        "proto.frame.inner",
        Q_BAR,
        Q_BARCODE,
        "proto.frame.inner.deep",
        Q_LEAF,
        "proto.frame.payload",
        Q_BODY,
        Q_SIZE,
        Q_LENGTH,
        Q_CRC,
        Q_CRCSEED,
    }
    assert expected_names <= set(request.names)

    # Every registered element reports exactly its dot-separated tree path.
    for qualified_name in expected_names:
        assert request.names[qualified_name].qualified_name == qualified_name

    # Same-prefix names are distinct registry entries rather than string aliases.
    assert request.names[Q_FOO] is not request.names[Q_FOOBAR]
    assert request.names[Q_BAR] is not request.names[Q_BARCODE]
    assert request.names[Q_SIZE] is not request.names[Q_LENGTH]
    assert request.names[Q_CRC] is not request.names[Q_CRCSEED]

    # Tree walk order is the depth-first protocol order used by mutation generation.
    walked = [item.qualified_name for item in request.walk()]
    assert walked == [
        Q_FOO,
        Q_FOOBAR,
        Q_BAR,
        Q_BARCODE,
        Q_LEAF,
        Q_BODY,
        Q_SIZE,
        Q_LENGTH,
        Q_CRC,
        Q_CRCSEED,
    ]


# ---------------------------------------------------------------------------
# 2. The overlap predicate must compare path segments, not raw substrings
# ---------------------------------------------------------------------------


def test_containment_predicate_is_path_segment_based(hierarchy_bundle):
    contains_duplicate = hierarchy_bundle.session._mutations_contain_duplicate

    # Siblings sharing a string prefix are distinct tree nodes -> combinable.
    assert contains_duplicate([make_mutation(Q_FOO), make_mutation(Q_FOOBAR)]) is False
    assert contains_duplicate([make_mutation(Q_BAR), make_mutation(Q_BARCODE)]) is False
    assert contains_duplicate([make_mutation(Q_SIZE), make_mutation(Q_LENGTH)]) is False
    assert contains_duplicate([make_mutation(Q_CRC), make_mutation(Q_CRCSEED)]) is False

    # String adjacency across a segment boundary is not hierarchy containment.
    assert contains_duplicate([make_mutation("proto.frame.hdr"), make_mutation("proto.frame.hdr2.child")]) is False
    assert contains_duplicate([make_mutation("proto.a"), make_mutation("proto.a-b")]) is False

    # Equal qualified names are the same element and must not be combined twice.
    assert contains_duplicate([make_mutation(Q_FOO), make_mutation(Q_FOO)]) is True

    # A strict path-segment ancestor (a Block) overlaps its descendants.
    assert contains_duplicate([make_mutation("proto.frame"), make_mutation(Q_FOO)]) is True
    assert contains_duplicate([make_mutation("proto.frame.inner"), make_mutation(Q_BAR)]) is True
    assert contains_duplicate([make_mutation("proto.frame.inner.deep"), make_mutation(Q_LEAF)]) is True


# ---------------------------------------------------------------------------
# 3. Same-prefix sibling pairs survive at depth 2 with full index coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name_a,name_b,indices_a,indices_b",
    SAME_PREFIX_PAIRS,
    ids=[f"{a.split('.')[-1]}+{b.split('.')[-1]}" for a, b, _, _ in SAME_PREFIX_PAIRS],
)
def test_same_prefix_pair_generates_all_index_combinations(hierarchy_bundle, name_a, name_b, indices_a, indices_b):
    observed_index_pairs = set()

    for context in cases_at_depth(hierarchy_bundle, depth=2):
        mutations = context.mutations
        if set(mutations) == {name_a, name_b}:
            observed_index_pairs.add((mutations[name_a].index, mutations[name_b].index))

    expected_index_pairs = {(index_a, index_b) for index_a in indices_a for index_b in indices_b}
    assert observed_index_pairs == expected_index_pairs


def test_same_prefix_pair_is_not_pruned_from_depth_two(hierarchy_bundle):
    name_sets = [set(context.mutations) for context in cases_at_depth(hierarchy_bundle, depth=2)]

    for name_a, name_b, _, _ in SAME_PREFIX_PAIRS:
        assert {name_a, name_b} in name_sets, "hierarchy-valid same-prefix combination was pruned: %s vs %s" % (
            name_a,
            name_b,
        )


# ---------------------------------------------------------------------------
# 4. Depth 3 spans multiple Block layers and preserves same-prefix pairs
# ---------------------------------------------------------------------------


def test_depth_three_combinations_span_multiple_block_layers(hierarchy_bundle):
    name_sets = [set(context.mutations) for context in cases_at_depth(hierarchy_bundle, depth=3)]

    # Same-prefix siblings from frame level combined with a field three Block layers deep.
    assert {Q_FOO, Q_FOOBAR, Q_LEAF} in name_sets

    # Same-prefix siblings inside the inner Block combined with a referenced Size at frame level.
    assert {Q_BAR, Q_BARCODE, Q_SIZE} in name_sets

    # A three-layer path plus the Checksum reference and a same-prefix partner.
    assert {Q_BARCODE, Q_LEAF, Q_CRC} in name_sets

    # Every depth-3 case holds three distinct, hierarchy-non-overlapping elements.
    for name_set in name_sets:
        assert len(name_set) == 3
        for name_a, name_b in itertools.combinations(sorted(name_set), r=2):
            assert not segment_path_prefix(name_a, name_b), (name_a, name_b)


# ---------------------------------------------------------------------------
# 5. Every generated case replays by name to identical mutations and bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("depth", [1, 2, 3])
def test_generated_case_names_replay_to_identical_result(hierarchy_bundle, depth):
    session = hierarchy_bundle.session
    request = hierarchy_bundle.request
    path = hierarchy_bundle.path

    cases = cases_at_depth(hierarchy_bundle, depth)
    assert cases, "depth %d produced no combinations" % depth

    for context in cases:
        name = case_name(session, context)
        replayed = replay_name(session, path, name)

        # The generated name is itself the canonical replay name (order included).
        assert case_name(session, replayed) == name

        assert set(replayed.mutations) == set(context.mutations)
        for qualified_name, mutation in context.mutations.items():
            replayed_mutation = replayed.mutations[qualified_name]
            assert replayed_mutation.index == mutation.index
            assert replayed_mutation.value == mutation.value

        # Rendered protocol bytes must match, including Size/Checksum reference recalculation.
        assert request.render(mutation_context=replayed) == request.render(mutation_context=context)


# ---------------------------------------------------------------------------
# 6. Increasing-depth generation is deterministic and consistent across entries
# ---------------------------------------------------------------------------


def test_increasing_depth_runs_are_deterministic_prefixes(hierarchy_bundle):
    session = hierarchy_bundle.session

    def indefinite_names(max_depth):
        return [
            case_name(session, context) for context in session._generate_mutations_indefinitely(max_depth=max_depth)
        ]

    names_depth_1 = indefinite_names(1)
    names_depth_2 = indefinite_names(2)
    names_depth_3_run_a = indefinite_names(3)
    names_depth_3_run_b = indefinite_names(3)

    # Repeated generation is deterministic.
    assert names_depth_3_run_a == names_depth_3_run_b

    # A shallower run is exactly the depth-prefix of a deeper run.
    assert names_depth_3_run_a[: len(names_depth_1)] == names_depth_1
    assert names_depth_3_run_a[: len(names_depth_2)] == names_depth_2

    # Cases are emitted depth by depth with exactly `depth` mutations each.
    depths = [len(helpers.parse_test_case_name(name)[1]) for name in names_depth_3_run_a]
    assert depths == sorted(depths)
    assert set(depths) == {1, 2, 3}
    assert depths.count(1) == len(names_depth_1)
    assert depths.count(2) == len(names_depth_2) - len(names_depth_1)
    assert depths.count(3) == len(names_depth_3_run_a) - len(names_depth_2)

    # The indefinite generator's per-depth segments equal the explicit depth generator.
    explicit_depth_1 = [case_name(session, c) for c in cases_at_depth(hierarchy_bundle, 1)]
    explicit_depth_2 = [case_name(session, c) for c in cases_at_depth(hierarchy_bundle, 2)]
    explicit_depth_3 = [case_name(session, c) for c in cases_at_depth(hierarchy_bundle, 3)]
    assert explicit_depth_1 == names_depth_1
    assert explicit_depth_2 == names_depth_2[len(names_depth_1) :]
    assert explicit_depth_3 == names_depth_3_run_a[len(names_depth_2) :]


def test_public_fuzz_max_depth_emits_same_combinations(hierarchy_bundle):
    session = hierarchy_bundle.session
    captured_contexts = []
    # Snapshot the name while the generator is suspended: graph traversal reuses and
    # pops the mutable message_path list after the iterator advances.
    captured_names = []

    def capture(context):
        captured_contexts.append(context)
        captured_names.append(case_name(session, context))

    with patch.object(session, "server_init", lambda: None), patch.object(
        session, "_start_target", lambda target: None
    ), patch.object(session, "_fuzz_current_case", capture):
        session.fuzz(max_depth=2)

    direct_names = [case_name(session, context) for context in session._generate_mutations_indefinitely(max_depth=2)]
    assert captured_names == direct_names
    assert len(captured_contexts) == len(direct_names)


def test_public_fuzz_by_generated_name_reproduces_case(hierarchy_bundle):
    session = hierarchy_bundle.session
    request = hierarchy_bundle.request

    target = next(
        context for context in cases_at_depth(hierarchy_bundle, depth=2) if set(context.mutations) == {Q_FOO, Q_FOOBAR}
    )
    target_name = case_name(session, target)

    captured = []
    captured_names = []

    def capture(context):
        captured.append(context)
        captured_names.append(case_name(session, context))

    with patch.object(session, "server_init", lambda: None), patch.object(
        session, "_start_target", lambda target: None
    ), patch.object(session, "_fuzz_current_case", capture):
        session.fuzz(name=target_name)

    assert len(captured) == 1
    assert captured_names == [target_name]
    assert request.render(mutation_context=captured[0]) == request.render(mutation_context=target)


# ---------------------------------------------------------------------------
# 7. Referenced Size and Checksum stay live inside combination contexts
# ---------------------------------------------------------------------------


def test_referenced_size_and_checksum_track_payload_under_combinations(hierarchy_bundle):
    request = hierarchy_bundle.request
    session = hierarchy_bundle.session
    path = hierarchy_bundle.path
    size = request.names[Q_SIZE]
    crc = request.names[Q_CRC]

    # Baseline: the controlled body defaults to b"ab", so the Size counts 2 bytes and
    # the Checksum covers crc32(b"ab").
    empty_context = MutationContext()
    assert size.render(mutation_context=empty_context) == b"\x02\x00"
    assert crc.render(mutation_context=empty_context) == struct.pack("<I", zlib.crc32(b"ab") & 0xFFFFFFFF)

    # A depth-1 mutation replaces the body with the 6-byte value b"abcdef"; the
    # unmutated Size/Checksum must recalculate from the mutated payload.
    body_mutated = next(
        context
        for context in cases_at_depth(hierarchy_bundle, depth=1)
        if set(context.mutations) == {Q_BODY} and context.mutations[Q_BODY].index == 1
    )
    assert size.render(mutation_context=body_mutated) == b"\x06\x00"
    assert crc.render(mutation_context=body_mutated) == struct.pack("<I", zlib.crc32(b"abcdef") & 0xFFFFFFFF)

    # A depth-2 combination mutates both body and Size (Size index 1 -> value 258).
    # The mutated Size value is encoded directly (little-endian 16-bit 258 = 0x0201),
    # while the unmutated Checksum still covers the mutated payload.
    body_and_size = next(
        context
        for context in cases_at_depth(hierarchy_bundle, depth=2)
        if set(context.mutations) == {Q_BODY, Q_SIZE}
        and context.mutations[Q_BODY].index == 1
        and context.mutations[Q_SIZE].index == 1
    )
    assert size.render(mutation_context=body_and_size) == b"\x02\x01"
    assert crc.render(mutation_context=body_and_size) == struct.pack("<I", zlib.crc32(b"abcdef") & 0xFFFFFFFF)

    # The same combination round-trips by name to identical full-message bytes.
    name = case_name(session, body_and_size)
    replayed = replay_name(session, path, name)
    assert request.render(mutation_context=replayed) == request.render(mutation_context=body_and_size)


# ---------------------------------------------------------------------------
# 8. Unmodified Size/Checksum libraries participate in the same contract
# ---------------------------------------------------------------------------


def test_real_size_and_checksum_generate_same_prefix_combinations(tmp_path):
    request = build_real_reference_request()
    session = Session(
        target=None,
        web_port=None,
        fuzz_loggers=[],
        db_filename=str(tmp_path / "real_reference_hierarchy.db"),
    )
    session.targets.append(object())
    path = [session.connect(request)]

    size_qname = "realproto.frame.len"
    crc_qname = "realproto.frame.crc"
    length_qname = "realproto.frame.length"
    crcseed_qname = "realproto.frame.crcseed"

    # Real reference calculations for the default "hello" payload (5 bytes).
    assert request.names[size_qname].render(MutationContext()) == b"\x05\x00"
    assert request.names[crc_qname].render(MutationContext()) == struct.pack("<I", zlib.crc32(b"hello") & 0xFFFFFFFF)

    wanted_pairs = [
        frozenset({size_qname, length_qname}),
        frozenset({crc_qname, crcseed_qname}),
    ]
    found = {}

    for context in session._generate_n_mutations(path=path, depth=2):
        name_set = frozenset(context.mutations)
        for wanted in wanted_pairs:
            if name_set == wanted and wanted not in found:
                found[wanted] = context
        if len(found) == len(wanted_pairs):
            break

    # Both same-prefix pairs involving the real Size/Checksum must be generated.
    assert set(found) == set(wanted_pairs)

    for context in found.values():
        name = session._test_case_name(context)
        replayed = replay_name(session, path, name)
        assert session._test_case_name(replayed) == name
        assert request.render(mutation_context=replayed) == request.render(mutation_context=context)

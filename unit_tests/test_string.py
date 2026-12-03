import codecs
import itertools
import math
import unittest
from collections import Counter, OrderedDict

import pytest

from boofuzz import *


def _truncate_to_valid_byte_boundary(data, encoding, max_bytes):
    """Reference implementation of String's encoding-aware truncation."""
    limit = min(len(data), max_bytes)
    if limit <= 0:
        return b""
    candidate = data[:limit]
    try:
        candidate.decode(encoding)
    except UnicodeError as exception:
        candidate = candidate[: exception.start]
        if codecs.lookup(encoding).name == "utf-16" and len(candidate) >= 2:
            # Inspect the trailing code unit numerically: a strict decode would
            # itself raise on a lone surrogate.
            if encoding.endswith("be") or encoding.endswith(">"):
                code_unit = (candidate[-2] << 8) | candidate[-1]
            else:
                code_unit = candidate[-1] << 8 | candidate[-2]
            if 0xD800 <= code_unit <= 0xDBFF:  # lone high surrogate
                candidate = candidate[:-2]
    return candidate


@pytest.fixture(autouse=True)
def clear_requests():
    yield
    blocks.REQUESTS = {}
    blocks.CURRENT = None


class TestString(unittest.TestCase):
    def _given_string(self):
        self.default_value = "ABCDEFGH"
        self.default_default_value = "\x00" * len(self.default_value)
        return String(name="boofuzz-unit-test-name", default_value=self.default_value)

    def _given_string_max_len(self, max_len):
        self.default_value = "ABCDEFGH"
        self.default_default_value = "\x00" * len(self.default_value)
        return String(name="boofuzz-unit-test-name", default_value=self.default_value, max_len=max_len)

    def _given_string_size(self, size, padding, encoding):
        self.default_value = "ABCDEFGH"
        self.default_default_value = "\x00" * len(self.default_value)
        return String(
            name="boofuzz-unit-test-name",
            default_value=self.default_value,
            size=size,
            padding=padding,
            encoding=encoding,
        )

    def test_mutations(self):
        uut = self._given_string()

        generator = uut.mutations(default_value=self.default_default_value)

        n = 0
        for expected, actual in zip(String._fuzz_library, generator):
            n += 1
            self.assertEqual(expected, actual)

        for expected, actual in zip(String._variable_mutation_multipliers, generator):
            n += 1
            self.assertEqual(self.default_default_value * expected, actual)

        for sequence in String.long_string_seeds:
            for size in [
                length + delta
                for length, delta in itertools.product(String._long_string_lengths, String._long_string_deltas)
            ]:
                n += 1
                expected = sequence * math.ceil(size / len(sequence))
                self.assertEqual(expected[:size], next(generator))

            for size in String._extra_long_string_lengths:
                n += 1
                expected = sequence * math.ceil(size / len(sequence))
                self.assertEqual(expected[:size], next(generator))

        for size in String._long_string_lengths:
            s = "D" * size
            for loc in uut.random_indices[size]:
                n += 1
                expected = s[:loc] + "\x00" + s[loc + 1 :]
                self.assertEqual(expected, next(generator))

        self.assertRaises(StopIteration, lambda: next(generator))
        self.assertEqual(n, uut.num_mutations(default_value=self.default_value))
        list_of_duplicates = [
            item for item, count in Counter(uut.mutations(default_value=self.default_value)).items() if count > 1
        ]
        self.assertEqual(0, len(list_of_duplicates))

    def test_mutations_max_len(self):
        lengths = [5, 10, 128, 1000, 100000]

        for max_len in lengths:
            uut = self._given_string_max_len(max_len=max_len)
            generator = uut.mutations(default_value=self.default_default_value)

            def truncate(b):
                return b[:max_len]

            n = 0
            for expected, actual in zip(OrderedDict.fromkeys(list(map(truncate, String._fuzz_library))), generator):
                n += 1
                self.assertEqual(expected, actual)

            for expected, actual in zip(String._variable_mutation_multipliers, generator):
                n += 1
                self.assertEqual(truncate(self.default_default_value * expected), actual)
                if max_len <= len(self.default_default_value * expected):
                    break

            for sequence in String.long_string_seeds:
                for size in [
                    length + delta
                    for length, delta in itertools.product(String._long_string_lengths, String._long_string_deltas)
                ]:
                    if size <= max_len:
                        n += 1
                        expected = sequence * math.ceil(size / len(sequence))
                        self.assertEqual(truncate(expected[:size]), next(generator))

                for size in String._extra_long_string_lengths:
                    if size <= max_len:
                        n += 1
                        expected = sequence * math.ceil(size / len(sequence))
                        self.assertEqual(truncate(expected[:size]), next(generator))

                if max_len not in String._extra_long_string_lengths + [
                    length + delta
                    for length, delta in itertools.product(String._long_string_lengths, String._long_string_deltas)
                ]:
                    n += 1
                    expected = sequence * math.ceil(max_len / len(sequence))
                    self.assertEqual(truncate(expected), next(generator))

            for size in String._long_string_lengths:
                if size <= max_len:
                    s = "D" * size
                    for loc in uut.random_indices[size]:
                        expected = s[:loc] + "\x00" + s[loc + 1 :]
                        n += 1
                        self.assertEqual(truncate(expected), next(generator))

            self.assertRaises(StopIteration, lambda: next(generator))
            self.assertEqual(n, uut.num_mutations(default_value=self.default_value))
            list_of_duplicates = [
                item for item, count in Counter(uut.mutations(default_value=self.default_value)).items() if count > 1
            ]
            self.assertEqual(0, len(list_of_duplicates))

    def test_mutations_size(self):
        lengths = [5, 10, 128, 1000, 100000]
        pad = b"\x41"
        encoding = "utf-8"

        def fit_to_size(b):
            # Mirror the String pipeline: the generator first trims to the
            # declared length in character space, then encode() enforces the
            # same limit on the encoded bytes (on a valid codec boundary) and
            # pads back up to the declared size.
            b = b[:max_len]
            encoded = _truncate_to_valid_byte_boundary(b.encode(encoding=encoding), encoding, max_len)
            pad_len = max(0, max_len - len(encoded))
            return encoded + pad * pad_len

        for max_len in lengths:
            uut = self._given_string_size(size=max_len, padding=pad, encoding=encoding)

            # Reference: every mutation the generator can yield, run through the
            # same sizing rule. Compare as an ordered, de-duplicated set of
            # rendered bytes. Distinct strings may render to the same truncated
            # (and therefore legal) byte sequence, so positional zipping is not
            # meaningful here.
            expected_rendered = list(
                OrderedDict.fromkeys(fit_to_size(value) for value in uut.mutations(self.default_default_value))
            )
            actual_rendered = list(
                OrderedDict.fromkeys(uut.encode(value) for value in uut.mutations(self.default_default_value))
            )
            self.assertEqual(expected_rendered, actual_rendered)

            # Every rendered field is exactly the declared byte width and stays
            # decodable once the padding tail is removed.
            for rendered in actual_rendered:
                self.assertEqual(max_len, len(rendered))
                rendered.rstrip(pad).decode(encoding)

            # Generator enumeration (and therefore num_mutations) is unchanged.
            n = sum(1 for _ in uut.mutations(self.default_default_value))
            self.assertEqual(n, uut.num_mutations(default_value=self.default_value))
            list_of_duplicates = [
                item for item, count in Counter(uut.mutations(default_value=self.default_value)).items() if count > 1
            ]
            self.assertEqual(0, len(list_of_duplicates))

    def test_rendered_size_is_byte_bound_for_multibyte_encodings(self):
        # A fixed-width field must render to exactly `size` encoded bytes for
        # every mutation, regardless of how many bytes each character occupies.
        for encoding in ("utf-8", "utf-16-le", "utf-16-be", "utf-16", "utf-32-le"):
            for size in (1, 2, 3, 5, 10, 13, 100):
                uut = String(
                    name="sized-multibyte",
                    default_value="ABé本𝄞",
                    size=size,
                    padding=b"\x00",
                    encoding=encoding,
                )
                for mutation in uut.mutations(default_value="ABé本𝄞"):
                    rendered = uut.encode(mutation)
                    self.assertEqual(size, len(rendered), msg=(encoding, size, mutation))
                    # The padding tail is NUL bytes; the data prefix must remain
                    # a legal encoding. Even-sized prefixes are whole code units
                    # for the two/four-byte Unicode codecs.
                    code_unit = len("A".encode(encoding)) or 1
                    data_len = len(rendered) - (len(rendered) % code_unit)
                    rendered[:data_len].decode(encoding)

    def test_max_len_is_a_byte_bound_for_multibyte_encodings(self):
        for encoding in ("utf-8", "utf-16-le", "utf-16", "utf-32-le"):
            for max_len in (1, 2, 3, 7, 10, 50):
                uut = String(name="max-len-multibyte", default_value="ABé本𝄞", max_len=max_len, encoding=encoding)
                for mutation in uut.mutations(default_value="ABé本𝄞"):
                    rendered = uut.encode(mutation)
                    self.assertGreaterEqual(max_len, len(rendered))
                    rendered.decode(encoding)  # never a fragment of a multibyte sequence

    def test_truncation_keeps_valid_codec_prefix(self):
        # Truncation may only drop a suffix; the kept bytes are always a valid
        # prefix of the untruncated encoding (no split UTF-8 sequence or UTF-16
        # surrogate pair).
        for encoding in ("utf-8", "utf-16-le", "utf-16"):
            uut = String(name="prefix", default_value="é本𝄞xyz", max_len=9, encoding=encoding)
            for mutation in uut.mutations(default_value="é本𝄞xyz"):
                full = mutation.encode(encoding, "replace")
                rendered = uut.encode(mutation)
                self.assertTrue(full.startswith(rendered))
                rendered.decode(encoding)

    def test_utf16_surrogate_pair_never_split(self):
        # 𝄞 is encoded as a UTF-16 surrogate pair. A byte limit that cuts into
        # the pair must back off to the last whole code point instead of
        # emitting a lone surrogate (which fails a strict decode) or raising.
        for encoding in ("utf-16-le", "utf-16-be", "utf-16"):
            for max_len in range(1, 12):
                uut = String(name="surrogate", default_value="X𝄞Y", max_len=max_len, encoding=encoding)
                rendered = uut.encode("X𝄞Y")
                self.assertGreaterEqual(max_len, len(rendered))
                rendered.decode(encoding)
                # And the same must hold for every generated mutation, including
                # the \xfe/\xff long-string seeds that expand under utf-16.
                for mutation in uut.mutations(default_value="X𝄞Y"):
                    out = uut.encode(mutation)
                    self.assertGreaterEqual(max_len, len(out))
                    out.decode(encoding)

    def test_multibyte_padding_never_overshoots_field_width(self):
        # A multibyte padding pattern must fill the field exactly, even when the
        # remaining space is not a whole number of padding code units.
        uut = String(name="mb-padding", default_value="AB", size=11, encoding="utf-16-le", padding="·")
        for mutation in uut.mutations(default_value="AB"):
            rendered = uut.encode(mutation)
            self.assertEqual(11, len(rendered))
            rendered[: 2 * (len(rendered) // 2)].decode("utf-16-le")

    def test_num_mutations_independent_of_encoding(self):
        # For a given constructor shape, the mutation enumeration must stay
        # identical across encodings.
        for default_value in ("", "A", "ABCDEFGH", "é本𝄞"):
            for kwargs in ({}, {"max_len": 13}, {"size": 13}):
                counts = set()
                for encoding in ("ascii", "utf-8", "utf-16-le", "utf-16", "utf-32-le"):
                    uut = String(name="counts", default_value=default_value, encoding=encoding, **kwargs)
                    counts.add(uut.num_mutations(default_value))
                self.assertEqual(1, len(counts))

    def test_default_render_respects_byte_boundary(self):
        # 7 bytes of utf-8 holds two 3-byte "本" plus one leftover byte, which
        # cannot start a new code point; it is dropped rather than emitted as a
        # fragment, and the remaining byte is padding.
        uut = String(name="default-trunc", default_value="本" * 20, size=7, encoding="utf-8")
        self.assertEqual("本本".encode("utf-8") + b"\x00", uut.render())
        self.assertEqual(7, len(uut.render()))

        uut = String(name="default-pad", default_value="ab", size=6, encoding="utf-16-le")
        self.assertEqual(b"a\x00b\x00\x00\x00", uut.render())


if __name__ == "__main__":
    unittest.main()

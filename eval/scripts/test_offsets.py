"""Tests for the character to byte offset conversion.

The datasets give character offsets. The runner compares byte offsets, as
redact.Finding does. A mistake in the conversion shifts every span after a
multi byte character, so the tests use CJK text, accented letters, combining
marks and emoji.

Run from the repository root.

    python3 -m unittest discover -s eval/scripts -p "test_*.py"
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from download import byte_offsets
from presidio_eval import byte_index


def expected_start(text: str, start: int) -> int:
    """Return the byte offset of a character offset, the slow way."""
    return len(text[:start].encode("utf-8"))


class ByteOffsetsTest(unittest.TestCase):
    """The conversion used by download.py."""

    def check_span(self, text: str, value: str) -> None:
        start = text.index(value)
        end = start + len(value)

        spans, dropped = byte_offsets(
            text,
            [{"start": start, "end": end, "label": "TEST", "value": value}],
        )

        self.assertEqual(dropped, 0)
        self.assertEqual(spans[0]["start"], expected_start(text, start))
        self.assertEqual(spans[0]["end"], expected_start(text, end))
        self.assertEqual(
            text.encode("utf-8")[spans[0]["start"] : spans[0]["end"]].decode("utf-8"),
            value,
        )

    def test_cjk_around_a_phone_number(self) -> None:
        self.check_span("名前は山田 😀 José 415-555-0132 です", "415-555-0132")

    def test_accented_letters(self) -> None:
        self.check_span("Adresse électronique sam@example.com pour José", "sam@example.com")

    def test_decomposed_accent(self) -> None:
        text = "Jose\u0301 a appelé le 415-555-0132"
        start = text.index("415-555-0132")
        end = start + len("415-555-0132")
        spans, dropped = byte_offsets(
            text,
            [{"start": start, "end": end, "label": "PHONE", "value": "415-555-0132"}],
        )

        self.assertEqual(dropped, 0)
        self.assertEqual(spans[0]["end"] - spans[0]["start"], len("415-555-0132"))

    def test_emoji_outside_the_basic_plane(self) -> None:
        self.check_span("👨‍👩‍👧‍👦 family card 4242 4242 4242 4242 ✨", "4242 4242 4242 4242")

    def test_several_spans_in_several_scripts(self) -> None:
        text = "日本語 090-1234-5678 แล้ว อีเมล somchai@example.com 😀"
        spans = [
            {"start": text.index("090-1234-5678"), "end": text.index("090-1234-5678") + 13, "label": "PHONE", "value": "090-1234-5678"},
            {"start": text.index("somchai@example.com"), "end": text.index("somchai@example.com") + 19, "label": "EMAIL", "value": "somchai@example.com"},
        ]

        converted, dropped = byte_offsets(text, spans)

        self.assertEqual(dropped, 0)
        self.assertEqual(len(converted), 2)
        for original, span in zip(spans, converted):
            self.assertEqual(span["start"], expected_start(text, original["start"]))
            self.assertEqual(span["end"], expected_start(text, original["end"]))
            self.assertEqual(
                text.encode("utf-8")[span["start"] : span["end"]].decode("utf-8"),
                original["value"],
            )

    def test_misaligned_span_is_dropped(self) -> None:
        text = "José 415-555-0132"
        spans, dropped = byte_offsets(
            text,
            [{"start": 0, "end": 4, "label": "NAME", "value": "wrong"}],
        )

        self.assertEqual(dropped, 1)
        self.assertEqual(spans, [])


class ByteIndexTest(unittest.TestCase):
    """The conversion used by presidio_eval.py."""

    def test_every_boundary(self) -> None:
        text = "名前は山田 😀 José 415-555-0132 です"
        offsets = byte_index(text)

        self.assertEqual(len(offsets), len(text) + 1)
        for index in range(len(text) + 1):
            self.assertEqual(offsets[index], expected_start(text, index))

    def test_agrees_with_byte_offsets(self) -> None:
        text = "👨‍👩‍👧‍👦 Ñandú 0044 7700 900123"
        value = "0044 7700 900123"
        start = text.index(value)
        end = start + len(value)

        converted, dropped = byte_offsets(
            text,
            [{"start": start, "end": end, "label": "PHONE", "value": value}],
        )
        offsets = byte_index(text)

        self.assertEqual(dropped, 0)
        self.assertEqual(converted[0]["start"], offsets[start])
        self.assertEqual(converted[0]["end"], offsets[end])


if __name__ == "__main__":
    unittest.main()

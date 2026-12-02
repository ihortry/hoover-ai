"""Unit tests for `reply_filter.py` (segmentation, streaming speech filter, system-change gate)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import reply_filter


class ReplyFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix="hoover_reply_test_")
        self._prev_state = os.environ.get("HOOVER_STATE_DIR")
        os.environ["HOOVER_STATE_DIR"] = str(Path(self._temp_dir.name) / "state")

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("HOOVER_STATE_DIR", None)
        else:
            os.environ["HOOVER_STATE_DIR"] = self._prev_state
        self._temp_dir.cleanup()

    def test_split_segments_separates_prose_code_and_ui_cards(self) -> None:
        reply = (
            "Summary line.\n"
            "```python\n"
            "print('hello')\n"
            "```\n"
            "```json:execution_steps\n"
            '{"steps": []}\n'
            "```\n"
            "Done."
        )
        segments = reply_filter.split_segments(reply)
        self.assertEqual(
            [segment.kind for segment in segments], ["prose", "code", "card", "prose"]
        )
        self.assertEqual(segments[1].lines, 1)

    def test_speech_stream_filter_never_releases_open_code_fence_or_commands(
        self,
    ) -> None:
        stream_chunks = [
            "Checking ",
            "your files now.\n",
            "git status\n",
            "```python\n",
            "secret_code = 42\n",
            "still_unclosed = True",
        ]
        stream_filter = reply_filter.SpeechStreamFilter()
        spoken = (
            "".join(stream_filter.feed(chunk) for chunk in stream_chunks)
            + stream_filter.flush()
        )

        self.assertIn("Checking your files now.", spoken)
        self.assertNotIn("git status", spoken)
        self.assertNotIn("secret_code", spoken)
        self.assertNotIn("still_unclosed", spoken)

    def test_finalize_reply_reroutes_system_change_proposals_in_en_and_uk(self) -> None:
        en_result = reply_filter.finalize_reply(
            "Open System Settings > Privacy & Security and enable Screen Recording.",
            language="en",
            source="chat",
        )
        self.assertTrue(en_result["rerouted"])
        self.assertIsNotNone(en_result["approval_id"])

        uk_result = reply_filter.finalize_reply(
            "Увімкни запис екрана у системних налаштуваннях.",
            language="uk",
            source="voice",
        )
        self.assertTrue(uk_result["rerouted"])
        self.assertEqual(
            uk_result["text"], reply_filter.REROUTED_NOTICE_BY_LANGUAGE["uk"]
        )

    def test_finalize_reply_passes_ordinary_replies_through(self) -> None:
        ordinary = reply_filter.finalize_reply(
            "Your unit tests passed in 0.1 seconds.", language="en"
        )
        self.assertFalse(ordinary["rerouted"])
        self.assertIsNone(ordinary["approval_id"])
        self.assertEqual(ordinary["text"], "Your unit tests passed in 0.1 seconds.")


if __name__ == "__main__":
    unittest.main()

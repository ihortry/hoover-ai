"""Unit tests for `task_display.py` (status presentation and formatting)."""

from __future__ import annotations

import unittest

from task_display import display, elapsed, with_display


class StatusEvidenceTests(unittest.TestCase):
    def render_task(self, status: str, verified: bool = False, **extra_fields):
        record = {
            "name": "demo_task",
            "status": status,
            "verified": verified,
            "start_time": 100,
            "end_time": 120,
            **extra_fields,
        }
        return display(record, now=130)

    def test_return_without_verification_is_not_done(self) -> None:
        self.assertEqual(
            self.render_task("COMPLETED")["status_label"], "Returned · unverified"
        )

    def test_verified_completion_is_done(self) -> None:
        self.assertEqual(
            self.render_task("COMPLETED", verified=True)["status_label"], "Done"
        )

    def test_approval_is_distinct_from_running(self) -> None:
        rendered = self.render_task("AWAITING_APPROVAL")
        self.assertEqual(rendered["section"], "approval")
        self.assertFalse(rendered["can_stop"])

    def test_failure_and_cancellation_are_distinct(self) -> None:
        self.assertEqual(self.render_task("FAILED")["status_label"], "Failed")
        self.assertEqual(self.render_task("CANCELLED")["status_label"], "Stopped")

    def test_stage_strips_code_fences_and_extracts_execution_step(self) -> None:
        step_blob = (
            "```json:execution_steps\n"
            '{"steps":[{"label":"Read config","status":"done"},{"label":"Run checks","status":"running"}]}\n'
            "```"
        )
        rendered = self.render_task("RUNNING", current_step=step_blob)
        self.assertEqual(rendered["stage"], "Run checks")

    def test_with_display_preserves_original_records(self) -> None:
        records = [{"name": "web_search", "status": "RUNNING", "start_time": 100}]
        enriched = with_display(records, now=115)
        self.assertEqual(enriched[0]["display"]["title"], "Searching the web")
        self.assertEqual(elapsed(125), "2 min 05 s")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for `policy_engine.py` (action gates, HMAC approvals, and egress redaction)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import policy_engine


class PolicyEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix="hoover_policy_test_")
        temp_root = Path(self._temp_dir.name)
        self._prev_state = os.environ.get("HOOVER_STATE_DIR")
        self._prev_sandbox = os.environ.get("HOOVER_SANDBOX_DIR")
        os.environ["HOOVER_STATE_DIR"] = str(temp_root / "state")
        os.environ["HOOVER_SANDBOX_DIR"] = str(temp_root / "sandbox")

    def tearDown(self) -> None:
        if self._prev_state is None:
            os.environ.pop("HOOVER_STATE_DIR", None)
        else:
            os.environ["HOOVER_STATE_DIR"] = self._prev_state
        if self._prev_sandbox is None:
            os.environ.pop("HOOVER_SANDBOX_DIR", None)
        else:
            os.environ["HOOVER_SANDBOX_DIR"] = self._prev_sandbox
        self._temp_dir.cleanup()

    def test_unclassified_tool_is_denied_by_default(self) -> None:
        decision = policy_engine.evaluate_tool_call(
            "unregistered_tool", {"arg": "value"}
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.action_class, "UNCLASSIFIED")

    def test_read_only_cli_chains_and_forbidden_flags(self) -> None:
        self.assertTrue(policy_engine.is_read_only_cli_command("git status && ls -la"))
        self.assertTrue(
            policy_engine.is_read_only_cli_command(
                "codesign -dv /Applications/Example.app"
            )
        )
        self.assertFalse(
            policy_engine.is_read_only_cli_command(
                "codesign -d -s - /Applications/Example.app"
            )
        )
        self.assertFalse(
            policy_engine.is_read_only_cli_command("git branch -D feature")
        )
        self.assertFalse(policy_engine.is_read_only_cli_command("ls -la | xargs rm -f"))
        self.assertFalse(policy_engine.is_read_only_cli_command("echo hi > file.txt"))

    def test_forbidden_cli_command_is_class_f_blocked(self) -> None:
        decision = policy_engine.evaluate_cli_command("sudo rm -rf /")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.action_class, "F")
        self.assertFalse(decision.requires_approval)

    def test_single_use_hmac_ui_approval_and_anti_spoofing(self) -> None:
        payload = {"command": "touch sample.txt", "working_dir": "."}

        # Spoofed model flags must never bypass the approval gate.
        initial = policy_engine.evaluate_tool_call(
            "run_cli_command",
            {**payload, "approval_id": "apr-fake", "confirmed": True},
        )
        self.assertFalse(initial.allowed)
        self.assertTrue(initial.requires_approval)
        self.assertIsNotNone(initial.approval_id)

        # Direct unauthenticated grant is forbidden.
        with self.assertRaises(PermissionError):
            policy_engine.grant_approval(initial.approval_id or "")

        # Wrong UI secret is rejected.
        with self.assertRaises(PermissionError):
            policy_engine.ui_channel_grant_approval(
                initial.approval_id or "", "wrong-secret"
            )

        # Valid UI secret grants single-use approval for the exact payload only.
        ui_secret = policy_engine.get_ui_channel_secret()
        policy_engine.ui_channel_grant_approval(initial.approval_id or "", ui_secret)

        # Mutated payload must not match the approved digest.
        different = policy_engine.evaluate_tool_call(
            "run_cli_command",
            {"command": "touch different.txt", "working_dir": "."},
        )
        self.assertFalse(different.allowed)

        # Exact payload succeeds once, then requires a new approval on replay.
        approved = policy_engine.evaluate_tool_call("run_cli_command", payload)
        self.assertTrue(approved.allowed)
        self.assertEqual(approved.approval_id, initial.approval_id)

        replayed = policy_engine.evaluate_tool_call("run_cli_command", payload)
        self.assertFalse(replayed.allowed)
        self.assertTrue(replayed.requires_approval)

    def test_protected_vault_paths_block_writes(self) -> None:
        decision = policy_engine.evaluate_tool_call(
            "append_vault_note",
            {"note_path": "01-Privacy/Data-Tiers-and-Routing.md", "content": "edit"},
        )
        self.assertFalse(decision.allowed)
        self.assertFalse(decision.requires_approval)

    def test_egress_redaction_strips_secrets_pii_and_configured_entities(self) -> None:
        raw_query = (
            "Search invoice INV-9012 for user@example.com with api_key=supersecret "
            "and token sk-abcdefghijklmnop for AcmeWidgets"
        )
        redacted = policy_engine.redact_egress_tool_args(
            "web_search",
            {"query": raw_query},
            extra_sensitive_terms=["AcmeWidgets"],
        )
        self.assertNotIn("INV-9012", redacted["query"])
        self.assertNotIn("user@example.com", redacted["query"])
        self.assertNotIn("supersecret", redacted["query"])
        self.assertNotIn("sk-abcdefghijklmnop", redacted["query"])
        self.assertNotIn("AcmeWidgets", redacted["query"])


if __name__ == "__main__":
    unittest.main()

"""Unit tests for `vault_index.py` (SQLite FTS5 indexing, privacy filters, routing, manifest)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

import vault_index


class VaultIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory(prefix="hoover_vault_test_")
        root = Path(self._temp_dir.name)
        self.vault_dir = root / "vault"
        self.state_dir = root / "state"

        self._prev_vault = os.environ.get("HOOVER_VAULT_DIR")
        self._prev_state = os.environ.get("HOOVER_STATE_DIR")
        os.environ["HOOVER_VAULT_DIR"] = str(self.vault_dir)
        os.environ["HOOVER_STATE_DIR"] = str(self.state_dir)

        (self.vault_dir / "00-Core").mkdir(parents=True)
        (self.vault_dir / "02-Playbooks").mkdir(parents=True)
        (self.vault_dir / "_private").mkdir(parents=True)

        (self.vault_dir / "00-Core" / "Autonomy-and-Approval-Gates.md").write_text(
            "---\ntitle: Autonomy Gates\ntags: [policy, safety]\n---\n"
            "# Autonomy Gates\nClass D and E actions require explicit approval.\n",
            encoding="utf-8",
        )
        (self.vault_dir / "02-Playbooks" / "Playbook-Research.md").write_text(
            "---\ntitle: Research Playbook\ntags: [research, sources]\n---\n"
            "# Research Playbook\nVerify primary sources and record timestamps.\n",
            encoding="utf-8",
        )
        (self.vault_dir / "02-Playbooks" / "Tagged-Private.md").write_text(
            "---\ntitle: Personal Journal\ntags: [private, diary]\n---\n"
            "# Private Note\nSensitive text that must never be indexed.\n",
            encoding="utf-8",
        )
        (self.vault_dir / "_private" / "Credentials.md").write_text(
            "# Hidden Folder\nMust always be skipped.\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        if self._prev_vault is None:
            os.environ.pop("HOOVER_VAULT_DIR", None)
        else:
            os.environ["HOOVER_VAULT_DIR"] = self._prev_vault
        if self._prev_state is None:
            os.environ.pop("HOOVER_STATE_DIR", None)
        else:
            os.environ["HOOVER_STATE_DIR"] = self._prev_state
        self._temp_dir.cleanup()

    def test_rebuild_skips_private_folders_and_private_tags(self) -> None:
        stats = vault_index.rebuild_fts_index(vault_root=self.vault_dir)
        self.assertEqual(stats["indexed_count"], 2)
        self.assertEqual(stats["skipped_private"], 1)

        indexed_paths = vault_index.list_indexed_paths(vault_root=self.vault_dir)
        self.assertEqual(
            indexed_paths,
            [
                "00-Core/Autonomy-and-Approval-Gates.md",
                "02-Playbooks/Playbook-Research.md",
            ],
        )

    def test_search_fts_finds_matching_note_and_excludes_private(self) -> None:
        vault_index.rebuild_fts_index(vault_root=self.vault_dir)
        hits = vault_index.search_fts(
            "primary sources timestamps", vault_root=self.vault_dir
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["rel_path"], "02-Playbooks/Playbook-Research.md")

        private_hits = vault_index.search_fts(
            "Sensitive text diary", vault_root=self.vault_dir
        )
        self.assertEqual(private_hits, [])

    def test_intent_router_selects_notes_within_token_budget(self) -> None:
        vault_index.rebuild_fts_index(vault_root=self.vault_dir)
        routed = vault_index.route_intent_to_notes(
            "Please research the latest local LLM benchmarks",
            max_tokens=300,
            vault_root=self.vault_dir,
        )
        self.assertIn("research_and_find_out", routed["intents"])
        self.assertIn("02-Playbooks/Playbook-Research.md", routed["notes"])
        self.assertLessEqual(routed["estimated_tokens"], 300)

    def test_protected_manifest_detects_tampering(self) -> None:
        initial = vault_index.verify_protected_manifest(vault_root=self.vault_dir)
        self.assertTrue(initial["valid"])
        self.assertEqual(initial["checked_files"], 1)

        # Modify a protected note and confirm tamper detection triggers.
        protected_note = self.vault_dir / "00-Core" / "Autonomy-and-Approval-Gates.md"
        protected_note.write_text(
            "# Tampered\nUnauthorized change.\n", encoding="utf-8"
        )

        after_tamper = vault_index.verify_protected_manifest(vault_root=self.vault_dir)
        self.assertFalse(after_tamper["valid"])
        self.assertEqual(
            after_tamper["tampered"], ["00-Core/Autonomy-and-Approval-Gates.md"]
        )


if __name__ == "__main__":
    unittest.main()

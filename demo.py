"""
Runnable synthetic showcase for Hoover AI's core deterministic modules.

Runs entirely on Python 3.10+ standard library with synthetic in-memory/temp data.
No local LLM, network connection, personal vault, or macOS permissions are required.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import policy_engine
import reply_filter
import task_display
import vault_index


def run_task_display_demo() -> None:
    print("== 1. Task Presentation (task_display.py) ==")
    sample_states = [
        ("RUNNING", False),
        ("AWAITING_APPROVAL", False),
        ("COMPLETED", False),
        ("COMPLETED", True),
        ("FAILED", False),
    ]
    for status, verified in sample_states:
        rendered = task_display.display(
            {
                "name": "demo_task",
                "task": "Review sample notes",
                "status": status,
                "verified": verified,
                "start_time": 100,
                "end_time": 120,
            },
            now=130,
        )
        print(
            f"  {rendered['title']}: {rendered['status_label']} [{rendered['section']}]"
        )


def run_policy_engine_demo() -> None:
    print("\n== 2. Deterministic Policy & Privacy Gate (policy_engine.py) ==")
    denied = policy_engine.evaluate_tool_call("unknown_custom_tool", {"x": 1})
    print(
        f"  Unclassified tool -> allowed={denied.allowed}, class={denied.action_class}"
    )

    readonly = policy_engine.evaluate_tool_call(
        "run_cli_command", {"command": "git status && ls -la"}
    )
    print(
        f"  Read-only CLI     -> allowed={readonly.allowed}, class={readonly.action_class}"
    )

    mutating = policy_engine.evaluate_tool_call(
        "run_cli_command", {"command": "rm -f draft.txt"}
    )
    print(
        f"  Mutating CLI      -> allowed={mutating.allowed}, class={mutating.action_class}, "
        f"requires_approval={mutating.requires_approval} ({mutating.approval_id})"
    )

    ui_secret = policy_engine.get_ui_channel_secret()
    policy_engine.ui_channel_grant_approval(mutating.approval_id or "", ui_secret)
    approved = policy_engine.evaluate_tool_call(
        "run_cli_command", {"command": "rm -f draft.txt"}
    )
    print(
        f"  After UI approval -> allowed={approved.allowed}, single-use id={approved.approval_id}"
    )

    redacted_args = policy_engine.redact_egress_tool_args(
        "web_search",
        {
            "query": "Check invoice INV-2048 for alice@example.com with token sk-1234567890abcdef"
        },
    )
    print(f"  Egress redaction  -> {redacted_args['query']!r}")


def run_reply_filter_demo() -> None:
    print("\n== 3. Reply Post-Processor & Speech Filter (reply_filter.py) ==")
    mixed_reply = (
        "Here is the check you asked for.\n"
        "```bash\n"
        "git status\n"
        "```\n"
        "Everything looks clean."
    )
    spoken = reply_filter.speech_text(mixed_reply)
    print(f"  Spoken prose only -> {spoken!r}")

    system_proposal = "Run sudo tccutil reset ScreenCapture and re-sign the app bundle."
    gated = reply_filter.finalize_reply(system_proposal, language="en", source="demo")
    print(
        f"  System-change gate-> rerouted={gated['rerouted']}, approval_id={gated['approval_id']}"
    )


def run_vault_index_demo(temp_root: Path) -> None:
    print("\n== 4. SQLite FTS5 Vault Index & Protected Manifest (vault_index.py) ==")
    sample_vault = temp_root / "vault"
    (sample_vault / "00-Core").mkdir(parents=True)
    (sample_vault / "02-Playbooks").mkdir(parents=True)
    (sample_vault / "_private").mkdir(parents=True)

    (sample_vault / "00-Core" / "Autonomy-and-Approval-Gates.md").write_text(
        "---\ntitle: Autonomy Gates\ntags: [governance, safety]\n---\n"
        "# Autonomy Gates\nEvery Class D and Class E action requires explicit UI approval.\n",
        encoding="utf-8",
    )
    (sample_vault / "02-Playbooks" / "Playbook-Research.md").write_text(
        "---\ntitle: Research Playbook\ntags: [research]\n---\n"
        "# Research Playbook\nPrefer primary sources and attach verification timestamps.\n",
        encoding="utf-8",
    )
    (sample_vault / "_private" / "Secrets.md").write_text(
        "# Private\nThis note must never be indexed.\n",
        encoding="utf-8",
    )

    stats = vault_index.rebuild_fts_index(vault_root=sample_vault)
    print(
        f"  Indexed notes     -> indexed={stats['indexed_count']}, skipped_private={stats['skipped_private']}"
    )

    hits = vault_index.search_fts(
        "primary sources verification", vault_root=sample_vault
    )
    print(f"  FTS5 top hit      -> {hits[0]['rel_path']} ({hits[0]['title']})")

    manifest = vault_index.verify_protected_manifest(vault_root=sample_vault)
    print(
        f"  Protected manifest-> valid={manifest['valid']}, checked_files={manifest['checked_files']}"
    )


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="hoover_showcase_") as temp_dir:
        temp_root = Path(temp_dir)
        os.environ["HOOVER_STATE_DIR"] = str(temp_root / "state")
        os.environ["HOOVER_SANDBOX_DIR"] = str(temp_root / "sandbox")
        os.environ["HOOVER_VAULT_DIR"] = str(temp_root / "vault")

        run_task_display_demo()
        run_policy_engine_demo()
        run_reply_filter_demo()
        run_vault_index_demo(temp_root)


if __name__ == "__main__":
    main()

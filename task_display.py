"""
Unified task status presentation for Hoover AI.

Transforms raw background-task records into a consistent, human-readable view
shared across the desktop sidebar, Agents activity panel, and Notch HUD.
Raw tool identifiers, internal execution prefixes, and fenced JSON step payloads
are stripped before anything reaches the user interface.

Scope note:
    This module renders verification flags already recorded on a task; it does
    not independently verify whether an external side effect succeeded.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

# Mapping from internal tool identifiers to plain-language UI titles.
TOOL_DISPLAY_TITLES: dict[str, str] = {
    "act_on_screen_selection": "Acting on your selection",
    "append_vault_note": "Adding a note to the vault",
    "attach_and_index_cv": "Reading your CV",
    "attach_reference_document": "Attaching a document",
    "check_unread_emails": "Checking unread email",
    "computer_action": "Using the computer",
    "create_or_update_skill": "Updating a skill",
    "deep_agentic_research": "Researching",
    "deep_internship_and_job_search": "Searching for internships and jobs",
    "deep_web_research": "Researching the web",
    "design_check": "Testing a design change",
    "design_edit": "Editing Hoover's design",
    "design_find": "Finding design code",
    "design_finish": "Saving a design change",
    "design_measure": "Checking the rendered design",
    "design_read": "Reading design code",
    "design_start": "Starting a design change",
    "detach_reference_document": "Detaching a document",
    "discover_tools": "Looking for the right tool",
    "draft_or_send_email": "Drafting an email",
    "fetch_webpage_text": "Reading a web page",
    "find_and_open_file": "Opening a file",
    "get_active_cv_profile": "Reading your CV profile",
    "get_active_reference_context": "Reading the attached document",
    "get_weather": "Checking the weather",
    "ingest_and_analyze_github_repo": "Analysing a GitHub repository",
    "ingest_reference_document": "Reading a document",
    "inspect_active_screen": "Looking at your screen",
    "kill_autonomous_agent": "Stopping a task",
    "kill_background_task": "Stopping a task",
    "learn_algorithm_sop": "Saving a procedure",
    "list_active_agents": "Checking running tasks",
    "list_background_tasks": "Checking running tasks",
    "locate_files": "Finding files",
    "modify_hoover_interface": "Changing Hoover's look",
    "open_application": "Opening an app",
    "patch_workspace_code": "Editing code",
    "read_active_reference": "Reading the attached document",
    "read_master_index": "Reading the vault index",
    "read_vault_note": "Reading a vault note",
    "resolve_file_ambiguity": "Choosing the file",
    "reveal_in_finder": "Showing in Finder",
    "rollback_last_checkpoint": "Undoing the last change",
    "run_cli_command": "Running a command",
    "save_research_report": "Saving a report",
    "search_emails": "Searching email",
    "search_flights_and_prices": "Searching flights",
    "search_github_repositories": "Searching GitHub",
    "search_vault": "Searching the vault",
    "send_macos_notification": "Sending a notification",
    "show_on_screen": "Showing you on screen",
    "show_screen_guidance": "Showing you on screen",
    "spawn_autonomous_agent": "Starting a background task",
    "spawn_background_task": "Starting a background task",
    "update_user_memory": "Remembering a preference",
    "verify_and_scrape_urls": "Checking links",
    "web_search": "Searching the web",
}

ACTIVE_STATUSES: tuple[str, ...] = (
    "QUEUED",
    "PENDING",
    "PLANNING",
    "RUNNING",
    "PAUSED",
)

NON_ACTIVE_SECTIONS: dict[str, str] = {
    "AWAITING_APPROVAL": "approval",
    "FAILED": "failed",
}

STATUS_DISPLAY_LABELS: dict[str, str] = {
    "QUEUED": "Queued",
    "PENDING": "Queued",
    "PLANNING": "Planning",
    "RUNNING": "Running",
    "PAUSED": "Paused",
    "AWAITING_APPROVAL": "Needs approval",
    "COMPLETED": "Done",
    "FAILED": "Failed",
    "CANCELLED": "Stopped",
    "ABORTED": "Stopped",
}

# Finished single-tool calls under this duration are treated as instant history items.
INSTANT_TASK_MAX_SECONDS: float = 10.0

# Keep failed tasks pinned in the watched group for 10 minutes so failures are visible.
FAILED_WATCH_WINDOW_SECONDS: float = 600.0


def _humanise_identifier(identifier: str) -> str:
    """Convert snake_case or kebab-case identifiers into sentence-cased titles."""
    words = re.sub(r"[_\-]+", " ", identifier or "").strip()
    return words[:1].upper() + words[1:] if words else "Task"


def _format_stage_text(raw_stage: Any) -> str:
    """Extract a single clean progress line without code fences, JSON blobs, or wikilinks."""
    cleaned_text = str(raw_stage or "")

    # If the stage includes structured execution steps, display the latest active step label.
    steps_match = re.search(
        r"```json:execution_steps\s*(\{.*?\})\s*```", cleaned_text, re.DOTALL
    )
    if steps_match:
        try:
            steps = json.loads(steps_match.group(1)).get("steps", [])
            unfinished_steps = [
                step
                for step in steps
                if step.get("status") not in ("done", "completed")
            ] or steps
            cleaned_text = (
                unfinished_steps[-1].get("label", "") if unfinished_steps else ""
            )
        except (ValueError, AttributeError, TypeError):
            cleaned_text = re.sub(r"```.*?```", "", cleaned_text, flags=re.DOTALL)

    cleaned_text = re.sub(r"```.*?(```|$)", "", cleaned_text, flags=re.DOTALL)
    cleaned_text = re.sub(r"\s*\[Source:[^\]]*\]", "", cleaned_text)
    # Turn Markdown wikilinks like [[Folder/NoteName.md|Alias]] into plain "NoteName".
    cleaned_text = re.sub(
        r"\[\[(?:[^\]|]*/)?([^\]|]+?)(?:\.md)?(?:\|[^\]]*)?\]\]", r"\1", cleaned_text
    )
    cleaned_text = re.sub(
        r"^\s*\[(?:Report saved to )?([^\]|]*?)(?:\s*\|[^\]]*)?\]\s*",
        lambda match: f"Saved {match.group(1).split('/')[-1]}. ",
        cleaned_text,
    )
    cleaned_text = re.sub(r"\bFTS5\s*", "", cleaned_text)
    cleaned_text = re.sub(r"\s+-\s+", " · ", cleaned_text)
    cleaned_text = " ".join(cleaned_text.split())
    return cleaned_text[:117] + "…" if len(cleaned_text) > 120 else cleaned_text


def section(task_record: dict[str, Any]) -> str:
    """Return the UI bucket (`active`, `approval`, `failed`, or `recent`) for a task."""
    status_code = str(task_record.get("status", "")).upper()
    if status_code in ACTIVE_STATUSES:
        return "active"
    return NON_ACTIVE_SECTIONS.get(status_code, "recent")


def title(task_record: dict[str, Any]) -> str:
    """Return a concise, human-readable task title."""
    tool_name = str(task_record.get("name") or "")
    task_goal = str(task_record.get("task") or "").strip()

    if tool_name in TOOL_DISPLAY_TITLES:
        return TOOL_DISPLAY_TITLES[tool_name]
    if task_goal and not task_goal.lower().startswith("tool execution"):
        return task_goal[:80]
    return _humanise_identifier(tool_name)


def ago(timestamp: Any, now: float | None = None) -> str:
    """Format a UNIX timestamp as a compact relative age string."""
    try:
        elapsed_seconds = max(0.0, (now or time.time()) - float(timestamp))
    except (TypeError, ValueError):
        return ""

    if elapsed_seconds < 45:
        return "just now"
    if elapsed_seconds < 3600:
        minutes = max(1, round(elapsed_seconds / 60))
        return f"{minutes} min ago"
    if elapsed_seconds < 86400:
        return f"{int(elapsed_seconds // 3600)} h ago"
    return f"{int(elapsed_seconds // 86400)} d ago"


def elapsed(duration_seconds: Any) -> str:
    """Format a duration in seconds as `Ns`, `M min SS s`, or `H h M min`."""
    try:
        total_seconds = int(float(duration_seconds))
    except (TypeError, ValueError):
        return ""

    if total_seconds < 60:
        return f"{total_seconds} s"
    if total_seconds < 3600:
        return f"{total_seconds // 60} min {total_seconds % 60:02d} s"
    return f"{total_seconds // 3600} h {(total_seconds % 3600) // 60} min"


def display(task_record: dict[str, Any], now: float | None = None) -> dict[str, Any]:
    """Build the normalized UI presentation dictionary for a single task record."""
    current_time = now or time.time()
    status_code = str(task_record.get("status", "")).upper()
    section_name = section(task_record)

    start_timestamp = float(task_record.get("start_time") or current_time)
    end_timestamp = float(
        task_record.get("end_time") or task_record.get("heartbeat") or start_timestamp
    )
    duration_seconds = (
        current_time - start_timestamp
        if status_code in ACTIVE_STATUSES
        else end_timestamp - start_timestamp
    )

    tools_used = task_record.get("tools") or []
    is_instant_task = (
        section_name == "recent"
        and duration_seconds <= INSTANT_TASK_MAX_SECONDS
        and len(tools_used) <= 1
    )

    raw_stage = (
        task_record.get("current_step")
        if section_name != "recent"
        else (task_record.get("result_summary") or task_record.get("current_step"))
    )
    stage_summary = _format_stage_text(raw_stage)
    if status_code == "FAILED":
        stage_summary = (
            _format_stage_text(
                task_record.get("error") or task_record.get("current_step")
            )
            or "Failed"
        )

    is_verified = bool(task_record.get("verified"))
    if status_code == "COMPLETED" and not is_verified:
        status_label = "Returned · unverified"
    else:
        status_label = STATUS_DISPLAY_LABELS.get(
            status_code, status_code.title() or "Unknown"
        )

    progress_percent = max(
        0, min(100, int(float(task_record.get("progress_pct") or 0)))
    )
    should_watch = section_name in ("active", "approval") or (
        section_name == "failed"
        and current_time - end_timestamp < FAILED_WATCH_WINDOW_SECONDS
    )

    return {
        "title": title(task_record),
        "status_label": status_label,
        "section": section_name,
        "stage": stage_summary,
        "elapsed": elapsed(duration_seconds),
        "updated": ago(task_record.get("heartbeat") or end_timestamp, current_time),
        "progress": progress_percent,
        "watch": should_watch,
        "instant": is_instant_task,
        "can_stop": status_code in ACTIVE_STATUSES,
        "verified": is_verified,
    }


def with_display(
    task_records: list[dict[str, Any]], now: float | None = None
) -> list[dict[str, Any]]:
    """Return shallow copies of task records enriched with a `display` presentation block."""
    return [
        {**task_record, "display": display(task_record, now)}
        for task_record in task_records
    ]

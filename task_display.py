"""
Task presentation: plain title, current stage, section and age, from the raw task record.
One source for the chat sidebar card, the Agents panel and the notch, so every surface says the same thing.
Raw tool names, "Tool execution: x" and JSON step blobs never reach the UI.
"""
import json
import re
import time

TOOL_TITLES = {
    "act_on_screen_selection": "Acting on your selection", "append_vault_note": "Adding a note to Cortex",
    "attach_and_index_cv": "Reading your CV", "attach_reference_document": "Attaching a document",
    "check_unread_emails": "Checking unread email", "computer_action": "Using the computer",
    "create_or_update_skill": "Updating a skill", "deep_agentic_research": "Researching",
    "deep_internship_and_job_search": "Searching for internships and jobs", "deep_web_research": "Researching the web",
    "detach_reference_document": "Detaching a document", "discover_tools": "Looking for the right tool",
    "draft_or_send_email": "Drafting an email", "fetch_webpage_text": "Reading a web page",
    "find_and_open_file": "Opening a file", "get_active_cv_profile": "Reading your CV profile",
    "get_active_reference_context": "Reading the attached document", "get_weather": "Checking the weather",
    "ingest_and_analyze_github_repo": "Analysing a GitHub repository", "ingest_reference_document": "Reading a document",
    "inspect_active_screen": "Looking at your screen", "kill_autonomous_agent": "Stopping a task",
    "kill_background_task": "Stopping a task", "learn_algorithm_sop": "Saving a procedure",
    "list_active_agents": "Checking running tasks", "list_background_tasks": "Checking running tasks",
    "design_check": "Testing a design change", "design_edit": "Editing Hoover's design",
    "design_find": "Finding design code", "design_finish": "Saving a design change",
    "design_measure": "Checking the rendered design", "design_read": "Reading design code",
    "design_start": "Starting a design change",
    "locate_files": "Finding files", "modify_hoover_interface": "Changing Hoover's look",
    "open_application": "Opening an app", "patch_workspace_code": "Editing code",
    "read_active_reference": "Reading the attached document", "read_master_index": "Reading Cortex",
    "read_vault_note": "Reading a Cortex note", "resolve_file_ambiguity": "Choosing the file",
    "reveal_in_finder": "Showing in Finder", "rollback_last_checkpoint": "Undoing the last change",
    "run_cli_command": "Running a command", "save_research_report": "Saving a report",
    "search_emails": "Searching email", "search_flights_and_prices": "Searching flights",
    "search_github_repositories": "Searching GitHub", "search_vault": "Searching Cortex",
    "send_macos_notification": "Sending a notification", "show_on_screen": "Showing you on screen",
    "show_screen_guidance": "Showing you on screen", "spawn_autonomous_agent": "Starting a background task",
    "spawn_background_task": "Starting a background task", "update_user_memory": "Remembering a preference",
    "verify_and_scrape_urls": "Checking links", "web_search": "Searching the web",
}

ACTIVE = ("QUEUED", "PENDING", "PLANNING", "RUNNING", "PAUSED")
SECTION = {"AWAITING_APPROVAL": "approval", "FAILED": "failed"}
STATUS_LABEL = {"QUEUED": "Queued", "PENDING": "Queued", "PLANNING": "Planning", "RUNNING": "Running",
                "PAUSED": "Paused", "AWAITING_APPROVAL": "Needs approval", "COMPLETED": "Done", "FAILED": "Failed",
                "CANCELLED": "Stopped", "ABORTED": "Stopped"}
# finished one-step tool calls are history, not something to watch in the sidebar
INSTANT_SEC = 10.0


def _humanise_name(name: str) -> str:
    words = re.sub(r"[_\-]+", " ", name or "").strip()
    return words[:1].upper() + words[1:] if words else "Task"


def _stage(raw: str) -> str:
    """Current step without fenced JSON step blobs, code fences or tool-call syntax; one short line."""
    s = str(raw or "")
    m = re.search(r"```json:execution_steps\s*(\{.*?\})\s*```", s, re.S)
    if m:
        try:
            steps = json.loads(m.group(1)).get("steps", [])
            live = [x for x in steps if x.get("status") not in ("done", "completed")] or steps
            s = live[-1].get("label", "") if live else ""
        except Exception:
            s = re.sub(r"```.*?```", "", s, flags=re.S)
    s = re.sub(r"```.*?(```|$)", "", s, flags=re.S)
    s = re.sub(r"\s*\[Source:[^\]]*\]", "", s)
    s = re.sub(r"\[\[(?:[^\]|]*/)?([^\]|]+?)(?:\.md)?(?:\|[^\]]*)?\]\]", r"\1", s)  # [[04_Areas/Career.md]] -> Career
    s = re.sub(r"^\s*\[(?:Report saved to )?([^\]|]*?)(?:\s*\|[^\]]*)?\]\s*", lambda m: f"Saved {m.group(1).split('/')[-1]}. ", s)
    s = re.sub(r"\bFTS5\s*", "", s)
    s = re.sub(r"\s+-\s+", " · ", s)
    s = " ".join(s.split())
    return s[:117] + "…" if len(s) > 120 else s


def section(task: dict) -> str:
    st = str(task.get("status", "")).upper()
    if st in ACTIVE:
        return "active"
    return SECTION.get(st, "recent")


def title(task: dict) -> str:
    name = str(task.get("name") or "")
    goal = str(task.get("task") or "").strip()
    if name in TOOL_TITLES:
        return TOOL_TITLES[name]
    if goal and not goal.lower().startswith("tool execution"):
        return goal[:80]
    return _humanise_name(name)


def ago(ts, now: float | None = None) -> str:
    try:
        d = max(0.0, (now or time.time()) - float(ts))
    except (TypeError, ValueError):
        return ""
    if d < 45:
        return "just now"
    if d < 3600:
        return f"{max(1, round(d / 60))} min ago"
    if d < 86400:
        return f"{int(d // 3600)} h ago"
    return f"{int(d // 86400)} d ago"


def elapsed(sec) -> str:
    try:
        s = int(float(sec))
    except (TypeError, ValueError):
        return ""
    return f"{s} s" if s < 60 else f"{s // 60} min {s % 60:02d} s" if s < 3600 else f"{s // 3600} h {(s % 3600) // 60} min"


def display(task: dict, now: float | None = None) -> dict:
    now = now or time.time()
    st = str(task.get("status", "")).upper()
    sec = section(task)
    start = task.get("start_time") or now
    end = task.get("end_time") or task.get("heartbeat") or start
    dur = (now - float(start)) if st in ACTIVE else (float(end) - float(start))
    instant = sec == "recent" and dur <= INSTANT_SEC and len(task.get("tools") or []) <= 1
    stage = _stage(task.get("current_step") if sec != "recent" else (task.get("result_summary") or task.get("current_step")))
    if st == "FAILED":
        stage = _stage(task.get("error") or task.get("current_step")) or "Failed"
    return {
        "title": title(task),
        "status_label": ("Returned · unverified" if st == "COMPLETED" and not task.get("verified")
                         else STATUS_LABEL.get(st, st.title() or "Unknown")),
        "section": sec,
        "stage": stage,
        "elapsed": elapsed(dur),
        "updated": ago(task.get("heartbeat") or end, now),
        "progress": max(0, min(100, int(float(task.get("progress_pct") or 0)))),
        "watch": sec in ("active", "approval") or (sec == "failed" and now - float(end) < 600),
        "instant": instant,
        "can_stop": st in ACTIVE,
        "verified": bool(task.get("verified")),
    }


def with_display(tasks: list[dict], now: float | None = None) -> list[dict]:
    return [{**t, "display": display(t, now)} for t in tasks]

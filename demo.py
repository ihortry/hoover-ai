"""Synthetic examples only. No model, network, files or desktop control required."""
from task_display import display

for status, verified in [("RUNNING", False), ("AWAITING_APPROVAL", False), ("COMPLETED", False), ("COMPLETED", True), ("FAILED", False)]:
    result = display({"name": "demo_task", "task": "Review sample notes", "status": status,
                      "verified": verified, "start_time": 100, "end_time": 120}, now=130)
    print(f"{result['title']}: {result['status_label']} [{result['section']}]")

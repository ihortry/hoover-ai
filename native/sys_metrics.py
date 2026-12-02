"""
Lightweight macOS memory-pressure and physical-footprint telemetry.

Why this exists:
    Naive "used / total" RAM metrics from `vm_stat` count macOS file caches and
    inactive pages as "used", making a healthy system appear nearly full.
    Instead, this module reads:
    - Kernel memory pressure (`kern.memorystatus_vm_pressure_level`)
    - Active swap usage (`vm.swapusage`)
    - Per-process `ri_phys_footprint` via `proc_pid_rusage` (the metric macOS
      Activity Monitor reports as "Memory")
"""

from __future__ import annotations

import ctypes
import ctypes.util
import subprocess

_LIBC = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)

RUSAGE_INFO_V2 = 2


class _RUsageInfoV2(ctypes.Structure):
    """Partial Darwin `rusage_info_v2` struct layout for `proc_pid_rusage`."""

    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
    ]


if hasattr(_LIBC, "proc_pid_rusage"):
    _LIBC.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    _LIBC.proc_pid_rusage.restype = ctypes.c_int

MEMORY_PRESSURE_LABELS: dict[int, str] = {
    1: "normal",
    2: "warning",
    4: "critical",
}

APP_PROCESS_MARKERS: tuple[str, ...] = (
    "Hoover_AI.app",
    "hoover_ui.py",
    "notch_hud.py",
    "hoover_bar.py",
)
MODEL_RUNNER_MARKERS: tuple[str, ...] = ("ollama runner",)


def pressure_label(level: int) -> str:
    """Translate a Darwin `kern.memorystatus_vm_pressure_level` integer to a label."""
    return MEMORY_PRESSURE_LABELS.get(level, "unknown")


def memory_pressure() -> str:
    """Query the current macOS kernel memory pressure level."""
    try:
        output = subprocess.run(
            ["sysctl", "-n", "kern.memorystatus_vm_pressure_level"],
            capture_output=True,
            text=True,
            timeout=1,
            check=False,
        ).stdout.strip()
        return pressure_label(int(output))
    except (OSError, subprocess.SubprocessError, ValueError):
        return "unknown"


def swap_used_bytes() -> int:
    """Parse active swap usage in bytes from `sysctl -n vm.swapusage`."""
    try:
        output = subprocess.run(
            ["sysctl", "-n", "vm.swapusage"],
            capture_output=True,
            text=True,
            timeout=1,
            check=False,
        ).stdout
        used_token = output.split("used =")[1].split()[0]
        unit_multipliers = {"K": 1024, "M": 1024**2, "G": 1024**3}
        return int(float(used_token[:-1]) * unit_multipliers[used_token[-1]])
    except (OSError, subprocess.SubprocessError, ValueError, IndexError, KeyError):
        return 0


def phys_footprint(process_id: int) -> int | None:
    """Return `ri_phys_footprint` in bytes for `process_id`, or `None` if unavailable."""
    if not hasattr(_LIBC, "proc_pid_rusage"):
        return None
    usage_info = _RUsageInfoV2()
    if _LIBC.proc_pid_rusage(process_id, RUSAGE_INFO_V2, ctypes.byref(usage_info)) != 0:
        return None
    return int(usage_info.ri_phys_footprint)


def _list_running_processes() -> list[tuple[int, str]]:
    try:
        output = subprocess.run(
            ["/bin/ps", "-axo", "pid=,command="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []

    processes: list[tuple[int, str]] = []
    for line in output.splitlines():
        pid_text, _, command_line = line.strip().partition(" ")
        if pid_text.isdigit():
            processes.append((int(pid_text), command_line))
    return processes


def footprint_by_group(extra_pids: tuple[int, ...] = ()) -> dict[str, int]:
    """Sum physical memory footprint (bytes) separately for app processes and local LLM runners."""
    totals = {"hoover": 0, "model": 0}
    seen_pids: set[int] = set()

    for process_id, command_line in _list_running_processes():
        group_name = None
        if any(marker in command_line for marker in MODEL_RUNNER_MARKERS):
            group_name = "model"
        elif (
            any(marker in command_line for marker in APP_PROCESS_MARKERS)
            or process_id in extra_pids
        ):
            group_name = "hoover"

        if group_name and process_id not in seen_pids:
            seen_pids.add(process_id)
            totals[group_name] += phys_footprint(process_id) or 0

    for process_id in extra_pids:
        if process_id not in seen_pids:
            totals["hoover"] += phys_footprint(process_id) or 0

    return totals


def bytes_to_gb(byte_count: int) -> float:
    """Convert raw bytes to gigabytes rounded to two decimal places."""
    return round(byte_count / (1024**3), 2)

# Architecture Overview

Hoover AI is designed as a **local-first macOS personal AI operating assistant** built around a single shared execution core serving multiple native surfaces.

This document describes the architecture of the private application and maps each layer to the sanitized reference modules published in this showcase repository.

---

## System Topology

```mermaid
flowchart TD
    subgraph Surfaces["User Surfaces"]
        Chat["Desktop Workspace\n(FastAPI + WKWebView)"]
        Notch["Notch Island HUD\n(PyObjC / AppKit)"]
        MenuBar["Menu Bar Controller\n(SF Symbols)"]
        CLI["Terminal CLI\n(Local Qwen REPL)"]
    end

    subgraph Core["Shared Execution Core"]
        Pipeline["Unified Request Pipeline\n(Intent -> Tool Discovery -> Policy)"]
        Policy["policy_engine.py\n(Classes A-F, HMAC Approvals, T0-T3 Redaction)"]
        Vault["vault_index.py\n(SQLite FTS5, Intent Router, Manifest Check)"]
        Filter["reply_filter.py\n(Segment Split, Speech Stream Filter, System-Change Gate)"]
        Display["task_display.py\n(Unified Status & Evidence View)"]
    end

    subgraph Native["Native macOS Bridges"]
        Capture["native/hoover_app_main.m\n(ScreenCaptureKit + Apple Vision OCR + Unix Socket)"]
        Geometry["native/notch_geometry.py\n(Safe-Area Notch & Bezier Shell)"]
        Signals["native/signal_bridge.py\n(POSIX SIGTERM/SIGHUP Wakeup Pipe)"]
        Metrics["native/sys_metrics.py\n(Kernel Pressure & proc_pid_rusage)"]
    end

    Surfaces --> Pipeline
    Pipeline --> Vault
    Pipeline --> Policy
    Policy --> Filter
    Pipeline --> Display
    Display --> Surfaces
    Core --> Native
```

---

## Design Principles

1. **One Shared Execution Path Across Surfaces**
   Every actionable request (whether typed in Desktop Chat, spoken through the Notch HUD, or entered in the terminal CLI) enters the same pipeline:
   `Input -> Intent Routing -> Policy Gate -> Task Registration -> Execution -> Verification -> Presentation`.
   Voice is treated as an input modality, not a reduced-capability chatbot.

2. **Deterministic Guardrails Over Prompt Compliance**
   Local 9B-class models can misread tool errors, attempt unapproved commands, or improvise OS permission fixes. High-stakes boundaries are enforced in deterministic Python code:
   - Default-deny tool classification and out-of-band HMAC approvals ([`policy_engine.py`](../policy_engine.py))
   - Streaming speech/code separation and system-change proposal interception ([`reply_filter.py`](../reply_filter.py))
   - Distinction between "tool returned" (`Returned · unverified`) and verified completion (`Done`) ([`task_display.py`](../task_display.py))

3. **Token-Budgeted Local Retrieval**
   Instead of loading an entire Markdown knowledge base into every prompt, [`vault_index.py`](../vault_index.py) indexes non-private notes into SQLite FTS5 (`unicode61`, weighted BM25) and routes user intent to 1–3 notes under a strict token cap (`max_tokens = 1500` by default).

4. **macOS Native Hygiene**
   - **TCC Screen Recording persistence:** [`native/hoover_app_main.m`](../native/hoover_app_main.m) executes `ScreenCaptureKit` and Apple Vision OCR inside the signed app process and serves JSON results over an owner-only Unix socket (`0600`), avoiding repeated permission prompts from ungranted child processes.
   - **Zero-polling shutdown:** [`native/signal_bridge.py`](../native/signal_bridge.py) delivers `SIGTERM`/`SIGHUP` into Cocoa's `NSApp.run()` via `signal.set_wakeup_fd()` and `NSFileHandle` without timers or idle wakeups.
   - **Honest resource accounting:** [`native/sys_metrics.py`](../native/sys_metrics.py) reads Darwin kernel memory pressure (`kern.memorystatus_vm_pressure_level`) and `proc_pid_rusage` (`ri_phys_footprint`) separately for app processes and local Ollama runners.

---

## What Is Published vs. Private

| Component | Included in This Showcase? | Notes |
|---|---|---|
| Policy & Privacy Engine (`policy_engine.py`) | Yes (sanitized) | Configurable entity redaction; zero personal keywords or paths |
| Reply Post-Processor (`reply_filter.py`) | Yes (sanitized) | Runs cross-platform with stdlib only |
| SQLite FTS5 Vault Index (`vault_index.py`) | Yes (sanitized) | Env-configurable vault/state dirs; generic intent rules |
| Task Presentation (`task_display.py`) | Yes (refactored) | Renders verification flags; does not itself verify actions |
| Native macOS Bridges (`native/*`) | Yes (sanitized reference) | Requires macOS frameworks at runtime |
| Full Desktop UI, Voice Daemon, Local Vault, Chat History | No | Kept private to avoid publishing personal data or unverified WIP surfaces |

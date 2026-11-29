# Hoover — Local macOS AI Assistant (Curated Showcase)

A solo, AI-assisted engineering project: a local-first macOS assistant that unifies desktop chat, a floating notch interface, a menu bar controller, and a terminal CLI over a shared local language-model agent core.

This repository is a **curated, sanitized public showcase** of core architecture modules, runnable demonstrations, unit tests, and technical documentation — not the full desktop/voice application distribution. No personal knowledge vault, chat history, credentials, recordings, local paths, or original Git history is included.

---

## Repository Map

```text
hoover-ai/
├── demo.py                      # End-to-end synthetic CLI demo (zero 3rd-party deps)
├── task_display.py              # Unified task status & evidence presentation
├── policy_engine.py             # Default-deny A-F policy gate, HMAC approvals, T0-T3 redaction
├── reply_filter.py              # Prose/code/card splitter, streaming TTS filter, system-change guard
├── vault_index.py               # SQLite FTS5 Markdown indexer, intent router, SHA-256 manifest check
├── native/
│   ├── hoover_app_main.m        # Objective-C ScreenCaptureKit + Apple Vision OCR + Unix socket IPC
│   ├── notch_geometry.py        # macOS hardware notch bounds & Bezier HUD shell geometry
│   ├── signal_bridge.py         # Zero-polling POSIX signal bridge for Cocoa NSApp.run()
│   └── sys_metrics.py           # Kernel memory pressure & proc_pid_rusage physical footprint
├── docs/
│   ├── ARCHITECTURE.md          # System topology, execution pipeline, and design principles
│   ├── SECURITY_AND_PRIVACY.md  # Action classes A-F, HMAC approval channel, T0-T3 redaction
│   └── MODULES.md               # Module-by-module API reference and boundaries
└── tests/
    ├── test_display.py          # Task presentation tests
    ├── test_policy_engine.py    # Default-deny, CLI allowlist, HMAC approval & redaction tests
    ├── test_reply_filter.py     # Segmentation, streaming speech filter & system-change gate tests
    └── test_vault_index.py      # Isolated FTS5 indexing, private-note exclusion & tamper tests
```

---

## The Problem
A useful assistant must do more than produce plausible text. It must retain the user's goal across tool calls, enforce deterministic safety and privacy boundaries in code rather than prompts alone, distinguish an action returning from a verified outcome, and keep private context under the user's control.

---

## Try the Public Showcase
Requires **Python 3.10 or later** with **no third-party packages**. All examples and tests run inside disposable temporary directories using synthetic data.

```sh
python3 demo.py
python3 -m unittest discover -s tests -v
```

What this demonstrates:
1. **Task presentation ([`task_display.py`](task_display.py)):** A tool returning without verification renders `"Returned · unverified"` instead of `"Done"`. The module consumes verification flags; it does not independently verify real-world actions.
2. **Deterministic policy & privacy ([`policy_engine.py`](policy_engine.py)):** Unclassified tools are denied by default; read-only CLI chains pass as Class A while mutating commands require single-use HMAC-signed UI approvals bound to the exact payload; outbound search queries strip T2/T3 secrets and identifiers.
3. **Output & speech guardrails ([`reply_filter.py`](reply_filter.py)):** Streaming TTS never speaks code blocks, shell commands, or unclosed fences; model replies proposing OS permission or signing changes are intercepted and converted into Class E approval requests.
4. **Local knowledge retrieval ([`vault_index.py`](vault_index.py)):** SQLite FTS5 indexing excludes `_private` folders and `private`-tagged notes, routes queries under a strict token cap, and detects tampering in protected governance notes via SHA-256 digests.

---

## Documentation
- **[Architecture Overview](docs/ARCHITECTURE.md)** — Surfaces, execution pipeline, Mermaid topology diagram, and native macOS design choices.
- **[Security & Privacy Model](docs/SECURITY_AND_PRIVACY.md)** — Action classes A–F, out-of-band HMAC approvals, T0–T3 data tiers, and protected manifest checks.
- **[Module Reference](docs/MODULES.md)** — Function-level documentation for every Python and native macOS module in this repository.

---

## My Contribution and AI Assistance
I am the sole creator, product architect, and lead engineer of Hoover AI. I defined the problem and requirements, shaped the architecture and interface design, owned security and privacy policies, followed execution through the code, directed debugging of OS-level issues (macOS TCC code-signing persistence, Cocoa run-loop signal delivery, local LLM context/KV-cache issues), and validated behavior through automated and live desktop testing.

I used AI coding assistants, including **AGY CLI**, extensively to generate and revise implementation code, investigate failures, refactor modules, and develop tests. This is solo project ownership with AI-assisted implementation — not a claim that every line was manually written without AI assistance or that the system is independently reliable on arbitrary tasks.

---

## Evidence and Limitations
- **Public showcase tests:** The `tests/` suite in this repository validates the four pure-Python showcase modules using synthetic fixtures in isolated temporary directories. Native macOS reference files in [`native/`](native/) require macOS frameworks (`AppKit`, `Quartz`, `ScreenCaptureKit`, `Vision`) and are not executed by the cross-platform test suite.
- **Historical private test suite:** The private development handoff records a desktop suite of **350 tests (347 passed, 3 skipped)** at the source snapshot used for this showcase. That private suite is not included here and has not been rerun for this public package.
- **Bounded self-design run:** One bounded local-model design task was recorded completing the edit–measure–test–commit loop after earlier runs exposed bugs. That is one demonstrated task, not a broad autonomous-coding benchmark; design branches always require human review before merge.
- **Current boundaries:** Full live voice acceptance and cursor-companion native acceptance remain deferred. Broad multi-task local-model accuracy benchmarks remain incomplete. This project is a working personal prototype, not a production security product or an independently audited system.

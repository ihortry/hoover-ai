# Module Reference

This repository publishes sanitized, human-readable core modules extracted from Hoover AI. All top-level Python modules use only the **Python 3.10+ standard library**.

---

## Core Cross-Platform Python Modules

### 1. [`task_display.py`](../task_display.py)
Normalizes raw background-task records into a single presentation contract shared by the sidebar, Agents panel, and Notch HUD.

- `display(task_record, now=None) -> dict` — Returns `title`, `status_label`, `section`, `stage`, `elapsed`, `updated`, `progress`, `watch`, `instant`, `can_stop`, and `verified`.
- `with_display(task_records, now=None) -> list[dict]` — Attaches `display` metadata to a list of task records without mutating originals.
- `section(task_record) -> str` — Buckets tasks into `active`, `approval`, `failed`, or `recent`.
- **Key behavior:** `status="COMPLETED"` with `verified=False` renders `"Returned · unverified"`, never `"Done"`.
- **Limitation:** Consumes `verified` flags already set on the record; does not independently verify external outcomes.

### 2. [`policy_engine.py`](../policy_engine.py)
Deterministic security and privacy policy gate.

- `evaluate_tool_call(tool_name, tool_args=None) -> PolicyDecision` — Enforces default-deny classification (`A–F`), protected-path write blocks, CLI command evaluation, and Class D/E approval gating.
- `evaluate_cli_command(command, working_dir=".") -> PolicyDecision` — Evaluates Class F hard blocks, Class A read-only command/pipeline allowlist (checking forbidden/required flags), or Class E single-use approvals.
- `ui_channel_grant_approval(approval_id, ui_secret)` — Out-of-band HMAC-signed approval grant blocked from skill/tool stack frames.
- `classify_data_tier(text, source_path=None, extra_sensitive_terms=None) -> str` — Classifies content into `T0`, `T1`, `T2`, or `T3`.
- `redact_egress_tool_args(tool_name, tool_args, extra_sensitive_terms=None) -> dict` — Recursively redacts T2/T3 patterns and configured entities for tools in `EGRESS_TOOLS`.

### 3. [`reply_filter.py`](../reply_filter.py)
Deterministic output post-processor shared by chat and voice surfaces.

- `split_segments(text) -> list[Segment]` — Splits model replies into `prose`, `code` (fenced blocks, unclosed fences, shell commands, JSON blobs), and `card` UI payloads.
- `speech_text(text) -> str` — Extracts speakable prose only.
- `SpeechStreamFilter` — Line-aware streaming token filter (`feed(chunk)` / `flush()`) that suppresses commands, JSON, and unclosed code fences before they reach TTS.
- `finalize_reply(text, language="en", source="chat") -> dict` — Intercepts English/Ukrainian replies proposing OS permission, signing, or setting changes and files a Class E approval request.

### 4. [`vault_index.py`](../vault_index.py)
Local SQLite FTS5 Markdown knowledge-base indexer and selective context router.

- `rebuild_fts_index(vault_root=None, db_path=None) -> dict` — Indexes non-private `.md` files with YAML frontmatter parsing, excluding `_private`, dotfiles, and `private`-tagged notes.
- `search_fts(query, limit=8, ...) -> list[dict]` — Bilingual (English + Ukrainian) `unicode61` FTS5 search with weighted BM25 ranking.
- `route_intent_to_notes(user_text, max_notes=3, max_tokens=1500, ...) -> dict` — Routes queries to 1–3 relevant playbooks/notes under a strict token budget.
- `verify_protected_manifest(vault_root=None, manifest_path=None, ...) -> dict` — Detects tampering or deletion across `00-Core`, `01-Privacy`, and `06-Prompts` via SHA-256 hashes.

---

## Native macOS Reference Modules (`native/`)

These files document OS-level macOS integrations from Hoover AI. They require macOS system frameworks (`AppKit`, `Quartz`, `ScreenCaptureKit`, `Vision`) at runtime and are not executed by the cross-platform unit test suite.

- [`native/hoover_app_main.m`](../native/hoover_app_main.m) — Objective-C app launcher embedding Python while serving `ScreenCaptureKit` + Apple Vision (`en-US`, `uk-UA`) OCR over an owner-only Unix socket (`0600`) and one-shot `--capture-ocr` CLI mode.
- [`native/notch_geometry.py`](../native/notch_geometry.py) — Computes hardware notch bounds from `NSScreen.safeAreaInsets` / auxiliary areas and builds concave-ear `NSBezierPath` shell geometry.
- [`native/signal_bridge.py`](../native/signal_bridge.py) — Delivers POSIX `SIGTERM`/`SIGHUP`/`SIGINT` into `NSApp.run()` via `signal.set_wakeup_fd()` + `NSFileHandle` with zero timers.
- [`native/sys_metrics.py`](../native/sys_metrics.py) — Reads macOS kernel memory pressure, swap usage, and `proc_pid_rusage` (`ri_phys_footprint`) grouped by app vs. local model runner.

---

## Running the Showcase & Tests

```sh
python3 demo.py
python3 -m unittest discover -s tests -v
```

All tests run in isolated temporary directories and leave no state files behind.

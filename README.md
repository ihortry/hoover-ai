# Hoover — local macOS AI assistant

A solo, AI-assisted engineering project: a local-first macOS assistant that combines desktop chat, a floating notch interface, a menu bar and a terminal CLI over a shared local language-model agent core.

This repository is a curated public showcase, not the full application distribution. It contains an extracted task-presentation module and a runnable synthetic demonstration. No personal vault, chat history, credentials, recordings, or original Git history is included.

## The problem
A useful assistant must do more than produce plausible text. It must retain the user's goal across tool calls, distinguish an action from a verified outcome, and keep private context under the user's control.

## The private application
- Native macOS interface using Python, PyObjC and WebKit, with chat, a menu-bar/notch interface, and task status cards.
- Local language-model inference through Ollama; English and Ukrainian interaction.
- Shared request/tool pipeline, approval boundaries, task lifecycle tracking and execution receipts.
- A bounded self-design workflow using separate Git worktrees, code checks and off-screen layout measurements.

These describe implemented project components; they are not a guarantee of reliable performance on every task.

## Try the public example
Requires Python 3.10 or later; no third-party packages.

```sh
python3 demo.py
python3 -m unittest discover -s tests -v
```

The extracted module demonstrates a concrete distinction: a tool returning does not make the UI say “Done” unless the task record is verified. The four tests cover status presentation only. The module consumes verification flags; it does not independently verify real-world actions.

## Evidence and limitations
The private development handoff records a desktop suite of 350 tests with 347 passes and three skips at the source snapshot used for this showcase. That suite is not included here and has not been rerun for this public package.

One bounded local-model design task was recorded as completing the edit–measure–test–commit loop, after earlier attempts exposed bugs. This is one demonstrated task, not a broad autonomous-coding benchmark. The model uses layout measurements rather than visual understanding and can still make inaccurate final claims. Design branches are reviewed before integration.

## My contribution and AI assistance
I am the sole creator, product architect and lead engineer of Hoover AI. I defined the problem and requirements, shaped the architecture and interface design, followed execution through the code, directed debugging, and tested the resulting behavior. I owned the scope, tradeoffs and acceptance decisions.

I used AI coding assistants, including AGY CLI, extensively to generate and revise implementation code, investigate failures, and develop tests. This is solo project ownership with AI-assisted implementation, not a claim that every line was manually written or that the system is independently reliable on arbitrary tasks.

## Engineering highlights
- **Execution controls:** default-deny tool classification across action classes A–F, HMAC-verified approval records, data-tier-based outbound redaction, and execution receipts. The inspected snapshot classifies 58 tool names; this is not a claim that all 58 are enabled or fully verified.
- **Native integration:** Python, Objective-C, JavaScript and PyObjC; FastAPI/WKWebView desktop UI; ScreenCaptureKit and Apple Vision OCR accessed over Unix sockets; accessibility-first screen guidance.
- **Retrieval and development:** SQLite FTS5 vault retrieval with intent routing, lazy tool loading, background workers with process-group cancellation, and isolated worktree-based design changes.
- **Voice:** an implemented English/Ukrainian voice pipeline. Full live voice acceptance remains deferred; it is not presented as fully validated.

## Current boundaries
The cursor-companion branch still needs native acceptance. Broad multi-task accuracy benchmarks remain incomplete. The project is a working personal prototype, not a production security product or an independently audited system.

## Public scope
Only task_display.py was extracted from the application; its personal introductory comment was generalized. demo.py and the four public tests were prepared specifically for this showcase using synthetic records. Tool names in the display mapping describe labels, not working tools shipped in this package.

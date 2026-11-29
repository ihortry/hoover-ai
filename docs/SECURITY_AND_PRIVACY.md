# Security and Privacy Model

Hoover AI separates **LLM reasoning** from **execution authority** and **outbound data control**. All rules below are implemented deterministically in [`policy_engine.py`](../policy_engine.py), [`reply_filter.py`](../reply_filter.py), and [`vault_index.py`](../vault_index.py).

> **Scope disclaimer:** Hoover AI is a personal engineering prototype, not an independently audited security product.

---

## 1. Action Classes (Default-Deny)

Every tool callable must be explicitly registered in `TOOL_ACTION_CLASSES` inside [`policy_engine.py`](../policy_engine.py). Any unregistered callable is **denied by default** (`action_class="UNCLASSIFIED"`).

| Class | Scope | Execution Policy |
|---|---|---|
| **A** | Read-only observation, local search, read-only diagnostic CLI, outbound search (after egress redaction) | Allowed automatically |
| **B** | Reversible local updates (attaching docs, saving notes/reports, isolated sandbox worktrees, email drafts) | Allowed automatically (protected vault paths remain blocked) |
| **C** | Local UI adjustments, opening apps/files, stopping active tasks | Allowed automatically |
| **D** | External writes or direct desktop/GUI actuation (e.g., sending email, GUI clicks/typing) | **STOP — requires single-use UI approval of exact payload** |
| **E** | Workspace code mutation, skill updates, background process spawning, mutating shell commands, system-change proposals | **STOP — requires single-use UI approval of exact payload** |
| **F** | Hard-blocked dangerous patterns (e.g., `sudo`, `rm -rf /`, `chmod 777`, reading `.pem`/`.key`/`id_rsa`/`_private`) | **Hard-blocked — cannot be approved** |

---

## 2. Out-of-Band HMAC Approval Channel

To prevent prompt injection or tool-argument spoofing from approving Class D/E actions:

1. **Spoofable fields stripped:** `approval_id`, `confirmed`, and `_ui_approved` passed inside tool arguments are stripped before hashing or evaluation.
2. **Exact-payload binding:** Each pending approval computes a SHA-256 digest over `(tool_name, clean_payload)`. Changing even one character invalidates the approval.
3. **Call-stack isolation:** `get_ui_channel_secret()` and `ui_channel_grant_approval()` inspect the Python call stack and raise `PermissionError` if called from a skill module or tool execution loop.
4. **HMAC signing & single-use consumption:** The trusted UI signs `(approval_id, digest)` with an in-process random 256-bit secret (`_UI_CHANNEL_SECRET`). Once consumed, the record is marked `consumed` and cannot be replayed.
5. **Unauthenticated grant disabled:** Direct `grant_approval()` always raises `PermissionError` and writes an audit event.

---

## 3. Data Tiers & Universal Outbound Redaction (T0–T3)

| Tier | Description | Examples |
|---|---|---|
| **T0** | General / public information | Technical docs, general questions |
| **T1** | Ordinary user context | Schedules, CV/resume phrasing |
| **T2** | Sensitive personal, financial, or legal data | Emails, phone numbers, IBANs, tax/ID numbers, invoice IDs, currency amounts, custom configured entities |
| **T3** | Secrets & credentials | API keys, private key headers, passwords/tokens, `.pem`/`.key`/`id_rsa`, `_private` paths |

Before any tool in `EGRESS_TOOLS` sends arguments externally, `redact_egress_tool_args()` recursively strips T3/T2 matches and any user-configured entities supplied via `HOOVER_SENSITIVE_ENTITIES` or `extra_sensitive_terms`.

---

## 4. Protected Knowledge Folders & Tamper Detection

- Folders named `00-Core`, `01-Privacy`, `06-Prompts`, and `_private` are write-blocked in [`policy_engine.py`](../policy_engine.py).
- [`vault_index.py`](../vault_index.py) skips `_private`, hidden dotfiles, and notes tagged `private` during SQLite FTS5 indexing and note reads.
- `verify_protected_manifest()` computes SHA-256 digests of governance notes in `00-Core`, `01-Privacy`, and `06-Prompts` to detect unexpected edits or deletions at startup.

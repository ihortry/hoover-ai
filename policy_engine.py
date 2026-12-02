"""
Deterministic Policy Engine for Hoover AI.

Enforces two core safety and privacy boundaries in code rather than relying on
LLM prompt compliance alone:

1. Action Classification & Out-of-Band Approval Gates (Classes A–F):
   - Every tool callable must be explicitly classified in `TOOL_ACTION_CLASSES`.
   - Unclassified tools are denied by default (`default-deny`).
   - Class D (external write / GUI actuation) and Class E (code mutation /
     background spawning / mutating shell commands) require single-use approval
     bound to the SHA-256 digest of the exact payload.
   - Approvals can only be granted through `ui_channel_grant_approval()`, which
     verifies an in-process HMAC secret and checks the Python call stack to
     block tool or model frames from self-approving. Model-supplied
     `approval_id` or `confirmed` arguments are stripped and ignored.

2. Data-Tier Classification & Outbound Egress Redaction (T0–T3):
   - Classifies text and paths into T0 (public), T1 (general user context),
     T2 (sensitive personal/financial/legal data), and T3 (credentials/keys).
   - Redacts T2/T3 patterns and optional user-configured sensitive entities
     from all arguments passed to external network tools (`EGRESS_TOOLS`).

Configuration:
   Paths are configured via environment variables (`HOOVER_STATE_DIR`,
   `HOOVER_SANDBOX_DIR`, `HOOVER_SENSITIVE_ENTITIES`) with safe local defaults.
   No personal identifiers or credentials are hardcoded in this module.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import os
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parent


def _resolve_state_dir() -> Path:
    return (
        Path(os.environ.get("HOOVER_STATE_DIR", Path.home() / ".hoover" / "state"))
        .expanduser()
        .resolve()
    )


def _resolve_sandbox_dir() -> Path:
    return (
        Path(os.environ.get("HOOVER_SANDBOX_DIR", Path.home() / ".hoover" / "sandbox"))
        .expanduser()
        .resolve()
    )


def get_approvals_path() -> Path:
    return _resolve_state_dir() / "pending_approvals.json"


def get_policy_audit_log_path() -> Path:
    return _resolve_state_dir() / "policy_audit.jsonl"


PROTECTED_VAULT_FOLDERS: tuple[str, ...] = (
    "00-Core",
    "01-Privacy",
    "06-Prompts",
    "_private",
)

# Per-process cryptographic secret exclusively for the trusted UI/Notch approval channel.
_UI_CHANNEL_SECRET: str = secrets.token_hex(32)

# Explicit enumeration of all known tool callables into Action Classes A–E.
# Any callable not listed here is DENIED by default.
TOOL_ACTION_CLASSES: dict[str, str] = {
    # Class A: Read-only observation or outbound search (with mandatory T2/T3 egress redaction)
    "read_master_index": "A",
    "read_vault_note": "A",
    "search_vault": "A",
    "get_active_reference_context": "A",
    "get_active_cv_profile": "A",
    "read_active_reference": "A",
    "list_active_agents": "A",
    "list_background_tasks": "A",
    "inspect_active_screen": "A",
    "locate_files": "A",
    "resolve_file_ambiguity": "A",
    "show_on_screen": "A",
    "show_screen_guidance": "A",
    "web_search": "A",
    "get_weather": "A",
    "search_flights_and_prices": "A",
    "fetch_webpage_text": "A",
    "deep_agentic_research": "A",
    "deep_internship_and_job_search": "A",
    "deep_web_research": "A",
    "verify_and_scrape_urls": "A",
    "search_github_repositories": "A",
    "ingest_and_analyze_github_repo": "A",
    "check_unread_emails": "A",
    "search_emails": "A",
    "discover_tools": "A",
    "fixture_tool": "A",
    "design_find": "A",
    "design_read": "A",
    "design_measure": "A",
    # Class B: Reversible local note/session updates, notifications, and isolated design worktrees
    "attach_reference_document": "B",
    "detach_reference_document": "B",
    "attach_and_index_cv": "B",
    "ingest_reference_document": "B",
    "save_research_report": "B",
    "learn_algorithm_sop": "B",
    "update_user_memory": "B",
    "append_vault_note": "B",
    "send_macos_notification": "B",
    "design_start": "B",
    "design_edit": "B",
    "design_check": "B",
    "design_finish": "B",
    # Class C: Local UI adjustments, app/file launching, and stopping active tasks
    "modify_hoover_interface": "C",
    "open_application": "C",
    "find_and_open_file": "C",
    "reveal_in_finder": "C",
    "kill_autonomous_agent": "C",
    "kill_background_task": "C",
    # Class D: External writes or direct desktop/GUI actuation (requires out-of-band UI approval)
    "computer_action": "D",
    "act_on_screen_selection": "D",
    "draft_or_send_email": "D",
    # Class E: Workspace code mutation, background process spawning, mutating shell CLI (requires UI approval)
    "patch_workspace_code": "E",
    "rollback_last_checkpoint": "E",
    "create_or_update_skill": "E",
    "spawn_autonomous_agent": "E",
    "spawn_background_task": "E",
    "run_cli_command": "E",
}

# Tools that transmit arguments to external network services and therefore undergo egress redaction.
EGRESS_TOOLS: set[str] = {
    "web_search",
    "search_flights_and_prices",
    "get_weather",
    "fetch_webpage_text",
    "deep_agentic_research",
    "deep_internship_and_job_search",
    "deep_web_research",
    "verify_and_scrape_urls",
    "search_github_repositories",
    "ingest_and_analyze_github_repo",
}

# Tier 3 (Secrets & credentials) regex rules.
TIER3_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\b(?:sk|pk|rk|ghp|gho|glpat|xoxb|xoxp)-[A-Za-z0-9_\-]{10,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "[REDACTED_CARD_OR_ACCOUNT]"),
    (
        re.compile(
            r"\b(?:password|passwd|secret|api_key|token|2fa|otp)\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
        "[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"\b(?:\.pem|\.key|session\.session|\.env\.mail|id_rsa|id_ed25519)\b",
            re.IGNORECASE,
        ),
        "[REDACTED_CREDENTIAL_FILE]",
    ),
]

# Tier 2 (Sensitive personal, financial, or government identifier) regex rules.
TIER2_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), "[REDACTED_IBAN]"),
    (re.compile(r"\b\d{7}[A-Z]{1,2}\b"), "[REDACTED_TAX_ID]"),
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        re.compile(
            r"\b(?:\+?\d{1,3}[\s\-]?)?(?:\(?\d{2,4}\)?[\s\-]?)\d{3,4}[\s\-]?\d{3,4}\b"
        ),
        "[REDACTED_PHONE]",
    ),
    (
        re.compile(
            r"\b(?:RESIDENCE|PERMIT|NATIONAL)\s*(?:No|Number|#)?\s*[:#]?\s*\d{5,10}\b",
            re.IGNORECASE,
        ),
        "[REDACTED_ID_NUMBER]",
    ),
    (
        re.compile(r"\b(?:INV|INVOICE|PO|CONTRACT)[-\s#]*\d{3,12}\b", re.IGNORECASE),
        "[REDACTED_DOC_ID]",
    ),
    (
        re.compile(
            r"(?:€|EUR|USD|\$|GBP|£)\s*\d[\d,.]*|\b\d[\d,.]*\s*(?:EUR|USD|GBP)\b",
            re.IGNORECASE,
        ),
        "[REDACTED_AMOUNT]",
    ),
]

TIER2_SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "invoice",
    "ledger",
    "iban",
    "tax id",
    "passport",
    "residence permit",
    "trading",
    "portfolio",
    "salary",
    "contract",
    "medical",
    "health",
)

TIER1_CONTEXT_KEYWORDS: tuple[str, ...] = (
    "cv",
    "resume",
    "schedule",
    "calendar",
    "university",
)

# Read-only shell prefixes allowed as Class A when every pipeline segment is also read-only.
READ_ONLY_CLI_PREFIXES: tuple[str, ...] = (
    "ls",
    "pwd",
    "cat",
    "head",
    "tail",
    "wc",
    "stat",
    "file",
    "which",
    "grep",
    "sort",
    "uniq",
    "sw_vers",
    "uname",
    "whoami",
    "date",
    "uptime",
    "ps",
    "pgrep",
    "lsof",
    "defaults read",
    "mdfind",
    "mdls",
    "codesign",
    "plutil -p",
    "log show",
    "/usr/bin/log show",
    "git status",
    "git diff",
    "git log",
    "git branch",
    "git show",
    "ollama list",
    "ollama show",
    "ollama ps",
    "pytest",
    "python -m unittest",
    "python3 -m unittest",
    ".venv/bin/python -m unittest",
    "node --check",
    "node tests/",
)

# Flags that convert an otherwise read-only command into a mutating operation.
READ_ONLY_FORBIDDEN_FLAGS: dict[str, tuple[str, ...]] = {
    "codesign": ("-s", "--sign", "-f", "--force", "--remove-signature"),
    "date": ("-s", "--set"),
    "git branch": ("-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"),
}

# Commands that are only read-only when at least one inspection flag is present.
READ_ONLY_REQUIRED_FLAGS: dict[str, tuple[str, ...]] = {
    "codesign": ("-d", "--display"),
}

# Class F: Hard-blocked command patterns that cannot even be approved via UI.
FORBIDDEN_CLI_PATTERNS: list[str] = [
    r"\brm\s+-r[fF]?\s+/(?:\s|$)",
    r"\brm\s+-[fF]r\s+/(?:\s|$)",
    r"\brm\s+-rf\s+~(?:\s|/|$)",
    r"\bsudo\b",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r"\bchmod\s+777\b",
    r"_private",
    r"\.pem\b",
    r"\.key\b",
    r"session\.session",
    r"\.env\.mail",
    r"id_rsa",
    r"id_ed25519",
]


def _configured_sensitive_entities() -> list[str]:
    """Load optional comma-separated custom sensitive entity terms from `HOOVER_SENSITIVE_ENTITIES`."""
    raw_terms = os.environ.get("HOOVER_SENSITIVE_ENTITIES", "")
    return [term.strip() for term in raw_terms.split(",") if term.strip()]


def ensure_private_state_dir() -> Path:
    """Create local state and sandbox directories with owner-only permissions (0700)."""
    state_dir = _resolve_state_dir()
    sandbox_dir = _resolve_sandbox_dir()

    state_dir.mkdir(parents=True, exist_ok=True)
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    for directory in (state_dir, sandbox_dir):
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    return state_dir


def _append_audit_log(audit_entry: dict[str, Any]) -> None:
    """Append a structured JSONL event to the local policy audit log (0600 permissions)."""
    ensure_private_state_dir()
    record = {"timestamp": time.time(), **audit_entry}
    encoded_line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    file_descriptor = os.open(
        str(get_policy_audit_log_path()),
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        0o600,
    )
    try:
        os.write(file_descriptor, encoded_line)
    finally:
        os.close(file_descriptor)


def _assert_not_called_from_tool_or_model() -> None:
    """Block approval access when any stack frame belongs to a skill or tool execution loop."""
    for frame_info in inspect.stack()[1:]:
        caller_filename = frame_info.filename.replace("\\", "/")
        caller_function = frame_info.function
        if (
            "/skills/" in caller_filename
            or caller_filename.endswith("/task_runtime.py")
            or caller_function in ("_run_tools_parallel", "tracked_handler")
        ):
            _append_audit_log(
                {
                    "event": "security_violation_tool_approval_attempt",
                    "caller_file": caller_filename,
                    "caller_func": caller_function,
                }
            )
            raise PermissionError(
                f"SECURITY BLOCK: Approvals cannot be accessed from tool/model frame ({caller_filename}:{caller_function})."
            )


def get_ui_channel_secret() -> str:
    """Return the per-process UI approval secret only to trusted UI/test callers."""
    _assert_not_called_from_tool_or_model()
    return _UI_CHANNEL_SECRET


def classify_data_tier(
    text: str,
    source_path: str | Path | None = None,
    extra_sensitive_terms: list[str] | None = None,
) -> str:
    """Classify text and optional file path into privacy tier `T0`, `T1`, `T2`, or `T3`."""
    content = text or ""
    path_text = str(source_path or "")

    # Highest tier wins: check Tier 3 (secrets & private credential files) first.
    credential_path_markers = (
        "_private",
        ".pem",
        ".key",
        "session.session",
        ".env.mail",
        "id_rsa",
    )
    if any(marker in path_text for marker in credential_path_markers):
        return "T3"
    for pattern, _ in TIER3_SECRET_PATTERNS:
        if pattern.search(content):
            return "T3"

    combined_lower = f"{content} {path_text}".lower()
    configured_entities = [
        term.lower()
        for term in (_configured_sensitive_entities() + (extra_sensitive_terms or []))
    ]
    if any(keyword in combined_lower for keyword in TIER2_SENSITIVE_KEYWORDS) or any(
        entity in combined_lower for entity in configured_entities
    ):
        return "T2"
    for pattern, _ in TIER2_SENSITIVE_PATTERNS:
        if pattern.search(content):
            return "T2"

    if any(keyword in combined_lower for keyword in TIER1_CONTEXT_KEYWORDS):
        return "T1"
    return "T0"


def redact_outbound_query(
    query: str,
    extra_sensitive_terms: list[str] | None = None,
) -> tuple[str, list[str], str]:
    """Strip T2/T3 secrets, identifiers, and configured entities from outbound text.

    Returns:
        A 3-tuple of `(sanitized_query, redaction_labels, original_tier)`.
    """
    original_tier = classify_data_tier(
        query, extra_sensitive_terms=extra_sensitive_terms
    )
    sanitized_text = query or ""
    redaction_labels: list[str] = []

    for pattern, replacement in TIER3_SECRET_PATTERNS:
        if pattern.search(sanitized_text):
            sanitized_text = pattern.sub(replacement, sanitized_text)
            redaction_labels.append(replacement)

    for pattern, replacement in TIER2_SENSITIVE_PATTERNS:
        if pattern.search(sanitized_text):
            sanitized_text = pattern.sub(replacement, sanitized_text)
            redaction_labels.append(replacement)

    entity_terms = _configured_sensitive_entities() + list(extra_sensitive_terms or [])
    for entity in entity_terms:
        entity_pattern = re.compile(rf"\b{re.escape(entity)}\b", re.IGNORECASE)
        if entity_pattern.search(sanitized_text):
            redaction_labels.append("[REDACTED_ENTITY]")
            sanitized_text = entity_pattern.sub("", sanitized_text)

    # Remove redaction placeholders before sending clean terms to search engines.
    cleaned_query = re.sub(r"\[REDACTED_[A-Z0-9_]+\]", "", sanitized_text)
    cleaned_query = re.sub(r"\s+", " ", cleaned_query).strip(" ,;:-")

    if redaction_labels:
        _append_audit_log(
            {
                "event": "outbound_query_redacted",
                "original_tier": original_tier,
                "redaction_count": len(redaction_labels),
                "result_length": len(cleaned_query),
            }
        )
    return cleaned_query, redaction_labels, original_tier


def _redact_recursive(
    value: Any, extra_sensitive_terms: list[str] | None = None
) -> Any:
    if isinstance(value, str):
        cleaned_text, _, _ = redact_outbound_query(
            value, extra_sensitive_terms=extra_sensitive_terms
        )
        return cleaned_text
    if isinstance(value, list):
        return [
            _redact_recursive(item, extra_sensitive_terms=extra_sensitive_terms)
            for item in value
        ]
    if isinstance(value, dict):
        return {
            key: _redact_recursive(
                nested_value, extra_sensitive_terms=extra_sensitive_terms
            )
            for key, nested_value in value.items()
        }
    return value


def redact_egress_tool_args(
    tool_name: str,
    tool_args: dict[str, Any] | None,
    extra_sensitive_terms: list[str] | None = None,
) -> dict[str, Any]:
    """Apply recursive outbound redaction to all arguments of external network tools."""
    sanitized_args = dict(tool_args or {})
    if tool_name not in EGRESS_TOOLS:
        return sanitized_args
    return {
        key: _redact_recursive(value, extra_sensitive_terms=extra_sensitive_terms)
        for key, value in sanitized_args.items()
    }


@dataclass
class PolicyDecision:
    """Structured result returned by the deterministic policy gate."""

    allowed: bool
    action_class: str  # A, B, C, D, E, F, or UNCLASSIFIED
    tier: str  # T0, T1, T2, or T3
    requires_approval: bool = False
    approval_id: str | None = None
    reason: str = ""
    what: str = ""
    where: str = ""
    exact_payload: dict[str, Any] | None = None
    cost: str = "$0.00 (local)"
    reversibility: str = "reversible"
    how_to_undo: str = ""

    def format_approval_card(self) -> str:
        """Render a human-readable approval prompt showing the exact bound payload."""
        payload_json = json.dumps(
            self.exact_payload or {}, indent=2, ensure_ascii=False
        )
        return (
            f"[APPROVAL_REQUIRED | Class {self.action_class} | Approval ID: `{self.approval_id}`]\n"
            f"- What: {self.what}\n"
            f"- Where: `{self.where}`\n"
            f"- Exact Payload:\n```json\n{payload_json}\n```\n"
            f"- Cost: {self.cost}\n"
            f"- Reversibility: {self.reversibility}\n"
            f"- How to Undo: {self.how_to_undo}\n"
            f"- Reason: {self.reason}\n"
            f"Approve via the UI / Notch approval card (`{self.approval_id}`) to execute this exact action once."
        )


def _load_pending_approvals() -> dict[str, dict[str, Any]]:
    ensure_private_state_dir()
    approvals_path = get_approvals_path()
    if not approvals_path.exists():
        return {}
    try:
        return json.loads(approvals_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_pending_approvals(approvals_map: dict[str, dict[str, Any]]) -> None:
    ensure_private_state_dir()
    encoded_json = json.dumps(approvals_map, indent=2, ensure_ascii=False).encode(
        "utf-8"
    )
    file_descriptor = os.open(
        str(get_approvals_path()),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
        0o600,
    )
    try:
        os.write(file_descriptor, encoded_json)
    finally:
        os.close(file_descriptor)


def _strip_spoofable_fields(payload: dict[str, Any] | None) -> dict[str, Any]:
    """Remove model-injectable approval flags before hashing or evaluating payloads."""
    spoofable_keys = ("approval_id", "confirmed", "_ui_approved")
    return {
        key: value
        for key, value in (payload or {}).items()
        if key not in spoofable_keys and value not in ("", None, False)
    }


def payload_digest(tool_name: str, payload: dict[str, Any]) -> str:
    """Compute a deterministic 16-hex-character SHA-256 digest of `(tool_name, clean_payload)`."""
    clean_payload = _strip_spoofable_fields(payload)
    canonical_json = json.dumps(
        {"tool": tool_name, "payload": clean_payload},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()[:16]


def _compute_ui_signature(approval_id: str, digest: str) -> str:
    message = f"{approval_id}:{digest}".encode()
    return hmac.new(
        _UI_CHANNEL_SECRET.encode("utf-8"), message, hashlib.sha256
    ).hexdigest()


def create_approval_request(
    tool_name: str,
    action_class: str,
    what: str,
    where: str,
    exact_payload: dict[str, Any],
    reason: str,
    cost: str = "$0.00 (local)",
    reversibility: str = "irreversible without backup",
    how_to_undo: str = "git checkout / restore from backup",
) -> PolicyDecision:
    """Persist a pending single-use approval record bound to `exact_payload`."""
    clean_payload = _strip_spoofable_fields(exact_payload)
    digest = payload_digest(tool_name, clean_payload)
    approvals_map = _load_pending_approvals()
    approval_id = f"apr-{digest[:10]}"

    approvals_map[approval_id] = {
        "approval_id": approval_id,
        "tool_name": tool_name,
        "action_class": action_class,
        "digest": digest,
        "what": what,
        "where": where,
        "exact_payload": clean_payload,
        "cost": cost,
        "reversibility": reversibility,
        "how_to_undo": how_to_undo,
        "reason": reason,
        "status": "pending",
        "ui_sig": "",
        "created_at": time.time(),
    }
    _save_pending_approvals(approvals_map)
    _append_audit_log(
        {
            "event": "approval_requested",
            "approval_id": approval_id,
            "tool_name": tool_name,
            "action_class": action_class,
            "digest": digest,
        }
    )

    return PolicyDecision(
        allowed=False,
        action_class=action_class,
        tier=classify_data_tier(json.dumps(clean_payload, ensure_ascii=False), where),
        requires_approval=True,
        approval_id=approval_id,
        reason=reason,
        what=what,
        where=where,
        exact_payload=clean_payload,
        cost=cost,
        reversibility=reversibility,
        how_to_undo=how_to_undo,
    )


def grant_approval(approval_id: str) -> dict[str, Any] | None:
    """Permanently disabled unauthenticated grant endpoint to prevent model self-approval."""
    _append_audit_log(
        {"event": "blocked_unauthenticated_grant_approval", "approval_id": approval_id}
    )
    raise PermissionError(
        "Direct grant_approval() without UI channel secret is forbidden. "
        "Use ui_channel_grant_approval() from the trusted UI channel."
    )


def ui_channel_grant_approval(
    approval_id: str, ui_secret: str
) -> dict[str, Any] | None:
    """Sign a pending approval from the trusted out-of-band UI/Notch channel."""
    _assert_not_called_from_tool_or_model()
    if not ui_secret or not hmac.compare_digest(ui_secret, _UI_CHANNEL_SECRET):
        _append_audit_log(
            {"event": "invalid_ui_secret_approval_attempt", "approval_id": approval_id}
        )
        raise PermissionError("Invalid UI channel secret for approval grant.")

    approvals_map = _load_pending_approvals()
    approval_record = approvals_map.get(approval_id)
    if not approval_record:
        return None

    digest = str(approval_record.get("digest", ""))
    approval_record["status"] = "approved_by_ui"
    approval_record["ui_sig"] = _compute_ui_signature(approval_id, digest)
    approval_record["approved_at"] = time.time()
    _save_pending_approvals(approvals_map)
    _append_audit_log({"event": "approval_granted_by_ui", "approval_id": approval_id})
    return approval_record


def _consume_ui_approval_for_payload(
    tool_name: str, exact_payload: dict[str, Any]
) -> str | None:
    """Consume a valid single-use HMAC-signed UI approval matching `(tool_name, exact_payload)`."""
    clean_payload = _strip_spoofable_fields(exact_payload)
    expected_digest = payload_digest(tool_name, clean_payload)
    approval_id = f"apr-{expected_digest[:10]}"

    approvals_map = _load_pending_approvals()
    approval_record = approvals_map.get(approval_id)
    if not approval_record or approval_record.get("status") != "approved_by_ui":
        return None
    if (
        approval_record.get("tool_name") != tool_name
        or approval_record.get("digest") != expected_digest
    ):
        return None

    expected_signature = _compute_ui_signature(approval_id, expected_digest)
    if not hmac.compare_digest(
        str(approval_record.get("ui_sig", "")), expected_signature
    ):
        return None

    approval_record["status"] = "consumed"
    approval_record["ui_sig"] = ""
    approval_record["consumed_at"] = time.time()
    _save_pending_approvals(approvals_map)
    _append_audit_log(
        {
            "event": "approval_consumed",
            "approval_id": approval_id,
            "tool_name": tool_name,
        }
    )
    return approval_id


def is_protected_vault_path(target_path: str | Path) -> bool:
    """Return True if `target_path` falls under a read-only protected vault folder."""
    try:
        resolved_path = Path(target_path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        resolved_path = Path(str(target_path))
    return any(folder in resolved_path.parts for folder in PROTECTED_VAULT_FOLDERS)


def _tokens_contain_flag(argument_tokens: list[str], flags: tuple[str, ...]) -> bool:
    """Check whether CLI tokens include any of `flags` (including bundled short flags like `-dvf`)."""
    for token in argument_tokens:
        if token in flags or token.split("=", 1)[0] in flags:
            return True
        if (
            token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
            and any(f"-{flag_char}" in flags for flag_char in token[1:])
        ):
            return True
    return False


def _is_read_only_command_segment(command_segment: str) -> bool:
    """Validate that a single shell segment matches an allowlisted read-only diagnostic command."""
    tokens = command_segment.split()
    for allowed_prefix in READ_ONLY_CLI_PREFIXES:
        matches_prefix = (
            command_segment == allowed_prefix
            or command_segment.startswith(allowed_prefix + " ")
            or (
                allowed_prefix.endswith("/")
                and command_segment.startswith(allowed_prefix)
            )
        )
        if not matches_prefix:
            continue

        for command_name, forbidden_flags in READ_ONLY_FORBIDDEN_FLAGS.items():
            if (
                command_segment == command_name
                or command_segment.startswith(command_name + " ")
            ) and _tokens_contain_flag(tokens[1:], forbidden_flags):
                return False

        for command_name, required_flags in READ_ONLY_REQUIRED_FLAGS.items():
            if (
                command_segment == command_name
                or command_segment.startswith(command_name + " ")
            ) and not _tokens_contain_flag(tokens[1:], required_flags):
                return False

        return True
    return False


def is_read_only_cli_command(command: str) -> bool:
    """Return True only when every segment in a shell command/pipeline is read-only."""
    cleaned_command = (command or "").strip()
    if not cleaned_command:
        return True
    if any(
        shell_operator in cleaned_command
        for shell_operator in (">", "$(", "`", "\n", "<(")
    ):
        return False

    command_segments = [
        segment.strip()
        for segment in re.split(r"&&|\|\||;|\||&", cleaned_command)
        if segment.strip()
    ]
    for command_segment in command_segments:
        if command_segment.startswith("cd "):
            continue
        if not _is_read_only_command_segment(command_segment):
            return False
    return True


def evaluate_cli_command(
    command: str,
    working_dir: str = ".",
    approval_id: str = "",  # Intentionally ignored so callers cannot spoof approval.
) -> PolicyDecision:
    """Evaluate a shell command against Class F blocks, Class A read-only allowlist, or Class E approval."""
    del approval_id  # Explicitly unused by design.
    cleaned_command = (command or "").strip()

    for forbidden_pattern in FORBIDDEN_CLI_PATTERNS:
        if re.search(forbidden_pattern, cleaned_command, re.IGNORECASE):
            _append_audit_log(
                {
                    "event": "cli_blocked",
                    "command": cleaned_command,
                    "pattern": forbidden_pattern,
                }
            )
            return PolicyDecision(
                allowed=False,
                action_class="F",
                tier="T3",
                requires_approval=False,
                reason=f"Blocked by immutable security guardrail (`{forbidden_pattern}`).",
                what="Blocked shell command",
                where=working_dir,
            )

    if is_read_only_cli_command(cleaned_command):
        _append_audit_log(
            {
                "event": "cli_auto_readonly",
                "command": cleaned_command,
                "working_dir": working_dir,
            }
        )
        return PolicyDecision(
            allowed=True,
            action_class="A",
            tier=classify_data_tier(cleaned_command, working_dir),
            reason="Read-only diagnostic/test command.",
            what=f"Run read-only command `{cleaned_command}`",
            where=working_dir,
        )

    payload = {"command": cleaned_command, "working_dir": working_dir}
    consumed_approval_id = _consume_ui_approval_for_payload("run_cli_command", payload)
    if consumed_approval_id:
        return PolicyDecision(
            allowed=True,
            action_class="E",
            tier=classify_data_tier(cleaned_command, working_dir),
            approval_id=consumed_approval_id,
            reason="Executed with single-use UI channel approval.",
            what=f"Run shell command `{cleaned_command}`",
            where=working_dir,
            exact_payload=payload,
        )

    return create_approval_request(
        tool_name="run_cli_command",
        action_class="E",
        what=f"Execute mutating shell command `{cleaned_command}`",
        where=working_dir,
        exact_payload=payload,
        reason="Mutating or non-read-only CLI commands require explicit UI approval of the exact command.",
        cost="$0.00 (local shell)",
        reversibility="Depends on command; may modify or delete local files",
        how_to_undo="git checkout -- . or restore from git checkpoint tag",
    )


def evaluate_tool_call(
    tool_name: str, tool_args: dict[str, Any] | None = None
) -> PolicyDecision:
    """Central deterministic policy gate invoked before every tool execution."""
    sanitized_args = _strip_spoofable_fields(tool_args)

    if tool_name not in TOOL_ACTION_CLASSES:
        _append_audit_log({"event": "unclassified_tool_denied", "tool_name": tool_name})
        return PolicyDecision(
            allowed=False,
            action_class="UNCLASSIFIED",
            tier="T2",
            requires_approval=False,
            reason=f"Tool `{tool_name}` is not classified in TOOL_ACTION_CLASSES and is denied by default.",
            what=f"Denied unclassified tool `{tool_name}`",
            where="local",
        )

    action_class = TOOL_ACTION_CLASSES[tool_name]

    # Block direct writes to protected governance/privacy/prompt folders.
    if tool_name in (
        "append_vault_note",
        "update_user_memory",
        "learn_algorithm_sop",
        "patch_workspace_code",
    ):
        target_path = str(
            sanitized_args.get("note_path") or sanitized_args.get("file_path") or ""
        )
        if target_path and is_protected_vault_path(target_path):
            return PolicyDecision(
                allowed=False,
                action_class="E",
                tier="T2",
                requires_approval=False,
                reason=f"Protected vault folder (`{target_path}`) is read-only. Propose a diff instead.",
                what=f"Write to protected path `{target_path}`",
                where=target_path,
            )

    if tool_name == "run_cli_command":
        return evaluate_cli_command(
            command=str(sanitized_args.get("command", "")),
            working_dir=str(sanitized_args.get("working_dir", ".")),
        )

    # Drafting an email locally is Class B (reversible); sending is Class D (external side effect).
    if tool_name == "draft_or_send_email" and not bool(
        (tool_args or {}).get("send_immediately", False)
    ):
        action_class = "B"

    if action_class in ("D", "E"):
        consumed_approval_id = _consume_ui_approval_for_payload(
            tool_name, sanitized_args
        )
        if consumed_approval_id:
            return PolicyDecision(
                allowed=True,
                action_class=action_class,
                tier=classify_data_tier(json.dumps(sanitized_args, ensure_ascii=False)),
                approval_id=consumed_approval_id,
                reason=f"Executed Class {action_class} tool `{tool_name}` with single-use UI approval.",
                what=f"Execute `{tool_name}`",
                where=str(
                    sanitized_args.get("file_path")
                    or sanitized_args.get("to")
                    or WORKSPACE_ROOT
                ),
                exact_payload=sanitized_args,
            )

        return create_approval_request(
            tool_name=tool_name,
            action_class=action_class,
            what=f"Execute Class {action_class} action `{tool_name}`",
            where=str(
                sanitized_args.get("file_path")
                or sanitized_args.get("to")
                or WORKSPACE_ROOT
            ),
            exact_payload=sanitized_args,
            reason=f"Action Class {action_class} (`{tool_name}`) requires explicit out-of-band approval of the exact payload.",
            cost="$0.00 (local)",
            reversibility=(
                "Reversible via git checkpoint"
                if tool_name in ("patch_workspace_code", "rollback_last_checkpoint")
                else "External or UI side-effect"
            ),
            how_to_undo="rollback_last_checkpoint()"
            if action_class == "E"
            else "Manual reversal required",
        )

    _append_audit_log(
        {"event": f"tool_class_{action_class.lower()}", "tool_name": tool_name}
    )
    return PolicyDecision(
        allowed=True,
        action_class=action_class,
        tier=classify_data_tier(json.dumps(sanitized_args, ensure_ascii=False)),
        reason=f"Permitted Class {action_class} tool.",
        what=f"Execute `{tool_name}`",
        where="local",
    )

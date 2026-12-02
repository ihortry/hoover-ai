"""
Local Knowledge Vault Retrieval, SQLite FTS5 Index, Intent Router, and
Protected Manifest Integrity Checker for Hoover AI.

Design goals:
- Selective, token-budgeted retrieval instead of injecting an entire Markdown
  knowledge base into the local LLM's context window.
- Built-in privacy exclusions: `_private` directories, dotfiles, and notes
  tagged `private` are skipped during indexing and reads.
- Bilingual (English + Ukrainian) tokenization via SQLite FTS5 `unicode61` and
  weighted BM25 ranking (boosting title, tags, and headings above body text).
- Boot-time SHA-256 tamper detection for protected governance/policy folders
  (`00-Core`, `01-Privacy`, `06-Prompts`).

Configuration:
  Set `HOOVER_VAULT_DIR` and `HOOVER_STATE_DIR` to point to a local Markdown
  vault and state directory. Defaults safely to `~/.hoover/vault` and
  `~/.hoover/state` with zero hardcoded personal paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

PROTECTED_FOLDERS: tuple[str, ...] = ("00-Core", "01-Privacy", "06-Prompts")
BLOCKED_SUBPATHS: tuple[str, ...] = ("_private", ".git", ".trash", ".obsidian")

_INDEX_LOCK = threading.RLock()
_LAST_INDEX_CHECK_TS: float = 0.0
_CACHED_RUNTIME_PROMPT: str | None = None


def get_vault_root() -> Path:
    """Resolve the configured local Markdown knowledge vault directory."""
    return (
        Path(os.environ.get("HOOVER_VAULT_DIR", Path.home() / ".hoover" / "vault"))
        .expanduser()
        .resolve()
    )


def get_state_dir() -> Path:
    """Resolve the configured local state directory for SQLite index and manifest files."""
    return (
        Path(os.environ.get("HOOVER_STATE_DIR", Path.home() / ".hoover" / "state"))
        .expanduser()
        .resolve()
    )


def get_fts_db_path() -> Path:
    return get_state_dir() / "vault_fts.sqlite"


def get_protected_manifest_path() -> Path:
    return get_state_dir() / "protected_vault_manifest.json"


def _ensure_state_dir() -> Path:
    state_dir = get_state_dir()
    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    return state_dir


def estimate_tokens(text: str) -> int:
    """Conservatively approximate token count from character and word length."""
    if not text:
        return 0
    char_estimate = (len(text) + 3) // 4
    word_estimate = int(len(text.split()) * 1.35)
    return max(char_estimate, word_estimate)


def _is_private_note(relative_path: Path, raw_text: str) -> bool:
    """Return True if a note resides in a blocked/private folder or declares a private tag."""
    for path_segment in relative_path.parts:
        if path_segment in BLOCKED_SUBPATHS or path_segment.startswith(
            ("_private", ".")
        ):
            return True
    header_sample = raw_text[:600].lower()
    return (
        "tags: [private" in header_sample
        or "tag: private" in header_sample
        or "#private" in header_sample
    )


def _parse_markdown_metadata(
    relative_path_str: str, raw_text: str
) -> tuple[str, str, str, str]:
    """Extract `(title, tags, headings, body_without_frontmatter)` from a Markdown note."""
    fallback_title = Path(relative_path_str).stem.replace("-", " ").replace("_", " ")
    title = fallback_title
    tags = ""
    body = raw_text

    if raw_text.startswith("---\n"):
        frontmatter_end = raw_text.find("\n---", 4)
        if frontmatter_end != -1:
            frontmatter_text = raw_text[4:frontmatter_end]
            body = raw_text[frontmatter_end + 4 :].lstrip("\n")

            title_match = re.search(r"^title:\s*(.+)$", frontmatter_text, re.MULTILINE)
            if title_match:
                title = title_match.group(1).strip().strip("\"'")

            tags_match = re.search(
                r"^tags:\s*\[([^\]]*)\]", frontmatter_text, re.MULTILINE
            )
            if tags_match:
                tags = tags_match.group(1).strip()

            aliases_match = re.search(
                r"^aliases:\s*\[([^\]]*)\]", frontmatter_text, re.MULTILINE
            )
            if aliases_match:
                tags = f"{tags}, {aliases_match.group(1).strip()}".strip(", ")

    headings_list = re.findall(r"^#{1,4}\s+(.+)$", body, re.MULTILINE)
    if headings_list and title == fallback_title:
        title = headings_list[0].strip()
    headings = " | ".join(heading.strip() for heading in headings_list)
    return title, tags, headings, body


def rebuild_fts_index(
    vault_root: Path | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Build or rebuild the SQLite FTS5 index over `vault_root`, skipping private notes."""
    global _LAST_INDEX_CHECK_TS
    resolved_vault = (vault_root or get_vault_root()).resolve()
    target_db = db_path or get_fts_db_path()

    with _INDEX_LOCK:
        target_db.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(target_db))
        try:
            cursor = connection.cursor()
            cursor.execute("DROP TABLE IF EXISTS vault_fts")
            cursor.execute("DROP TABLE IF EXISTS vault_meta")
            cursor.execute(
                """
                CREATE VIRTUAL TABLE vault_fts USING fts5(
                    rel_path,
                    title,
                    tags,
                    headings,
                    body,
                    tokenize='unicode61'
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE vault_meta (
                    rel_path TEXT PRIMARY KEY,
                    mtime REAL,
                    size INTEGER
                )
                """
            )

            indexed_count = 0
            skipped_private = 0
            if resolved_vault.exists():
                for current_root, directory_names, file_names in os.walk(
                    resolved_vault
                ):
                    directory_names[:] = [
                        directory
                        for directory in directory_names
                        if directory not in BLOCKED_SUBPATHS
                        and not directory.startswith(".")
                        and not directory.startswith("_private")
                    ]
                    for file_name in sorted(file_names):
                        if not file_name.endswith(".md"):
                            continue
                        file_path = Path(current_root) / file_name
                        try:
                            relative_path = file_path.resolve().relative_to(
                                resolved_vault
                            )
                        except ValueError:
                            continue
                        try:
                            raw_text = file_path.read_text(
                                encoding="utf-8", errors="replace"
                            )
                        except OSError:
                            continue
                        if _is_private_note(relative_path, raw_text):
                            skipped_private += 1
                            continue

                        relative_path_str = relative_path.as_posix()
                        title, tags, headings, body = _parse_markdown_metadata(
                            relative_path_str, raw_text
                        )
                        file_stat = file_path.stat()
                        cursor.execute(
                            "INSERT INTO vault_fts(rel_path, title, tags, headings, body) VALUES (?, ?, ?, ?, ?)",
                            (relative_path_str, title, tags, headings, body),
                        )
                        cursor.execute(
                            "INSERT INTO vault_meta(rel_path, mtime, size) VALUES (?, ?, ?)",
                            (relative_path_str, file_stat.st_mtime, file_stat.st_size),
                        )
                        indexed_count += 1

            connection.commit()
            _LAST_INDEX_CHECK_TS = time.time()
            return {
                "indexed_count": indexed_count,
                "skipped_private": skipped_private,
                "db_path": str(target_db),
            }
        finally:
            connection.close()


def ensure_fts_index(
    vault_root: Path | None = None,
    db_path: Path | None = None,
) -> None:
    """Create the FTS5 index if missing or stale."""
    global _LAST_INDEX_CHECK_TS
    target_db = db_path or get_fts_db_path()
    with _INDEX_LOCK:
        if not target_db.exists():
            rebuild_fts_index(vault_root=vault_root, db_path=target_db)
            return
        if time.time() - _LAST_INDEX_CHECK_TS < 15.0:
            return
        try:
            connection = sqlite3.connect(str(target_db))
            cursor = connection.cursor()
            cursor.execute("SELECT COUNT(*) FROM vault_meta")
            indexed_file_count = cursor.fetchone()[0]
            connection.close()
            if indexed_file_count == 0:
                rebuild_fts_index(vault_root=vault_root, db_path=target_db)
            else:
                _LAST_INDEX_CHECK_TS = time.time()
        except (sqlite3.Error, OSError, TypeError):
            rebuild_fts_index(vault_root=vault_root, db_path=target_db)


def list_indexed_paths(
    vault_root: Path | None = None,
    db_path: Path | None = None,
) -> list[str]:
    """Return sorted relative paths of all non-private indexed Markdown notes."""
    target_db = db_path or get_fts_db_path()
    ensure_fts_index(vault_root=vault_root, db_path=target_db)
    with _INDEX_LOCK:
        connection = sqlite3.connect(str(target_db))
        try:
            cursor = connection.cursor()
            cursor.execute("SELECT rel_path FROM vault_meta ORDER BY rel_path")
            return [row[0] for row in cursor.fetchall()]
        finally:
            connection.close()


def search_fts(
    query: str,
    limit: int = 8,
    vault_root: Path | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Query the SQLite FTS5 index using weighted BM25 ranking (supports EN + UK tokens)."""
    target_db = db_path or get_fts_db_path()
    ensure_fts_index(vault_root=vault_root, db_path=target_db)

    tokens = re.findall(r"[A-Za-zА-Яа-яІіЇїЄєҐґ0-9_]{2,}", query)
    if not tokens:
        return []

    stop_words = {
        "the",
        "and",
        "for",
        "with",
        "what",
        "how",
        "can",
        "from",
        "into",
        "this",
        "that",
        "що",
        "як",
        "про",
        "для",
        "або",
        "та",
        "це",
        "мені",
        "мого",
    }
    filtered_tokens = [
        token for token in tokens if token.lower() not in stop_words
    ] or tokens
    and_expression = " AND ".join(f'"{token}"*' for token in filtered_tokens[:6])
    or_expression = " OR ".join(f'"{token}"*' for token in filtered_tokens[:8])

    with _INDEX_LOCK:
        connection = sqlite3.connect(str(target_db))
        try:
            cursor = connection.cursor()
            query_sql = """
                SELECT
                    rel_path,
                    title,
                    tags,
                    headings,
                    snippet(vault_fts, 4, '[', ']', ' … ', 28) AS excerpt,
                    bm25(vault_fts, 3.0, 6.0, 5.0, 4.0, 1.0) AS score
                FROM vault_fts
                WHERE vault_fts MATCH ?
                ORDER BY score
                LIMIT ?
            """
            rows = cursor.execute(query_sql, (and_expression, int(limit))).fetchall()
            if not rows and len(filtered_tokens) > 1:
                rows = cursor.execute(query_sql, (or_expression, int(limit))).fetchall()

            return [
                {
                    "rel_path": row[0],
                    "title": row[1],
                    "tags": row[2],
                    "headings": row[3],
                    "snippet": (row[4] or "").replace("\n", " ").strip(),
                    "score": float(row[5] or 0.0),
                }
                for row in rows
            ]
        finally:
            connection.close()


# ---------------------------------------------------------------------------
# Boot-Time Protected Manifest Integrity Check (`00-Core`, `01-Privacy`, `06-Prompts`)
# ---------------------------------------------------------------------------
def compute_protected_hashes(vault_root: Path | None = None) -> dict[str, str]:
    """Compute SHA-256 digests of all Markdown notes inside `PROTECTED_FOLDERS`."""
    resolved_vault = (vault_root or get_vault_root()).resolve()
    hashes: dict[str, str] = {}
    for folder_name in PROTECTED_FOLDERS:
        folder_path = resolved_vault / folder_name
        if not folder_path.exists():
            continue
        for file_path in sorted(folder_path.rglob("*.md")):
            if not file_path.is_file():
                continue
            relative_path = file_path.resolve().relative_to(resolved_vault).as_posix()
            hashes[relative_path] = hashlib.sha256(file_path.read_bytes()).hexdigest()
    return hashes


def verify_protected_manifest(
    vault_root: Path | None = None,
    manifest_path: Path | None = None,
    rebuild_if_missing: bool = True,
) -> dict[str, Any]:
    """Verify SHA-256 integrity of protected governance notes against a saved manifest."""
    target_manifest = manifest_path or get_protected_manifest_path()
    current_hashes = compute_protected_hashes(vault_root=vault_root)

    if not target_manifest.exists():
        if rebuild_if_missing:
            target_manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest_payload = {
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "protected_folders": list(PROTECTED_FOLDERS),
                "hashes": current_hashes,
            }
            target_manifest.write_text(
                json.dumps(manifest_payload, indent=2), encoding="utf-8"
            )
            try:
                os.chmod(target_manifest, 0o600)
            except OSError:
                pass
            return {
                "valid": True,
                "checked_files": len(current_hashes),
                "tampered": [],
                "missing": [],
                "hashes": current_hashes,
            }
        return {
            "valid": False,
            "checked_files": 0,
            "tampered": [],
            "missing": list(current_hashes.keys()),
            "hashes": current_hashes,
        }

    try:
        saved_manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
        expected_hashes: dict[str, str] = saved_manifest.get("hashes", {})
    except (OSError, ValueError, AttributeError):
        return {
            "valid": False,
            "checked_files": 0,
            "tampered": list(current_hashes.keys()),
            "missing": [],
            "hashes": current_hashes,
        }

    tampered_files: list[str] = []
    missing_files: list[str] = []
    for relative_path, expected_hash in expected_hashes.items():
        actual_hash = current_hashes.get(relative_path)
        if actual_hash is None:
            missing_files.append(relative_path)
        elif actual_hash != expected_hash:
            tampered_files.append(relative_path)

    return {
        "valid": len(tampered_files) == 0 and len(missing_files) == 0,
        "checked_files": len(expected_hashes),
        "tampered": tampered_files,
        "missing": missing_files,
        "hashes": current_hashes,
    }


# ---------------------------------------------------------------------------
# Intent-to-Notes Selective Context Router
# ---------------------------------------------------------------------------
INTENT_ROUTING_RULES: list[tuple[str, re.Pattern[str], list[str]]] = [
    (
        "github_skill_vetting",
        re.compile(
            r"(https?://github\.com/\S+|\bgithub\.com/\S+|\badd\s+(?:this\s+|a\s+)?skill\b|"
            r"\bvet\s+(?:this\s+)?(?:repo|skill)\b|\bдодати\s+(?:цей\s+)?(?:скіл|репозиторій)\b)",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-GitHub-Skill-Vetting.md",
            "05-Templates/Template-Skill-Vetting-Report.md",
        ],
    ),
    (
        "sensitive_data_and_accuracy",
        re.compile(
            r"\b(invoice|inv[-_]?\d+|ledger|trading|balance|bank|iban|swift|tax|contract|"
            r"passport|medical|health|diagnosis|salary|payment|€\s*\d+|eur\s*\d+|"
            r"рахунок|інвойс|баланс|податк|контракт|паспорт|медичн)\b",
            re.IGNORECASE,
        ),
        [
            "01-Privacy/Data-Tiers-and-Routing.md",
            "00-Core/Accuracy-and-Honesty.md",
        ],
    ),
    (
        "internships_and_jobs",
        re.compile(
            r"\b(internships?|job\s+search|graduate\s+role|cv\b|resume\b|cover\s+letter|work\s+placement|"
            r"стажування|вакансі[їя]|резюме)\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Internship-Search.md",
            "03-User/User-Profile.md",
        ],
    ),
    (
        "travel_and_bookings",
        re.compile(
            r"\b(flights?|hotels?|itinerary|booking|check[- ]?in|trip\s+to|"
            r"авіаквит|рейс[иів]?|готел[ьі]|маршрут|бронюван)\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Booking-and-Itinerary.md",
        ],
    ),
    (
        "self_improvement",
        re.compile(
            r"\b(change\s+hoover|upgrade\s+hoover|hoover\s+itself|self[- ]improvement|improve\s+your\s+prompt|"
            r"modify\s+hoover|оновити\s+hoover|покращити\s+hoover)\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Self-Improvement.md",
        ],
    ),
    (
        "voice_and_language_policy",
        re.compile(
            r"\b(voice\s+mode|tts\b|asr\b|whisper|barge[- ]in|ukrainian\s+voice|speech\s+recognition|"
            r"українськ\w+\s+голос|розпізнаван\w+\s+мови|озвучк)\b",
            re.IGNORECASE,
        ),
        [
            "04-System/Language-and-Voice-Policy.md",
        ],
    ),
    (
        "untrusted_content_and_injection",
        re.compile(
            r"\b(untrusted|web\s+page|webpage|email\s+attachment|external\s+file|prompt\s+injection|"
            r"summarize\s+this\s+(?:page|url|article|email)|зовнішн\w+\s+файл|веб[- ]сторінк|вкладенн\w+\s+лист)\b",
            re.IGNORECASE,
        ),
        [
            "01-Privacy/Untrusted-Content-and-Injection.md",
        ],
    ),
    (
        "build_code_bots_apis",
        re.compile(
            r"\b(write\s+(?:a\s+)?(?:python|js|ts|bash|code|bot|script|api)|"
            r"build\s+(?:a\s+)?(?:bot|script|api|service|fastapi)|"
            r"напиши\s+(?:код|скрипт|бота|сервіс)|створи\s+(?:бота|скрипт|api))\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Build-Code-Bots-APIs.md",
        ],
    ),
    (
        "research_and_find_out",
        re.compile(
            r"\b(research\b|find\s+out|investigate|compare\s+the\s+latest|deep\s+research|"
            r"дослід[иі]ть|дізнайся|проаналізуй\s+ринок)\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Research.md",
        ],
    ),
    (
        "screen_guidance_and_control",
        re.compile(
            r"\b(show_on_screen|show\s+me\s+where|point\s+to|highlight\s+on\s+screen|screen\s+guidance|"
            r"computer_action|покажи\s+на\s+екрані|підсвіти\s+на\s+екрані)\b",
            re.IGNORECASE,
        ),
        [
            "02-Playbooks/Playbook-Screen-Guidance-and-Computer-Control.md",
        ],
    ),
    (
        "side_effect_actions",
        re.compile(
            r"\b(delete\b|remove\b|overwrite|force[- ]push|send\s+email|submit\b|pay\b|restart\b|kill\b|chmod\b|"
            r"patch\b|rollback|видали|відправ\s+лист|перезапусти)\b",
            re.IGNORECASE,
        ),
        [
            "00-Core/Autonomy-and-Approval-Gates.md",
        ],
    ),
]


def _read_note_compact(
    relative_path_str: str,
    max_chars: int = 1800,
    vault_root: Path | None = None,
) -> str:
    """Read a non-private note from `vault_root` within a character budget."""
    resolved_vault = (vault_root or get_vault_root()).resolve()
    file_path = (resolved_vault / relative_path_str).resolve()
    if not file_path.exists():
        return ""
    try:
        relative_path = file_path.relative_to(resolved_vault)
    except ValueError:
        return ""

    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    if _is_private_note(relative_path, raw_text):
        return ""

    title, _tags, headings, body = _parse_markdown_metadata(relative_path_str, raw_text)
    cleaned_body = body.strip()
    if len(cleaned_body) <= max_chars:
        return f"### [{relative_path_str}] {title}\n{cleaned_body}"
    return f"### [{relative_path_str}] {title} (Headings: {headings})\n{cleaned_body[:max_chars]}…"


def route_intent_to_notes(
    user_text: str,
    max_notes: int = 3,
    max_tokens: int = 1500,
    vault_root: Path | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Select 1–3 relevant notes for `user_text` while enforcing `max_tokens`."""
    matched_intents: list[str] = []
    selected_notes: list[str] = []

    for intent_name, pattern, note_paths in INTENT_ROUTING_RULES:
        if pattern.search(user_text):
            matched_intents.append(intent_name)
            for note_path in note_paths:
                if note_path not in selected_notes and len(selected_notes) < max_notes:
                    selected_notes.append(note_path)
            if len(selected_notes) >= max_notes:
                break

    if (
        not selected_notes
        and user_text.strip()
        and re.search(
            r"\b(vault|note|notes|playbook|sop|rule|rules|policy|memory|index|сховищ|нотатк|правил|пам'ят|індекс)\b",
            user_text,
            re.IGNORECASE,
        )
    ):
        fts_hits = search_fts(
            user_text, limit=2, vault_root=vault_root, db_path=db_path
        )
        for hit in fts_hits:
            relative_path = hit["rel_path"]
            if relative_path not in selected_notes and len(selected_notes) < min(
                2, max_notes
            ):
                selected_notes.append(relative_path)
                matched_intents.append("fts5_fallback")

    max_total_chars = int(max_tokens * 3.2)
    per_note_chars = max(900, max_total_chars // max(1, len(selected_notes)))
    rendered_sections: list[str] = []
    for note_path in selected_notes:
        section_text = _read_note_compact(
            note_path, max_chars=per_note_chars, vault_root=vault_root
        )
        if section_text:
            rendered_sections.append(section_text)

    combined_content = "\n\n".join(rendered_sections)
    while (
        estimate_tokens(combined_content) > max_tokens and len(combined_content) > 400
    ):
        combined_content = combined_content[: int(len(combined_content) * 0.85)]

    return {
        "intents": matched_intents,
        "notes": selected_notes,
        "content": combined_content,
        "estimated_tokens": estimate_tokens(combined_content),
    }


def load_runtime_prompt_block(vault_root: Path | None = None) -> str:
    """Load the fenced runtime system prompt block from `06-Prompts/Hoover-Runtime-Prompt.md`."""
    global _CACHED_RUNTIME_PROMPT
    if vault_root is None and _CACHED_RUNTIME_PROMPT:
        return _CACHED_RUNTIME_PROMPT

    resolved_vault = (vault_root or get_vault_root()).resolve()
    prompt_path = resolved_vault / "06-Prompts" / "Hoover-Runtime-Prompt.md"
    if prompt_path.exists():
        raw_text = prompt_path.read_text(encoding="utf-8", errors="replace")
        fenced_match = re.search(r"```\s*\n(.*?)\n```", raw_text, re.DOTALL)
        if fenced_match:
            prompt_block = fenced_match.group(1).strip()
            if vault_root is None:
                _CACHED_RUNTIME_PROMPT = prompt_block
            return prompt_block
    raise FileNotFoundError(f"Runtime prompt not found at {prompt_path}")

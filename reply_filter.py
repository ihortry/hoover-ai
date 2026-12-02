"""
Deterministic reply post-processor for Hoover AI (chat and voice).

Enforces three output invariants in deterministic Python code:
1. Segment splitting (`split_segments`): separates assistant output into
   `prose`, `code` (fenced blocks, unclosed fences, shell commands, raw JSON),
   and `card` (`json:file_candidates` / `json:execution_steps` UI payloads).
2. Speech filtering (`speech_text` and `SpeechStreamFilter`): ensures TTS only
   speaks natural prose and never reads code fences, shell commands, JSON blobs,
   or UI card payloads aloud — even mid-stream before a fence closes.
3. System-change proposal guard (`proposes_system_change` / `finalize_reply`):
   blocks model replies that tell the user to alter permissions, code signing,
   app bundles, or macOS system settings, and converts them into an explicit
   Class E approval request via `policy_engine`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

UI_CARD_FENCE_LANGUAGES: tuple[str, ...] = (
    "json:file_candidates",
    "json:execution_steps",
)

# Commands unlikely to appear as the first word of ordinary English/Ukrainian prose.
STRONG_SHELL_COMMANDS: set[str] = {
    "sudo",
    "tccutil",
    "codesign",
    "defaults",
    "brew",
    "pip",
    "pip3",
    "npm",
    "npx",
    "git",
    "chmod",
    "chown",
    "curl",
    "wget",
    "osascript",
    "launchctl",
    "xattr",
    "killall",
    "pkill",
    "plutil",
    "spctl",
    "security",
    "csrutil",
    "ollama",
    "python",
    "python3",
    "mkdir",
    "export",
    "source",
    "grep",
    "rm",
    "mv",
    "cp",
}

# Ambiguous words that only count as shell commands when paired with shell-like flags/paths/operators.
WEAK_SHELL_COMMANDS: set[str] = {
    "open",
    "cd",
    "ls",
    "cat",
    "echo",
    "tail",
    "head",
    "find",
    "touch",
    "kill",
    "make",
}

_SHELL_ARGUMENT_PREFIX = re.compile(r"^(?:-|/|~|\$|\.|\"|')")
_SHELL_SYNTAX_PATTERN = re.compile(r"\||&&|>|=|--|\.app\b|\.sh\b|\.py\b")


@dataclass
class Segment:
    """A typed block extracted from a model response."""

    kind: str  # "prose" | "code" | "card"
    text: str
    lines: int = 0  # Non-empty code line count (excluding fence markers)


def is_shell_command_line(line: str) -> bool:
    """Return True if `line` looks like a shell command rather than conversational prose."""
    stripped = line.strip()
    if stripped.startswith(("$ ", "% ")):
        return True

    tokens = stripped.split()
    if not tokens or not re.fullmatch(r"[a-z][a-z0-9_.-]*", tokens[0]):
        return False

    first_token = tokens[0]
    if first_token in STRONG_SHELL_COMMANDS:
        return (
            len(tokens) == 1
            or first_token == "sudo"
            or bool(_SHELL_ARGUMENT_PREFIX.match(tokens[1]))
            or bool(_SHELL_SYNTAX_PATTERN.search(stripped))
            or bool(re.fullmatch(r"[a-z][\w.-]*", tokens[1]))
        )

    if first_token in WEAK_SHELL_COMMANDS:
        return len(tokens) > 1 and (
            bool(_SHELL_ARGUMENT_PREFIX.match(tokens[1]))
            or bool(_SHELL_SYNTAX_PATTERN.search(stripped))
        )

    return False


def _starts_json_block(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("{") or bool(re.match(r'^\[\s*(?:\{|"|\d|$)', stripped))


def _bracket_depth_delta(line: str) -> int:
    return line.count("{") + line.count("[") - line.count("}") - line.count("]")


def _count_non_empty_lines(lines: list[str]) -> int:
    return sum(1 for line in lines if line.strip())


def split_segments(text: str) -> list[Segment]:
    """Split raw model output into ordered `prose`, `code`, and `card` segments."""
    segments: list[Segment] = []
    buffered_prose: list[str] = []

    def flush_prose() -> None:
        if buffered_prose:
            segments.append(Segment("prose", "\n".join(buffered_prose)))
            buffered_prose.clear()

    lines = (text or "").split("\n")
    line_index = 0
    while line_index < len(lines):
        current_line = lines[line_index]

        fence_match = re.match(r"^\s*```\s*([\w:+.-]*)", current_line)
        if fence_match:
            fence_language = fence_match.group(1)
            end_index = line_index + 1
            while end_index < len(lines) and not lines[end_index].strip().startswith(
                "```"
            ):
                end_index += 1
            body_lines = lines[line_index + 1 : end_index]
            full_block = "\n".join(lines[line_index : end_index + 1])
            flush_prose()
            if fence_language in UI_CARD_FENCE_LANGUAGES:
                segments.append(Segment("card", full_block))
            else:
                segments.append(
                    Segment(
                        "code",
                        "\n".join(body_lines),
                        _count_non_empty_lines(body_lines),
                    )
                )
            line_index = end_index + 1
            continue

        if is_shell_command_line(current_line):
            end_index = line_index
            while end_index < len(lines) and is_shell_command_line(lines[end_index]):
                end_index += 1
            command_lines = lines[line_index:end_index]
            flush_prose()
            segments.append(
                Segment(
                    "code",
                    "\n".join(command_lines),
                    _count_non_empty_lines(command_lines),
                )
            )
            line_index = end_index
            continue

        if _starts_json_block(current_line):
            end_index = line_index
            bracket_depth = 0
            while end_index < len(lines):
                bracket_depth += _bracket_depth_delta(lines[end_index])
                end_index += 1
                if bracket_depth <= 0:
                    break
            json_lines = lines[line_index:end_index]
            flush_prose()
            segments.append(
                Segment(
                    "code", "\n".join(json_lines), _count_non_empty_lines(json_lines)
                )
            )
            line_index = end_index
            continue

        buffered_prose.append(current_line)
        line_index += 1

    flush_prose()
    return segments


def speech_text(text: str) -> str:
    """Return only prose segments safe for TTS playback (never code, commands, JSON, or cards)."""
    return "\n".join(
        segment.text for segment in split_segments(text) if segment.kind == "prose"
    ).strip()


class SpeechStreamFilter:
    """Streaming counterpart of `speech_text` for low-latency TTS token pipelines.

    Decides per line and releases prose as soon as the leading token confirms the
    line is not a code fence, JSON block, or shell command. Text inside an open
    code fence is suppressed even if the stream ends before the closing fence.
    """

    def __init__(self) -> None:
        self._current_line: str = ""
        self._line_released: bool = False
        self._inside_code_fence: bool = False
        self._json_bracket_depth: int = 0

    def _classify_line(self, line: str, is_final: bool) -> str | None:
        stripped = line.strip()
        if (
            self._inside_code_fence
            or self._json_bracket_depth > 0
            or stripped.startswith("`")
        ):
            return None
        if not stripped:
            return "prose" if is_final or line.endswith(" ") else None
        if stripped.startswith(("{", "[", "$", "%")):
            return None

        first_word_complete = " " in stripped or is_final
        if not first_word_complete:
            return None

        tokens = stripped.split()
        might_be_command = (
            not is_final
            and tokens[0] in (STRONG_SHELL_COMMANDS | WEAK_SHELL_COMMANDS)
            and len(tokens) < 3
        )
        if is_shell_command_line(stripped) or might_be_command:
            return None
        return "prose"

    def _finalize_line(self, line: str) -> str:
        stripped = line.strip()
        if stripped.startswith("```"):
            self._inside_code_fence = not self._inside_code_fence
            return ""
        if self._inside_code_fence:
            return ""
        if self._json_bracket_depth > 0 or (
            _starts_json_block(stripped) and not self._line_released
        ):
            self._json_bracket_depth = max(
                0, self._json_bracket_depth + _bracket_depth_delta(stripped)
            )
            return ""
        if self._line_released:
            return "\n"
        if is_shell_command_line(stripped):
            return ""
        return line + "\n"

    def feed(self, chunk: str) -> str:
        """Consume the next streamed token chunk and emit only speakable prose."""
        emitted_parts: list[str] = []
        for character in chunk:
            if character == "\n":
                emitted_parts.append(self._finalize_line(self._current_line))
                self._current_line = ""
                self._line_released = False
                continue

            self._current_line += character
            if self._line_released:
                emitted_parts.append(character)
            elif self._classify_line(self._current_line, is_final=False) == "prose":
                self._line_released = True
                emitted_parts.append(self._current_line)
        return "".join(emitted_parts)

    def flush(self) -> str:
        """Flush any remaining buffered prose at end-of-stream."""
        remaining_line = self._current_line
        self._current_line = ""
        if (
            self._inside_code_fence
            or self._json_bracket_depth > 0
            or self._line_released
        ):
            return ""
        return (
            remaining_line
            if self._classify_line(remaining_line, is_final=True) == "prose"
            else ""
        )


# Guard against self-initiated permission, code-signing, app-bundle, or macOS setting changes (EN + UK).
_SYSTEM_CHANGE_PATTERN = re.compile(
    r"(?ix)"
    r"system\s+(?:settings|preferences)\s*(?:>|→|›)"
    r"|privacy\s*(?:&|and)\s*security"
    r"|\b(?:toggle|turn\s+on|enable|grant|allow|re-?add)\b[^.\n]{0,60}\b(?:screen\s+recording|accessibility|full\s+disk\s+access|input\s+monitoring|permission)"
    r"|\b(?:tccutil|codesign|csrutil|spctl|launchctl)\b"
    r"|\bxattr\s+-[a-z]*d"
    r"|\bdefaults\s+write\b"
    r"|\bsudo\b"
    r"|\b(?:build|create|make|rebuild)\b[^.\n]{0,30}\bapp\s+bundle\b"
    r"|\bbundle\s+id(?:entifier)?\b[^.\n]{0,40}\b(?:com\.|new|change|set)"
    r"|\bre-?sign\b"
    r"|\bInfo\.plist\b"
    r"|системн\w*\s+(?:параметр|налаштуван)\w*"
    r"|конфіденційн\w*"
    r"|(?:увімкн|надай|дозвол)\w*[^.\n]{0,40}(?:запис\w*\s+екран|універсальн\w*\s+доступ|дозвіл)"
)

REROUTED_NOTICE_BY_LANGUAGE: dict[str, str] = {
    "en": "That needs a system or permission change, which I don't make myself. I've put it in your approvals as a task.",
    "uk": "Це потребує зміни системних налаштувань або дозволів, яку я сам не роблю. Я додав це у ваші підтвердження як завдання.",
}


def proposes_system_change(text: str) -> bool:
    """Return True if the model reply proposes an OS permission, signing, or system-setting change."""
    return bool(_SYSTEM_CHANGE_PATTERN.search(text or ""))


def finalize_reply(
    text: str, language: str = "en", source: str = "chat"
) -> dict[str, object]:
    """Final deterministic gate before a reply is shown or spoken.

    If `text` proposes a system/permission change, replaces it with a fixed notice
    and registers a Class E approval record containing the exact original proposal.
    """
    if not proposes_system_change(text):
        return {"text": text, "rerouted": False, "approval_id": None}

    import policy_engine

    decision = policy_engine.create_approval_request(
        tool_name="system_change_proposal",
        action_class="E",
        what="Model proposed a permission, signing, app-build, or system-setting change",
        where=source,
        exact_payload={"proposal": text},
        reason="The chat model may not execute or improvise OS/permission changes; explicit user approval is required.",
        reversibility="Depends on the proposed change",
        how_to_undo="Reject the approval request; nothing has been changed",
    )
    language_code = "uk" if language == "uk" else "en"
    return {
        "text": REROUTED_NOTICE_BY_LANGUAGE[language_code],
        "rerouted": True,
        "approval_id": decision.approval_id,
    }

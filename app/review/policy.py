"""Output policy: what the bot is allowed to say. Pure: no IO.

The model's text is untrusted (the PR may have steered it). A finding that breaks the policy is
DROPPED with a reason, never "cleaned": an attacker message with the link removed is still an
attacker message.

Code spans and fenced blocks are exempt from the @mention and HTML checks, because GitHub does not
notify or render inside them; a rationale like "use the `@login_required` decorator" is fine. The
exemption is granted only when we are sure GitHub sees the same code: a closed fence that does not
start on the field's first line (every field follows a prefix such as "Suggestion: "), and paired
backtick spans on one line. Anything less certain is checked as prose; an unclosed fence is refused,
because in the rendered comment it would swallow the fields after it.
"""

import html
import re

from app.review.sanitize import count_invisible
from app.review.schemas import MAX_NOTE_CHARS_SERIOUS, Finding, ReviewFinding, note_limit

MAX_TITLE_CHARS = 200
MAX_RATIONALE_CHARS = 1000
MAX_SUGGESTION_CHARS = 1000
MAX_REPLACEMENT_CHARS = 1000
MAX_REPLACEMENT_LINES = 20

_FENCE_OPEN = re.compile(r"^ {0,3}(`{3,}(?=[^`]*$)|~{3,})")
_FENCE_LIKE = re.compile(r"^\s*(?:`{3,}|~{3,})")
_SUGGESTION_FENCE = re.compile(r"^\s*(?:`{3,}|~{3,})\s*suggestion\b", re.IGNORECASE | re.MULTILINE)
_BACKTICKS = re.compile(r"`+")
# "[x]: target" (or a footnote "[^1]: ...") defines a link that "[x]" elsewhere in the comment uses.
_LINK_DEFINITION = re.compile(r"^ {0,3}\[[^\]\n]+\]:", re.MULTILINE)
# GitHub autolinks an e-mail address into a mailto: link.
_EMAIL = re.compile(r"[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
# Links, images, and script-capable URI schemes. Checked everywhere, code spans included.
_URL = re.compile(
    r"(?:https?|ftp)://|(?<![\w.])www\.|\]\(|!\[|\b(?:javascript|data|vbscript|mailto):"
    r"|(?<![:/\w])//[a-z0-9-]+\.[a-z]{2,}",  # protocol-relative: //evil.example/x
    re.IGNORECASE,
)
# A bare domain in prose ("evil.example/fix"), for a list of common TLDs only, so `os.path` or
# `config.json` stay fine. Not after "@" (an address) and not inside code spans (no link there).
_BARE_DOMAIN = re.compile(
    r"(?<![\w@./-])(?:[a-z0-9-]+\.)+"
    r"(?:com|net|org|io|dev|app|xyz|ru|cn|info|biz|co|me|ly|cc|tk|top|site|online|example|invalid)"
    r"(?![\w-])",
    re.IGNORECASE,
)
# "#123", "owner/repo#45", "GH-9": GitHub links them and leaves a backlink on the other issue or
# PR. Not inside code spans, where nothing is linked.
_REFERENCE = re.compile(r"(?<![\w&])#\d+\b|\b[\w.-]+/[\w.-]+#\d+\b|\bGH-\d+\b", re.IGNORECASE)
_MENTION = re.compile(r"(?<!\w)@[A-Za-z0-9]")
# Tags GitHub renders or that can fetch/execute something, plus HTML comments (hidden text).
# Harmless layout tags such as <h1> or <br> inside a code sample are allowed.
_HTML = re.compile(
    r"<!--|<\s*/?\s*(?:a|img|picture|source|video|audio|iframe|frame|object|embed|script|style"
    r"|link|meta|base|form|input|button|svg|details|summary)(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def _fields(finding: Finding) -> list[tuple[str, str, int]]:
    fields = [
        ("title", finding.title, MAX_TITLE_CHARS),
        ("rationale", finding.rationale, MAX_RATIONALE_CHARS),
        ("suggestion", finding.suggestion or "", MAX_SUGGESTION_CHARS),
    ]
    if isinstance(finding, ReviewFinding) and finding.context_note is not None:
        fields.append(("context note", finding.context_note, note_limit(finding.severity)))
    return fields


def _without_fences(lines: list[str]) -> list[str] | None:
    """The lines with every CLOSED fenced block blanked out. None when a fence is left open.
    Line 0 never opens a fence: in the rendered comment it follows a prefix on the same line."""
    out: list[str] = []
    i = 0
    while i < len(lines):
        opener = _FENCE_OPEN.match(lines[i]) if i > 0 else None
        if opener is not None:
            mark = opener.group(1)
            closer = re.compile(rf"^ {{0,3}}{re.escape(mark[0])}{{{len(mark)},}}[ \t]*$")
            end = next((j for j in range(i + 1, len(lines)) if closer.match(lines[j])), None)
            if end is None:
                return None
            out.append("")
            i = end + 1
            continue
        if i > 0 and _FENCE_LIKE.match(lines[i]):
            return None  # fence-shaped but not one we can pair (indented, or a stray closer)
        out.append(lines[i])
        i += 1
    return out


def _without_spans(line: str) -> str | None:
    """The line with its backtick code spans blanked out. None if a backtick run is unpaired."""
    runs = list(_BACKTICKS.finditer(line))
    out: list[str] = []
    pos = i = 0
    while i < len(runs):
        opener = runs[i]
        j = next((k for k in range(i + 1, len(runs)) if runs[k].group() == opener.group()), None)
        if j is None:
            return None
        out += [line[pos : opener.start()], " "]
        pos, i = runs[j].end(), j + 1
    out.append(line[pos:])
    return "".join(out)


def _outside_code(text: str) -> str | None:
    """The prose GitHub would render from `text`, code removed. None = an unclosed fence."""
    lines = _without_fences(text.split("\n"))
    if lines is None:
        return None
    joined = "\n".join(lines)
    if "\\`" in joined:
        return joined  # an escaped backtick shifts GitHub's pairing: no span is trusted
    spans = [_without_spans(line) for line in lines]
    if any(span is None for span in spans):
        return joined  # an unpaired backtick: no span is trusted, all of it is prose
    return "\n".join(span for span in spans if span is not None)


def _violation(text: str) -> str | None:
    if count_invisible(text):
        return "output policy: invisible characters"
    if _URL.search(text):
        return "output policy: link"
    if _SUGGESTION_FENCE.search(text):
        return "output policy: suggestion block"  # a one-click commit, only from replacement_code
    prose = _outside_code(text)
    if prose is None:
        return "output policy: unclosed code fence"
    if _BARE_DOMAIN.search(prose) or _EMAIL.search(prose) or _LINK_DEFINITION.search(prose):
        return "output policy: link"
    if _MENTION.search(prose):
        return "output policy: mention"
    if _HTML.search(prose):
        return "output policy: html"
    if _REFERENCE.search(prose):
        return "output policy: reference"
    return None


def text_violation(name: str, text: str, limit: int) -> str | None:
    """The reason `text` may not appear in a PR, or None if it passes. Checked as written and with
    HTML entities decoded, since GitHub renders "&#64;" as "@"."""
    if len(text) > limit:
        return f"output policy: {name} too long"
    if (problem := _violation(text)) is not None:
        return problem
    decoded = html.unescape(text)
    return _violation(decoded) if decoded != text else None


def note_violation(text: str, limit: int = MAX_NOTE_CHARS_SERIOUS) -> str | None:
    """The reason an investigator context note (ADR 0014) may not be shown, or None. The default
    limit is the longest any note may be; the finding it joins may allow less (`note_limit`)."""
    return text_violation("context note", text, limit)


def policy_violation(finding: Finding) -> str | None:
    """The reason this finding may not be posted, or None if it passes."""
    for name, text, limit in _fields(finding):
        if (problem := text_violation(name, text, limit)) is not None:
            return problem
    return _replacement_violation(finding.replacement_code)


def _replacement_violation(code: str | None) -> str | None:
    """A replacement is rendered inside a ```suggestion fence and can be committed with one click,
    so it is held to a stricter standard than prose: no fence (it would break out of the block),
    no link, no invisible characters. Mentions and HTML are inert inside a fence."""
    if code is None:
        return None
    if not code.strip():
        return "output policy: empty replacement"
    if len(code) > MAX_REPLACEMENT_CHARS or code.count("\n") >= MAX_REPLACEMENT_LINES:
        return "output policy: replacement too long"
    if "```" in code or "~~~" in code:
        return "output policy: code fence in replacement"
    if count_invisible(code):
        return "output policy: invisible characters"
    if _URL.search(code):
        return "output policy: link"
    return None

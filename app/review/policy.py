"""Output policy: what the bot is allowed to say. Pure: no IO.

The model's text is untrusted (the PR may have steered it). A finding that breaks the policy is
DROPPED with a reason, never "cleaned": an attacker message with the link removed is still an
attacker message.

Code spans and fenced blocks are exempt from the @mention and HTML checks, because GitHub does not
notify or render inside them; a rationale like "use the `@login_required` decorator" is fine.
"""

import re

from app.review.sanitize import count_invisible
from app.review.schemas import MAX_NOTE_CHARS, Finding, ReviewFinding

MAX_TITLE_CHARS = 200
MAX_RATIONALE_CHARS = 1000
MAX_SUGGESTION_CHARS = 1000
MAX_REPLACEMENT_CHARS = 1000
MAX_REPLACEMENT_LINES = 20

_CODE = re.compile(r"```.*?```|`[^`\n]*`", re.DOTALL)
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
_MENTION = re.compile(r"(?<![\w`])@[A-Za-z0-9]")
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
        fields.append(("context note", finding.context_note, MAX_NOTE_CHARS))
    return fields


def text_violation(name: str, text: str, limit: int) -> str | None:
    """The reason `text` may not appear in a PR, or None if it passes."""
    if len(text) > limit:
        return f"output policy: {name} too long"
    if count_invisible(text):
        return "output policy: invisible characters"
    if _URL.search(text):
        return "output policy: link"
    outside_code = _CODE.sub("", text)
    if _BARE_DOMAIN.search(outside_code):
        return "output policy: link"
    if _MENTION.search(outside_code):
        return "output policy: mention"
    if _HTML.search(outside_code):
        return "output policy: html"
    if _REFERENCE.search(outside_code):
        return "output policy: reference"
    return None


def note_violation(text: str) -> str | None:
    """The reason an investigator context note (ADR 0014) may not be shown, or None."""
    return text_violation("context note", text, MAX_NOTE_CHARS)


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

"""Do not repeat yourself: a finding already commented on an earlier push is not posted again.

Pure: the caller (which owns the database) passes in what was posted before.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from app.review.schemas import Finding
from app.review.validate import Dropped

ALREADY_POSTED = "already posted on an earlier push"
# ADR 0008: a repeat of a finding that went to the private channel. Never counted in PR text (the
# count alone would tell a public PR that a hidden finding exists) and never posted at any severity.
ALREADY_PRIVATE = "already delivered privately on an earlier push"
LINE_TOLERANCE = 5  # lines shift when code above is edited; the eval matcher allows 3


@dataclass(frozen=True)
class KnownFinding:
    """A finding of an earlier run of the same PR: visible on it, or (`private`) delivered to the
    private channel instead (ADR 0008)."""

    file: str
    category: str
    line: int
    private: bool = False


def is_repeat(finding: Finding, known: Iterable[KnownFinding]) -> bool:
    return any(
        k.file == finding.file_path
        and k.category == finding.category.value
        and abs(k.line - finding.line) <= LINE_TOLERANCE
        for k in known
    )


def is_repeat_of(known: KnownFinding, findings: Iterable[Finding]) -> bool:
    """Does any of these findings describe the same problem as the earlier one?"""
    return any(
        known.file == f.file_path
        and known.category == f.category.value
        and abs(known.line - f.line) <= LINE_TOLERANCE
        for f in findings
    )


def drop_repeats(
    findings: list[Finding], known: Iterable[KnownFinding]
) -> tuple[list[Finding], list[Dropped]]:
    """Split into (new findings, repeats with the reason). A repeat of a visible finding is
    ALREADY_POSTED (the summary counts those); a repeat of only a private one is ALREADY_PRIVATE."""
    known = list(known)
    if not known:
        return findings, []
    visible = [k for k in known if not k.private]
    private = [k for k in known if k.private]
    fresh: list[Finding] = []
    repeats: list[Dropped] = []
    for finding in findings:
        if is_repeat(finding, visible):
            repeats.append((finding, ALREADY_POSTED))
        elif is_repeat(finding, private):
            repeats.append((finding, ALREADY_PRIVATE))
        else:
            fresh.append(finding)
    return fresh, repeats

"""The investigator inside review_diff (ADR 0013): it only ADDS, and its failure costs nothing."""

from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import InMemorySaver

from app.diff.parse import ParsedFile, parse_patch
from app.review.agent import LEAK_COPY, LEAK_SECRET, InvestigationResult
from app.review.aggregate import MERGED, OVER_CAP
from app.review.architecture import ArchitectureFinding
from app.review.checkpoint import checkpoint_serde
from app.review.graph import WITHHELD, ReviewLimits, review_diff
from app.review.repo import DirSnapshot, RepoReader
from app.review.schemas import Agent, Category, Finding, ReviewFinding, Severity

LIMITS = ReviewLimits(max_files=10, max_chars_per_file=1000)
PATCH = "@@ -1,2 +1,4 @@\n import os\n+a = 1\n+b = 2\n print(1)"
FILES = {"a.py": parse_patch("a.py", PATCH)}
REPO = DirSnapshot({"a.py": "import os\na = 1\nb = 2\nprint(1)\n", "lib.py": "x\n"})


def finding(
    line: int = 2,
    severity: Severity = Severity.MEDIUM,
    category: Category = Category.INJECTION,
    path: str = "a.py",
    title: str = "t",
) -> ReviewFinding:
    return ReviewFinding(
        file_path=path,
        line=line,
        severity=severity,
        category=category,
        title=title,
        rationale="r",
        agent=Agent.SECURITY if category != Category.BUG else Agent.QUALITY,
    )


def per_file(*found: Finding) -> Any:
    async def reviewer(path: str, numbered: str) -> list[Finding]:
        return [Finding(**f.model_dump(exclude={"agent"})) for f in found]  # the model's shape

    return reviewer


def both(*found: Finding) -> dict[str, Any]:
    """Both reviewers enabled, so the investigator may post quality categories too."""
    return {"security": per_file(*found), "quality": per_file()}


def fixed(result: InvestigationResult, seen: list[Any] | None = None) -> Any:
    async def investigate(
        changed: dict[str, ParsedFile], repo: RepoReader, config: RunnableConfig | None
    ) -> InvestigationResult:
        if seen is not None:
            seen.append((set(changed), repo, config))
        return result

    return investigate


async def test_agent_finding_is_added_after_validation() -> None:
    extra = finding(line=3, category=Category.BUG, severity=Severity.HIGH)
    seen: list[Any] = []
    outcome = await review_diff(
        FILES,
        both(finding()),
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[extra]), seen),
        repo=REPO,
    )
    # Per-file findings first; the investigator's follow in the slots that are left.
    assert [(f.line, f.category) for f in outcome.findings] == [
        (2, Category.INJECTION),
        (3, Category.BUG),
    ]
    assert seen[0][0] == {"a.py"} and seen[0][1] is REPO
    assert outcome.investigation is not None and outcome.raw_count == 2


async def test_not_run_without_a_repo() -> None:
    seen: list[Any] = []
    outcome = await review_diff(
        FILES, per_file(finding()), LIMITS, investigator=fixed(InvestigationResult(), seen)
    )
    assert seen == [] and outcome.investigation is None and len(outcome.findings) == 1


async def test_crash_keeps_the_floor() -> None:
    async def broken(*_: Any) -> InvestigationResult:
        raise RuntimeError("model fell over")

    outcome = await review_diff(FILES, per_file(finding()), LIMITS, investigator=broken, repo=REPO)
    assert len(outcome.findings) == 1
    assert outcome.investigation == {"failed": "RuntimeError"}
    assert outcome.failed == []


async def test_agent_goes_through_the_validator() -> None:
    bad = [
        finding(line=40),  # not a diff line
        finding(path="lib.py"),  # not a reviewed file
        finding(line=3, category=Category.OTHER).model_copy(update={"title": "see @admin"}),
    ]
    outcome = await review_diff(
        FILES, per_file(), LIMITS, investigator=fixed(InvestigationResult(findings=bad)), repo=REPO
    )
    assert outcome.findings == []
    assert sorted(reason for _, reason in outcome.dropped)[:2] == [
        "file not reviewed",
        "line not commentable",
    ]
    assert len(outcome.dropped) == 3


async def test_agent_never_merges_over_or_downgrades_a_per_file_finding() -> None:
    mine = finding(line=2, severity=Severity.LOW)
    theirs = finding(line=2, severity=Severity.CRITICAL, title="louder")
    outcome = await review_diff(
        FILES,
        per_file(mine),
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[theirs])),
        repo=REPO,
    )
    assert [(f.title, f.severity) for f in outcome.findings] == [("t", Severity.LOW)]
    assert (theirs, MERGED) in outcome.dropped


async def test_agent_only_uses_comment_slots_that_are_left() -> None:
    limits = ReviewLimits(max_files=10, max_chars_per_file=1000, max_comments=1)
    outcome = await review_diff(
        FILES,
        both(finding(line=2, severity=Severity.LOW)),
        limits,
        investigator=fixed(
            InvestigationResult(
                findings=[finding(line=3, severity=Severity.CRITICAL, category=Category.BUG)]
            )
        ),
        repo=REPO,
    )
    assert [f.severity for f in outcome.findings] == [Severity.LOW]
    assert any(reason == OVER_CAP for _, reason in outcome.dropped)


async def test_public_repo_diverts_agent_security_findings() -> None:
    high = finding(line=3, severity=Severity.HIGH, category=Category.AUTHZ)
    outcome = await review_diff(
        FILES,
        per_file(),
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[high])),
        repo=REPO,
        public=True,
    )
    assert outcome.findings == [] and outcome.private == [high]


async def test_agent_repeat_of_earlier_push_is_dropped() -> None:
    from app.review.dedupe import KnownFinding

    outcome = await review_diff(
        FILES,
        per_file(),
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[finding(line=3)])),
        repo=REPO,
        known=(KnownFinding(file="a.py", category="injection", line=3),),
    )
    assert outcome.findings == []


async def test_notes_and_agent_drops_reach_the_outcome() -> None:
    note = ArchitectureFinding(severity=Severity.MEDIUM, title="n", rationale="r", files=["lib.py"])
    leaked = finding(line=3)
    outcome = await review_diff(
        FILES,
        per_file(),
        LIMITS,
        investigator=fixed(
            InvestigationResult(
                notes=[note], dropped=[(leaked, "agent output copies repository text")]
            )
        ),
        repo=REPO,
    )
    assert outcome.notes == [note]
    (kept, reason) = next(
        d for d in outcome.dropped if d[1] == "agent output copies repository text"
    )
    assert (kept.file_path, kept.line, kept.title) == (
        leaked.file_path,
        leaked.line,
        "(text withheld)",
    )


async def test_held_findings_from_the_agent_are_held() -> None:
    from langgraph.checkpoint.memory import InMemorySaver

    critical = finding(line=3, severity=Severity.CRITICAL, category=Category.BUG)
    outcome = await review_diff(
        FILES,
        both(finding(line=2, severity=Severity.LOW)),
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[critical])),
        repo=REPO,
        hold_severities=frozenset({Severity.CRITICAL}),
        checkpointer=InMemorySaver(),
        thread_id="t1",
    )
    assert outcome.pending == 1 and outcome.held == [critical]
    assert [f.severity for f in outcome.findings] == [Severity.LOW]


async def test_repo_text_never_reaches_the_checkpointer() -> None:
    """ADR 0013: the loop runs with checkpointer=False, even inside a checkpointed review."""
    from langgraph.checkpoint.memory import InMemorySaver

    from app.review.agent import make_investigator
    from tests.agent_fakes import ScriptedModel, agent_finding, submit, tool

    marker = "ZEBRA-PRIVATE-REPO-TEXT-4471"
    repo = DirSnapshot({"a.py": "a = 1\n", "lib.py": f"# {marker}\n"})
    model = ScriptedModel(
        [
            tool("read_file", path="lib.py"),
            submit(agent_finding(path="a.py", line=3, category="bug")),
        ]
    )
    saver = InMemorySaver()
    outcome = await review_diff(
        FILES,
        both(),
        LIMITS,
        investigator=make_investigator(model, prompt="p"),  # type: ignore[arg-type]
        repo=repo,
        hold_severities=frozenset({Severity.CRITICAL}),
        checkpointer=saver,
        thread_id="t2",
    )
    assert [f.line for f in outcome.findings] == [3]
    assert marker in str(model.calls[1][1])  # the model did read it ...
    stored = repr(saver.storage) + repr(saver.writes) + repr(saver.blobs)
    assert saver.storage and marker not in stored  # ... but no checkpoint holds it


async def test_investigator_tokens_reach_the_usage_callback() -> None:
    """cost_usd comes from the callbacks passed to review_diff: the agent's calls must be in it."""
    from typing import Any as _Any

    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage

    from app.review.agent import SUBMIT, make_investigator

    class ToolFake(GenericFakeChatModel):
        def bind_tools(self, tools: _Any, **kwargs: _Any) -> "ToolFake":  # type: ignore[override]
            return self

    reply = AIMessage(
        content="",
        tool_calls=[{"name": SUBMIT, "args": {"findings": []}, "id": "c1", "type": "tool_call"}],
        usage_metadata={"input_tokens": 1234, "output_tokens": 56, "total_tokens": 1290},
        response_metadata={"model_name": "agent-model"},
    )
    handler = UsageMetadataCallbackHandler()
    await review_diff(
        FILES,
        per_file(),
        LIMITS,
        callbacks=[handler],
        investigator=make_investigator(ToolFake(messages=iter([reply])), prompt="p"),
        repo=REPO,
    )
    assert handler.usage_metadata["agent-model"]["input_tokens"] == 1234


async def test_agent_finding_of_a_disabled_reviewer_is_dropped() -> None:
    """ENABLED_AGENTS=security: the investigator cannot post a quality finding past that choice."""
    from app.review.graph import AGENT_NOT_ENABLED

    quality = finding(line=3, category=Category.BUG)
    outcome = await review_diff(
        FILES,
        per_file(),  # one reviewer = security only
        LIMITS,
        investigator=fixed(InvestigationResult(findings=[quality])),
        repo=REPO,
    )
    assert outcome.findings == [] and (quality, AGENT_NOT_ENABLED) in outcome.dropped


def test_investigator_notes_survive_the_checkpoint_serializer() -> None:
    """A held run is resumed from Postgres: its off-diff notes must come back as objects, not
    dicts (an unlisted type is blocked by the msgpack allow-list and silently read as a dict)."""
    from app.review.checkpoint import checkpoint_serde

    serde = checkpoint_serde()
    note = ArchitectureFinding(severity=Severity.HIGH, title="t", rationale="r", files=["lib.py"])
    back = serde.loads_typed(serde.dumps_typed({"agent_notes": [note]}))
    assert back["agent_notes"] == [note]


async def test_text_dropped_for_a_leak_never_reaches_the_checkpoint_or_the_outcome() -> None:
    """The outcome's dropped findings are saved to Postgres, and the graph state to the checkpoint.
    A path that is not a changed file is model text too: a secret can be written there."""
    planted = "Lm4-heron-52"
    leaks = [
        (finding(title=f"key {planted}"), LEAK_SECRET),
        (finding(line=3, path=f"conf/{planted}", title="t2"), LEAK_COPY),
    ]
    capped = (finding(line=3, title="one too many"), "over investigator cap")
    saver = InMemorySaver(serde=checkpoint_serde())
    outcome = await review_diff(
        FILES,
        per_file(finding(severity=Severity.CRITICAL)),
        LIMITS,
        investigator=fixed(InvestigationResult(dropped=[*leaks, capped])),
        repo=REPO,
        hold_severities=frozenset({Severity.CRITICAL}),
        checkpointer=saver,
        thread_id="run-1",
    )
    assert outcome.pending == 1  # paused: the state is in the checkpointer
    assert [(f.file_path, f.title, reason) for f, reason in outcome.dropped] == [
        ("a.py", WITHHELD, LEAK_SECRET),
        (WITHHELD, WITHHELD, LEAK_COPY),
        ("a.py", "one too many", "over investigator cap"),  # passed the check: text kept
    ]
    stored = repr(saver.storage) + repr(saver.blobs) + repr(saver.writes)
    assert "one too many" in stored  # the search does see stored text
    assert planted not in stored

"""12.3: the investigator in the review job: snapshot at the edge, the floor always posts."""

import copy
import gzip
import io
import tarfile
from collections.abc import Mapping
from typing import Any

import httpx
import pytest
import respx
from langchain_core.runnables import RunnableConfig
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import FindingRow
from app.db.runs import AGENT_NOTE, NOTE_LEFT_OUT
from app.diff.parse import ParsedFile
from app.github.webhooks import PullRequestEvent
from app.jobs import handlers
from app.review.agent import InvestigationResult
from app.review.architecture import ArchitectureFinding
from app.review.repo import RepoReader
from app.review.schemas import Agent, Category, ReviewFinding, Severity
from app.review.visibility import PRIVATE_FAILED
from tests.helpers import Pipeline
from tests.test_jobs import RAW, Drain, Enqueue, make_event, run_of

SHA = "c" * 40
REPO_FILES = {"app/db.py": "import os\npassword = 'hunter2'\nprint(1)\n", "app/api.py": "x = 1\n"}


def tarball(files: Mapping[str, str]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for path, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"octo-demo-{SHA[:7]}/{path}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


def serve_tarball(event: PullRequestEvent, status: int = 302) -> tuple[respx.Route, respx.Route]:
    location = f"https://codeload.github.com/{event.owner}/{event.repo}/legacy.tar.gz/{SHA}"
    api = respx.get(f"https://api.github.com/repos/{event.owner}/{event.repo}/tarball/{SHA}").mock(
        return_value=httpx.Response(status, headers={"Location": location})
    )
    download = respx.get(location).mock(
        return_value=httpx.Response(200, content=tarball(REPO_FILES))
    )
    return api, download


class FakeInvestigator:
    def __init__(self, result: InvestigationResult | Exception) -> None:
        self.result = result
        self.seen: list[tuple[list[str], list[str]]] = []

    async def __call__(
        self, changed: Mapping[str, ParsedFile], repo: RepoReader, config: RunnableConfig | None
    ) -> InvestigationResult:
        self.seen.append((sorted(changed), repo.list_dir("app")))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def line_finding() -> ReviewFinding:
    return ReviewFinding(
        file_path="app/db.py",
        line=3,
        severity=Severity.MEDIUM,
        category=Category.INJECTION,  # the job's test settings enable the security reviewer only
        title="The printed value reaches a shell command unescaped",
        rationale="Seen in app/api.py: the caller passes raw request data here.",
        agent=Agent.SECURITY,
    )


def note(severity: Severity = Severity.MEDIUM, title: str = "Caller skips validation") -> Any:
    return ArchitectureFinding(
        severity=severity,
        title=title,
        rationale="app/api.py passes raw input.",
        files=["app/api.py"],
    )


@pytest.fixture
def agent_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_ENABLED", "true")
    get_settings.cache_clear()


def event_at(sha: str = SHA, public: bool = False) -> PullRequestEvent:
    raw = copy.deepcopy(RAW)
    raw["pull_request"]["head"]["sha"] = sha
    raw["repository"]["private"] = not public
    return PullRequestEvent.model_validate(raw)


def agent_rows(db: Session) -> list[FindingRow]:
    db.expire_all()
    return list(db.scalars(select(FindingRow).where(FindingRow.category == "architecture")))


def all_pr_text(gh: Pipeline) -> str:
    return "\n".join(c.request.content.decode() for c in [*gh.reviews.calls, *gh.comments.calls])


@respx.mock
async def test_off_by_default_no_tarball(enqueue: Enqueue, drain: Drain) -> None:
    event = make_event()
    gh = Pipeline(event)
    tar = respx.get(url__regex=r".*/tarball/.*").mock(return_value=httpx.Response(500))
    enqueue(event)
    await drain()
    assert tar.call_count == 0 and gh.reviews.call_count == 1


@respx.mock
async def test_findings_and_notes_are_posted(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = event_at()
    fake = FakeInvestigator(InvestigationResult(findings=[line_finding()], notes=[note()]))
    monkeypatch.setattr(handlers, "build_investigator", lambda: fake)
    gh = Pipeline(event)
    _, download = serve_tarball(event)
    enqueue(event)
    await drain()

    assert fake.seen == [(["app/db.py"], ["api.py", "db.py"])]
    assert "authorization" not in download.calls.last.request.headers
    review = gh.sent_review()
    assert sorted(c["line"] for c in review["comments"]) == [2, 3]  # floor finding + agent's
    assert "Investigator notes:" in review["body"] and "Caller skips validation" in review["body"]
    (row,) = agent_rows(db_session)
    assert row.drop_reason == AGENT_NOTE and row.file == "app/api.py"


@respx.mock
async def test_snapshot_failure_keeps_the_floor(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = event_at()
    fake = FakeInvestigator(InvestigationResult(findings=[line_finding()]))
    monkeypatch.setattr(handlers, "build_investigator", lambda: fake)
    gh = Pipeline(event)
    serve_tarball(event, status=404)
    enqueue(event)
    await drain()
    assert fake.seen == []  # no snapshot, no investigator
    assert [c["line"] for c in gh.sent_review()["comments"]] == [2]
    assert run_of(db_session).status == "ok"


@respx.mock
async def test_investigator_crash_keeps_the_floor(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = event_at()
    monkeypatch.setattr(
        handlers, "build_investigator", lambda: FakeInvestigator(RuntimeError("boom"))
    )
    gh = Pipeline(event)
    serve_tarball(event)
    enqueue(event)
    await drain()
    assert [c["line"] for c in gh.sent_review()["comments"]] == [2]
    assert run_of(db_session).status == "ok"


@respx.mock
async def test_public_repo_high_note_never_reaches_the_pr(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = event_at(public=True)  # PRIVATE_CHANNEL defaults to none: fail closed
    fake = FakeInvestigator(
        InvestigationResult(notes=[note(Severity.CRITICAL, "Hidden admin backdoor in api")])
    )
    monkeypatch.setattr(handlers, "build_investigator", lambda: fake)
    gh = Pipeline(event)
    serve_tarball(event)
    enqueue(event)
    await drain()
    text = all_pr_text(gh).lower()
    assert "backdoor" not in text and "investigator notes" not in text
    (row,) = agent_rows(db_session)
    assert row.drop_reason == PRIVATE_FAILED


@respx.mock
async def test_public_repo_medium_note_is_left_out_of_the_pr(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A note's severity is the model's own guess, so even a medium note stays off a public PR."""
    event = event_at(public=True)
    fake = FakeInvestigator(InvestigationResult(notes=[note(title="Caller skips validation")]))
    monkeypatch.setattr(handlers, "build_investigator", lambda: fake)
    gh = Pipeline(event)
    serve_tarball(event)
    enqueue(event)
    await drain()
    text = all_pr_text(gh).lower()
    assert "skips validation" not in text and "investigator notes" not in text
    (row,) = agent_rows(db_session)
    assert row.drop_reason == NOTE_LEFT_OUT


@respx.mock
async def test_note_naming_an_unknown_file_loses_the_name(
    db_session: Session,
    enqueue: Enqueue,
    drain: Drain,
    agent_on: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    event = event_at()
    invented = ArchitectureFinding(
        severity=Severity.LOW, title="Odd", rationale="r", files=["secrets/prod.env"]
    )
    monkeypatch.setattr(
        handlers,
        "build_investigator",
        lambda: FakeInvestigator(InvestigationResult(notes=[invented])),
    )
    gh = Pipeline(event)
    serve_tarball(event)
    enqueue(event)
    await drain()
    assert "prod.env" not in gh.sent_review()["body"]


def test_settings_refuse_an_agent_budget_past_the_job_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENT_ENABLED", "true")
    monkeypatch.setenv("AGENT_MAX_SECONDS", "400")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="JOB_DEADLINE_SECONDS"):
        get_settings()
    get_settings.cache_clear()

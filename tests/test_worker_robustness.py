"""Audit, Branch 6: a worker that lost its lease changes nothing, and one bad job never stops the
loop."""

import asyncio
from datetime import UTC, datetime

import pytest
import respx
from sqlalchemy.orm import Session

from app.config import get_settings
from app.jobs import worker
from tests.helpers import Pipeline
from tests.test_jobs import Enqueue, job_of, make_event, run_of


@respx.mock
async def test_a_worker_whose_lease_was_taken_over_does_not_settle_the_job(
    db_session: Session, enqueue: Enqueue
) -> None:
    """Worker A runs past its lease; the reaper hands the job to worker B. When A finishes, the
    job is B's: A must not mark it done (or failed, or queued) under B's feet."""
    event = make_event()
    Pipeline(event)
    enqueue(event)
    claimed = worker.claim_job(db_session, "worker-a", datetime.now(UTC))
    assert claimed is not None
    job = job_of(db_session)
    job.locked_by = "worker-b"  # reaped and claimed again by B while A was still running
    db_session.commit()

    outcome = await worker.run_claimed(claimed, get_settings(), asyncio.Event())

    assert outcome == "lease_lost"
    job = job_of(db_session)
    assert (job.status, job.locked_by) == ("running", "worker-b")


@respx.mock
async def test_a_crash_while_settling_a_job_does_not_stop_the_worker(
    db_session: Session, enqueue: Enqueue, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = make_event()
    Pipeline(event)
    enqueue(event)

    async def broken(*args: object) -> str:
        raise RuntimeError("database went away while settling")

    monkeypatch.setattr(worker, "run_claimed", broken)
    await worker.run_worker(get_settings(), asyncio.Event(), once=True)  # returns, no raise
    assert run_of(db_session).status in ("queued", "running")  # the lease will recover it


async def test_one_failing_housekeeping_step_does_not_skip_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: list[str] = []

    async def expire(settings: object) -> None:
        called.append("expire")
        raise RuntimeError("boom")

    async def purge(settings: object) -> None:
        called.append("purge")
        raise RuntimeError("boom")

    async def announce(settings: object) -> None:
        called.append("announce")

    monkeypatch.setattr(worker, "expire_pending_reviews", expire)
    monkeypatch.setattr(worker, "purge_closed_checkpoints", purge)
    monkeypatch.setattr(worker, "announce_unannounced_holds", announce)
    await worker.run_worker(get_settings(), asyncio.Event(), once=True)
    assert called == ["expire", "purge", "announce"]


def test_lease_times_come_from_the_database_clock(db_session: Session) -> None:
    """On SQLite (tests) it is the process clock; on Postgres it is now() (see the PG tests)."""
    now = worker.db_now(db_session)
    assert now.tzinfo is not None and abs((datetime.now(UTC) - now).total_seconds()) < 5


def test_a_rerun_never_adds_a_second_live_job_for_the_same_run(
    db_session: Session, enqueue: Enqueue
) -> None:
    """A failed run whose retry is still queued, then /review: one job, not two paid reviews."""
    from sqlalchemy import func, select

    from app.db.models import Job
    from app.jobs.payload import ConfirmJobPayload
    from app.jobs.queue import enqueue_rerun

    event = make_event()
    enqueue(event)
    run = run_of(db_session)
    run.status = "failed"
    db_session.commit()
    payload = ConfirmJobPayload(
        run_id=run.id,
        installation_id=1,
        owner=event.owner,
        repo=event.repo,
        number=event.number,
        comment_id=9,
        commenter_login="maintainer",
        command="review",
    )
    assert enqueue_rerun(db_session, run, payload, None, get_settings()) is True
    assert db_session.scalar(select(func.count()).select_from(Job)) == 1
    assert run_of(db_session).status == "queued"


@respx.mock
async def test_a_primary_rate_limit_waits_until_github_resets_it(
    db_session: Session, enqueue: Enqueue
) -> None:
    """403 with x-ratelimit-remaining: 0. Retrying after 30 s, 60 s, ... only burns attempts."""
    import time

    import httpx

    event = make_event()
    gh = Pipeline(event)
    reset = int(time.time()) + 1800
    gh.token.mock(
        return_value=httpx.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)}
        )
    )
    enqueue(event)
    await worker.run_worker(get_settings(), asyncio.Event(), once=True)
    job = job_of(db_session)
    assert job.status == "queued"
    assert job.run_after.replace(tzinfo=UTC).timestamp() >= reset

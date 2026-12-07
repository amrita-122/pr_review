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

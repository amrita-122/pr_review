"""Enqueue side of the job queue. Runs inside the webhook's database transaction."""

import uuid
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import runs
from app.db.models import Job, ReviewRun
from app.github.webhooks import PullRequestEvent
from app.jobs.payload import CONFIRM_REVIEW, REVIEW_PR, ConfirmJobPayload, ReviewJobPayload

logger = structlog.get_logger()


IN_FLIGHT_OR_DONE = (*runs.IN_FLIGHT, runs.OK, runs.EXPIRED)


def has_live_job(session: Session, run_id: str) -> bool:
    """Is a review job for this run already queued or running? A second one would review (and
    pay for) the same commit twice; the live one picks the re-queued run up instead."""
    query = select(Job.id).where(
        Job.kind == REVIEW_PR,
        Job.status.in_(("queued", "running")),
        Job.payload["run_id"].as_string() == run_id,
    )
    return session.scalars(query.limit(1)).first() is not None


def _rate_limited(session: Session, event: PullRequestEvent, settings: Settings) -> bool:
    """Too many reviews queued for this author in the last hour (10.34)? Counts runs, so a
    contributor who pushes in a loop cannot spend the model budget."""
    limit = settings.max_runs_per_author_per_hour
    login = event.author_login
    if limit <= 0 or login is None:
        return False
    since = datetime.now(UTC) - timedelta(hours=1)
    if runs.count_author_runs_since(session, login, since) < limit:
        return False
    logger.warning("author_rate_limited", pr_number=event.number, limit=limit)
    return True


def enqueue_review(session: Session, event: PullRequestEvent, settings: Settings) -> bool:
    """Queue a review for this PR head. Adds rows but does NOT commit.

    The caller commits the delivery record, the run and the job in ONE transaction, so a crash can
    never leave a recorded delivery without its job (that would be a lost review).
    Returns False when nothing needs to run (the same commit is already queued, running or done).
    """
    repo = f"{event.owner}/{event.repo}"
    stamp = event.head_updated_at
    if runs.has_newer_run(session, repo, event.number, event.head_sha, stamp):
        # A late delivery of an older push: the newer commit's run must stay alive.
        logger.info("stale_push_ignored", repo=repo, pr_number=event.number)
        return False
    # A newer push replaces older in-flight runs of this PR, whatever happens to this commit.
    superseded = runs.supersede_older(session, repo, event.number, event.head_sha, stamp)
    if superseded:
        logger.info("runs_superseded", count=superseded, repo=repo, pr_number=event.number)

    existing = runs.get_by_key(session, repo, event.number, event.head_sha)
    if (existing is None or existing.status not in IN_FLIGHT_OR_DONE) and _rate_limited(
        session, event, settings
    ):
        if existing is None:
            runs.create_skipped(
                session,
                run_id=uuid.uuid4().hex,
                repo=repo,
                pr_number=event.number,
                head_sha=event.head_sha,
                prompt_version=settings.prompt_version,
                model=settings.model_review,
                head_updated_at=stamp,
                repo_private=event.repo_private,
                author_login=event.author_login,
            )
        return False
    if existing is None:
        run_id = uuid.uuid4().hex
        runs.create_queued(
            session,
            run_id=run_id,
            repo=repo,
            pr_number=event.number,
            head_sha=event.head_sha,
            prompt_version=settings.prompt_version,
            model=settings.model_review,
            head_updated_at=stamp,
            repo_private=event.repo_private,
            author_login=event.author_login,
        )
    elif existing.status in IN_FLIGHT_OR_DONE:
        return False
    else:  # failed, superseded or closed earlier, and the same commit is back: run it again
        run_id = existing.id
        for name, value in runs.RERUN_RESET.items():
            setattr(existing, name, value)
        existing.head_updated_at = stamp
        existing.repo_private = event.repo_private

    if has_live_job(session, run_id):
        logger.info("job_already_live", run_id=run_id)
        return True
    payload = ReviewJobPayload.from_event(event, run_id)
    session.add(
        Job(kind=REVIEW_PR, payload=payload.model_dump(), max_attempts=settings.job_max_attempts)
    )
    return True


def enqueue_confirm(session: Session, payload: ConfirmJobPayload, settings: Settings) -> bool:
    """Queue a /confirm for the PR's held run. Adds a row but does NOT commit (same transaction as
    the delivery record). Returns False, adding nothing, when no run of this PR is waiting.

    The payload's run_id is re-checked here against the database: the webhook never trusts the
    comment for anything but "who" and "which PR".
    """
    if payload.command != "review" and payload.target_comment_id is None:  # a HELD review
        run = runs.get_awaiting_for_pr(session, payload.repo_full_name, payload.number)
        if run is None or run.id != payload.run_id:
            return False
    session.add(
        Job(
            kind=CONFIRM_REVIEW,
            payload=payload.model_dump(),
            max_attempts=settings.job_max_attempts,
        )
    )
    return True


def enqueue_rerun(
    session: Session,
    run: ReviewRun,
    payload: ConfirmJobPayload,
    base_sha: str | None,
    settings: Settings,
) -> bool:
    """/review by an allowed maintainer: bring a failed, superseded or skipped run back and queue
    its review job. False (nothing queued) when the run is not in such a state any more."""
    if not runs.requeue(session, run.id):
        return False
    if has_live_job(session, run.id):
        session.commit()
        logger.info("job_already_live", run_id=run.id)
        return True
    job = ReviewJobPayload(
        run_id=run.id,
        installation_id=payload.installation_id,
        owner=payload.owner,
        repo=payload.repo,
        number=payload.number,
        head_sha=run.head_sha,
        repo_private=run.repo_private,
        base_sha=base_sha,
    )
    session.add(
        Job(kind=REVIEW_PR, payload=job.model_dump(), max_attempts=settings.job_max_attempts)
    )
    session.commit()
    return True

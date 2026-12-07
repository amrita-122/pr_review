"""A failure after a run reached a resting state must not move it backwards (audit, Branch 2)."""

import pytest
from sqlalchemy.orm import Session

from app.db import runs


def make(db: Session, status: str) -> None:
    runs.create_queued(
        db, run_id="r1", repo="o/r", pr_number=1, head_sha="a" * 40, prompt_version="v", model="m"
    )
    run = runs.get_run(db, "r1")
    assert run is not None
    run.status = status
    db.commit()


def status(db: Session) -> str:
    db.expire_all()
    run = runs.get_run(db, "r1")
    assert run is not None
    return run.status


SETTLED = [runs.OK, runs.AWAITING_CONFIRMATION, runs.CONFIRMING, runs.EXPIRED, runs.CLOSED]


@pytest.mark.parametrize("settled", SETTLED)
def test_a_retry_never_requeues_a_run_that_already_settled(
    db_session: Session, settled: str
) -> None:
    """E.g. the job deadline hits after the review was posted (closing fixed threads), or while the
    'pending' comment is being written: the retry must not pay for the review again."""
    make(db_session, settled)
    runs.set_retrying(db_session, "r1", error="TimeoutError", reason="timeout")
    assert status(db_session) == settled


@pytest.mark.parametrize(
    "settled", [runs.OK, runs.AWAITING_CONFIRMATION, runs.EXPIRED, runs.CLOSED]
)
def test_giving_up_never_marks_a_settled_run_failed(db_session: Session, settled: str) -> None:
    make(db_session, settled)
    assert runs.finish_run(db_session, "r1", status=runs.FAILED, error="x") is False
    assert status(db_session) == settled


@pytest.mark.parametrize("live", [runs.QUEUED, runs.RUNNING])
def test_a_live_run_still_fails_and_retries_as_before(db_session: Session, live: str) -> None:
    make(db_session, live)
    runs.set_retrying(db_session, "r1", error="e", reason="github")
    assert status(db_session) == runs.QUEUED
    assert runs.finish_run(db_session, "r1", status=runs.FAILED, error="e") is True
    assert status(db_session) == runs.FAILED


def test_ok_still_finishes_a_confirming_run(db_session: Session) -> None:
    make(db_session, runs.CONFIRMING)
    assert runs.finish_run(db_session, "r1", status=runs.OK) is True
    assert status(db_session) == runs.OK


def test_confirm_keeps_the_records_of_private_and_architecture_findings(
    db_session: Session,
) -> None:
    """/confirm saves the confirmed findings. It must not erase what went to the private channel
    or the architecture notes: the next push would send a duplicate advisory and repeat notes."""
    from sqlalchemy import select

    from app.db.models import FindingRow
    from app.review.schemas import Category, Finding, Severity
    from app.review.visibility import PRIVATE_DELIVERED

    make(db_session, runs.CONFIRMING)
    sent = Finding(
        file_path="a.py", line=3, severity=Severity.HIGH, category=Category.AUTHZ,
        title="t", rationale="r",
    )  # fmt: skip
    runs.save_findings(db_session, "r1", [], [(sent, PRIVATE_DELIVERED)])
    runs.save_architecture_rows(db_session, "r1", [("lib.py", "medium", "Note", runs.ARCH_NOTE)])
    held = sent.model_copy(update={"severity": Severity.CRITICAL, "line": 5})

    runs.save_findings(db_session, "r1", [held], [], keep_private_and_notes=True)

    rows = db_session.scalars(select(FindingRow).where(FindingRow.run_id == "r1")).all()
    kinds = sorted((r.category, r.drop_reason or "posted") for r in rows)
    assert kinds == sorted(
        [("architecture", runs.ARCH_NOTE), ("authz", "posted"), ("authz", PRIVATE_DELIVERED)]
    )

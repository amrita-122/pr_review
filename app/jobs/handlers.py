"""The review job: fetch the PR, review it, post ONE review.

`run_review_job` is called by the worker (app/jobs/worker.py) and RAISES a classified JobFailure on
any failure; the worker decides about retries. It is safe to run twice for the same run: it will
not post a second review (see _post_once), and it will not post for a superseded run.
"""

from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import partial
from typing import Any

import httpx
import structlog
from langchain_core.callbacks import BaseCallbackHandler, UsageMetadataCallbackHandler
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import runs
from app.db.runs import AGENT_NOTE, ARCH_NOTE
from app.db.session import get_session
from app.diff.filters import skip_reason
from app.diff.parse import DiffParseError, ParsedFile, parse_patch
from app.github.advisories import create_draft_advisory
from app.github.auth import (
    get_app_bot_login,
    get_installation_token,
    invalidate_installation_token,
)
from app.github.client import (
    ReviewComment,
    changed_files_between,
    create_check_run,
    get_collaborator_permission,
    get_pr_head,
    get_pr_refs,
    list_pr_files,
    post_pr_comment,
    post_review,
    reply_to_review_comment,
    resolve_review_thread,
    review_exists,
)
from app.github.context import fetch_context_files
from app.github.repo_config import IGNORED_REASON, RepoConfig, fetch_repo_config
from app.github.snapshot import TarballCaps, fetch_snapshot
from app.jobs.errors import GITHUB, MODEL, JobFailure, classify
from app.jobs.payload import ConfirmJobPayload, ReviewJobPayload
from app.jobs.queue import enqueue_rerun
from app.review.agent import Investigator
from app.review.agent import build_investigator as make_investigator
from app.review.aggregate import MERGED, OVER_CAP
from app.review.architecture import (
    ArchitectureFinding,
    ArchitectureReviewer,
    make_architecture_reviewer,
    validate_architecture,
)
from app.review.checkpoint import delete_thread, open_checkpointer
from app.review.context import candidate_paths
from app.review.cost import cost_from_metadata
from app.review.dedupe import ALREADY_POSTED, KnownFinding, is_repeat_of
from app.review.graph import ReviewLimits, ReviewOutcome, resume_review, review_diff
from app.review.llm import Reviewer, build_chat_model, build_review_setup, load_prompt
from app.review.render import (
    render_architecture_notes,
    render_check_output,
    render_comment,
    render_confirmed_summary,
    render_fallback_summary,
    render_summary,
)
from app.review.repo import DirSnapshot, SnapshotCaps
from app.review.schemas import Finding, Severity
from app.review.triage import Triager
from app.review.validate import Dropped
from app.review.visibility import (
    PRIVATE_DELIVERED,
    PRIVATE_FAILED,
    PRIVATE_SEVERITIES,
    divert,
)

logger = structlog.get_logger()

FAILURE_COMMENT = "Review failed. Push a new commit to try again."
BUDGET_COMMENT = "Review skipped: the daily review budget is used up. Push again tomorrow."
EXPIRED_COMMENT = (
    "Held findings expired without a maintainer's confirmation and were not posted. "
    "Push a new commit to run the review again."
)


DISMISSED_REPLY = "Marked as a false positive by a maintainer. This thread is resolved."
DISMISSED_HOLD_COMMENT = "A maintainer dismissed the held findings. They were not posted."
NOT_ALLOWED_COMMENT = "Only a collaborator with write access can confirm a held review."
AUTHOR_COMMENT = "The author of a pull request cannot confirm their own review."
REVIEW_AUTHOR_COMMENT = "The author of a pull request cannot re-run its review."
REVIEW_NOT_ALLOWED_COMMENT = "Only a collaborator with write access can re-run a review."
MAX_REFUSAL_REPLIES_PER_RUN = 3  # many different people refused: stop answering, never reply-spam


async def _refuse(payload: ConfirmJobPayload, token: str, text: str) -> None:
    """Remember the refusal (so the webhook ignores repeats) and answer ONCE per person, with a
    cap per run. Best effort: a failed reply changes nothing."""
    run_id, login = payload.run_id, payload.commenter_login
    if not _critical(lambda s: runs.record_denial(s, run_id, login)):
        return
    if _critical(lambda s: runs.denial_count(s, run_id)) > MAX_REFUSAL_REPLIES_PER_RUN:
        return
    try:
        await post_pr_comment(token, payload.owner, payload.repo, payload.number, text)
    except Exception as exc:
        logger.warning("refusal_reply_not_posted", error=type(exc).__name__)


def pending_comment(held: int, severities: frozenset[Severity], public: bool = False) -> str:
    """Static text. It carries a count and our own severity names, never anything from the PR.
    On a public repo it names neither (ADR 0008): "critical" is exactly what must not leak."""
    if public:
        return (
            "Part of this review is pending. A maintainer with write access can reply `/confirm`."
        )
    names = "/".join(sorted(s.value for s in severities))
    what = f"{held} {names} finding(s)" if held > 0 else f"{names.capitalize()} finding(s)"
    return (
        f"{what} pending. The review is held until a maintainer with write access "
        "replies `/confirm`."
    )


def build_reviewers() -> Mapping[str, Reviewer]:
    """The one place the job creates the real models. Tests replace this with a fake."""
    return build_review_setup(get_settings()).reviewers


def build_architect() -> ArchitectureReviewer | None:
    """The architecture agent's model, or None while it is off (the default)."""
    settings = get_settings()
    if not settings.architecture_agent_enabled:
        return None
    return make_architecture_reviewer(
        build_chat_model(settings),
        prompt=load_prompt(settings.architecture_prompt_version),
        timeout_seconds=settings.model_timeout_seconds,
    )


def build_investigator() -> Investigator | None:
    """The investigator agent (ADR 0013), or None while it is off (the default)."""
    settings = get_settings()
    return make_investigator(settings) if settings.agent_enabled else None


async def load_snapshot(
    payload: ReviewJobPayload, token: str, settings: Settings, repo_config: RepoConfig
) -> DirSnapshot | None:
    """The repository at the PR's head, read-only and in memory; None on any failure (logged)."""
    caps = TarballCaps(
        max_download_bytes=settings.snapshot_max_download_bytes,
        max_decompressed_bytes=settings.snapshot_max_decompressed_bytes,
        max_members=settings.snapshot_max_members,
        timeout_seconds=settings.snapshot_timeout_seconds,
        files=SnapshotCaps(
            max_files=settings.snapshot_max_files,
            max_file_bytes=settings.snapshot_max_file_bytes,
            max_total_bytes=settings.snapshot_max_total_bytes,
        ),
    )
    return await fetch_snapshot(
        token,
        payload.owner,
        payload.repo,
        payload.head_sha,
        caps=caps,
        ignore=repo_config.ignores,
    )


def build_triager() -> Triager | None:
    """The cheap-model triager, or None when triage is off (the default)."""
    return build_review_setup(get_settings()).triager


def review_marker(run_id: str, *, held: bool = False) -> str:
    """Hidden marker in our own review body: how a retry recognises a review it already posted.
    The follow-up review of confirmed findings has its own marker (neither contains the other)."""
    return f"<!-- review-run:{run_id}:held -->" if held else f"<!-- review-run:{run_id} -->"


def _critical[T](fn: Callable[[Session], T]) -> T:
    """A state change the job depends on. If the database fails, the job fails (and is retried)."""
    with get_session() as session:
        return fn(session)


def _record(action: str, fn: Callable[[Session], None]) -> None:
    """Bookkeeping (findings, usage). Must never break or hide a review."""
    try:
        with get_session() as session:
            fn(session)
    except Exception as exc:
        logger.warning("run_record_failed", action=action, error=type(exc).__name__)


def _bind_context(payload: ReviewJobPayload) -> None:
    # Adds to the worker's context (job_id) instead of replacing it: the job runs in its own task,
    # which got a copy, so nothing leaks into the next job.
    structlog.contextvars.bind_contextvars(
        run_id=payload.run_id,
        repo=payload.repo_full_name,
        pr_number=payload.number,
        head_sha=payload.head_sha,
    )


def _invalidate_on_401(exc: BaseException, installation_id: int) -> None:
    """A 401 means our cached installation token died early: drop it so the next call mints one."""
    if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 401:
        invalidate_installation_token(installation_id)


async def run_review_job(payload: ReviewJobPayload) -> str:
    """Review one PR head. Returns "posted", "pending" (held), "already_posted", "superseded" or
    "already_handled"; raises JobFailure."""
    _bind_context(payload)
    settings = get_settings()
    usage_handler = UsageMetadataCallbackHandler()
    try:
        return await _run(payload, settings, usage_handler)
    except Exception as exc:
        failure = classify(exc)
        _invalidate_on_401(exc, payload.installation_id)
        # No traceback and no exception text: both can carry URLs or secrets.
        logger.warning(
            "job_attempt_failed",
            reason=failure.reason,
            transient=failure.transient,
            error=failure.message,
        )
        raise failure from None
    finally:
        usage, cost = cost_from_metadata(usage_handler.usage_metadata, settings.price_table)
        _record(
            "usage",
            lambda s: runs.add_usage(
                s,
                payload.run_id,
                tokens_in=usage.tokens_in,
                tokens_out=usage.tokens_out,
                cost_usd=cost,
            ),
        )
        logger.info(
            "attempt_finished",
            tokens_in=usage.tokens_in,
            tokens_out=usage.tokens_out,
            cost_usd=str(cost),
        )


@asynccontextmanager
async def _checkpointer_scope(settings: Settings) -> AsyncIterator[Any]:
    """The checkpointer while human confirmation is on, otherwise None (graph runs as before)."""
    if not settings.confirmation_enabled:
        yield None
        return
    async with open_checkpointer(settings) as saver:
        yield saver


async def _post_pending_comment(
    run_id: str,
    installation_id: int,
    repo_full_name: str,
    number: int,
    held: int,
    settings: Settings,
) -> bool:
    """Claim the right to announce the hold, then post it. If the POST fails the claim is given
    back, so the next sweep tries again: a held review nobody was told about is a lost review.
    True = posted (or someone else already did)."""
    if not _critical(lambda s: runs.claim_pending_comment(s, run_id)):
        return True
    try:
        owner, _, repo = repo_full_name.partition("/")
        token = await get_installation_token(installation_id)
        run = _critical(lambda s: runs.get_run(s, run_id))
        public = run is None or run.repo_private is not True  # unknown is public
        text = pending_comment(held, settings.held_severities, public)
        await post_pr_comment(token, owner, repo, number, text)
    except Exception as exc:
        logger.warning("pending_comment_not_posted", error=type(exc).__name__)
        _invalidate_on_401(exc, installation_id)
        _critical(lambda s: runs.release_pending_comment(s, run_id))
        return False
    except BaseException:
        # Cancelled (job deadline, shutdown) mid-post: give the claim back too, or no sweep would
        # ever announce this hold. At worst the comment is posted twice; never zero times.
        _critical(lambda s: runs.release_pending_comment(s, run_id))
        raise
    return True


async def _announce_pending(payload: ReviewJobPayload, held: int, settings: Settings) -> str:
    """The review is held. Record it and say so. Never raises after the hold is recorded:
    a failed comment must not re-run the (paid) review; the sweep retries the comment."""
    run_id = payload.run_id
    if not _critical(
        lambda s: runs.mark_awaiting(s, run_id, installation_id=payload.installation_id, held=held)
    ):
        return "superseded"  # a newer push replaced this run while it was reviewing
    logger.info("review_held", held=held)
    run = _critical(lambda s: runs.get_run(s, run_id))
    count = run.held_count if run is not None else held
    await _post_pending_comment(
        run_id, payload.installation_id, payload.repo_full_name, payload.number, count, settings
    )
    return "pending"


async def announce_unannounced_holds(settings: Settings) -> int:
    """Housekeeping: re-send the 'pending' comment for held runs whose first attempt failed.
    Returns how many were posted."""
    if not settings.confirmation_enabled:
        return 0
    posted = 0
    due = _critical(lambda s: runs.list_unannounced(s))
    for run_id, repo_full_name, number, installation_id, held in due:
        if await _post_pending_comment(
            run_id, installation_id, repo_full_name, number, held, settings
        ):
            posted += 1
    return posted


async def _drop_superseded_holds(saver: Any, payload: ReviewJobPayload) -> None:
    """Checkpoints hold source code: remove those of held runs a newer push replaced."""
    stale = _critical(
        lambda s: runs.list_superseded_holds(s, payload.repo_full_name, payload.number)
    )
    for stale_id in stale:
        await delete_thread(saver, stale_id)


async def _run(
    payload: ReviewJobPayload, settings: Settings, usage_handler: UsageMetadataCallbackHandler
) -> str:
    run_id = payload.run_id
    # A retry of a job whose review already paused (or finished) must not start the review again.
    current = _critical(lambda s: runs.get_run(s, run_id))
    if current is not None and current.repo_private != payload.repo_private:
        # An earlier attempt learnt the repository's visibility changed (ADR 0008): use that.
        payload = payload.model_copy(update={"repo_private": current.repo_private})
    if current is not None and current.status == runs.AWAITING_CONFIRMATION:
        return await _announce_pending(payload, 0, settings)
    if current is not None and current.status in (
        runs.CONFIRMING,
        runs.EXPIRED,
        runs.CLOSED,
        runs.OK,
    ):
        logger.info("run_skipped", reason=f"already {current.status}")
        return "already_handled"
    if not _critical(
        lambda s: runs.mark_running(
            s, run_id, prompt_version=settings.prompt_version, model=settings.model_review
        )
    ):
        logger.info("run_skipped", reason="superseded or missing")
        return "superseded"

    if await _over_daily_budget(payload, settings):
        return "skipped_budget"

    token = await get_installation_token(payload.installation_id)
    repo_config = await fetch_repo_config(token, payload.owner, payload.repo, payload.base_sha)
    files = await list_pr_files(
        token, payload.owner, payload.repo, payload.number, settings.max_listed_pages
    )

    parsed_files: dict[str, ParsedFile] = {}
    skipped: list[tuple[str, str]] = []
    if files.truncated:
        skipped.append(("(more files)", "PR has more files than the listing limit"))
    for changed in files:
        reason = skip_reason(changed.filename, changed.status) or changed.skip_reason
        if reason is None and repo_config.ignores(changed.filename):
            reason = IGNORED_REASON
        if reason is None and changed.patch is not None:
            try:
                parsed_files[changed.filename] = parse_patch(changed.filename, changed.patch)
            except DiffParseError:
                reason = "could not parse patch"
        if reason is not None:
            skipped.append((changed.filename, reason))
            logger.info("file_skipped", file=changed.filename, reason=reason)

    if _critical(lambda s: runs.is_superseded(s, run_id)):  # don't pay for a stale review
        return "superseded"

    # Findings already commented on this PR by earlier pushes are not posted again.
    known = tuple(
        KnownFinding(file=f, category=c, line=n, private=p)
        for f, c, n, p in _critical(
            lambda s: runs.list_known_findings(s, payload.repo_full_name, payload.number, run_id)
        )
    )
    review_files, incremental_note = await _incremental_scope(
        payload, token, parsed_files, settings
    )
    # Investigator (ADR 0013): no snapshot = no investigator; the per-file review runs either way.
    investigator = build_investigator()
    snapshot = None
    if investigator is not None and review_files:
        snapshot = await load_snapshot(payload, token, settings, repo_config)
    async with _checkpointer_scope(settings) as saver:
        if saver is not None:
            await _drop_superseded_holds(saver, payload)
        all_reviewers = build_reviewers()
        if isinstance(all_reviewers, Mapping):  # (tests may supply one bare reviewer)
            chosen = repo_config.choose_agents(list(all_reviewers))
            all_reviewers = {name: all_reviewers[name] for name in chosen}
        outcome = await review_diff(
            review_files,
            all_reviewers,
            repo_config.tighten(ReviewLimits.from_settings(settings)),
            triager=build_triager(),
            run_name=f"review {payload.repo_full_name}#{payload.number}",
            metadata={
                "repo": payload.repo_full_name,
                "pr_number": str(payload.number),
                "head_sha": payload.head_sha,
                "prompt_version": settings.prompt_version,
                "model": settings.model_review,
                "run_id": run_id,
            },
            callbacks=[usage_handler],
            hold_severities=settings.held_severities if saver is not None else frozenset(),
            checkpointer=saver,
            thread_id=run_id if saver is not None else None,
            pre_skipped=skipped,
            known=known,
            public=payload.is_public,
            investigator=investigator if snapshot is not None else None,
            repo=snapshot,
        )
        private_dropped = await _deliver_private(payload, token, outcome, settings)
        dropped = outcome.dropped + private_dropped
        notes, arch_rows = await _architecture_step(
            payload,
            token,
            parsed_files,
            outcome,
            private_dropped,
            settings,
            snapshot,
            callbacks=[usage_handler],
        )
        notes = [*notes, *incremental_note]
        if outcome.pending:
            # The held findings are neither saved nor posted until confirmed. The rest of the
            # review is NOT held (ADR 0007, amended): it goes out now, once.
            _record("findings", lambda s: runs.save_findings(s, run_id, outcome.findings, dropped))
            _record("architecture", lambda s: runs.save_architecture_rows(s, run_id, arch_rows))
            if outcome.findings or notes:
                summary, comments = _render(
                    outcome, held=outcome.pending, public=payload.is_public, notes=notes
                )
                if await _post_once(payload, token, summary, comments) == "superseded":
                    await delete_thread(saver, run_id)
                    return "superseded"
            result = await _announce_pending(payload, outcome.pending, settings)
            if result == "superseded":
                await delete_thread(saver, run_id)
            return result

    if outcome.failed and not outcome.reviewed:
        # Every file we tried to review failed: there is nothing to report. Retry later (and after
        # the last attempt the PR gets the short failure notice) instead of posting an empty review.
        raise JobFailure(MODEL, True, "every file failed review")

    _record("findings", lambda s: runs.save_findings(s, run_id, outcome.findings, dropped))
    _record("architecture", lambda s: runs.save_architecture_rows(s, run_id, arch_rows))
    summary, comments = _render(outcome, public=payload.is_public, notes=notes)
    result = await _post_once(payload, token, summary, comments)
    if result == "posted" and settings.check_run_enabled:
        await _post_check_run(payload, token, outcome)
    if result != "superseded":
        _critical(lambda s: runs.finish_run(s, run_id, status=runs.OK))
    if result == "posted":
        await _close_fixed_findings(payload, token, outcome)
    return result


FIXED_REPLY = "Fixed in `{sha}`. This thread is resolved; reopen it if the problem is still there."


async def _close_fixed_findings(
    payload: ReviewJobPayload, token: str, outcome: ReviewOutcome
) -> None:
    """Answer and resolve the threads of earlier findings this push no longer reproduces (10.16).

    Conservative on purpose: a model that stays silent is weak evidence, so nothing is closed
    unless this review was complete (no failed files) and covered the finding's file. Comments
    are never deleted or edited. Best effort: a failure here never fails the review job.
    """
    if outcome.failed:
        return
    run_id = payload.run_id
    try:
        prior = _critical(
            lambda s: runs.list_open_findings(s, payload.repo_full_name, payload.number, run_id)
        )
        present = [
            *outcome.findings,
            *outcome.held,
            *outcome.private,
            *(finding for finding, _ in outcome.dropped),
        ]
        sha = payload.head_sha
        for finding_id, file, category, line, comment_id in prior:
            if file not in outcome.reviewed:
                continue  # skipped, over a limit, or not in this push: no evidence either way
            if is_repeat_of(KnownFinding(file=file, category=category, line=line), present):
                continue
            if not _critical(lambda s, fid=finding_id: runs.claim_fixed(s, fid, sha[:12])):  # type: ignore[misc]
                continue
            if comment_id is None:
                continue  # we never learned GitHub's id: recorded as fixed, nothing to answer
            try:
                await reply_to_review_comment(
                    token,
                    payload.owner,
                    payload.repo,
                    payload.number,
                    comment_id,
                    FIXED_REPLY.format(sha=sha[:7]),
                )
                await resolve_review_thread(
                    token, payload.owner, payload.repo, payload.number, comment_id
                )
            except Exception as exc:
                logger.warning("fixed_reply_failed", error=type(exc).__name__)
                _critical(lambda s, fid=finding_id: runs.release_fixed(s, fid))  # type: ignore[misc]
    except Exception as exc:  # the review itself is already posted
        logger.warning("close_fixed_findings_failed", error=type(exc).__name__)


async def _post_once(
    payload: ReviewJobPayload,
    token: str,
    summary: str,
    comments: list[ReviewComment],
    *,
    held: bool = False,
) -> str:
    """Post the review unless it is stale or was already posted. Never posts twice."""
    run_id = payload.run_id
    # Authoritative staleness check: ask GitHub for the PR's CURRENT head right before posting.
    # (The database flag can lag behind by a few seconds; this closes that race.)
    current, private_now = await get_pr_head(token, payload.owner, payload.repo, payload.number)
    if current != payload.head_sha or _critical(lambda s: runs.is_superseded(s, run_id)):
        _critical(lambda s: runs.mark_superseded(s, run_id))
        logger.info("run_superseded_before_post")
        return "superseded"
    if payload.repo_private is True and private_now is not True:
        # ADR 0008: the repository was made public after this review was decided as private, so
        # what it would post was never checked for a public page. Record it and let the retry
        # redo the diversion with the repository treated as public. Nothing is posted now.
        _critical(lambda s: runs.set_repo_private(s, run_id, private_now))
        logger.warning("repo_visibility_changed_before_post")
        raise JobFailure(GITHUB, True, "repository visibility changed")

    run = _critical(lambda s: runs.get_run(s, run_id))
    marker = review_marker(run_id, held=held)
    done_at = None if run is None else (run.held_posted_at if held else run.posted_at)
    if done_at is not None:
        return "already_posted"
    author = await get_app_bot_login()
    if await review_exists(
        token, payload.owner, payload.repo, payload.number, payload.head_sha, marker, author=author
    ):
        # A previous attempt posted, then died before recording it.
        _critical(lambda s: runs.mark_posted(s, run_id, held=held))
        logger.info("review_already_on_github")
        return "already_posted"

    body = f"{summary}\n\n{marker}"
    args = (token, payload.owner, payload.repo, payload.number, payload.head_sha)
    try:
        posted = await post_review(*args, body, comments)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 422 or not comments:
            raise
        # GitHub rejects the WHOLE review if one comment can't be placed. Never lose the review.
        logger.warning("inline_comments_rejected_posting_summary_only")
        if await review_exists(*args, marker, author=author):  # never post a second review
            _critical(lambda s: runs.mark_posted(s, run_id, held=held))
            return "already_posted"
        fallback = render_fallback_summary(summary, [(c.path, c.line, c.body) for c in comments])
        posted = await post_review(*args, f"{fallback}\n\n{marker}", [])
    _critical(lambda s: runs.mark_posted(s, run_id, held=held))
    _record(
        "github_ids",
        lambda s: runs.save_github_ids(
            s,
            run_id,
            review_id=posted.id,
            comments=[
                (c.path, c.placed_line, c.id, c.node_id)
                for c in posted.comments
                if c.placed_line is not None
            ],
        ),
    )
    return "posted"


def to_review_comment(f: Finding) -> ReviewComment:
    """A finding as GitHub's comment payload: a range only when start_line is set (and earlier)."""
    ranged = f.start_line is not None and f.start_line < f.line
    return ReviewComment(
        path=f.file_path,
        line=f.line,
        body=render_comment(f),
        side=f.side,
        start_line=f.start_line if ranged else None,
        start_side=f.side if ranged else None,
    )


def _render(
    outcome: ReviewOutcome,
    held: int = 0,
    public: bool = False,
    notes: list[str] | None = None,
) -> tuple[str, list[ReviewComment]]:
    """Review text from an outcome. `outcome.skipped` already includes the pre-graph skips."""
    overflow = sum(reason == OVER_CAP for _, reason in outcome.dropped)
    repeated = sum(reason == ALREADY_POSTED for _, reason in outcome.dropped)
    merged = sum(reason == MERGED for _, reason in outcome.dropped)
    summary = render_summary(
        len(outcome.reviewed),
        outcome.findings,
        outcome.skipped,
        overflow=overflow,
        merged=merged,
        failed=len(outcome.failed),
        held=held,
        repeated=repeated,
        public=public,
        notes=notes,
    )
    comments = [to_review_comment(f) for f in outcome.findings]
    return summary, comments


async def _post_check_run(payload: ReviewJobPayload, token: str, outcome: ReviewOutcome) -> None:
    """ADR 0010. Best effort: the review is already posted, so nothing here may fail the job."""
    try:
        output = render_check_output(outcome.findings, public=payload.is_public)
        await create_check_run(token, payload.owner, payload.repo, payload.head_sha, output)
    except Exception as exc:
        logger.warning("check_run_not_created", error=type(exc).__name__)


async def _incremental_scope(
    payload: ReviewJobPayload,
    token: str,
    parsed_files: dict[str, ParsedFile],
    settings: Settings,
) -> tuple[dict[str, ParsedFile], list[str]]:
    """10.31: the files to review, and a summary line saying so when that is fewer than all.

    Only when enabled, and only when the PR's previous reviewed commit is known and GitHub can say
    what changed since (`changed_files_between`). Anything uncertain reviews everything."""
    if not settings.incremental_review_enabled:
        return parsed_files, []
    previous = _critical(
        lambda s: runs.last_reviewed_head(s, payload.repo_full_name, payload.number, payload.run_id)
    )
    if previous is None or previous == payload.head_sha:
        return parsed_files, []
    changed = await changed_files_between(
        token, payload.owner, payload.repo, previous, payload.head_sha
    )
    if changed is None:
        return parsed_files, []
    narrowed = {path: parsed for path, parsed in parsed_files.items() if path in changed}
    logger.info("incremental_scope", total=len(parsed_files), reviewed=len(narrowed))
    note = "Incremental review: only files changed since the last reviewed commit were examined."
    return narrowed, [note]


async def _over_daily_budget(payload: ReviewJobPayload, settings: Settings) -> bool:
    """10.34: when today's spend has reached MAX_COST_PER_DAY_USD, say so once and skip the run.

    Checked BEFORE any model call. A run that is already past this point is allowed to finish, so
    the real total can exceed the cap by at most the runs in flight. The notice is static text.
    """
    cap = settings.max_cost_per_day_usd
    if cap <= 0:
        return False
    spent = _critical(lambda s: runs.cost_since(s, runs.day_start(datetime.now(UTC))))
    if spent < Decimal(str(cap)):
        return False
    logger.warning("daily_budget_reached", spent_usd=float(spent), cap_usd=cap)
    _critical(lambda s: runs.finish_run(s, payload.run_id, status=runs.SKIPPED))
    try:
        token = await get_installation_token(payload.installation_id)
        await post_pr_comment(token, payload.owner, payload.repo, payload.number, BUDGET_COMMENT)
    except Exception as exc:
        _invalidate_on_401(exc, payload.installation_id)
        logger.warning("budget_notice_not_posted", error=type(exc).__name__)
    return True


async def post_failure_notice(payload: ReviewJobPayload) -> None:
    """One short static comment after the final failure. Best effort: never raises.

    Static text only: no exception message, no stack trace, nothing from the PR.
    """
    try:
        if not _critical(lambda s: runs.claim_failure_comment(s, payload.run_id)):
            return  # already posted once, or the run was superseded
        token = await get_installation_token(payload.installation_id)
        await post_pr_comment(token, payload.owner, payload.repo, payload.number, FAILURE_COMMENT)
    except Exception as exc:
        _invalidate_on_401(exc, payload.installation_id)
        logger.warning("failure_notice_not_posted", error=type(exc).__name__)


async def run_confirm_job(payload: ConfirmJobPayload) -> str:
    try:
        return await _confirm(payload)
    except Exception as exc:
        _invalidate_on_401(exc, payload.installation_id)
        raise


async def _rerun(payload: ConfirmJobPayload, token: str, settings: Settings) -> str:
    """/review from an allowed maintainer: queue the PR's failed, superseded or skipped review
    again. Only when the run is still for the PR's CURRENT head (a newer push has its own run)."""
    head, base = await get_pr_refs(token, payload.owner, payload.repo, payload.number)
    run = _critical(lambda s: runs.get_run(s, payload.run_id))
    if run is None or run.head_sha != head:
        logger.info("review_command_ignored", reason="not_current_head")
        return "ignored"
    queued = _critical(lambda s: enqueue_rerun(s, run, payload, base, settings))
    logger.info("review_command", queued=queued)
    return "requeued" if queued else "ignored"


async def _confirm(payload: ConfirmJobPayload) -> str:
    run_id = payload.run_id
    structlog.contextvars.bind_contextvars(run_id=run_id, pr_number=payload.number)
    settings = get_settings()

    # 0. Nobody confirms their own review, whatever their permission (the author is the party
    # the findings are about). Checked before any permission lookup.
    if payload.author_login is not None and payload.author_login.lower() == (
        payload.commenter_login.lower()
    ):
        logger.info("confirm_ignored", reason="author")
        text = REVIEW_AUTHOR_COMMENT if payload.command == "review" else AUTHOR_COMMENT
        await _refuse(payload, await get_installation_token(payload.installation_id), text)
        return "ignored"

    # 1. Permission, asked of GitHub (the comment's own author_association is only a hint).
    token = await get_installation_token(payload.installation_id)
    permission = await get_collaborator_permission(
        token, payload.owner, payload.repo, payload.commenter_login
    )
    if not is_allowed(permission):
        logger.info("confirm_ignored", reason="not_allowed")
        denied = REVIEW_NOT_ALLOWED_COMMENT if payload.command == "review" else NOT_ALLOWED_COMMENT
        await _refuse(payload, token, denied)
        return "ignored"  # not an error: a retry would not change the answer

    if payload.command == "review":
        return await _rerun(payload, token, settings)

    if payload.command == "dismiss":
        return await _dismiss(payload, token, settings)

    # 2. Claim: awaiting_confirmation -> confirming, atomically. Losing is not a failure.
    if not _critical(
        lambda s: runs.claim_confirmation(
            s, run_id, login=payload.commenter_login, now=datetime.now(UTC)
        )
    ):
        logger.info("confirm_ignored", reason="not_claimable")
        return "ignored"

    run = _critical(lambda s: runs.get_run(s, run_id))
    if run is None:
        return "ignored"
    review = ReviewJobPayload(
        run_id=run_id,
        installation_id=payload.installation_id,
        owner=payload.owner,
        repo=payload.repo,
        number=payload.number,
        head_sha=run.head_sha,
        repo_private=run.repo_private,
    )

    public = run.repo_private is not True  # unknown is public: the safe side

    # 3. A retry after a post that succeeded: do not resume a finished thread.
    # Two shapes of held run: the rest of the review went out BEFORE the hold was recorded
    # (10.8: posted_at < awaiting_since), or nothing did and the whole review waits for /confirm.
    follow_up = (
        run.posted_at is not None
        and run.awaiting_since is not None
        and run.posted_at < run.awaiting_since
    )
    if (run.held_posted_at if follow_up else run.posted_at) is not None:
        _critical(lambda s: runs.finish_run(s, run_id, status=runs.OK))
        async with open_checkpointer(settings) as saver:
            await delete_thread(saver, run_id)
        return "already_posted"

    # 4. Resume the held graph from Postgres. Nothing calls the model.
    async with open_checkpointer(settings) as saver:
        outcome = await resume_review(
            run_id,
            build_reviewers(),
            ReviewLimits.from_settings(settings),
            settings.held_severities,
            saver,
            approved=True,
        )
        private_rows: list[Dropped] = []
        if public:
            # The findings were diverted when the review ran, maybe while the repository was still
            # private (a hold lasts up to days). Divert again for a public page (ADR 0008).
            kept, newly_private = divert(outcome.findings, public=True)
            if newly_private:
                outcome = replace(outcome, findings=kept, private=newly_private)
                private_rows = await _deliver_private(review, token, outcome, settings)

        # The held findings are only now final: record them (posted or not is set when posted).
        # After a first review (10.8) only the held severities are replaced: the others keep
        # their rows and GitHub ids.
        held_names = frozenset(s.value for s in settings.held_severities)
        _record(
            "findings",
            lambda s: runs.save_findings(
                s,
                run_id,
                [f for f in outcome.findings if not follow_up or f.severity.value in held_names],
                ([] if follow_up else outcome.dropped) + private_rows,
                replace_severities=held_names if follow_up else None,
                keep_private_and_notes=True,
            ),
        )

        # 5. Render, 6. post once (re-checks head SHA and the marker). When the rest of the review
        # already went out (10.8), only the confirmed findings are posted, as a follow-up review.
        if follow_up:
            confirmed = [f for f in outcome.findings if f.severity in settings.held_severities]
            summary = render_confirmed_summary(confirmed, public)
            comments = [to_review_comment(f) for f in confirmed]
        else:
            summary, comments = _render(outcome, public=public)
        result = await _post_once(review, token, summary, comments, held=follow_up)

        # 7. Finish. _post_once already marked a superseded run.
        if result != "superseded":
            _critical(lambda s: runs.finish_run(s, run_id, status=runs.OK))

        # 8. The checkpoint holds source code: delete it in every end state.
        await delete_thread(saver, run_id)
    return result


def is_allowed(permission: str | None) -> bool:
    """Fail closed: only admin and write may confirm. Everything else, including None, may not."""
    return permission in {"admin", "write"}


async def expire_pending_reviews(
    settings: Settings,
    now: datetime | None = None,
    open_saver: Callable[[Settings], AbstractAsyncContextManager[Any]] = open_checkpointer,
) -> int:
    """Fail closed: held reviews nobody confirmed in time are dropped, never posted.

    Per run: expire (atomic, loses to a confirm that got there first) -> delete the checkpoint
    (it holds source code) -> ONE static comment. Best effort per run: one failure must not stop
    the others. Returns how many runs expired.
    """
    if not settings.confirmation_enabled:
        return 0
    cutoff = (now or datetime.now(UTC)) - timedelta(hours=settings.confirm_ttl_hours)
    due = _critical(
        lambda s: [
            (r.id, r.repo, r.pr_number, r.installation_id) for r in runs.list_expired(s, cutoff)
        ]
    )
    expired = 0
    for run_id, repo_full_name, number, installation_id in due:
        try:
            if not _critical(lambda s, rid=run_id: runs.expire_run(s, rid)):  # type: ignore[misc]
                continue  # confirmed or superseded in the meantime
            expired += 1
            structlog.contextvars.bind_contextvars(run_id=run_id)
            logger.info("held_review_expired")
            async with open_saver(settings) as saver:
                await delete_thread(saver, run_id)
            if installation_id is not None and _critical(
                lambda s, rid=run_id: runs.claim_expired_comment(s, rid)  # type: ignore[misc]
            ):
                owner, _, repo = repo_full_name.partition("/")
                token = await get_installation_token(installation_id)
                await post_pr_comment(token, owner, repo, number, EXPIRED_COMMENT)
        except Exception as exc:
            if installation_id is not None:
                _invalidate_on_401(exc, installation_id)
            logger.warning("expire_pending_failed", run_id=run_id, error=type(exc).__name__)
        finally:
            structlog.contextvars.unbind_contextvars("run_id")
    return expired


async def purge_closed_checkpoints(
    settings: Settings,
    open_saver: Callable[[Settings], AbstractAsyncContextManager[Any]] = open_checkpointer,
) -> int:
    """Delete the checkpoints of held runs whose PR closed (they hold source code).
    Retried on the next sweep when a deletion fails. Returns how many were purged."""
    if not settings.confirmation_enabled:
        return 0
    ids = _critical(lambda s: runs.list_checkpoints_to_purge(s))
    purged = 0
    for run_id in ids:
        async with open_saver(settings) as saver:
            if await delete_thread(saver, run_id):
                _critical(lambda s, rid=run_id: runs.mark_checkpoint_purged(s, rid))  # type: ignore[misc]
                purged += 1
    return purged


async def _dismiss(payload: ConfirmJobPayload, token: str, settings: Settings) -> str:
    """An allowed maintainer said /dismiss (permission already checked by the caller).

    - In a finding's thread: that finding becomes a false positive. It is never repeated and never
      called fixed; the thread gets one reply and is resolved. The comment is not deleted.
    - On the PR as a whole: the held review is dropped instead of waiting to expire.
    """
    run_id = payload.run_id
    if payload.target_comment_id is None:
        if not _critical(lambda s: runs.dismiss_held(s, run_id)):
            logger.info("dismiss_ignored", reason="not_held")
            return "ignored"
        logger.info("held_review_dismissed", by=payload.commenter_login)
        async with open_checkpointer(settings) as saver:  # source code: gone with the review
            if await delete_thread(saver, run_id):
                _critical(lambda s: runs.mark_checkpoint_purged(s, run_id))
        try:
            if _critical(lambda s: runs.claim_dismissed_comment(s, run_id)):
                await post_pr_comment(
                    token, payload.owner, payload.repo, payload.number, DISMISSED_HOLD_COMMENT
                )
        except Exception as exc:
            logger.warning("dismiss_comment_not_posted", error=type(exc).__name__)
        return "dismissed"

    found = _critical(
        lambda s: runs.find_posted_finding_by_comment(
            s, payload.repo_full_name, payload.number, payload.target_comment_id or 0
        )
    )
    if found is None:
        return "ignored"
    finding_id, _ = found
    if not _critical(lambda s: runs.dismiss_finding(s, finding_id, payload.commenter_login)):
        return "ignored"  # already dismissed (a redelivery or a second maintainer)
    logger.info("finding_dismissed", by=payload.commenter_login)
    try:
        await reply_to_review_comment(
            token, payload.owner, payload.repo, payload.number, payload.target_comment_id,
            DISMISSED_REPLY,
        )  # fmt: skip
        await resolve_review_thread(
            token, payload.owner, payload.repo, payload.number, payload.target_comment_id
        )
    except Exception as exc:
        # Keep the dismissal: the maintainer's decision stands even if our reply did not post.
        logger.warning("dismiss_reply_failed", error=type(exc).__name__)
    return "dismissed"


async def _try_private(
    payload: ReviewJobPayload,
    token: str,
    finding: Finding,
    settings: Settings,
    delivered_so_far: int,
    location: str | None = None,
) -> str:
    """Send ONE finding to the private channel. Returns PRIVATE_DELIVERED, or PRIVATE_FAILED for
    every other outcome (fail closed: nothing about it is ever written to the PR)."""
    if settings.private_channel == "none":
        logger.warning("private_delivery_skipped", why="no private channel configured")
        return PRIVATE_FAILED
    if delivered_so_far >= settings.max_private_per_run:
        logger.warning("private_delivery_skipped", why="over the per-review cap")
        return PRIVATE_FAILED
    try:
        await create_draft_advisory(
            token, payload.owner, payload.repo, finding, payload.number, payload.head_sha, location
        )
    except Exception as exc:
        _invalidate_on_401(exc, payload.installation_id)
        status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
        logger.warning("private_delivery_failed", error=type(exc).__name__, status=status)
        return PRIVATE_FAILED
    return PRIVATE_DELIVERED


async def _deliver_private(
    payload: ReviewJobPayload, token: str, outcome: ReviewOutcome, settings: Settings
) -> list[Dropped]:
    """Public repo: send each diverted high/critical security finding to the private channel.

    Returns them as (finding, reason) for the database: PRIVATE_DELIVERED, or PRIVATE_FAILED. FAIL
    CLOSED: whatever goes wrong, nothing about the finding is written to the PR; it stays in the
    database for the maintainer. Idempotent across job retries (already-delivered ones are skipped).
    Only the count and the failure KIND are logged, never the finding.
    """
    if not outcome.private:
        return []
    run_id = payload.run_id
    done = _critical(lambda s: runs.delivered_private(s, run_id))
    results: list[Dropped] = []
    delivered = 0
    for finding in outcome.private:
        key = (finding.file_path, finding.category.value, finding.line)
        if key in done:
            results.append((finding, PRIVATE_DELIVERED))
            delivered += 1
            continue
        reason = await _try_private(payload, token, finding, settings, delivered)
        if reason == PRIVATE_DELIVERED:
            delivered += 1
            _critical(partial(runs.record_private_delivery, run_id=run_id, finding=finding))
        results.append((finding, reason))
    _record("private_count", lambda s: runs.set_private_count(s, run_id, len(results)))
    return results


async def _architecture_step(
    payload: ReviewJobPayload,
    token: str,
    parsed_files: Mapping[str, ParsedFile],
    outcome: ReviewOutcome,
    private_dropped: list[Dropped],
    settings: Settings,
    snapshot: DirSnapshot | None = None,
    callbacks: list[BaseCallbackHandler] | None = None,
) -> tuple[list[str], list[tuple[str, str, str, str]]]:
    """Line-less notes: the architecture agent (ADR 0009) and the investigator's findings on files
    outside the diff (ADR 0013). Returns (summary lines, rows for the database).

    Both are off by default. Best effort by design: any failure (retrieval, model, parsing) is
    logged by kind and yields no notes; it never fails or delays the review that is already worth
    posting. Related files are read here, at the edge, and handed to the agent as plain data.
    Each note passes the output policy, the repeat check and a cap. On a public repo no note goes
    on the PR: a high or critical one goes to the private channel only, the rest are left out
    (ADR 0008).
    """
    architect = build_architect()
    if not outcome.reviewed or (architect is None and not outcome.notes):
        return [], []
    reviewed = {p: parsed_files[p] for p in outcome.reviewed if p in parsed_files}
    found: list[ArchitectureFinding] = []
    context_paths: set[str] = set()
    if architect is not None:
        try:
            context = await fetch_context_files(
                token,
                payload.owner,
                payload.repo,
                payload.head_sha,
                candidate_paths(reviewed),
                max_files=settings.architecture_max_files,
                max_chars_per_file=settings.architecture_max_chars_per_file,
                max_total_chars=settings.architecture_max_total_chars,
            )
            found = await architect(reviewed, context, {"callbacks": callbacks or []})
            context_paths = {f.path for f in context}
        except Exception as exc:
            logger.warning("architecture_step_failed", error=type(exc).__name__)

    run_id = payload.run_id
    known_titles = _critical(
        lambda s: runs.known_architecture_titles(s, payload.repo_full_name, payload.number, run_id)
    )
    checked = validate_architecture(
        found,
        known_paths=set(reviewed) | context_paths,
        known_titles=known_titles,
        max_findings=settings.architecture_max_findings,
    )
    investigated = validate_architecture(
        outcome.notes,
        # The investigator may name any file it could have read; anything else is cut.
        known_paths=set(reviewed) | set(snapshot.paths if snapshot is not None else ()),
        known_titles=known_titles | {f.title for f in checked.kept},
        max_findings=settings.agent_max_findings,
    )
    delivered = sum(reason == PRIVATE_DELIVERED for _, reason in private_dropped)
    lines: list[str] = []
    rows: list[tuple[str, str, str, str]] = []
    for kept, label, heading in (
        (checked.kept, ARCH_NOTE, "Architecture notes:"),
        (investigated.kept, AGENT_NOTE, "Investigator notes:"),
    ):
        summary_findings: list[ArchitectureFinding] = []
        for finding in kept:
            file = finding.files[0] if finding.files else "(repository)"
            if not payload.is_public:
                summary_findings.append(finding)
                rows.append((file, finding.severity.value, finding.title, label))
                continue
            # Public repo: a note is free model text that may describe a vulnerability whatever
            # its severity, so it never goes on the PR (ADR 0008; ADR 0014 for context notes).
            if finding.severity not in PRIVATE_SEVERITIES:
                logger.info("note_left_out", reason=runs.NOTE_LEFT_OUT, label=label)
                rows.append((file, finding.severity.value, finding.title, runs.NOTE_LEFT_OUT))
                continue
            # Public repo, high/critical: private channel only, fail closed (ADR 0008).
            where = ", ".join(f"`{p}`" for p in finding.files) or "the repository as a whole"
            reason = await _try_private(
                payload, token, finding.policy_view(), settings, delivered, location=where
            )
            delivered += reason == PRIVATE_DELIVERED
            rows.append((file, finding.severity.value, finding.title, reason))
        lines += render_architecture_notes(summary_findings, heading)
    return lines, rows

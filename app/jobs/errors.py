"""Turn any exception into a (reason, transient?) decision. Pure: no IO.

The message is built from the exception TYPE and an HTTP status only. Exception text can carry
request URLs, repo names or model output, and it ends up in the database and logs.
"""

import time

import anthropic
import httpx

from app.review.llm import ReviewFailed

# Why a job failed, stored on the run: where the problem was.
TIMEOUT = "timeout"
GITHUB = "github"
MODEL = "model"
INTERNAL = "internal"


class JobFailure(Exception):  # noqa: N818
    """A classified failure. transient=True means retrying later may work."""

    def __init__(
        self, reason: str, transient: bool, message: str, retry_after: float | None = None
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.transient = transient
        self.message = message
        self.retry_after = retry_after  # seconds the server asked us to wait, if it said


MAX_RATE_LIMIT_WAIT_SECONDS = 3600.0  # GitHub's primary limit resets within an hour


def _rate_limit_wait(response: httpx.Response) -> float | None:
    """Seconds until GitHub lifts the limit: Retry-After, or x-ratelimit-reset (epoch seconds) when
    the primary limit is used up. Capped, so a bad header cannot park a job for days."""
    headers = response.headers
    wait: float | None = None
    if (raw := headers.get("retry-after", "").strip()).isdigit():
        wait = float(raw)
    elif headers.get("x-ratelimit-remaining") == "0":
        reset = headers.get("x-ratelimit-reset", "").strip()
        if reset.isdigit():
            wait = max(float(reset) - time.time(), 0.0) + 1  # +1: GitHub's reset second
    return None if wait is None else min(wait, MAX_RATE_LIMIT_WAIT_SECONDS)


def _github_status(exc: httpx.HTTPStatusError) -> JobFailure:
    status = exc.response.status_code
    rate_limited = exc.response.headers.get("x-ratelimit-remaining") == "0" or (
        "retry-after" in exc.response.headers
    )
    # 401: our cached installation token may have expired early; a fresh one can fix it.
    transient = status in (401, 429) or status >= 500 or (status == 403 and rate_limited)
    wait = _rate_limit_wait(exc.response) if transient else None
    return JobFailure(GITHUB, transient, f"GitHub HTTP {status}", retry_after=wait)


def classify(exc: BaseException) -> JobFailure:
    if isinstance(exc, JobFailure):
        return exc
    if isinstance(exc, TimeoutError):
        return JobFailure(TIMEOUT, True, "TimeoutError")
    if isinstance(exc, httpx.HTTPStatusError):
        return _github_status(exc)
    if isinstance(exc, httpx.TransportError):
        return JobFailure(GITHUB, True, f"GitHub {type(exc).__name__}")
    if isinstance(
        exc,
        anthropic.RateLimitError
        | anthropic.InternalServerError
        | anthropic.OverloadedError
        | anthropic.APIConnectionError,
    ):
        return JobFailure(MODEL, True, f"model {type(exc).__name__}")
    if isinstance(exc, anthropic.APIStatusError):
        # 400 (bad request, no credits), 401, 403: retrying cannot help.
        return JobFailure(MODEL, False, f"model HTTP {exc.status_code}")
    if isinstance(exc, ReviewFailed):
        return JobFailure(MODEL, True, "ReviewFailed")
    return JobFailure(INTERNAL, True, type(exc).__name__)

"""Download the repository at the PR's head commit as one tarball, read it in memory (ADR 0013).

Read-only: one `GET /repos/{o}/{r}/tarball/{sha}` with the installation token ("Contents: read").
GitHub answers 302 to a short-lived codeload URL. We follow it BY HAND:
- the Location host must be on ALLOWED_HOSTS (https only): the download can't be sent elsewhere;
- the second GET is a fresh client with NO token: the Location already carries its own short-lived
  credential for private repos, and our installation token must never leave api.github.com.
The Location URL is itself a secret: it is never logged, and exceptions are logged by type only
(httpx puts the URL in its messages).

Nothing is written to disk or executed. Only regular files are kept (no symlinks, hardlinks or
devices), paths must pass `is_safe_path`, binaries are skipped and every size is capped, including
the decompressed stream itself (a gzip bomb stops at the cap instead of filling memory or the CPU).
Any failure means "no snapshot": the per-file pipeline still runs.
"""

import asyncio
import gzip
import io
import re
import tarfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx
import structlog

from app.github.client import _headers
from app.github.http import github_client
from app.review.repo import DirSnapshot, SnapshotBuilder, SnapshotCaps

logger = structlog.get_logger()

ALLOWED_HOSTS = frozenset({"codeload.github.com"})
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_NAME = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")  # not "." or ".."
_CHUNK = 64 * 1024
_DOWNLOAD_TIMEOUT = httpx.Timeout(30.0, connect=5.0)


@dataclass(frozen=True)
class TarballCaps:
    max_download_bytes: int = 50_000_000  # compressed bytes received
    max_decompressed_bytes: int = 300_000_000  # tar stream after gunzip, headers included
    max_members: int = 50_000  # tar entries looked at, folders and skipped files included
    timeout_seconds: float = 60.0  # both GETs and the parse together
    files: SnapshotCaps = field(default_factory=SnapshotCaps)


DEFAULT_TARBALL_CAPS = TarballCaps()


class SnapshotError(Exception):
    """The snapshot can't be built; the reason is safe to log."""


class _DecompressedCapExceeded(Exception):
    pass


class _CappedReader:
    """A file-like reader that refuses to hand out more than `limit` bytes in total."""

    def __init__(self, inner: io.BufferedIOBase, limit: int) -> None:
        self._inner = inner
        self._left = limit

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > self._left:
            size = self._left + 1  # one byte over tells us the stream is longer than the cap
        data = self._inner.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise _DecompressedCapExceeded
        return data


def parse_tarball(
    data: bytes, caps: TarballCaps, ignore: Callable[[str], bool] = lambda _: False
) -> DirSnapshot:
    """The text files of a GitHub tarball (gzip'd tar with one top-level `owner-repo-sha/` folder).

    Read as a stream (`r|`): no seeking, so every byte passes through the decompression cap.
    Caps on members, files or total size stop loading and mark the snapshot truncated; a damaged
    archive raises SnapshotError.
    """
    builder = SnapshotBuilder(caps.files, ignore)
    reader = _CappedReader(gzip.GzipFile(fileobj=io.BytesIO(data)), caps.max_decompressed_bytes)
    top: str | None = None  # GitHub puts everything under one `owner-repo-sha/` folder
    try:
        with tarfile.open(fileobj=reader, mode="r|") as archive:  # type: ignore[call-overload]
            for count, member in enumerate(archive, start=1):
                if count > caps.max_members:
                    builder.truncated = True
                    break
                head, sep, rel = member.name.partition("/")
                if not head:
                    continue  # an absolute name
                top = top or head
                if head != top or not sep or not member.isreg():
                    continue  # outside the top folder; folders, symlinks, hardlinks, devices
                if not builder.wants(rel, member.size):
                    continue
                extracted = archive.extractfile(member)
                if extracted is None:  # pragma: no cover - isreg() members always extract
                    continue
                content = extracted.read(member.size)
                if len(content) != member.size:
                    raise SnapshotError("bad archive: member shorter than its header says")
                if not builder.add(rel, content):
                    break
    except _DecompressedCapExceeded:
        builder.truncated = True  # keep what was read before the cap
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise SnapshotError(f"bad archive: {type(exc).__name__}") from None
    return builder.build()


def _download_url(response: httpx.Response) -> httpx.URL:
    if response.status_code != 302:
        raise SnapshotError(f"expected 302 from tarball endpoint, got {response.status_code}")
    try:
        url = httpx.URL(response.headers.get("location", ""))
    except httpx.InvalidURL:
        raise SnapshotError("unparseable Location") from None
    if (
        url.scheme != "https"
        or url.host not in ALLOWED_HOSTS
        or url.port not in (None, 443)
        or url.userinfo
    ):
        raise SnapshotError("Location host not allowed")
    return url


async def _download(url: httpx.URL, caps: TarballCaps) -> bytes:
    """GET without any credentials of ours, streamed, cut off at the download cap."""
    received = bytearray()
    async with (
        httpx.AsyncClient(timeout=_DOWNLOAD_TIMEOUT, follow_redirects=False) as client,
        client.stream("GET", url) as response,
    ):
        if response.status_code != 200:
            raise SnapshotError(f"download answered {response.status_code}")
        async for chunk in response.aiter_raw(_CHUNK):
            received += chunk
            if len(received) > caps.max_download_bytes:
                raise SnapshotError("download larger than the cap")
    return bytes(received)


async def fetch_snapshot(
    token: str,
    owner: str,
    repo: str,
    sha: str,
    *,
    caps: TarballCaps = DEFAULT_TARBALL_CAPS,
    ignore: Callable[[str], bool] = lambda _: False,
) -> DirSnapshot | None:
    """The repository at `sha` as a DirSnapshot, or None if anything goes wrong (logged)."""
    if not (_SHA.fullmatch(sha) and _NAME.fullmatch(owner) and _NAME.fullmatch(repo)):
        logger.warning("snapshot_failed", reason="bad owner, repo or sha")
        return None
    try:
        async with asyncio.timeout(caps.timeout_seconds):
            async with github_client() as client:
                first = await client.get(
                    f"/repos/{owner}/{repo}/tarball/{sha}", headers=_headers(token)
                )
            data = await _download(_download_url(first), caps)
            snapshot = await asyncio.to_thread(parse_tarball, data, caps, ignore)
    except SnapshotError as exc:
        logger.warning("snapshot_failed", reason=str(exc))
        return None
    except Exception as exc:  # network, timeout ... logged by type: messages can carry the URL
        logger.warning("snapshot_failed", reason=type(exc).__name__)
        return None
    logger.info(
        "snapshot_loaded",
        files=len(snapshot),
        truncated=snapshot.truncated,
        compressed_bytes=len(data),
    )
    return snapshot

"""Tarball snapshot (ADR 0013): hostile archives, caps, and the hand-followed 302."""

import gzip
import io
import tarfile

import httpx
import pytest
import respx

from app.github.snapshot import (
    SnapshotError,
    TarballCaps,
    fetch_snapshot,
    parse_tarball,
)
from app.review.repo import SnapshotCaps

SHA = "a" * 40
PREFIX = f"octo-demo-{SHA[:7]}"
TARBALL = f"https://api.github.com/repos/octo/demo/tarball/{SHA}"
CODELOAD = f"https://codeload.github.com/octo/demo/legacy.tar.gz/{SHA}?token=SECRETCODE"


def make_tar(members: list[tarfile.TarInfo | tuple[str, bytes]]) -> bytes:
    """A gzip'd tar. A (name, data) pair is a regular file; a TarInfo is added as is."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        folder = tarfile.TarInfo(PREFIX)
        folder.type = tarfile.DIRTYPE
        tar.addfile(folder)
        for item in members:
            if isinstance(item, tarfile.TarInfo):
                tar.addfile(item)
                continue
            name, data = item
            info = tarfile.TarInfo(name if name.startswith(PREFIX) else f"{PREFIX}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue())


def link(name: str, target: str, kind: bytes) -> tarfile.TarInfo:
    info = tarfile.TarInfo(f"{PREFIX}/{name}")
    info.type = kind
    info.linkname = target
    return info


def test_reads_text_files_and_strips_prefix() -> None:
    data = make_tar([("app/a.py", b"x = 1\n"), ("README.md", b"hi\n")])
    snap = parse_tarball(data, TarballCaps())
    assert snap.paths == ["README.md", "app/a.py"]
    assert snap.read("app/a.py") == "x = 1\n"
    assert snap.truncated is False


def test_skips_symlinks_and_hardlinks() -> None:
    data = make_tar(
        [
            link("evil", "/etc/passwd", tarfile.SYMTYPE),
            link("hard", "/etc/shadow", tarfile.LNKTYPE),
            ("ok.py", b"ok\n"),
        ]
    )
    assert parse_tarball(data, TarballCaps()).paths == ["ok.py"]


@pytest.mark.parametrize(
    "name",
    [
        f"{PREFIX}/../escape.py",
        f"{PREFIX}/a/../../escape.py",
        "noprefix",
        "/abs.py",
        "other-top/x.py",
    ],
)
def test_skips_traversal_and_odd_names(name: str) -> None:
    info = tarfile.TarInfo(name)
    info.size = 3
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        folder = tarfile.TarInfo(PREFIX)
        folder.type = tarfile.DIRTYPE
        tar.addfile(folder)
        tar.addfile(info, io.BytesIO(b"bad"))
        good = tarfile.TarInfo(f"{PREFIX}/ok.py")
        good.size = 3
        tar.addfile(good, io.BytesIO(b"ok\n"))
    assert parse_tarball(gzip.compress(raw.getvalue()), TarballCaps()).paths == ["ok.py"]


def test_skips_binary_oversized_and_ignored() -> None:
    caps = TarballCaps(files=SnapshotCaps(max_file_bytes=10))
    data = make_tar(
        [
            ("logo.png", b"\x89PNG\x00\x00\x00"),
            ("latin1.txt", "caf\xe9".encode("latin-1")),
            ("big.py", b"x" * 11),
            ("uv.lock", b"lock"),
            ("ok.py", b"ok"),
        ]
    )
    snap = parse_tarball(data, caps, ignore=lambda p: p.endswith(".lock"))
    assert snap.paths == ["ok.py"]


def test_member_cap_truncates() -> None:
    data = make_tar([(f"f{i}.py", b"x") for i in range(10)])
    snap = parse_tarball(data, TarballCaps(max_members=4))  # the folder entry counts too
    assert len(snap) == 3
    assert snap.truncated is True


def test_file_and_total_caps_truncate() -> None:
    data = make_tar([(f"f{i}.py", b"x" * 10) for i in range(10)])
    assert len(parse_tarball(data, TarballCaps(files=SnapshotCaps(max_files=4)))) == 4
    snap = parse_tarball(data, TarballCaps(files=SnapshotCaps(max_total_bytes=35)))
    assert len(snap) == 3
    assert snap.truncated is True


def test_gzip_bomb_stops_at_decompressed_cap() -> None:
    # 20 MB of zeros inside one skipped member compresses to ~20 KB.
    data = make_tar([("ok.py", b"ok"), ("bomb.bin", b"\x00" * 20_000_000), ("late.py", b"x")])
    assert len(data) < 100_000
    snap = parse_tarball(data, TarballCaps(max_decompressed_bytes=1_000_000))
    assert snap.paths == ["ok.py"]
    assert snap.truncated is True


@pytest.mark.parametrize("data", [b"not a gzip", gzip.compress(b"not a tar" * 100)])
def test_garbage_raises(data: bytes) -> None:
    with pytest.raises(SnapshotError):
        parse_tarball(data, TarballCaps())


def test_truncated_archive_raises() -> None:
    data = make_tar([("a.py", bytes(range(256)) * 40)])
    with pytest.raises(SnapshotError):  # the download was cut: the gzip stream ends early
        parse_tarball(data[: len(data) // 2], TarballCaps())
    with pytest.raises(SnapshotError):  # a whole gzip around a cut tar: the member is short
        parse_tarball(gzip.compress(gzip.decompress(data)[:2000]), TarballCaps())


# ---- network: the hand-followed redirect ------------------------------------------------------


def redirect(location: str = CODELOAD) -> httpx.Response:
    return httpx.Response(302, headers={"Location": location})


@respx.mock
async def test_fetch_follows_302_without_token() -> None:
    api = respx.get(TARBALL).mock(return_value=redirect())
    download = respx.get(CODELOAD).mock(
        return_value=httpx.Response(200, content=make_tar([("a.py", b"x = 1\n")]))
    )
    snap = await fetch_snapshot("ghs_tok", "octo", "demo", SHA)
    assert snap is not None and snap.paths == ["a.py"]
    assert api.calls.last.request.headers["authorization"] == "Bearer ghs_tok"
    assert "authorization" not in download.calls.last.request.headers


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/x.tar.gz",
        "http://codeload.github.com/x.tar.gz",
        "https://codeload.github.com:8443/x.tar.gz",
        "https://user:pw@codeload.github.com/x.tar.gz",
        "https://codeload.github.com.evil.example/x.tar.gz",
        "/relative/path",
        "",
    ],
)
@respx.mock
async def test_fetch_refuses_location_off_allowlist(location: str) -> None:
    respx.get(TARBALL).mock(return_value=redirect(location))
    evil = respx.route(host="evil.example").mock(return_value=httpx.Response(200))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None
    assert not evil.called


@pytest.mark.parametrize("status", [200, 301, 404, 403, 500])
@respx.mock
async def test_fetch_needs_a_302(status: int) -> None:
    respx.get(TARBALL).mock(return_value=httpx.Response(status, headers={"Location": CODELOAD}))
    download = respx.get(CODELOAD).mock(return_value=httpx.Response(200))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None
    assert not download.called


@respx.mock
async def test_fetch_download_cap() -> None:
    respx.get(TARBALL).mock(return_value=redirect())
    respx.get(CODELOAD).mock(return_value=httpx.Response(200, content=b"x" * 5000))
    caps = TarballCaps(max_download_bytes=1000)
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA, caps=caps) is None


@respx.mock
async def test_fetch_download_error_and_bad_archive() -> None:
    respx.get(TARBALL).mock(return_value=redirect())
    route = respx.get(CODELOAD).mock(return_value=httpx.Response(410))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None
    route.mock(return_value=httpx.Response(200, content=b"garbage"))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None
    route.mock(side_effect=httpx.ConnectError("boom"))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None


@respx.mock
async def test_fetch_never_logs_the_location(capsys: pytest.CaptureFixture[str]) -> None:
    respx.get(TARBALL).mock(return_value=redirect())
    respx.get(CODELOAD).mock(side_effect=httpx.ReadTimeout(f"timed out on {CODELOAD}"))
    assert await fetch_snapshot("ghs_tok", "octo", "demo", SHA) is None
    out = capsys.readouterr()
    assert "SECRETCODE" not in out.out + out.err


@pytest.mark.parametrize(
    ("owner", "repo", "sha"),
    [
        ("octo", "demo", "main"),
        ("octo", "demo", "a" * 39),
        ("oc/to", "demo", SHA),
        ("octo", "..", SHA),
    ],
)
@respx.mock
async def test_fetch_refuses_bad_inputs(owner: str, repo: str, sha: str) -> None:
    api = respx.route().mock(return_value=redirect())
    assert await fetch_snapshot("ghs_tok", owner, repo, sha) is None
    assert not api.called

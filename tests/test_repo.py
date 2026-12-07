"""DirSnapshot, the RepoReader behind the investigator's tools (ADR 0013). Args are model output."""

import os
from pathlib import Path

import pytest

from app.review.repo import DirSnapshot, RepoReader, SnapshotCaps

FILES = {
    "app/main.py": "from app.db import run\n\ndef handler(q):\n    return run(q)\n",
    "app/db.py": "import sqlite3\n\nTIMEOUT = 5\n\nasync def run(q):\n    return q\n",
    "web/api.ts": "export async function fetchUser(id: string) {}\nconst LIMIT = 3\n",
    "README.md": "run the app\n",
}


def snap() -> DirSnapshot:
    return DirSnapshot(FILES)


def test_satisfies_protocol() -> None:
    reader: RepoReader = snap()
    assert reader.truncated is False


def test_read() -> None:
    assert snap().read("app/db.py") == FILES["app/db.py"]
    assert snap().read("missing.py") is None


@pytest.mark.parametrize("path", ["../etc/passwd", "app/../app/db.py", "/app/db.py", "", "a" * 300])
def test_read_refuses_unsafe_paths(path: str) -> None:
    assert snap().read(path) is None


def test_list_dir() -> None:
    assert snap().list_dir("") == ["README.md", "app/", "web/"]
    assert snap().list_dir("app") == ["db.py", "main.py"]
    assert snap().list_dir("app/") == ["db.py", "main.py"]
    assert snap().list_dir("nope") == []
    assert snap().list_dir("../") == []


def test_search_text_is_literal() -> None:
    hits = snap().search_text("run(", max_hits=10)
    assert [(h.path, h.line) for h in hits] == [("app/db.py", 5), ("app/main.py", 4)]
    assert snap().search_text(".*", max_hits=10) == []  # not a regex


@pytest.mark.parametrize("query", ["", "   ", "x" * 201, "a\nb"])
def test_search_text_refuses_bad_queries(query: str) -> None:
    assert snap().search_text(query, max_hits=10) == []


def test_search_text_caps_hits_and_line_length() -> None:
    big = DirSnapshot({"a.py": ("x" * 500 + "\n") * 50})
    hits = big.search_text("x", max_hits=3)
    assert len(hits) == 3
    assert all(len(h.text) == 200 for h in hits)
    assert big.search_text("x", max_hits=0) == []


@pytest.mark.parametrize(
    ("name", "where"),
    [
        ("run", ("app/db.py", 5)),
        ("handler", ("app/main.py", 3)),
        ("TIMEOUT", ("app/db.py", 3)),
        ("fetchUser", ("web/api.ts", 1)),
        ("LIMIT", ("web/api.ts", 2)),
    ],
)
def test_find_symbol(name: str, where: tuple[str, int]) -> None:
    assert [(h.path, h.line) for h in snap().find_symbol(name, max_hits=5)] == [where]


@pytest.mark.parametrize("name", ["", "run(", "a.b", "1abc", "x" * 101, ".*"])
def test_find_symbol_refuses_non_identifiers(name: str) -> None:
    assert snap().find_symbol(name, max_hits=5) == []


def test_from_folder_applies_rules(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.py").write_text("x = 1\n")
    (tmp_path / "app" / "big.py").write_text("y" * 50)
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00")
    (tmp_path / "empty.py").write_text("")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("secret")
    (tmp_path / "skip.lock").write_text("lock")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.txt"
    outside.write_text("outside the repo")
    os.symlink(outside, tmp_path / "link.txt")

    loaded = DirSnapshot.from_folder(
        tmp_path, SnapshotCaps(max_file_bytes=10), ignore=lambda p: p.endswith(".lock")
    )
    assert loaded.paths == ["app/a.py"]
    assert loaded.truncated is False


def test_from_folder_stops_at_file_cap(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x\n")
    loaded = DirSnapshot.from_folder(tmp_path, SnapshotCaps(max_files=2))
    assert len(loaded) == 2
    assert loaded.truncated is True


def test_from_folder_stops_at_total_cap(tmp_path: Path) -> None:
    for i in range(5):
        (tmp_path / f"f{i}.py").write_text("x" * 10)
    loaded = DirSnapshot.from_folder(tmp_path, SnapshotCaps(max_total_bytes=25))
    assert len(loaded) == 2
    assert loaded.truncated is True


def test_line_numbers_count_only_newlines() -> None:
    """A form feed or U+2028 inside a line must not shift the numbers the agent quotes."""
    from app.diff.parse import split_lines

    repo = DirSnapshot({"a.py": "x = 1\x0cy = 2\u2028z\r\nTARGET = 3\n"})
    assert [(h.path, h.line) for h in repo.search_text("TARGET", max_hits=5)] == [("a.py", 2)]
    assert split_lines("a\r\nb\n") == ["a", "b"] and split_lines("") == []

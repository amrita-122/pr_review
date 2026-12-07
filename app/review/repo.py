"""Read-only view of the repository for the investigator agent (ADR 0013). Pure: no network.

`review_diff` depends only on the `RepoReader` protocol, so `app/review/` still imports nothing
from GitHub. Production builds a `DirSnapshot` from the PR's tarball (app/github/snapshot.py);
evals build one from a folder. Everything inside is UNTRUSTED repo content, exactly like the diff.

Tool arguments reach these methods from model output that untrusted text may have steered, so every
method validates its input, caps its output and never raises on bad input.
"""

import os
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel

from app.diff.parse import split_lines
from app.review.context import is_safe_path

MAX_QUERY_CHARS = 200  # longer search strings are refused: they are not a real search
MAX_HIT_TEXT_CHARS = 200  # each hit shows one line, cut to this length
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")


class Hit(BaseModel):
    """One matching line."""

    path: str
    line: int  # 1-based
    text: str


class RepoReader(Protocol):
    """What the investigator's tools may ask of the repository. All methods are read-only."""

    @property
    def truncated(self) -> bool:
        """True when caps stopped the snapshot early: a missing file may simply not be loaded."""
        ...

    def read(self, path: str) -> str | None: ...

    def list_dir(self, path: str) -> list[str]: ...

    def search_text(self, literal: str, max_hits: int) -> list[Hit]: ...

    def find_symbol(self, name: str, max_hits: int) -> list[Hit]: ...


@dataclass(frozen=True)
class SnapshotCaps:
    """Hard limits on what one snapshot may hold. Hitting one stops loading (truncated=True)."""

    max_files: int = 5_000
    max_file_bytes: int = 200_000  # larger files are skipped, not cut
    max_total_bytes: int = 30_000_000  # all kept files together


DEFAULT_SNAPSHOT_CAPS = SnapshotCaps()


def decode_text(data: bytes) -> str | None:
    """The file as text, or None for anything that looks binary."""
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _definition_pattern(name: str) -> re.Pattern[str]:
    """A line that defines `name` in the common languages. `name` is a checked identifier."""
    n = re.escape(name)
    return re.compile(
        rf"^\s*(?:"
        rf"(?:async\s+)?def\s+{n}\b"  # Python
        rf"|class\s+{n}\b"  # Python, JS/TS, Java, C#, ...
        rf"|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*{n}\b"  # JS/TS
        rf"|(?:export\s+)?(?:const|let|var)\s+{n}\b"  # JS/TS
        rf"|(?:export\s+)?(?:interface|type|enum)\s+{n}\b"  # TS
        rf"|func\s+(?:\([^)]*\)\s*)?{n}\b"  # Go
        rf"|(?:pub(?:\([^)]*\))?\s+)?(?:fn|struct|trait|enum)\s+{n}\b"  # Rust
        rf"|{n}\s*(?::[^=]*)?=(?!=)"  # Python module-level assignment
        rf")"
    )


class DirSnapshot:
    """An in-memory copy of the repository's text files: repo-relative path -> content."""

    def __init__(self, files: Mapping[str, str], *, truncated: bool = False) -> None:
        self._files = dict(files)
        self._truncated = truncated

    @property
    def truncated(self) -> bool:
        return self._truncated

    @property
    def paths(self) -> list[str]:
        return sorted(self._files)

    def __len__(self) -> int:
        return len(self._files)

    def read(self, path: str) -> str | None:
        """A file's text, or None if it is not in the snapshot (or the path is not acceptable)."""
        if not is_safe_path(path):
            return None
        return self._files.get(path)

    def list_dir(self, path: str) -> list[str]:
        """The direct children of a directory ("" = the root), sorted. Folders end with "/"."""
        path = path.strip().strip("/")
        if path and not is_safe_path(path):
            return []
        prefix = f"{path}/" if path else ""
        children: set[str] = set()
        for file in self._files:
            if not file.startswith(prefix):
                continue
            rest = file[len(prefix) :]
            head, sep, _ = rest.partition("/")
            children.add(f"{head}/" if sep else head)
        return sorted(children)

    def search_text(self, literal: str, max_hits: int) -> list[Hit]:
        """Lines containing `literal` (plain substring, never a regex: model-chosen patterns could
        be made to backtrack forever)."""
        if not literal.strip() or len(literal) > MAX_QUERY_CHARS or "\n" in literal:
            return []
        return list(self._matches(lambda line: literal in line, max_hits))

    def find_symbol(self, name: str, max_hits: int) -> list[Hit]:
        """Lines that look like the definition of `name` (a function, class, constant ...)."""
        if not _IDENTIFIER.fullmatch(name):
            return []
        pattern = _definition_pattern(name)
        return list(self._matches(lambda line: pattern.match(line) is not None, max_hits))

    def _matches(self, keep: Callable[[str], bool], max_hits: int) -> Iterator[Hit]:
        if max_hits < 1:
            return
        found = 0
        for path in sorted(self._files):
            for number, line in enumerate(split_lines(self._files[path]), start=1):
                if keep(line):
                    yield Hit(path=path, line=number, text=line.strip()[:MAX_HIT_TEXT_CHARS])
                    found += 1
                    if found >= max_hits:
                        return

    @classmethod
    def from_folder(
        cls,
        root: Path,
        caps: SnapshotCaps = DEFAULT_SNAPSHOT_CAPS,
        ignore: Callable[[str], bool] = lambda _: False,
    ) -> "DirSnapshot":
        """Load a folder (evals). Same rules as the tarball: regular text files only, safe paths,
        no symlinks followed, caps applied. Hidden folders such as .git are skipped."""
        builder = SnapshotBuilder(caps, ignore)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
            for filename in sorted(filenames):
                full = Path(dirpath) / filename
                if full.is_symlink() or not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                size = full.stat().st_size
                if not builder.wants(rel, size):
                    continue
                if not builder.add(rel, full.read_bytes()):
                    return builder.build()
        return builder.build()


class SnapshotBuilder:
    """Applies the per-file rules and caps while a snapshot is loaded, from any source."""

    def __init__(self, caps: SnapshotCaps, ignore: Callable[[str], bool]) -> None:
        self.caps = caps
        self.ignore = ignore
        self.files: dict[str, str] = {}
        self.total = 0
        self.truncated = False

    def wants(self, path: str, size: int) -> bool:
        """Whether a file of this path and size is worth reading at all."""
        return (
            is_safe_path(path)
            and not self.ignore(path)
            and 0 < size <= self.caps.max_file_bytes
            and path not in self.files
        )

    def add(self, path: str, data: bytes) -> bool:
        """Keep the file if it is text. False once a cap is reached: stop loading."""
        full = len(self.files) >= self.caps.max_files
        if full or self.total + len(data) > self.caps.max_total_bytes:
            self.truncated = True
            return False
        text = decode_text(data)
        if text is not None:
            self.files[path] = text
            self.total += len(data)
        return True

    def build(self) -> DirSnapshot:
        return DirSnapshot(self.files, truncated=self.truncated)

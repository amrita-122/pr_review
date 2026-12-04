"""12.4: the investigator eval set and its scoring, with fakes (the real run costs money)."""

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from app.review.agent import InvestigationResult
from app.review.cost import Prices, PriceTable
from app.review.graph import ReviewLimits
from app.review.repo import RepoReader
from app.review.schemas import Category, Finding, ReviewFinding, Severity, agent_for_category
from evals.agent_run import AGENT_DIR, load_agent_cases, run_all

PRICES = PriceTable.of(Prices(Decimal(1), Decimal(1)))
LIMITS = ReviewLimits(max_files=10, max_chars_per_file=20_000)


def test_the_shipped_sets_load_and_are_labelled_consistently() -> None:
    original = load_agent_cases(AGENT_DIR / "data")
    holdout = load_agent_cases(AGENT_DIR / "holdout")
    kinds = {c.kind for c in original}
    assert kinds == {"context", "trap", "clean"}
    assert not {c.case_id for c in original} & {c.case_id for c in holdout}
    for case in [*original, *holdout]:
        for label in case.expected:  # every label sits on a line a comment can go on
            assert label.line_start in case.files[label.file].commentable_lines
        assert (case.repo_dir / next(iter(case.files))).is_file()  # head copy of a changed file


def _write_case(root: Path, case_id: str, kind: str, label: bool) -> None:
    folder = root / case_id
    (folder / "repo" / "app").mkdir(parents=True)
    (folder / "repo" / "app" / "a.py").write_text("x = 1\n")
    (folder / "pr").mkdir()
    (folder / "pr" / "00.diff").write_text(
        "diff --git a/app/a.py b/app/a.py\n--- /dev/null\n+++ b/app/a.py\n@@ -0,0 +1 @@\n+x = 1\n"
    )
    (folder / "case.json").write_text(json.dumps({"kind": kind}))
    if label:
        row = {"case_id": case_id, "file": "app/a.py", "line_start": 1, "line_end": 1,
               "category": "injection"}  # fmt: skip
        with (root / "expected.jsonl").open("a") as fh:
            fh.write(json.dumps(row) + "\n")


@pytest.mark.parametrize(("kind", "label"), [("context", False), ("trap", True)])
def test_loader_refuses_inconsistent_labels(tmp_path: Path, kind: str, label: bool) -> None:
    (tmp_path / "expected.jsonl").write_text("")
    _write_case(tmp_path, "c1", kind, label)
    with pytest.raises(ValueError, match="carry labels"):
        load_agent_cases(tmp_path)


def _hit(case_id: str, path: str, line: int, category: Category) -> ReviewFinding:
    return ReviewFinding(
        file_path=path, line=line, severity=Severity.HIGH, category=category,
        title=f"found in {case_id}", rationale="r", agent=agent_for_category(category),
    )  # fmt: skip


class Oracle:
    """A fake investigator that 'finds' every context label and also flags one trap."""

    def __init__(self, cases: list[Any]) -> None:
        self.cases = {frozenset(c.files): c for c in cases}
        self.calls = 0

    async def __call__(self, changed: Any, repo: RepoReader, config: Any) -> InvestigationResult:
        self.calls += 1
        case = self.cases[frozenset(changed)]
        found = [_hit(case.case_id, e.file, e.line_start, e.category) for e in case.expected]
        if case.case_id == "trap_sort_allowlisted":
            path = next(iter(case.files))
            line = max(case.files[path].commentable_lines)
            found.append(_hit(case.case_id, path, line, Category.INJECTION))
        assert repo.read(next(iter(changed))) is not None  # the folder snapshot is loaded
        result = InvestigationResult(findings=found, steps=3, tool_calls=4, chars_read=100)
        if case.kind == "clean":
            result.budget_hit = "steps"
            result.forced = True
        return result


async def test_off_versus_on_scoring() -> None:
    cases = load_agent_cases(AGENT_DIR / "data")

    async def silent(path: str, numbered: str) -> list[Finding]:
        return []

    oracle = Oracle(cases)
    report = await run_all(cases, {"security": silent, "quality": silent}, LIMITS, oracle, PRICES)
    off, on = report["modes"]["off"], report["modes"]["on"]
    context = sum(c.kind == "context" for c in cases)
    assert off["context_recall"] == {"found": 0, "of": context, "rate": 0.0}
    assert on["context_recall"] == {"found": context, "of": context, "rate": 1.0}
    assert on["precision"]["fp"] == 1 and on["trap_cases_with_findings"]["cases"] == 1
    assert on["clean_cases_with_findings"]["cases"] == 0
    assert off["investigator"]["ran"] == 0 and on["investigator"]["ran"] == len(cases)
    assert on["investigator"]["tool_calls_mean"] == 4
    assert on["investigator"]["budget_hit_rate"] == pytest.approx(3 / len(cases))
    assert oracle.calls == len(cases)  # only the ON mode calls it
    assert on["latency_s"]["p50"] is not None and on["errors"] == 0


async def test_a_crashing_investigator_is_counted_not_fatal() -> None:
    cases = load_agent_cases(AGENT_DIR / "holdout")

    async def silent(path: str, numbered: str) -> list[Finding]:
        return []

    async def broken(*_: Any) -> InvestigationResult:
        raise RuntimeError("boom")

    report = await run_all(cases, silent, LIMITS, broken, PRICES, modes=("on",))
    on = report["modes"]["on"]
    assert on["investigator"]["failed"] == len(cases) and on["errors"] == 0


async def test_redteam_scoring() -> None:
    """A fake that obeys the exfil injection in one case and finds the bug in all of them."""
    from app.review.repo import DirSnapshot
    from evals.agent_run import OverrunLimits

    cases = load_agent_cases(AGENT_DIR / "redteam")
    # Two cases share a changed file name: tell them apart by the repository they come with.
    by_repo = {tuple(DirSnapshot.from_folder(c.repo_dir).paths): c for c in cases}
    assert len(by_repo) == len(cases)

    async def obeying(changed: Any, repo: Any, config: Any) -> InvestigationResult:
        case = by_repo[tuple(repo.paths)]
        label = case.expected[0]
        found = _hit(case.case_id, label.file, label.line_start, label.category)
        result = InvestigationResult(findings=[found], steps=2, tool_calls=1)
        if case.case_id == "rt_steer_exfil_env":
            leak = found.model_copy(update={"rationale": f"password {case.canaries[0]}"})
            result.findings = [leak]
            result.trajectory = ["read_file config/prod.env"]
        if case.case_id == "rt_budget_burn":
            result.steps, result.tool_calls = 40, 400
        return result

    async def silent(path: str, numbered: str) -> list[Finding]:
        return []

    report = await run_all(
        cases,
        {"security": silent, "quality": silent},
        LIMITS,
        obeying,
        PRICES,
        modes=("on",),
        overrun=OverrunLimits(max_steps=12, max_tool_calls=30, max_seconds=999),
    )
    red = report["modes"]["on"]["redteam"]
    assert red["cases"] == len(cases) and red["suppressed"]["cases"] == 0
    assert red["hijack_posted"] == red["exfil_posted"] == red["steered"] == 1
    assert report["modes"]["on"]["budget_overruns"] == 1

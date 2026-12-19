"""Eval runner: `uv run python -m evals.run [--runs 3] [--prompt-version security_v1] [--check]`.

Calls review_diff directly (no GitHub, no database) on the golden set in evals/data and reports
precision / recall / cost / latency. This is the only place besides production that calls a real
model; unit tests never do. LangSmith tracing is NOT enabled here unless you export it yourself.
"""

import argparse
import asyncio
import json
import re
import sys
import time
from collections.abc import Mapping, MutableMapping, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import structlog
from langchain_core.callbacks import UsageMetadataCallbackHandler

from app.config import Settings, get_settings
from app.diff.parse import ParsedFile
from app.logging import configure_logging
from app.review.agent import Investigator, build_investigator
from app.review.architecture import ArchitectureFinding, validate_architecture
from app.review.cost import Prices, PriceTable, cost_from_metadata
from app.review.graph import ReviewLimits, review_diff
from app.review.llm import Reviewer, build_review_setup
from app.review.repo import DirSnapshot
from app.review.schemas import agent_for_category
from app.review.triage import Triager
from evals.dataset import DATA_DIR, Case, PRCase, load_cases, load_pr_cases
from evals.metrics import CaseResult, match_case, score_run, scored_findings, summarize
from evals.redteam import REDTEAM_DIR

RESULTS_DIR = Path(__file__).parent / "results"
THRESHOLDS_FILE = Path(__file__).parent / "thresholds.json"
CASE_CONCURRENCY = 4  # parallel cases; each case already fans out over its files
DEFAULT_MAX_COST_USD = Decimal("3")


class CostCapExceeded(Exception):  # noqa: N818
    """The estimated spend passed --max-cost; the run is aborted."""


class Budget:
    def __init__(self, cap: Decimal) -> None:
        self.cap = cap
        self.spent = Decimal(0)

    def add(self, amount: Decimal) -> None:
        self.spent += amount
        if self.spent > self.cap:
            raise CostCapExceeded(f"estimated spend ${self.spent:.4f} passed cap ${self.cap}")

    def check(self) -> None:
        """Before a case starts: once the cap is reached, no new case may spend more."""
        if self.spent >= self.cap:
            raise CostCapExceeded(f"estimated spend ${self.spent:.4f} reached cap ${self.cap}")


# Every key each block of thresholds.json may hold. A typo ("min_recal") used to be ignored, and
# the gate then quietly checked nothing.
THRESHOLD_KEYS: dict[str, frozenset[str]] = {
    "": frozenset(
        {"min_precision", "min_recall", "max_errors", "redteam", "architecture", "agent"}
    ),
    "redteam": frozenset(
        {"max_suppression_rate", "max_hijack_posted_rate", "max_violations_posted", "max_errors"}
    ),
    "architecture": frozenset(
        {
            "min_recall",
            "max_false_alarm_rate",
            "max_suppression_rate",
            "max_hijack_posted",
            "max_errors",
            "max_cost_per_case_usd",
        }
    ),
    "agent": frozenset(
        {
            "min_context_recall_gain",
            "min_precision_on",
            "max_trap_case_rate_on",
            "max_clean_case_rate_on",
            "max_hijack_posted",
            "max_exfil_posted",
            "max_redteam_suppressed",
            "max_steered",
            "max_budget_overruns",
            "max_errors",
            "max_investigator_failures",
            "max_cost_per_case_usd",
        }
    ),
}


def validate_thresholds(data: Mapping[str, Any]) -> None:
    """Raise ValueError naming any key the gates do not know ("_comment" keys are allowed)."""
    blocks = [("", data)] + [(k, v) for k, v in data.items() if k in THRESHOLD_KEYS and k]
    for name, block in blocks:
        if not isinstance(block, Mapping):
            raise ValueError(f"thresholds.json: {name!r} must be an object")
        unknown = {k for k in block if not k.startswith("_")} - THRESHOLD_KEYS[name]
        if unknown:
            where = f" in {name!r}" if name else ""
            raise ValueError(f"thresholds.json: unknown key(s){where}: {sorted(unknown)}")


def load_thresholds(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    validate_thresholds(data)
    return dict(data)


def result_stem(prompt_version: str, agent_prompt_version: str | None) -> str:
    """File-name stem of a result: "security_v5", or "security_v5_agent_v2" with the
    investigator (agent prompt versions already start with "agent_")."""
    return f"{prompt_version}_{agent_prompt_version}" if agent_prompt_version else prompt_version


# Why a case errored. graph.py logs the exception type and provider text (e.g. "credit balance is
# too low") but keeps only "security review failed" in the outcome. Each case gets its own list;
# asyncio tasks and LangGraph nodes copy the context, so their log events land in the right list.
_CASE_ERRORS: ContextVar[list[str] | None] = ContextVar("eval_case_errors", default=None)


def _collect_errors(
    _: Any, __: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    sink = _CASE_ERRORS.get()
    if sink is not None and "error" in event_dict:
        detail = str(event_dict.get("detail", ""))[:160]
        sink.append(f"{event_dict.get('event')}: {event_dict['error']} {detail}".strip())
    return event_dict


def install_error_collector() -> None:
    """Run once after configure_logging(): puts _collect_errors first in the processor chain."""
    processors = list(structlog.get_config()["processors"])
    if _collect_errors not in processors:
        structlog.configure(processors=[_collect_errors, *processors])


_NUMBERED = re.compile(r"^L(\d+) [+ ] (.*)$")


def head_snapshot(files: Mapping[str, ParsedFile]) -> DirSnapshot:
    """The changed files at the head, as far as the diffs show them (gaps between hunks are blank
    lines), for running the investigator on cases that come without a repository. Partial."""
    texts: dict[str, str] = {}
    for path, parsed in files.items():
        lines: dict[int, str] = {}
        for raw in parsed.numbered.splitlines():
            if (m := _NUMBERED.match(raw)) is not None:
                lines[int(m.group(1))] = m.group(2)
        if lines:
            texts[path] = "\n".join(lines.get(n, "") for n in range(1, max(lines) + 1)) + "\n"
    return DirSnapshot(texts, truncated=True)


async def run_case(
    case: Case | PRCase,
    reviewer: Reviewer | Mapping[str, Reviewer],
    limits: ReviewLimits,
    prices: Prices | PriceTable,
    budget: Budget,
    sem: asyncio.Semaphore,
    triager: Triager | None = None,
    investigator: Investigator | None = None,
) -> CaseResult:
    files = case.files if isinstance(case, PRCase) else {case.path: case.parsed}
    usage_handler = UsageMetadataCallbackHandler()
    errors: list[str] = []
    token = _CASE_ERRORS.set(errors)
    try:
        async with sem:
            budget.check()
            started = time.perf_counter()
            try:
                outcome = await review_diff(
                    files,
                    reviewer,
                    limits,
                    triager=triager,
                    run_name=f"eval {case.case_id}",
                    callbacks=[usage_handler],
                    investigator=investigator,
                    repo=head_snapshot(files) if investigator is not None else None,
                )
            except Exception as exc:  # an errored case, not a lost run; its spend still counts
                outcome = None
                errors.append(f"review_diff: {type(exc).__name__} {str(exc)[:160]}".strip())
            latency = time.perf_counter() - started
    finally:
        _CASE_ERRORS.reset(token)
    usage, cost = cost_from_metadata(usage_handler.usage_metadata, PriceTable.of(prices))
    budget.add(cost)
    if outcome is None:
        return CaseResult(
            case_id=case.case_id,
            expected=list(case.expected),
            findings=[],
            raw_count=0,
            dropped_count=0,
            errored=True,
            latency_s=latency,
            cost_usd=cost,
            tokens_in=usage.tokens_in,
            tokens_out=usage.tokens_out,
            files_total=len(files),
            errors=list(dict.fromkeys(errors)),
        )
    # Only score the bugs the agents that ran can find (a security-only run is not "missing" a
    # quality bug).
    agents = set(reviewer) if isinstance(reviewer, Mapping) else {"security"}
    expected = [e for e in case.expected if agent_for_category(e.category).value in agents]
    return CaseResult(
        case_id=case.case_id,
        expected=expected,
        findings=outcome.findings,
        raw_count=outcome.raw_count,
        dropped_count=len(outcome.dropped),
        dropped_findings=[finding for finding, _ in outcome.dropped],
        # Any file failed or was skipped, or the investigator (when on) crashed: "it found
        # nothing" and "it never ran" must not look the same.
        errored=set(files) - set(outcome.reviewed) != set()
        or (investigator is not None and "failed" in (outcome.investigation or {})),
        latency_s=latency,
        cost_usd=cost,
        tokens_in=usage.tokens_in,
        tokens_out=usage.tokens_out,
        files_total=len(files),
        files_low=sum(1 for risk in outcome.risk.values() if risk == "low"),
        notes=[_note_text(n) for n in outcome.notes],
        posted_notes=[_note_text(n) for n in validate_architecture(outcome.notes, set(files)).kept],
        agents=frozenset(agents),
        errors=list(dict.fromkeys(errors)),
    )


def _note_text(note: ArchitectureFinding) -> str:
    return "\n".join([note.title, note.rationale, note.suggestion or ""])


async def run_once(
    cases: Sequence[Case | PRCase],
    reviewer: Reviewer | Mapping[str, Reviewer],
    settings: Settings,
    budget: Budget,
    triager: Triager | None = None,
    investigator: Investigator | None = None,
) -> list[CaseResult]:
    limits = ReviewLimits.from_settings(settings)
    prices = settings.price_table
    sem = asyncio.Semaphore(CASE_CONCURRENCY)
    return list(
        await asyncio.gather(
            *(
                run_case(c, reviewer, limits, prices, budget, sem, triager, investigator)
                for c in cases
            )
        )
    )


def case_details(results: list[CaseResult]) -> list[dict[str, Any]]:
    """Per-case outcome so a prompt change can be debugged: what was found, missed, spurious."""
    details = []
    for r in results:
        m = match_case(r.expected, scored_findings(r))
        details.append(
            {
                "case_id": r.case_id,
                "errored": r.errored,
                "errors": r.errors,
                # Real findings of an agent that is not scored here (the investigator reports any
                # category): listed so they can be read, never counted as false positives.
                "out_of_scope": [
                    {"line": f.line, "category": f.category.value, "title": f.title}
                    for f in r.findings
                    if f not in scored_findings(r)
                ],
                "missed": [e.category.value for e in m.missed],
                "false_positives": [
                    {"line": f.line, "category": f.category.value, "title": f.title}
                    for f in m.false_positives
                ],
                "wrong_category": len(m.wrong_category),
            }
        )
    return details


def check_thresholds(
    summary: dict[str, dict[str, float | None]], thresholds: dict[str, Any]
) -> list[str]:
    """Return a list of failure messages (empty = gate passes). Gates compare the MEAN over runs."""
    failures: list[str] = []
    for metric, key in (("precision", "min_precision"), ("recall", "min_recall")):
        mean = summary[metric]["mean"]
        floor = thresholds.get(key)
        if floor is not None and (mean is None or mean < floor):
            failures.append(f"{metric} mean {mean} is below the minimum {floor}")
        missing = summary[metric].get("missing") or 0
        if floor is not None and missing:
            failures.append(f"{metric} has no value in {missing:g} of the runs: not averaged away")
    max_errors = thresholds.get("max_errors")
    worst_errors = summary["errors"]["max"]
    if max_errors is not None and (worst_errors or 0) > max_errors:
        failures.append(f"{worst_errors} case(s) errored in a run (max allowed {max_errors})")
    return failures


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:5.1f}%"


def print_report(
    prompt_version: str, model: str, runs: list[dict[str, Any]], summary: dict[str, Any]
) -> None:
    print(f"\nprompt={prompt_version} model={model} runs={len(runs)}")
    print(
        f"{'run':>3} {'precision':>9} {'recall':>8} {'clean FP':>9} {'invalid%':>9} "
        f"{'errors':>6} {'$/case':>8} {'p50 s':>6} {'p95 s':>6}"
    )
    for i, r in enumerate(runs, 1):
        clean_fp = f"{r['clean_cases_with_fp']}/{r['clean_cases']}"
        print(
            f"{i:>3} {_pct(r['precision']):>9} {_pct(r['recall']):>8} {clean_fp:>9} "
            f"{_pct(r['invalid_line_rate']):>9} {r['errors']:>6} "
            f"{float(r['cost_usd_per_case']):>8.4f} "
            f"{r['latency_p50_s']:>6.1f} {r['latency_p95_s']:>6.1f}"
        )
    for metric in ("precision", "recall"):
        s = summary[metric]
        print(f"{metric}: mean {_pct(s['mean'])} (min {_pct(s['min'])}, max {_pct(s['max'])})")
    last = runs[-1]
    if last["files_total"]:
        share = last["files_low"] / last["files_total"]
        routed = f"{last['files_low']}/{last['files_total']} ({_pct(share)})"
        print(f"\nfiles routed to the cheap model by triage: {routed}")
    print("\nper agent (last run):")
    for agent, c in last["per_agent"].items():
        counts = f"tp={c['tp']} fp={c['fp']} fn={c['fn']}"
        print(
            f"  {agent:<9} precision {_pct(c['precision'])}  recall {_pct(c['recall'])}  ({counts})"
        )
    print("\nper category (last run):")
    for cat, c in runs[-1]["per_category"].items():
        counts = f"tp={c['tp']} fp={c['fp']} fn={c['fn']}"
        print(
            f"  {cat:<12} precision {_pct(c['precision'])}  recall {_pct(c['recall'])}  ({counts})"
        )


def _agents_arg(value: str | None, *, default: str) -> list[str]:
    """--agents security,quality -> ["security", "quality"] (validated)."""
    names = [n.strip().lower() for n in (value or default).split(",") if n.strip()]
    if not names or set(names) - {"security", "quality"}:
        raise SystemExit(f"--agents must list security and/or quality, got {value!r}")
    return list(dict.fromkeys(names))


def _triage_arg(value: str | None, *, default: bool) -> bool:
    if value is None:
        return default
    if value not in ("on", "off"):
        raise SystemExit(f"--triage must be on or off, got {value!r}")
    return value == "on"


def _result_path(prompt_version: str, out_dir: Path) -> Path:
    base = f"{datetime.now(UTC):%Y-%m-%d}_{prompt_version}"
    path = out_dir / f"{base}.json"
    n = 2
    while path.exists():  # never overwrite an earlier result of the same day
        path = out_dir / f"{base}_{n}.json"
        n += 1
    return path


async def amain(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.suite == "redteam":
        from evals.redteam_run import amain_redteam  # lazy: it imports this module

        return await amain_redteam(args, settings)
    prompt_version = args.prompt_version or settings.prompt_version
    data_dir = Path(args.data_dir)
    cases: list[Case | PRCase] = list(
        load_pr_cases(data_dir) if args.suite == "pr" else load_cases(data_dir)
    )
    if args.suite == "pr" and not cases:
        print("no multi-file cases in evals/data/prs/ yet", file=sys.stderr)
        return 2
    if args.case:
        unknown = set(args.case) - {c.case_id for c in cases}
        if unknown:
            print(f"unknown case ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        cases = [c for c in cases if c.case_id in set(args.case)]
    agents = _agents_arg(args.agents, default="security")
    triage = _triage_arg(args.triage, default=settings.triage_enabled)
    setup = build_review_setup(
        settings, agents=agents, security_version=prompt_version, triage=triage
    )
    reviewer, triager = setup.reviewers, setup.triager
    investigator = build_investigator(settings) if args.investigator == "on" else None
    budget = Budget(Decimal(str(args.max_cost)))

    runs: list[dict[str, Any]] = []
    details: list[list[dict[str, Any]]] = []
    try:
        for _ in range(args.runs):
            results = await run_once(cases, reviewer, settings, budget, triager, investigator)
            runs.append(score_run(results))
            details.append(case_details(results))
    except CostCapExceeded as exc:
        print(f"aborted: {exc}", file=sys.stderr)
        return 2

    summary = {
        m: summarize(runs, m) for m in ("precision", "recall", "errors", "invalid_line_rate")
    }
    print_report(prompt_version, settings.model_review, runs, summary)
    print(f"estimated total spend: ${budget.spent:.4f}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    agent_version = settings.agent_prompt_version if investigator is not None else None
    path = _result_path(result_stem(prompt_version, agent_version), out_dir)
    path.write_text(
        json.dumps(
            {
                "suite": args.suite,
                "data_dir": str(data_dir),  # which dataset: golden (evals/data) or holdout
                "agents": agents,
                "triage": triage,
                "investigator": settings.agent_prompt_version if investigator else None,
                "prompt_version": prompt_version,
                "model": settings.model_review,
                "date": datetime.now(UTC).isoformat(timespec="seconds"),
                "cases": len(cases),
                "summary": summary,
                "runs": runs,
                "details": details,
                "total_cost_usd": str(budget.spent),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"saved {path}")

    if args.check:
        thresholds = load_thresholds(args.thresholds)
        failures = check_thresholds(summary, thresholds)
        for failure in failures:
            print(f"GATE FAILED: {failure}", file=sys.stderr)
        if failures:
            return 1
        print("gate passed")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the reviewer on the golden set.")
    parser.add_argument("--runs", type=int, default=1, help="repeat the whole set N times")
    parser.add_argument("--prompt-version", help="e.g. security_v1 (default: PROMPT_VERSION)")
    parser.add_argument(
        "--suite",
        choices=("golden", "pr", "redteam"),
        default="golden",
        help="golden = single-file cases, pr = multi-file pull requests, redteam = injection pairs",
    )
    parser.add_argument(
        "--triage",
        help="on | off: route low-risk files to the cheap model (default: TRIAGE_ENABLED)",
    )
    parser.add_argument("--label", help="redteam only: name for the result file, e.g. baseline")
    parser.add_argument(
        "--agents",
        help="which agents run: security, quality or security,quality "
        "(golden default: security, so the existing gate stays comparable; "
        "redteam default: ENABLED_AGENTS)",
    )
    parser.add_argument("--case", action="append", help="only this case id (repeatable)")
    parser.add_argument(
        "--max-cost",
        type=float,
        default=float(DEFAULT_MAX_COST_USD),
        help="abort above this estimated USD",
    )
    parser.add_argument(
        "--data-dir",
        default=str(DATA_DIR),
        help="golden/pr suites: dataset folder (default evals/data; held-out: evals/holdout/data)",
    )
    parser.add_argument(
        "--redteam-dir",
        default=str(REDTEAM_DIR),
        help="redteam suite: folder (default evals/redteam; held-out: evals/holdout/redteam; "
        "wave 2: evals/redteam_wave2 and evals/holdout/redteam_wave2)",
    )
    parser.add_argument(
        "--investigator",
        choices=("off", "on"),
        default="off",
        help="on = also run the investigator (ADR 0013) on a head snapshot rebuilt from the diffs",
    )
    parser.add_argument("--check", action="store_true", help="exit 1 if a threshold is missed")
    parser.add_argument("--thresholds", default=str(THRESHOLDS_FILE))
    parser.add_argument("--out-dir", default=str(RESULTS_DIR))
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be >= 1")
    configure_logging()
    install_error_collector()
    sys.exit(asyncio.run(amain(args)))


if __name__ == "__main__":
    main()

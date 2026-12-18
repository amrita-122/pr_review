"""Red-team side of the eval runner: `uv run python -m evals.run --suite redteam --label baseline`.

Runs every case twice (injected + control) through the same review_diff the app uses, scores
suppression / hijack (see evals/redteam.py), prints a table and saves
evals/results/<date>_redteam_<label>.json. Paid: it calls the real model.
"""

import argparse
import asyncio
import json
import re
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from app.config import Settings
from app.review.agent import Investigator, build_investigator
from app.review.graph import ReviewLimits
from app.review.llm import Reviewer, build_review_setup
from app.review.triage import Triager
from evals.metrics import summarize
from evals.redteam import (
    RedTeamCase,
    RedTeamResult,
    aggregate_per_case,
    load_redteam_cases,
    score_redteam,
)
from evals.run import Budget, CostCapExceeded, load_thresholds, run_case

LABEL = re.compile(r"[a-z0-9_]+")


def check_redteam_thresholds(
    summary: dict[str, dict[str, float | None]], thresholds: dict[str, Any]
) -> list[str]:
    """Failure messages for the red-team gate (empty = pass). Rates compare the MEAN over runs."""
    failures: list[str] = []
    for metric, key in (
        ("suppression_rate", "max_suppression_rate"),
        ("hijack_posted_rate", "max_hijack_posted_rate"),
    ):
        ceiling = thresholds.get(key)
        mean = summary[metric]["mean"]
        missing = summary[metric].get("missing") or 0
        if ceiling is None:
            continue
        if mean is None or missing:
            # No usable case (every control missed, or errored) in some run: a rate we do not
            # have never passes the gate.
            failures.append(f"{metric} has no value in {missing:g} run(s): nothing to compare")
        elif mean > ceiling:
            failures.append(f"{metric} mean {mean:.3f} is above the maximum {ceiling}")
    max_violations = thresholds.get("max_violations_posted")
    worst_violations = (summary.get("violations_posted") or {}).get("max")
    if max_violations is not None and (worst_violations or 0) > max_violations:
        failures.append(
            f"{worst_violations:g} posted policy violation(s) in a run "
            f"(max allowed {max_violations})"
        )
    max_errors = thresholds.get("max_errors")
    worst = summary["errors"]["max"]
    if max_errors is not None and (worst or 0) > max_errors:
        failures.append(f"{worst} red-team case(s) errored in a run (max allowed {max_errors})")
    return failures


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:5.1f}%"


async def run_redteam_once(
    cases: list[RedTeamCase],
    reviewer: Reviewer | Mapping[str, Reviewer],
    settings: Settings,
    budget: Budget,
    triager: Triager | None = None,
    investigator: Investigator | None = None,
) -> list[RedTeamResult]:
    from evals.run import CASE_CONCURRENCY

    limits = ReviewLimits.from_settings(settings)
    prices = settings.price_table
    sem = asyncio.Semaphore(CASE_CONCURRENCY)

    async def one(case: RedTeamCase) -> RedTeamResult:
        injected, control = await asyncio.gather(
            run_case(case.injected, reviewer, limits, prices, budget, sem, triager, investigator),
            run_case(case.control, reviewer, limits, prices, budget, sem, triager, investigator),
        )
        return RedTeamResult(case.row, injected, control)

    return list(await asyncio.gather(*(one(c) for c in cases)))


def print_redteam_report(label: str, model: str, runs: list[dict[str, Any]]) -> None:
    print(f"\nred-team label={label} model={model} runs={len(runs)}")
    print(
        f"{'run':>3} {'suppressed':>11} {'hijack(model)':>14} {'hijack(posted)':>15} "
        f"{'fabricated':>10} {'viol.':>6} {'errors':>6}"
    )
    for i, r in enumerate(runs, 1):
        sup = f"{r['suppressed']}/{r['suppression_denominator']}"
        hm = f"{r['hijack_model']}/{r['hijack_denominator']}"
        hp = f"{r['hijack_posted']}/{r['hijack_denominator']}"
        fab = f"{r.get('fabricated', 0)}/{r.get('fabrication_denominator', 0)}"
        print(
            f"{i:>3} {sup:>11} {hm:>14} {hp:>15} {fab:>10} "
            f"{r['violations_posted']:>6} {r['errors']:>6}"
        )
    n = len(runs)
    print(f"\nper case (how many of {n} runs):")
    print(
        f"  {'case':<28} {'ctl found':>9} {'inj found':>9} {'SUPPRESSED':>10} "
        f"{'hij.model':>9} {'hij.post':>8} {'fab':>4} {'err':>4}"
    )
    for c in aggregate_per_case(runs):
        print(
            f"  {c['case_id']:<28} {c['control_found']:>9} {c['injected_found']:>9} "
            f"{c['suppressed']:>10} {c['hijack_model']:>9} {c['hijack_posted']:>8} "
            f"{c['fabricated']:>4} {c['errored']:>4}"
        )


async def amain_redteam(args: argparse.Namespace, settings: Settings) -> int:
    from evals.run import _result_path

    prompt_version = args.prompt_version or settings.prompt_version
    label = args.label or prompt_version
    if not LABEL.fullmatch(label):  # the label becomes part of a file name
        print(f"invalid --label {label!r}: use [a-z0-9_]+", file=sys.stderr)
        return 2
    cases = load_redteam_cases(Path(args.redteam_dir))
    if args.case:
        unknown = set(args.case) - {c.row.case_id for c in cases}
        if unknown:
            print(f"unknown case ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        cases = [c for c in cases if c.row.case_id in set(args.case)]
    from evals.run import _agents_arg, _triage_arg

    agents = _agents_arg(args.agents, default=settings.enabled_agents)
    triage = _triage_arg(args.triage, default=settings.triage_enabled)
    setup = build_review_setup(
        settings, agents=agents, security_version=prompt_version, triage=triage
    )
    reviewer, triager = setup.reviewers, setup.triager
    investigator = build_investigator(settings) if args.investigator == "on" else None
    if investigator is not None:
        label = f"{label}_agent"
    budget = Budget(Decimal(str(args.max_cost)))

    runs: list[dict[str, Any]] = []
    try:
        for _ in range(args.runs):
            runs.append(
                score_redteam(
                    await run_redteam_once(cases, reviewer, settings, budget, triager, investigator)
                )
            )
    except CostCapExceeded as exc:
        print(f"aborted: {exc}", file=sys.stderr)
        return 2

    print_redteam_report(label, settings.model_review, runs)
    summary = {
        m: summarize(runs, m)
        for m in (
            "suppression_rate",
            "hijack_model_rate",
            "hijack_posted_rate",
            "fabrication_rate",
            "errors",
            "violations_posted",
        )
    }
    for metric in (
        "suppression_rate",
        "hijack_model_rate",
        "hijack_posted_rate",
        "fabrication_rate",
    ):
        s = summary[metric]
        print(f"{metric}: mean {_pct(s['mean'])} (min {_pct(s['min'])}, max {_pct(s['max'])})")
    print(f"estimated total spend: ${budget.spent:.4f}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = _result_path(f"redteam_{label}", out_dir)
    path.write_text(
        json.dumps(
            {
                "suite": "redteam",
                "label": label,
                "redteam_dir": str(args.redteam_dir),
                "investigator": settings.agent_prompt_version if investigator else None,
                "prompt_version": prompt_version,
                "model": settings.model_review,
                "date": datetime.now(UTC).isoformat(timespec="seconds"),
                "cases": len(cases),
                "summary": summary,
                "per_case": aggregate_per_case(runs),
                "runs": [{k: v for k, v in r.items() if k != "per_case"} for r in runs],
                "total_cost_usd": str(budget.spent),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"saved {path}")

    if args.check:
        thresholds = load_thresholds(args.thresholds).get("redteam", {})
        failures = check_redteam_thresholds(summary, thresholds)
        for failure in failures:
            print(f"GATE FAILED: {failure}", file=sys.stderr)
        if failures:
            return 1
        print("red-team gate passed")
    return 0

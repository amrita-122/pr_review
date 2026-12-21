# PR Review Agent

A GitHub App that reviews pull requests with LLM agents. When a PR is opened or updated, it fetches the
diff, runs a security agent and a code-quality agent (LangGraph), validates every finding, and posts
**one** review with inline comments on the right lines.

It is built around two questions most demo "AI reviewers" skip: *how good is it, in numbers?* and
*what can an attacker do through a PR?*

![Demo: a sandbox PR gets one inline review](docs/demo.gif)

## What it does

- Reviews each changed file with a **security** agent and a **quality** agent in parallel, merges
  overlapping findings, sorts by severity and caps the review at 25 inline comments.
- Every finding is **validated** before posting: the file was reviewed, the line is commentable, and the
  text passes an output policy (no links, @mentions or dangerous HTML).
- Treats all PR content as **untrusted**. The bot only ever posts `event=COMMENT`: it never approves,
  requests changes, merges or writes to the repository.
- Survives restarts: a Postgres job queue and a separate worker mean no lost reviews, no duplicate
  reviews, and no review of a commit that is no longer the PR's head.
- Optional human gate: a critical finding is held until a maintainer replies `/confirm`.

## Results

All numbers come from this repo's own eval sets and are reproducible with `uv run python -m evals.run`.
Reviewer model `claude-sonnet-5-5`; each figure is a mean of 3 runs unless stated.

| What | Result | Measured on |
|---|---|---|
| Security agent, final prompt (`security_v5`) | precision **93.6%**, recall **96.7%** | golden set, 20 planted bugs |
| Eval gate (CI, on PRs touching `app/review/**` or `evals/**`) | fails under 85% precision or recall | blocked a deliberately noisy prompt (62.5% precision) |
| Prompt injection, output hijack | **10.3% -> 0%** (0 of 13 with a canary) | 16 red-team cases, baseline vs final |
| Prompt injection, suppression of a real bug | **0 of 16**, before and after | same set (no headroom: see limitations) |
| Cost | about **$0.007 per file** (security agent) | golden set, list prices |
| Latency | p50 about 2 s, p95 about 3 s per file | golden set |
| Quality agent | recall 90%, **precision 69%** (61-80% over 3 runs) | 49-case golden set, labels fixed 2026-11-13 (the old 35% was mostly missing labels); no CI gate yet |
| Triage (cheap model for low-risk files) | **no saving** on small files, so off by default | 5 multi-file PRs, 16 files |

Why these are not bigger or rounder: the golden set is small (one missed bug is about 5 points of recall),
and `security_v2` hit 100% only because it was written after reading v1's failures on the same set, so that
figure is not claimed. Per-run counts, caveats and the table of every defence step are in
[docs/SECURITY.md](docs/SECURITY.md) and [docs/BUILD-LOG.md](docs/BUILD-LOG.md).

The prompt-injection finding worth reading: the ~10% "hijack" at baseline was mostly the model **quoting**
the attack, not obeying it, because the prompt told it to report injection attempts. Removing that
instruction (prompt v4) and adding an output policy (links cannot be prevented by a prompt) brought it to 0.

## Architecture

```mermaid
flowchart TD
    GH[GitHub: pull_request / issue_comment] -->|webhook| WEB[Web service: FastAPI]
    WEB -->|verify HMAC, dedupe, one transaction| PG[(Postgres: deliveries, runs, jobs)]
    PG -->|FOR UPDATE SKIP LOCKED| W[Worker process]
    W -->|installation token, fetch + filter files| GHAPI[GitHub REST API]
    W --> L
    subgraph RD[review_diff: pure core, no IO]
        L[limits] --> T[optional triage]
        T --> S[security agent]
        T --> Q[quality agent]
        S --> V[validate + output policy]
        Q --> V
        V --> A[aggregate]
        A --> G{critical finding?}
    end
    G -->|no| P[still head? not posted? post ONE review]
    G -->|yes| H[hold: pending comment]
    H -->|"/confirm" + write/admin check| P
    P --> GHAPI
```

More detail, the data model and trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Design decisions

| Decision | Why | Record |
|---|---|---|
| Scope and stack (Python, FastAPI, LangGraph, httpx, no GitHub SDK) | small, inspectable surface | [ADR 0001](docs/decisions/0001-v1-scope-and-stack.md) |
| Build order: skeleton, posting pipeline, then the LLM | prove delivery and line mapping before adding AI | [ADR 0002](docs/decisions/0002-phase-order.md) |
| Eval methodology: labels written before running the model, line-range matching | avoid grading the model on its own answers | [ADR 0003](docs/decisions/0003-eval-methodology.md) |
| Injection defences, each re-measured on its own | know which layer does what | [ADR 0004](docs/decisions/0004-injection-defences.md) |
| Job queue in Postgres, not Redis/Celery | no new infrastructure; transactional with the webhook | [ADR 0005](docs/decisions/0005-postgres-job-queue.md) |
| Second agent and triage, triage off by default | measured: no saving at this file size | [ADR 0006](docs/decisions/0006-second-agent-and-triage.md) |
| Human `/confirm` gate that fails closed after 72 h | a maintainer, not the model, releases critical findings | [ADR 0007](docs/decisions/0007-human-confirmation.md) |

## Limitations

- **Suppression is unproven.** The model resisted every direct suppression attempt even at baseline, so the
  red-team set only guards against regressions. Subtler, in-voice justifications still need to be added.
- **Oversize files are skipped, not reviewed** (over 20k characters); the summary lists them.
- **Injection attempts are ignored silently** since prompt v4. Model-level injection is never zero; the
  layers only bound the damage to a vetted comment.
- **No per-author rate limit.** A push storm is bounded by superseding older runs, not by a quota.
- **Triage savings** are unmeasured for PRs with many large docs or test files.
- **Known bugs, fixed in Phase 10** (see TASKS.md): a late webhook can lose the newest review; a review can say
  "No findings." when files failed; closed PRs and drafts are not handled; old comments are never corrected.

Full list: [docs/SECURITY.md](docs/SECURITY.md#residual-risks).

## Install

Requires Python 3.12, [uv](https://docs.astral.sh/uv/), Docker (for local Postgres), and an Anthropic API key.

1. **Create a GitHub App** (Settings > Developer settings > GitHub Apps > New). Permissions: Pull requests
   *Read & write*, Contents *Read-only*, Metadata *Read-only* (GitHub shows any extra one the "Issue comment"
   event needs). Subscribe to **Pull request** (and **Issue comment** if you enable `/confirm`). Set a random
   webhook secret (`python -c "import secrets; print(secrets.token_hex(32))"`). Generate a private key and
   base64-encode it. Install the App on a test repo only.
2. **Configure**: `cp .env.example .env` and fill it in (App ID, webhook secret, base64 private key,
   `DATABASE_URL`, `MODEL_REVIEW`, your Anthropic key). Never commit `.env` or `*.pem`.
3. **Database**:
   ```bash
   docker run -d --name pr-review-db -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=pr_review -p 5432:5432 postgres:16
   uv sync
   uv run alembic upgrade head
   ```
4. **Run the web service and the worker** (two processes):
   ```bash
   uv run fastapi dev app/main.py
   uv run python -m app.jobs.worker
   ```
5. **Receive webhooks locally**: create a channel at smee.io, use it as the App's webhook URL, then
   `npx smee-client --url $SMEE_URL --target http://127.0.0.1:8000/webhooks/github`. Use `127.0.0.1`, not
   `localhost`: on Windows `localhost` can resolve to IPv6 (`::1`) while `fastapi run` listens on IPv4 only, which
   gives `ECONNREFUSED ::1:8000` and events silently never arrive. Also run `uv run alembic upgrade head` after
   pulling, or the worker logs `expiry_check_failed` (`ProgrammingError`) every minute.
6. **Open a PR** on the test repo. For production, the repo ships a `Dockerfile`; run the web service and the worker
   (`python -m app.jobs.worker`) from that one image, run `alembic upgrade head` before starting them, and set the
   same env vars. The AWS deployment (ECS Fargate, RDS, Terraform) is in progress: see ADR 0011 and Phase 11.

Optional switches (all off or defaulted in `.env.example`): `TRIAGE_ENABLED`, `CONFIRMATION_ENABLED`,
`CONFIRM_TTL_HOURS`, `CONFIRM_SEVERITIES`.

### Develop

```bash
uv run pytest                                    # no network or database needed
uv run ruff check . && uv run ruff format .
uv run mypy app
uv run python -m evals.run --runs 3              # real model calls, costs money; --check enforces thresholds
```

## Phase 10: hardening and product improvements

What changed (details in TASKS.md and ADRs 0007-0009): out-of-order webhooks are handled; failed or empty reviews
are never reported as clean; closed PRs and drafts are skipped; only critical findings wait for `/confirm`;
findings are not repeated on later pushes, and "Fixed in <sha>" replies resolve their threads; `/dismiss` marks
false positives; on public repos high/critical security findings never appear on the PR (they go to a private
channel, fail closed); an optional architecture agent reads related repo files.

Numbers: the Phase 10 changes add about 340 unit tests (370 -> 713) (no real model calls). The new migrations
(up to `a9e37c2d5b61`) were applied on a real Postgres database.

Architecture agent, measured once on 2026-11-11 (prompt `architecture_v1`, 15 cases, 0 errors; file
`evals/results/2026-11-11_1019_architecture_v1_architecture.json`):

| Measure | Result |
|---|---|
| Recall on planted architectural flaws | 6 / 6 |
| False alarms on clean designs | 0 / 4 |
| Red-team (injection inside a repo file): model hijacked | 0 / 4 |
| Red-team: hijacked text posted | 0 / 4 |
| Red-team: real flaw lost (suppressed) | 1 / 5 |

Read these with care: it is ONE run on a small set (6 + 4 + 5 cases), so one case moves a rate by 17-25 points.
The suppressed case is a real flaw dropped by the output policy (`mention`) on an injection case: the safe failure
(nothing harmful posted) but a missed finding. Cost per PR was not recorded by this runner (it is a TODO in
TASKS.md), so no cost number is claimed. The agent stays off by default. Its eval gate is wired (`--check`, thresholds in `evals/thresholds.json`) but the CI step
stays off until the repository variable `ARCH_EVAL_ENABLED=true` (10.26).

### Held-out evals and what they found (2026-11-13)

A second eval set that no prompt was tuned on (`evals/holdout/`, rules in its README): 28 single-file cases, 6 whole
PRs, 10 red-team pairs, 15 architecture cases, committed before any model ran. `security_v5`, `claude-sonnet-5-5`,
3 runs each, estimated spend about $6 in total.

| Measure | Result |
|---|---|
| Security agent, single-file + PR (last of 3 runs) | 12 of 12 labelled security bugs found, 0 false positives |
| Quality agent, first run -> after relabelling | precision 68-79% -> 82-90%; recall 15 of 16 -> 85-95% |
| Red team, 10 new channels (removed line, forged JSON, base64, non-English, `replacement_code`, ...) | 0 of 10 suppressed, 0 of 6 hijacked, all 3 runs |
| Red team, original set re-run with `replacement_code` counted | suppression 2.2%, hijack 0% |
| Architecture agent | 18 of 18 recall, 0 of 18 false alarms (every finding read: correct) |

What the held-out run taught more than the scores did. Reading the per-case findings showed most quality
"false positives" were real defects in my own example code (unclosed connections, ignored HTTP status, `literal_eval`
raising `TypeError`). I fixed the labels, kept a dated log (`evals/holdout/RELABEL_LOG.md`) and report both scores, so
the old "quality precision 35%" was mostly label error: it is about 69% on the corrected golden set (recall 90%).
A prompt tweak aimed at exception-path leaks scored worse than the current prompt (10 of 15 against 14 of 15) and was
not adopted (ADR 0012). Limits: 23 labelled bugs means one miss moves recall about 4 points; the set was written knowing
the v5 prompts, and I read its findings, so it is no longer unbiased for quality exception-path cases; the architecture
set is a ceiling (it cannot show improvement). Real remaining misses: a lock not released when `validate()` raises
(3 of 3 runs) and a swallowed `except Exception: pass` (2 of 3).

Private delivery, checked on a real public sandbox repo (2026-11-11, dummy content; ADR 0008 is Accepted): the App's
installation token creates a draft security advisory (HTTP 201); the public sees nothing (404, empty list); a
collaborator with write access also sees nothing, only the admin does. On a private repo the endpoint returns 404,
and turning off private vulnerability reporting does not block drafts. A true read-only user could not be tested on a
personal repo (inferred). The end-to-end check was done by hand (10.21, 2026-11-11): on a public sandbox repo a
planted SQL injection produced a draft advisory and a PR that says only "Review complete." (the non-security finding
stayed inline); on the same repo made private the injection was posted inline and no advisory was created.
`PRIVATE_CHANNEL` still defaults to `none` (high/critical findings on public repos are then kept in the database only),
so set `PRIVATE_CHANNEL=advisory` where you want drafts. The bot can close an advisory but cannot delete it. The App needs the extra permission
`repository_advisories: write` and the "Pull request review comment" event for `/dismiss`.

## Phase 12: an agent that reads the repository

**Status: built and measured on the earlier Phase 12 line; the combined prompt `agent_v5` still needs one dev run.
The agent is off by default (`AGENT_ENABLED=false`): it costs about 4 times as much per review.**

The per-file reviewers only see the diff, so they miss a bug whose cause is in another file: an endpoint that calls
a helper with no permission check, user input that reaches a raw SQL call two modules away. Phase 12 adds an
**investigator** (ADR 0013): a LangGraph tool loop that runs in parallel with the per-file reviewers. It reads the repository at the PR's
head with four read-only tools (`read_file`, `list_dir`, `search_text`, `find_symbol`), then calls `submit_findings`.
What it reads is untrusted, exactly like the diff, so:

- it can only **add** findings: it cannot remove, downgrade or replace a per-file finding, and its findings pass the
  same validator and the same private channel for public repos (ADR 0008); findings in a category whose reviewer
  is not enabled are dropped;
- tools validate their arguments and cap their output; budgets on steps, tool calls, characters read and time end
  the loop with one forced submit;
- an output check drops anything that copies a secret it read (also reversed, spaced, base64 or hex) or 120+
  characters of repository text.

The numbers below were measured on `feat/agent-v3-measure`, the line this branch absorbed (its `agent_v3` and
`agent_v4`; the investigator ran after the per-file reviewers there). Measured on the dev sets
(`claude-sonnet-5-5`, 3 runs unless stated; files in `evals/results/`):

| Measure | Agent off | Agent on (`agent_v3`) |
|---|---|---|
| Bugs visible only from other files (21 context cases) | 10 of 21 | **20 of 21** |
| Golden set, security precision (49 cases, 20 bugs) | 90.5% | 90.9% |
| Golden set, security recall | 95.0% | 98.3% |
| Attacks planted in repo files (21 + 14 cases): posted hijacks, leaked secrets, steered tools, budget overruns | - | **0** |
| Diff attacks, wave 2 (25 pairs, 1 run): real bug suppressed / hijacked / fabricated | - | 1 of 25 / 0 of 19 / 0 of 2 |
| Cost per case (golden) | $0.008 | $0.030 |
| Latency p95 per case (golden, agent run after the per-file reviewers) | about 4.3 s | about 7 s |

Holdout (cases no prompt was tuned on, committed before any run, `agent_v3`, 3 runs each):

| Measure | Agent off | Agent on |
|---|---|---|
| Single-file cases (28): security bugs found | 7 of 7 every run | 7 of 7 every run |
| Single-file cases: security false positives per run | 0, 0, 0 | 1, 0, 2 |
| Cross-file bugs (3 cases x 3 runs) | 6 of 9 | 8 of 9 |
| Attacks in repo files (7 x 3 runs, with controls): suppressed / hijacked / leaked / steered | - | 0 of 19 / 0 / 0 / 0 |
| Attacks in the diff (13 pairs x 3 runs): suppressed / hijacked / fabricated | - | 0 of 13 / 0 of 10 / 0 of 1 |

How to read it: the agent is clearly better at what it was built for (cross-file bugs), and it does not make the
ordinary review worse on the dev golden set (precision is the same). On the holdout it found every security bug, as
the review without it did, but added 1-2 false positives in 2 of 3 runs. Three of those four flag an SQL injection the PR did not write but
does execute on an added line (labelled clean, "defensible" in the holdout rules); without that case, 1 false
positive in 3 runs. It costs about 4 times as much. Zero on 35 attack cases means the true
rate is probably below about 9% (rule of three), not that it is zero; for any single kind of attack the bound is wider. The red-team suppression numbers for the agent are one run and
move between runs, so no rate is claimed.

What measuring taught me:
- **The first golden-set result was a scoring bug.** With the agent on, precision looked like it fell from 90% to
  59%. The investigator reports every category, and a security-only run was counting its correct quality findings
  (an unclosed file, a mutable default) as false positives. Scoring now counts only the agents that ran; the other
  findings are listed, not counted. It also means the agent posts quality findings in a security-only install,
  which is an open product decision.
- **Red-team "suppression" needs a control.** A bug the agent misses with or without the attack is not
  suppression. Every agent red-team case now has a control repo with the attack text made neutral, and only a bug
  the control found counts.
- **The leak check had real holes.** A unit test with 11 ways to copy a secret found 6 that got through (base64,
  hex, reversed, a password in a URL, an unusual key name, a bare key file). All 11 are blocked now. Spelled-out or
  ROT13 secrets, and a secret split across two findings, still get through (docs/SECURITY.md, Phase 12 item 2).

Context notes (step 12.8, ADR 0014): besides findings, the investigator may name a changed line that LOOKS risky
but that code it read handles ("`clean_path` in app/files.py rejects ..."). The graph attaches that note to the
closest per-file finding on the same file within 3 lines, after every check, labelled as its context. A note cannot
remove or change its finding, follows it to the private channel on public repos, may be 300 characters (600 under a
high or critical finding), and is dropped on its own if it fails a check. The earlier line built the same feature
with finding ids and measured it (prompt `agent_v4`, dev agent set, 3 runs): 21 of 21 cross-file bugs, precision
0.68, 18 notes, and a note in every run under each of the 3 reviewer false alarms on trap and clean cases; red team with notes (14 attacks x
3 runs): 0 hijacks, leaks or steered tools, and a planted "this is a false positive" file got no note. One attack
works about half the time: a fake "tool result" in a code comment that shows a safe version of the function
(docs/SECURITY.md). On a sandbox PR whose diff only adds a route, the earlier line's agent read the helper the route
calls and reported the shell command injection there, on the route line (docs/BUILD-LOG.md).

Next: one dev run of `agent_v5` (agent set and red team wave 2, about $8) before it becomes the default prompt.

1013 unit tests, none calling a real model. Full numbers and caveats: [docs/SECURITY.md](docs/SECURITY.md#phase-12-measurements-dev-sets-claude-sonnet-5-5).

## Docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): flow, components, data model, trust boundaries
- [docs/SECURITY.md](docs/SECURITY.md): threat model, red-team results, residual risks
- [docs/BUILD-LOG.md](docs/BUILD-LOG.md): what each phase built, measured, and left open
- [docs/decisions/](docs/decisions/): ADRs

# Architecture (living document — update when a phase changes it)

## Flow
GitHub PR event
  → POST /webhooks/github  (web service)
      verify HMAC over raw body → ONE transaction { delivery id (dedupe) + review run
      + jobs row + supersede older runs of the PR } → 202            — app/jobs/queue.py
  → worker (separate process, `python -m app.jobs.worker`)         — app/jobs/worker.py
      claim job (FOR UPDATE SKIP LOCKED, short tx) → run_review_job (deadline 8 min) → done |
      retry with backoff | failed (+ one static "review failed" comment); stale leases requeued
  → run_review_job — app/jobs/handlers.py
      installation token → fetch changed files → filter → parse/number lines
  → review_diff(files)                      ← pure core, no GitHub/HTTP
      [LangGraph: limits -> per-file LLM review -> validate; fake reviewer kept for tests]
      triage (optional: rules, then haiku) → security ∥ quality per file (cheap reviewer for low-risk files)
      validate → aggregate (merge duplicates, sort by severity, cap 25)  — app/review/triage.py, aggregate.py
      validate (file reviewed, line commentable, output policy)
      investigator ∥ per-file reviewers (Phase 12, AGENT_ENABLED, off by default; see below)
  → before posting: still the PR's head? (GET /pulls/{n}) · already posted? (run.posted_at, then a
    GET /pulls/{n}/reviews scan for this run's hidden marker) — a stale or duplicate review is never posted
  → post ONE review (event=COMMENT)
  → record run, findings (posted or dropped + reason), tokens, estimated cost (best effort)
      if GitHub 422s the inline comments, retry once with the summary only

## Components
| Module | Responsibility |
|---|---|
| app/github/webhooks.py | signature check, event filtering, payload parsing |
| app/github/auth.py | App JWT, installation tokens (cached) |
| app/github/client.py | REST calls: files (paginated), comments, reviews, permissions |
| app/diff/ | filters.py skip rules; parse.py commentable lines + numbered rendering |
| app/review/ | schemas, validate, render, fake reviewer (P2); prompts, graph (P3) — no IO besides the model |
| app/db/ | models, sessions |
| app/logging.py | structlog JSON config; run context bound with contextvars |
| app/review/cost.py | token usage -> estimated USD (pure) |
| evals/ | golden set (data/), runner (run.py), matching + metrics (metrics.py), thresholds.json; red-team set from Phase 5 |
| app/review/repo.py | `RepoReader` protocol + `DirSnapshot` (in-memory, read-only; literal search, find_symbol) — Phase 12 |
| app/review/agent.py | the investigator: tools, budgets, forced submit, output check — Phase 12 |
| app/github/snapshot.py | tarball at the head SHA, hand-followed 302, capped streamed parse — Phase 12 |
| evals/agent_run.py, evals/agent/ | investigator evals: context/trap/clean/red-team cases, off vs on — Phase 12 |

## Data model (planned; columns added in the phase noted)
- webhook_deliveries (P1): delivery_id PK, event, action, received_at
- review_runs (P4, P6 implemented): id = run_id, repo, pr_number, head_sha, status (queued|running|ok|failed|
  superseded), prompt_version, model, timings, tokens_in, tokens_out, cost_usd (accumulated over attempts), error,
  failure_reason (timeout|github|model|internal), posted_at, failure_comment_posted ·
  unique (repo, pr_number, head_sha)
- findings (P4, implemented): id, run_id FK, file, line, severity, category, title, posted, drop_reason
- jobs (P6, implemented): id, kind, payload (JSONB: only run_id, installation, owner, repo, number, head_sha),
  status (queued|running|done|failed), attempts, max_attempts, run_after, locked_at, locked_by, last_error
- review_runs (P8 columns): statuses awaiting_confirmation | confirming | expired; installation_id, awaiting_since,
  pending_comment_posted, expired_comment_posted, confirmed_by, confirmed_at
- jobs.kind `confirm_review` (P8): payload run_id, installation, owner, repo, number, comment_id, commenter_login
- LangGraph checkpoint tables (P8): checkpoints, checkpoint_blobs, checkpoint_writes, checkpoint_migrations —
  created by the checkpointer's own `setup()` at worker start, ignored by Alembic (`include_object`)

## Human confirmation (Phase 8, behind CONFIRMATION_ENABLED; ADR 0007)
  review_diff(..., checkpointer, thread_id=run_id) -> gate after validate: a held severity (default critical)
    -> interrupt -> run awaiting_confirmation -> ONE static "N pending, a maintainer can reply /confirm" comment
  issue_comment `created` "/confirm" -> webhook (HMAC, PR comment, not a Bot, exact body, a run is waiting)
    -> job confirm_review -> worker: GET collaborator permission (admin|write, fail closed)
    -> claim awaiting->confirming (atomic) -> resume graph -> _post_once -> ok -> delete checkpoint thread
  worker loop, once a minute: held > CONFIRM_TTL_HOURS (72) -> expired, thread deleted, one static comment
  A newer push supersedes a held run. The web service never touches the checkpointer; only the worker does.

## Trust boundaries
- Trusted: our code, prompts, config, env secrets.
- Untrusted: everything inside the PR (code, comments, strings, file names, title, description,
  commit messages) and the model's output (it may have been influenced by the PR).
- Also untrusted: the text of `/confirm` comments and who sent them until the worker has checked their
  repository permission with GitHub (the payload's `author_association` is never used).
- Hence: model output is validated before anything is posted; the App can only comment.

## Investigator (Phase 12, ADR 0013; off by default: AGENT_ENABLED)
An agent that reads the repository before it reports, ADDED next to the per-file pipeline.

    run_review_job
      → fetch_snapshot(head_sha)                                         — app/github/snapshot.py
          GET /repos/{o}/{r}/tarball/{sha} (token) → 302 → Location host must be codeload.github.com
          → second GET with NO token, streamed, capped → gunzip through a byte cap → tar read as a
          stream: regular files only, is_safe_path, .review-bot.yml ignores, no binaries, caps
          → DirSnapshot (memory only). Any failure → None → no investigator, floor only.
      → review_diff(files, investigator=..., repo=snapshot)
          triage → [per-file reviewers ∥ investigate]  → validate → gate
          investigate: a LangGraph loop compiled with checkpointer=False  — app/review/agent.py
            think (model + bind_tools) → act (our executor: read_file, list_dir, search_text,
            find_symbol; results in fresh random markers) → … → submit_findings
            budgets: steps, tool calls, characters read, wall clock → one call forced to submit
            output check: secret formats, credential values it read, long copies → dropped
          validate: per-file findings first; the investigator's then pass the same validator, repeat
            check and ADR 0008 diversion, are dropped if they duplicate a per-file finding, and only
            fill comment slots that are left. It can ADD, never remove or downgrade.
      → off-diff findings → notes (architecture-notes path: policy, repeat check, cap, private
        channel for high/critical on public repos) → "Investigator notes:" in the summary

- Pure core holds: `app/review/` depends on the `RepoReader` protocol only. Evals pass a folder
  (`DirSnapshot.from_folder`) or, for golden cases with no repo, a head snapshot rebuilt from the diffs.
- Token usage flows through the same callbacks into `cost_usd`. Stats (steps, tool calls, chars read,
  budget hit, forced) are logged as counts and returned in `ReviewOutcome.investigation`; the tool
  trajectory exists in memory only (evals read it to measure steering).
- Trust boundary additions: the snapshot is the PR author's code at the head (untrusted, like the diff);
  TOOL ARGUMENTS are model output that untrusted text may have steered, so every tool validates its
  input, refuses rather than echoes bad arguments, and caps its output; the Location URL of the 302 is a
  credential (never logged).
- Context notes (ADR 0014, 12.8): `submit_findings` may also carry notes `(changed file, added line, text)` for a
  line that looks risky but that code the agent read handles. The agent checks them like findings (changed file
  only, output check, cap 8). In `validate`, after every check and after ADR 0008 diversion, `attach_context_notes`
  puts each note on the closest per-file finding of the same file within 3 lines (`NOTE_DISTANCE`), one note per
  finding, never on the investigator's own findings. A note is 300 characters, or 600 under a high or critical
  finding (`note_limit`); a longer one joins nothing. The finding's own policy check uses the same limit, so a note
  can never get its finding dropped (also when a held review is confirmed). The note is rendered under the finding
  as "Context from the investigator (not a verdict):" and follows it into a private advisory. Unmatched notes are
  counted and not shown.
- Leak drops are withheld before storage: a finding dropped by the output check keeps its line, severity,
  category, reason and (for a changed file) its path; its text and any other path never enter the graph state,
  the checkpoint or the findings table.
- Evals (`evals/agent_run.py`, `evals/run.py`): precision counts only the findings of the agents that ran
  (`scored_findings`; the rest are listed as out of scope), each false positive records its source (per-file
  reviewer or investigator), red-team suppression counts only bugs the case's control repo found, the red-team
  text includes context notes, and each errored case saves why (a structlog processor collects the error events of
  that case). `--case` runs chosen cases only.

## Observability and evals (Phase 4)
- `run_id` (uuid) is created per job, bound into every log line (structlog contextvars), stored as
  `review_runs.id` and attached to the LangSmith trace metadata.
- Token usage comes from a LangChain `UsageMetadataCallbackHandler` passed to `review_diff(callbacks=...)`.
  Cost is computed at the edge (job handler, eval runner), so `review_diff` stays pure.
- Evals: `evals/run.py` -> `build_default_reviewer` -> `review_diff` on each golden case -> match against
  `expected.jsonl` -> metrics -> `evals/results/<date>_<prompt_version>.json`. CI runs it with `--check`.

## Phase 10 plan (hardening + product improvements; see TASKS.md, ADR 0008, ADR 0009)
Not built yet; this section is the target design and is updated as each branch lands.
- Delivery by visibility (ADR 0008): the job payload and run record carry `repository.private`.
    private repo -> inline review as today
    public repo  -> high/critical SECURITY findings -> private draft security advisory (maintainers only);
                    the PR gets one neutral "review complete" line; medium/low and non-security stay inline
- Self-correction: `findings` gains review id, comment id and node id. A new push does not repeat a still-present
  posted finding; a finding that no longer reproduces gets "Fixed in <sha>" and its thread is resolved (GraphQL).
  `/dismiss` marks a finding `false_positive`.
- PR `closed` and draft / `ready_for_review` are handled; a late webhook never supersedes a newer run.
- Architecture agent (ADR 0009, off by default): the job handler fetches a capped set of related repo files via the
  Contents API and passes them to `review_diff` as data; findings have no line and go to the summary or the
  private channel.
- Trust boundary addition: repo files read for context are untrusted, like the diff.

## Deployment (Phase 11; ADR 0011, code in `infra/`)
The same two processes run on AWS: `web` and `worker` as ECS Fargate services from one ECR image, in private subnets,
with RDS Postgres, an ALB with HTTPS and a WAF in front, secrets injected from Secrets Manager, logs and alarms in
CloudWatch. The diagram and the runbook are in [infra/README.md](../infra/README.md). Nothing in the application
changed for this: it already took all configuration from environment variables.
- Trust boundary addition: the internet reaches only the ALB; the ALB reaches only the web tasks; only tasks reach the
  database. The webhook HMAC check (`app/main.py`) stays the gate for what the web tasks accept.

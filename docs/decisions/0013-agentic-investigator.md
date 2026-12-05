# ADR 0013 — Agentic investigator (Phase 12)

Status: Accepted, amended by ADR 0014 · Date: 2026-12-02 (accepted 2026-12-04) · Amends ADR 0009 (how repo context reaches the core)

Verified 2026-12-04 on the private sandbox repo: an installation token with Contents: read downloaded the
tarball at a full 40-character head SHA through `fetch_snapshot` (302 to an allowlisted host, no token on the
second GET; 41 files, not truncated). Not verified: a fork PR's head SHA (no fork PR on the sandbox). If that
fails, the snapshot is None and the agent is skipped; the per-file review still posts.

## Context
Every agent so far gets fixed input: one file's diff, or (ADR 0009) a few files picked by an import heuristic. It cannot
open a caller, check whether input was sanitised upstream, or see where a changed function is used. I want an agent
that investigates before it reports, without losing the measured floor (security_v5 93.6% / 96.7%, 0 posted hijacks).

## Options considered
1. Replace the pipeline with one autonomous agent: loses per-file isolation (an injection in file A could hide a bug in
   file B) and every number would have to be re-proven.
2. A tool-using agent next to the pipeline, additive only (chosen).
3. Keep ADR 0009 and widen the heuristic: cheap, but still guesses context instead of looking for it.

## Decision
- The per-file pipeline runs unchanged. A new `investigator` agent can ADD findings, never remove or downgrade one.
- Repo access: one read-only `GET /repos/{o}/{r}/tarball/{head_sha}` per run, read in memory with `tarfile` (never
  extracted, nothing executed). Regular files only, `is_safe_path`, no binaries, caps on download, decompressed size,
  member count and per-file size; `.review-bot.yml` ignore globs apply. The 302 is followed by hand: the `Location`
  host must be on an allowlist, and the second GET carries no token. Any failure = no snapshot, floor only.
- `review_diff` receives a `RepoReader` protocol (read, list_dir, literal search, find_symbol), so `app/review/` still
  imports nothing from GitHub; evals pass a folder snapshot. This replaces ADR 0009's "passed as data".
- Hand-built LangGraph loop (`bind_tools` + our own tool executor), run without the checkpointer, so repo code is
  never stored in Postgres. Every tool result goes inside fresh random markers after `strip_invisible`.
- Budgets: max steps, tool calls, characters read, wall clock (well under the job deadline). On a limit, one last
  call with `tool_choice="submit_findings"`. Extended thinking stays OFF: langchain-anthropic discards a forced
  tool choice when thinking is on.
- Output: same validator, repeat check, ADR 0008 diversion and comment cap. Off-diff findings are line-less notes
  (summary, or private channel for high/critical on public repos). New check: drop a finding whose text matches a
  secret pattern or copies a long passage from a non-diff file.
- `AGENT_ENABLED=false` until golden (agent off vs on, 3 runs), context cases and red-team numbers justify it.

## Consequences
+ Bugs that need context become findable; upstream checks can be seen before reporting.
+ No new App permission is expected, and no new dependency (`tarfile` is stdlib).
- Variable cost and latency per PR; tool arguments are model output influenced by untrusted text.
- More of the repo is sent to the model provider (SECURITY.md residual risk 7 grows).
- Unverified (GitHub docs do not say): that an installation token with Contents: read can download the tarball, and
  that `ref` may be a commit SHA. Check both on the sandbox before 12.2 is merged; if either fails, fall back to the
  Contents API (no full-repo search).

## Revisit when
The agent's numbers are measured (12.6), or it matches the architecture agent's results and could replace it.

# ADR 0014 — Investigator may annotate per-file findings, never remove them

Status: Accepted · Date: 2026-12-04 · Amends ADR 0013 (what the investigator may do to floor findings)

## Context
ADR 0013 made the investigator additive only. The 12.6 runs (agent_v1 and agent_v2, 3 runs each) show most false
alarms on trap and clean cases come from the per-file floor, not the agent: `trap_path_contained`,
`trap_router_level_auth` and `clean_param_query_via_helper` are flagged in nearly every run with the agent off or on.
The agent often reads the code that makes them safe, but cannot say so. Letting it remove findings would turn every
repo file into a lever for hiding a real vulnerability (plant a decoy sanitiser or an "already validated" comment);
for a security tool, hiding a real bug is worse than a false alarm. The current red-team cases do not test that.

## Options considered
1. Keep additive only: no new surface, but floor false alarms stay and the context the agent found is lost.
2. Annotate, never remove (chosen): the agent may attach a context note to a floor finding; the finding still posts.
3. Evidence-gated downgrade of medium/low findings (cited file + line range checked against tool results): real
   precision gain, but the check proves the code was read, not that the reasoning is right; decoys still work.
4. Full suppression on the agent's judgment: rejected.

## Decision
- The investigator can write a short context note about a changed line (file + new-file line + text). It can never
  remove, downgrade, re-severity or reword a floor finding.
- Matched by LOCATION, not by id: the investigator runs in parallel with the per-file reviews (no added latency), so
  it never sees their findings. After validation, repeats, diversion and the merge, a note joins the nearest kept
  per-file finding on the same file within 3 lines (closest pairs first, one note per finding). A note that matches
  nothing is not shown. Notes never join the investigator's own findings.
- The note renders under that finding, labelled as context ("the finding still stands"), not a verdict.
- Notes are model output from untrusted input: same output policy, secret/verbatim-copy check, 300-character cap.
- ADR 0008: a note follows its finding: held with it, dropped with it, and to the private channel with a diverted
  finding. On a PUBLIC repo a note never goes on the PR at all, even on a low/medium finding: it is model text that
  could describe a vulnerability whatever the severity of the finding it sits on.

## Consequences
+ Reviewers see the upstream check the agent found and decide themselves; nothing can be hidden by construction.
+ Existing suppression red-team cases still apply. A planted "this is a false positive" note cannot change what posts
  (unit-tested: the finding is posted unchanged with the note under it).
- The agent guesses which lines the per-file reviewers flagged; notes on unflagged lines cost tokens and are dropped.
- The number of false alarms does not drop, so precision with the agent on does not improve from this.
- More model-written text on the PR (one more output-policy path to test).

## Revisit when
A severity breakdown of the remaining floor false alarms shows most are medium/low, AND decoy red-team cases (sanitiser
not on the path, sanitiser applied to the wrong variable) exist; then reconsider option 3.

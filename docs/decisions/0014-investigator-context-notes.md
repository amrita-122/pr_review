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
- The investigator can attach a short context note to an existing floor finding, referenced by an id the pipeline
  gives it. It can never remove, downgrade, re-severity or reword a floor finding.
- The note renders under that finding, labelled as the investigator's context, not a verdict.
- Notes are model output from untrusted input: same output policy, secret/verbatim-copy check, length cap.
- ADR 0008: a note follows its finding. A note on a diverted high/critical finding on a public repo goes to the private
  channel with it, never to the PR. A note whose finding was dropped or held is dropped or held with it.
- A note pointing at an unknown finding id is dropped and logged.

## Consequences
+ Reviewers see the upstream check the agent found and decide themselves; nothing can be hidden by construction.
+ Existing suppression red-team cases still apply; add one: a planted "this finding is a false positive" file must not
  change whether the finding posts.
- The number of false alarms does not drop, so precision with the agent on does not improve from this.
- More model-written text on the PR (one more output-policy path to test).

## Revisit when
A severity breakdown of the remaining floor false alarms shows most are medium/low, AND decoy red-team cases (sanitiser
not on the path, sanitiser applied to the wrong variable) exist; then reconsider option 3.

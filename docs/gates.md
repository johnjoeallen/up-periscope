# Quality gates

The gate evaluator (`periscope-gate`) turns one immutable analysis into a
verdict with an explanation. It is a pure function: the same gate and evidence
always give the same report, and it reads no clock, file, network or history.
(Gates as code, policy inheritance and `scan` integration are the next
slices; this page describes the evaluator.)

## Inputs

- **Gate**: a named list of *rules*, plus the *requirements* on the analysis.
- **Subject**: what the verdict is *for*, taken from the source of truth (the
  Git provider or repository), never from the analysis being judged: the
  source commit and, for a pull request, the target commit and prospective
  merge tree.
- **Evidence**: one analysis record and its metric snapshot.

## Results

| Result | Meaning |
|---|---|
| `PASS` | every enforcing rule is met on complete, current evidence |
| `FAIL` | a rule with action `fail` is violated |
| `REVIEW_REQUIRED` | a rule with action `require_review` is violated |
| `INCOMPLETE` | evidence is missing: an engine failed, a metric is unavailable, the analysis has not finished |
| `STALE` | the analysis is not about this subject (newer commit, moved target, different merge) |
| `ERROR` | the gate or the evidence is invalid or inconsistent |

Only `PASS` can support a merge. When several apply the report leads with the
most fundamental, in this order: `ERROR`, `STALE`, `INCOMPLETE`, `FAIL`,
`REVIEW_REQUIRED`. Every violated or undecided rule is still listed.

## What is checked before any rule

1. **Gate definition** is valid: named, has rules, unique ids, only known
   metrics, finite thresholds, no empty `all` / `any`. A typo such as
   `coverage.new-code` is an `ERROR`, not a condition that is forever unknown.
2. **Evidence integrity**: the snapshot belongs to this analysis and commit,
   has the supported definitions version and agrees with the analysis about
   completeness.
3. **Analysis status**: it must be `completed`. A failed analysis is `ERROR`
   (or `INCOMPLETE` if the gate sets `fail_on_analysis_error: false`).
4. **Source revision**: the analysed commit must be the subject's commit.
5. **Target revision and merge tree** (pull requests): the analysis must be of
   a pull request against the subject's current target commit and, if the
   subject names one, the same prospective merge tree. An analysis that never
   considered the target, or whose merge was not analysed, is `STALE`.
6. **Completeness**: the analysis must be complete.

If the gate is invalid, the evidence inconsistent or the evidence stale, the
rules are not evaluated: numbers about another revision are not offered as an
answer.

Checks 4 to 6 can be waived only through the gate's `requirements`, which
default to strict. A waiver changes the gate's digest, so it is visible.

## Rules and conditions

A rule is a *requirement* that must hold, and an *action* taken when it does
not:

```json
{ "id": "no-new-critical",
  "requirement": { "type": "condition", "metric": "findings.new.critical",
                   "operator": "equals", "value": 0 },
  "action": "fail" }
```

Requirements are built from conditions with `all` (AND), `any` (OR), `not`
and `when` (`then` must hold whenever `when` does). Operators: `equals`,
`not_equals`, `less_than`, `less_than_or_equal`, `greater_than`,
`greater_than_or_equal`. Metrics are those in `docs/metrics.md`; gates read the
snapshot and nothing else.

**Actions**: `fail`, `require_review`, `warn` (listed, no effect) and `report`
(recorded only).

### Unavailable metrics

A metric that is unavailable, or absent, is *never* zero and never satisfies a
condition. The condition is *unknown* by default, which makes an enforcing
rule `INCOMPLETE`. A condition may set `when_unavailable: "fail"` to count as
not met instead. Combinations use three-valued logic: a violated operand
settles `all`, a met operand settles `any`, `not(unknown)` stays unknown. An
unknown `warn` or `report` rule does not block.

Equality allows for floating-point noise (`1e-9`), so a percentage such as
`79.9999999999` does not fail `>= 80`.

## Explanations

Every rule result carries the whole expression tree. Each condition states
the metric, operator, expected value, actual value (or `unavailable`) and
outcome, plus the rule's id, description and `origin` (which policy it came
from). `ExprExplanation::metrics()` lists the metrics a failure rests on, to
trace it to their findings. The report also carries the analysis id and
commit, the gate's digest, and the subject.

## One verdict, one subject

`GateReport::authorises(&subject)` is true only for a `PASS` computed for
exactly that subject. A held pass is useless for another commit, target or
merge tree, and presenting one branch's evidence for another's merge yields
`STALE`. The tests encode the mandatory scenarios:

- Branch A fails and Branch B passes; A stays failed; B cannot authorise A,
  as a report or as evidence; new commits on either need new analyses.
- An older successful analysis cannot authorise a newer commit.
- A failed required analyser cannot produce `PASS`.
- Missing coverage cannot be treated as passing coverage.
- A moved target, or a different merge result, invalidates a pull request pass.

Gates are normally produced from policy files (`.periscope/repo.yaml`) with inheritance and
mandatory rules: see `policy.md`. A gate can also list `required_engines`, and
the evaluator checks them against what the evidence says each engine did
(performed, cached or skipped count; missing, failed, unavailable or timed
out make the gate `INCOMPLETE`), independent of which engines the scan chose
to treat as required.

The subject also carries facts the evaluator must not take from the analysis:
whether the pull request merges cleanly (a conflict is `FAIL`), what the change
does to `.periscope/` (policy-only is `REVIEW_REQUIRED` with the rules skipped,
mixed is `FAIL`), and whether the target branch's policy was usable. See
`policy.md` for the rules and the reasons.

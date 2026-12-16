# Quality gates as code: `.periscope/repo.yaml`

A policy is a version-controlled YAML file that declares what a good analysis
looks like. `periscope-policy` parses and validates it, and combines a *base*
policy (an organisation's) with a *repository* policy into the gate that
`periscope-gate` evaluates (see `gates.md`). The parser never guesses: an
unknown key, an unknown metric or an unsupported feature is an error, not a
condition that quietly does nothing.

## Format

```yaml
version: 1
name: acme-org                 # shown in explanations; defaults to the file's name

analysis:
  required: [gitleaks, ruff]   # engines that must have run (or been skipped as not applicable)
  fail-on-engine-error: true   # a required engine that failed makes the gate INCOMPLETE
  fail-on-missing-results: true  # a required engine with no result does too

baseline:
  type: target-branch          # merge-base | target-branch | revision (with `ref:`)

quality-gate:
  conditions:
    - id: no-new-critical      # unique; reports and exceptions refer to it
      description: no new critical findings
      mandatory: true          # base policy only
      metric: findings.new.critical
      operator: equals         # equals, not-equals, less-than, less-than-or-equal,
      value: 0                 # greater-than, greater-than-or-equal
      action: fail             # fail (default), require-review, warn, report
      when-unavailable: incomplete   # or `fail`

    - id: big-changes-are-tested   # composites: all, any, not, when/then
      when:
        metric: source.lines
        operator: greater-than
        value: 1000
      then:
        metric: coverage.line
        operator: greater-than-or-equal
        value: 70

merge:
  require-current-source-commit: true
  require-current-target-commit: true
  require-complete-analysis: true
  fail-on-analysis-error: true

exceptions:                    # base policy only
  - rule: coverage
    scope: "acme/payments*"    # glob over repository names
    justification: migration in flight, see PLAT-42
    approved-by: head-of-engineering
    expires: 2026-09-30        # required
```

Metric names are those of `docs/metrics.md`. `-` and `_` are interchangeable
in operator and action names. Everything under `merge:` and `analysis:`
defaults to strict.

Not supported yet, and refused rather than ignored: `merge.require-resolved-reviews: true`
and the `ai-analysis` section (AI review arrives in a later phase). The shorthand
nesting in the specification's illustration (`findings: critical: maximum: 0`) is
not accepted; write conditions with `metric`, `operator` and `value`.

## Inheritance

`resolve(base, repository, context)` produces one gate. A repository policy can
only tighten what the base made mandatory:

| | Repository policy may | Repository policy may not |
|---|---|---|
| Rules | add rules; override a base rule that is not `mandatory` | override or drop a `mandatory` rule (restating it identically is allowed); mark its own rules mandatory |
| Requirements | tighten; choose freely where the base is silent | turn off one the base set to `true` |
| Required engines | add engines | remove any (an empty list removes nothing) |
| Exceptions | none | grant any, to itself or anyone |
| Baseline | choose its own | |

Anything else is an error, never resolved in the weaker direction. To be
stricter than a mandatory rule, add a separate rule with another id.

## Exceptions

An exception can only come from the base policy. It names a rule, a repository
scope, a justification (at least 10 characters), an approver and an expiry.
While active the rule stays in the gate, downgraded to `report`, and its
origin says `EXCEPTION until <date> approved by <who>: <why>`, so every
explanation shows it. The last day counts. Afterwards the rule is enforced
again and the lapse is returned in `expired_exceptions`. An exception for a
rule that does not exist is an error. Exceptions change the gate's digest.

## Where policy lives

| Policy | Location |
|---|---|
| Organisation (base) | Independently managed, outside any project. `periscope scan --policy-base FILE` for now; server configuration later. |
| Repository | `.periscope/repo.yaml`, read from the **merge target's commit**. |
| Suppressions under a gate | `.periscope/suppressions.json`, also from the target commit. |

`repo.yaml` is one file for everything a repository configures. The quality
gate is its `quality-gate` section; other sections (engines, exclusions,
coverage, AI, integrations) are added as they are designed. Unknown sections
are rejected today, so a typo cannot silently do nothing.

## Trust

`periscope-policy` never reads a file or a clock. The caller supplies the texts
and the date, which is where the trust decision lives. `scan --base` makes it:

- The repository policy is the copy on the **target** branch, never the pull
  request's and never the working tree. A pull request cannot loosen the gate
  that judges it.
- With a gate in force, `--suppressions` is refused. Suppressions come from
  `.periscope/suppressions.json` on the target, so a pull request cannot hide
  its own findings.
- The hash of each policy text is recorded (`policy.sources`) for the audit
  trail.

### What may be suppressed

A `suppressions` section limits what a suppression may do: `require-expiry`,
`max-lifetime-days`, and `never-suppress` with `categories` and `severities`.
The organisation's values are floors that a repository can tighten but not
loosen. See `fingerprints.md`.

### Changing the policy

A pull request that changes anything under `.periscope/` (matched without
regard to case, and without rename detection, so moving or deleting a file is
a change to it) is a policy change:

| The pull request changes | Result |
|---|---|
| only `.periscope/` files | `REVIEW_REQUIRED` (exit 5). The quality gate is **not** applied; a person with authority approves. Never an automatic pass. A stale or inconsistent analysis still outranks this. |
| `.periscope/` files and anything else | `FAIL` (exit 1). Not approvable: split the pull request. |
| neither | the normal gate, using the target branch's policy |

The approval itself is a human step in the Git provider (required reviewers or
CODEOWNERS on `.periscope/`); Periscope refuses to wave the change through
and says why. Enforcing who may approve arrives with the provider integration.

### When the target's policy cannot be used

- **No `repo.yaml` and no organisation policy:** there is no gate; a local scan
  reports completeness only.
- **No `repo.yaml`, organisation policy present:** judged by the organisation
  policy alone. Adding the first `repo.yaml` is a policy change and needs review.
- **`repo.yaml` does not parse, or conflicts with the organisation policy**
  (for example the organisation has since made a rule mandatory): judged by the
  organisation policy alone and never better than `REVIEW_REQUIRED`. With no
  organisation policy to fall back on the result is `ERROR`. The pull request
  that repairs the file is a policy-only change, so it is not deadlocked.
- A resolved gate with no rules is not a policy, so it does not pass anything.
- A pull request that does not merge cleanly into its target fails.

### Exit codes

0 passed (or no gate, and complete) · 1 gate failed · 2 invalid configuration ·
3 incomplete or stale · 4 execution error, or no usable gate · 5 review required.

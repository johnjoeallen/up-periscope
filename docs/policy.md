# Quality gates as code: `quality.yaml`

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

## Trust

`periscope-policy` never reads a file or a clock. The caller supplies the texts
and the date, which is where the trust decision lives: the base policy must
come from an independently managed source, and the repository policy must be
the copy on the **target** branch, not the one in the pull request under
review. If a pull request edits `quality.yaml` or the suppressions file, that
edit takes effect only after it is merged. Wiring that into `scan` and the
provider integrations is the next slice. The hash of each policy text is kept
in `Resolved::sources` for the audit trail.

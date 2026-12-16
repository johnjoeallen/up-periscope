# Using `periscope scan`

`periscope scan` analyses **committed** code in a Git repository. Uncommitted
edits and untracked files are never looked at: the analysis is of an exact
commit, and the report says which. There are three ways to use it.

| I want to check | Command |
|---|---|
| the whole code base at a commit | `periscope scan --head main` |
| one branch | `periscope scan --head my-branch` |
| a pull request | `periscope scan --head my-branch --base main` |

The first two are the same thing: the whole tree at one commit. The third
adds a target branch, and that changes what you get.

## Mode 1 and 2: a commit, a branch, the whole code base

```
periscope scan --head main [--coverage coverage.info] [--format terminal|json|sarif] [--output FILE]
```

**You get**

- **Identity:** the analysis id, the exact commit and the tree hash, so a
  result can never be mistaken for another revision.
- **Engines:** one line per analyser (gitleaks, ruff, shellcheck) saying
  `performed`, `skipped`, `cached`, `failed`, `unavailable` or `timed out`,
  with its version, finding count and duration. A tool that isn't installed
  shows as `unavailable`; it is never reported as "no findings".
- **Metrics:** lines (code, comment, blank), functions, classes, cyclomatic and
  cognitive complexity, nesting, function size and parameters, duplication
  (groups, lines, density), finding counts by severity, and coverage when you
  pass `--coverage` (LCOV, Cobertura, JaCoCo or Go). A metric that cannot be
  measured prints `unavailable`, which is different from `0`.
- **Findings:** every finding with severity, location, rule and engine.
- **Result:** `COMPLETE`, or `INCOMPLETE` with the reasons.

**You do not get:** any new/existing classification (there is nothing to
compare against), and **no quality-gate verdict**. A whole-code-base scan
reports; it does not pass or fail.

Exit codes: `0` complete, `3` incomplete (a required engine didn't run, a
source file couldn't be measured, a coverage report was unusable), `2` invalid
options, `4` the scan itself couldn't run (not a repository, unknown revision).

## Mode 3: a pull request

```
periscope scan --head my-branch --base main [--policy-base org.yaml] [--coverage coverage.info]
```

Everything above, plus:

- **Revisions:** `target` (the base branch's commit), `mergebase`, and `merged`
  (the tree of an in-memory trial merge, no refs touched), and the number of
  files changed. If the branch does not merge cleanly the report says so and
  the gate fails.
- **Baseline and lifecycle:** the target's code is scanned too, and each finding
  is tagged `introduced`, `existing`, `worsened`, `affected` (in a file you
  touched) or listed as `resolved`. Findings are matched by a fingerprint that
  survives moved lines, renamed files and reformatting, so a rename is not "new
  findings". Guessed matches are marked `?`. If the baseline scan itself is
  incomplete, new-code counts are `unavailable` and the result is incomplete,
  because calling everything new, or nothing new, would both be wrong.
- **New-code metrics:** `findings.new`, `findings.new.<severity>`,
  `findings.resolved`, and `coverage.new_code` (coverage of the changed lines).
- **Quality gate:** when a policy applies, a verdict with the reason for each
  rule.

### The quality-gate section

```
quality gate  demo  (digest 34501ed92e3c)  repository gatedemo
  policy demo (sha256 dba5b063daa3)
  RESULT: Fail
  NOT MET  no-new-high (Fail) [demo]
           findings.new.high == 0 (actual 2)
```

For every rule you see whether it was met, the expected value, the **actual**
value, what a failure does (`Fail`, `RequireReview`, `Warn`, `Report`) and
where the rule came from (the organisation policy, the repository, or an
exception with its approver and expiry). The gate's digest and the hash of each
policy file are shown so a loosened threshold is visible. Rules that don't
apply because evidence is unavailable show `unknown`, never `met`.

**Which policy:** the repository's `.periscope/repo.yaml` **as it is on the
target branch**, optionally combined with the organisation policy given by
`--policy-base`. Never the pull request's own copy. See `policy.md`.

| `RESULT` | Meaning | Exit |
|---|---|---|
| `Pass` | every blocking rule met, evidence current and complete | 0 |
| `Fail` | a blocking rule was not met, the PR doesn't merge cleanly, or `.periscope/` was changed together with other files | 1 |
| `ReviewRequired` | only `.periscope/` changed (the gate does not apply; a person must approve), or the target's policy could not be used | 5 |
| `Incomplete` | an engine or measurement is missing, so the numbers can't be trusted | 3 |
| `Stale` | the evidence is for a different commit, target or merge result than the one being judged | 3 |
| `Error` | the gate itself is invalid, evidence is inconsistent, or no usable gate exists | 4 |

With no policy at all (no `--policy-base`, no `repo.yaml` on the target) a
pull-request scan still reports everything above but has no gate, and exits by
completeness alone.

## Output formats

- **`terminal`** (default): the human report described above.
- **`json`**: the full record, for tools. Top-level keys: `analysis`, `tree`,
  `scope`, `skipped_paths`, `engines`, `findings`, `snapshot` (every metric,
  with unavailable distinct from zero), `duplication`, `coverage`, `lifecycle`,
  `suppressions` and `gate` (the verdict, every check and rule with
  actual/expected values, and the policy sources). Use `--output FILE` to write
  it to a file.
- **`sarif`**: SARIF 2.1.0 for code-scanning tools: findings only, with stable
  fingerprints and suppression state. SARIF cannot express completeness or the
  gate, so use JSON when a program needs the verdict.

## Other options

| Option | Effect |
|---|---|
| `--engines a,b` | run only these engines |
| `--require a,b` | only these must succeed for the scan to be complete (default: every engine run) |
| `--coverage FILE[,FILE]` | add coverage reports; unit and integration reports are merged |
| `--exclude GLOB[,GLOB]` | leave paths out of metrics and duplication (not out of the engines) |
| `--suppressions FILE` | accept findings with a justification, owner and expiry. Refused when a gate is in force: suppressions then come from `.periscope/suppressions.json` on the target |
| `periscope <command> --help` | the full reference for a command, with examples and exit codes (`-h` for the short form) |
| `periscope suppress --fingerprint ID ...` | append a validated entry to the suppressions file; the id is the `fp:` value in the terminal report |
| `--baseline-ref REV` / `--baseline-report FILE` / `--no-baseline` | choose what "new" is measured against |
| `--repo-name NAME` | the name policy exceptions are scoped to (default: the directory name) |
| `--timeout SECS` | per-engine timeout |

## What it does not do yet

- Nothing is stored: each run is standalone, with no history or trends.
- It does not post to a pull request or set a commit status. Run it from CI and
  act on the exit code or the JSON.
- A whole-code-base or push-to-`main` scan has no gate.
- Nothing checks *who* approved a `.periscope/` change. Require reviewers on
  that path in your Git provider; Periscope only refuses to pass it by itself.
- The analysers must be installed on the machine that runs the scan.

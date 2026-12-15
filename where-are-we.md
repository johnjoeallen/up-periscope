# Where are we

> **Very early stage.** Periscope is a working command-line scanner with a
> quality gate. It is not yet a product: there is no server, no web interface,
> no stored history and no pull-request integration. Expect rough edges and
> changing formats. This file describes the **current state** only and is kept
> up to date as things change; it is not a log of what was done. For the
> intended end state see [PROMPT.md](PROMPT.md) and [PLAN.md](PLAN.md).

Last updated: 2026-12-15, against `main` at `199abc2`.

## What it is today

One binary, `periscope`, that analyses a **committed** revision of a local Git
repository and tells you what it found, how complete that answer is, and, for a
pull request, whether it should be allowed to merge. Everything runs on one
machine and nothing is saved.

## What works

- **Scan an exact commit.** The commit's files are read from Git's object store,
  so uncommitted edits and untracked files are never analysed, and the report
  names the commit and tree it is about.
- **Three analysers** (installed separately): gitleaks (secrets), ruff (Python),
  shellcheck (shell). A missing, failed or timed-out analyser is shown as such
  and makes the result incomplete; it is never reported as "no findings".
  A tool at a version other than the one verified gets a warning.
- **Metrics:** lines, functions, classes, cyclomatic and cognitive complexity,
  nesting, function size and parameters (Python, Rust, JavaScript, Go, Java);
  duplication, including renamed-variable clones; coverage from LCOV, Cobertura,
  JaCoCo or Go reports. A metric that cannot be measured is `unavailable`, which
  is different from zero.
- **Pull-request scans** (`--base`): merge base and an in-memory trial merge,
  findings classed as introduced, existing, worsened, affected or resolved
  (matched by a fingerprint that survives moved lines, renamed files and
  reformatting), and coverage of the changed lines.
- **Suppressions** with justification, author, expiry and scope; suppressed
  findings stay in the report but leave the active counts.
- **Quality gate** for pull-request scans: rules from `.periscope/repo.yaml`
  **on the target branch** (never the PR's own copy), optionally combined with an
  organisation policy that can mark rules mandatory and grant expiring
  exceptions. Every rule is explained with its actual and expected value.
  A change that touches only `.periscope/` needs manual review; mixed with code
  it fails.
- **Reports** as terminal text, JSON (everything) or SARIF 2.1.0 (findings only).

## How to use it

There is no released binary or published image yet; build from source.

```
cargo build --release                 # target/release/periscope
scripts/install-tools.sh              # gitleaks, ruff, shellcheck into ~/.local/bin (linux x86_64)
scripts/uninstall-tools.sh            # remove what that installed

periscope scan --head main                              # the whole code base at a commit
periscope scan --head my-branch --base main             # a pull request, with the gate
periscope scan --repository /path/to/repo --head HEAD  # any local repository
```

Exit codes: `0` passed, `1` gate failed, `2` invalid options or policy, `3`
incomplete or stale, `4` error, `5` review required. A scan with no policy exits
by completeness alone.

More detail: [what each mode reports](docs/usage.md), [metric definitions](docs/metrics.md),
[fingerprints and lifecycle](docs/fingerprints.md), [gates](docs/gates.md),
[policy files](docs/policy.md), [the analysers](docs/tools.md),
[a CI example, untested](docs/ci-example.md).

## What does not exist yet

- **Server, API, users, web interface.** `periscope serve` is a placeholder
  status page. Reports are written to the terminal or a file and then forgotten.
- **Storage.** The database schema covers repositories, commits, refs, pull
  requests and analysis records (immutable, enforced by the database), but
  nothing writes to it. Findings, metrics and gate results have no tables.
- **Git provider integration.** Nothing posts a status or comment to a pull
  request or reacts to a webhook. Run `scan` from CI and act on the exit code.
- **A gate outside pull requests.** Whole-repository and push scans report but do
  not pass or fail.
- **Importing results** from tools Periscope does not run itself.
- **A scanner image.** The deployed Docker image contains only `periscope`. The
  `engines` build stage has the tools and is used by CI to verify them.
- **AI review, event-driven metrics, trends, dashboards.** Planned, not started.
- **Approver enforcement.** Periscope refuses to pass a `.periscope/` change on
  its own, but nothing checks who approved it; use required reviewers in the Git
  provider.

## Known limits

- Linux only in practice; the install script is x86_64 only.
- Pull-request scans write to the repository's object store and are refused on
  repositories owned by another user. Neither works on a read-only or
  bind-mounted checkout yet (a fix is in review).
- A `--base` scan runs the analysers twice (target and head).
- Only the committed files at the scanned commit are checked for secrets, not
  Git history.
- The terminal and JSON reports give totals such as the largest function's
  complexity, but not which function it is.
- Ruff runs with its defaults, so its security rules are off.
- Coverage formats Istanbul, coverage.py and LLVM, and the Opengrep analyser,
  are not supported.
- Newer-code duplication and complexity deltas are not computed.
- The CI example and the Forgejo workflows other than `ci.yml` have not been
  proven end to end on a runner.

## What is next

1. Make mounted and read-only repositories work (in review).
2. A scanner image with the tools, and a way to import results from tools run
   elsewhere.
3. Phase 6 of the plan: stored reports, a server, project tokens, and the server
   re-checking every gate verdict itself.

## Where things live

| Path | What |
|---|---|
| `crates/core-model` | findings, metrics, analysis records: the shared vocabulary |
| `crates/git` | revision-pinned, read-only Git access |
| `crates/engines`, `crates/sarif` | running analysers, importing and exporting SARIF |
| `crates/structure`, `duplication`, `coverage` | metrics |
| `crates/fingerprint` | finding identity and baseline matching |
| `crates/gate`, `crates/policy` | the gate evaluator and policy files |
| `crates/scanner` | the scan flow that ties these together |
| `crates/store` | PostgreSQL schema and access (not yet used by `scan`) |
| `crates/periscope` | the command-line binary |
| `scripts/` | tool installer, CI checks, real-tool verification |

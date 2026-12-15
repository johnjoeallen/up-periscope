# up-periscope

Code Quality Scanner Tool

An open-source code quality, security analysis and AI-assisted code review platform, with quality gates you can trust.

## Manifesto

### Why this exists

Code quality tooling has drifted into commercial restrictions. Branch analysis, pull request analysis and advanced quality enforcement are often paywalled, and a successful analysis of one branch can end up authorising the merge of another.

up-periscope exists to establish **trustworthy evidence of code quality**: to find defects and security vulnerabilities, to understand what a source change really means, and to stop unacceptable code from being merged.

### Principles

1. **Open, without asterisks.** Every capability is available without commercial restriction: all branches, all pull requests, and no limits on repositories, users, analyses or lines of code. The core is Apache 2.0 licensed and depends on no proprietary analysis engine.
2. **Evidence is tied to exact code.** Every analysis belongs to an immutable Git revision, and every quality gate result belongs to the exact code analysed. An analysis of one branch or commit never authorises the merge of another. A new commit needs its own analysis.
3. **Never silently succeed.** A failed, missing, stale, incomplete or timed-out analysis is never reported as "zero findings". Missing coverage is not good coverage. A successful status is never published for a commit that was not successfully analysed.
4. **Decisions are explainable and auditable.** Every gate decision states the actual value, the expected value, the policy and the outcome. It can be reproduced from recorded evidence and traced to the findings behind it. Re-evaluating under a new policy creates a new evaluation and never rewrites history.
5. **Policy is code, and cannot be weakened from within.** Quality gates are declarative and version controlled. A pull request cannot loosen the policy that governs it, and untrusted repository configuration cannot override mandatory organisation controls.
6. **Deterministic analysis stands alone; AI complements it.** Static analysis works without AI. AI reviews the intent, behaviour and consequences of a change with the diff, the full files and controlled read-only repository exploration. It is entirely optional: you bring your own OpenAI-compatible provider, configured with your own API credentials (including a local model if you prefer), and it is never allowed to turn speculation into a confirmed defect. Repository content is untrusted data and never instructions.
7. **Observability is not enforcement.** Time-series metrics drive dashboards and trends. Immutable per-analysis snapshots drive merge decisions. The latest branch value is never a substitute for the measurements of the exact revision under evaluation.
8. **Pluggable, not reinvented.** Mature analysers (PMD, ESLint, Ruff, Clippy, Semgrep-compatible engines, OSV-Scanner, Gitleaks and more) plug in behind a common findings model. No single engine is load-bearing.
9. **Lightweight by design.** A single self-contained binary, a web interface and PostgreSQL. PostgreSQL provides storage, search, events and time-series metrics. There is no mandatory Elasticsearch, Kafka, Redis, Kubernetes or cloud service.
10. **Local and central.** The same analysis and gate semantics apply in the standalone scanner and on the central server.

### What we are building

- A standalone scanner (`codescan`) and a central server with REST API and web UI.
- A unified findings model with stable fingerprints and lifecycle tracking across commits and branches.
- New-code analysis that separates existing debt from newly introduced defects.
- Metrics (counters, gauges, ratios, histograms, snapshots and derived metrics) built on an event-driven engine in PostgreSQL.
- Integrations with GitHub, GitLab, Bitbucket, Forgejo, Gitea and generic Git.

### The test of success

No successful analysis of unrelated code can ever authorise a merge.

The full product specification lives in [PROMPT.md](PROMPT.md).

## Using it

`periscope scan` analyses committed code in a Git repository: an exact commit,
never your uncommitted edits.

```
periscope scan --head main                      # the whole code base at a commit
periscope scan --head my-branch                 # one branch (same thing, other commit)
periscope scan --head my-branch --base main     # a pull request, with a quality gate
```

The first two report the findings, metrics and each analyser's status. The pull
request form also classifies findings as introduced, existing or resolved,
measures coverage of the changed lines, and returns a quality-gate verdict with
the reason for every rule, judged by the policy on the **target** branch
(`.periscope/repo.yaml`). Exit codes: `0` passed, `1` gate failed, `2` bad
options, `3` incomplete or stale, `4` error, `5` review required. A missing or
failed analyser is never reported as zero findings.

See [what each mode reports](docs/usage.md), [policy files](docs/policy.md), and a
[CI example](docs/ci-example.md).


# up-periscope — Implementation Plan

Derived from `PROMPT.md` (Part 1 §1–45, Part 2 §1–30). References look like `P1§21` and `P2§13`.

Starting point: the repo holds only a static placeholder site (`index.html`, `nginx.conf`, `Dockerfile`), the Forgejo deploy and PR-preview workflows, and the README manifesto. There is no product code yet.

## Guiding decisions

| Decision | Choice | Why |
|---|---|---|
| Implementation language | Rust (PROMPT prefers it; Go is allowed) | Tree-sitter, Tokio, Axum, Rayon and `sqlx` fit the requirements. This is an internal choice and stays out of the README. |
| Deliverable shape | **One binary**, `periscope`, with subcommands: `server`, `worker`, `scan` (standalone scanner), `migrate`, `validate` | Matches the manifesto: "a single self-contained binary". The web UI is embedded in it. |
| Persistence | PostgreSQL only: events, queues (`SKIP LOCKED`), outbox, time series, FTS and trigram search | P2§17, P2§29. No Redis, Kafka or Elasticsearch. |
| AI | Optional. One adapter speaking the OpenAI-compatible chat and tool-calling API. The user supplies endpoint, model and credentials. | Manifesto principle 6. Other providers can be reached through the same API (Ollama, LiteLLM, vLLM). Native adapters can come later. |
| Source of truth for gates | Immutable analysis snapshots, never time-series values | P2§13. This is the central invariant, and it gets tests before it gets features. |
| Glue scripts | Weir, per P1§41. Never gate logic. | |

## Workspace layout (Cargo workspace, one shipped binary)

```
crates/
  core-model/      ids, revisions, findings model, severity, lifecycle (no I/O)
  git/             revision-pinned reads, diff, merge-base, prospective merge
  config/          YAML/JSON config + policy schema, validation, precedence
  engines/         analyser framework + wrappers + SARIF import
  structure/       tree-sitter parsing, symbols, metrics, duplication
  coverage/        report adapters
  fingerprint/     finding identity + lifecycle matching
  gate/            quality-gate evaluator (pure functions over snapshots)
  metrics/         generic event/matcher/derived-metric engine (no code-analysis knowledge)
  store/           Postgres schema, migrations, queries
  ai/              provider adapter, context builder, tools, schema validation
  providers/       GitHub/GitLab/Forgejo/Gitea/Bitbucket
  server/          axum API, auth, workers, scheduler
  scanner/         CLI analyse flow
  web/             Svelte UI, embedded at build time
  periscope/       the binary (thin main)
```

`metrics` must not depend on any code-analysis crate (P2§28). `gate` depends only on `core-model` and snapshot types, so it can't read time-series data by construction.

## Phases

Each phase ends with something runnable and tested. Earlier phases carry the trust invariants.

### Phase 0 — Foundations (P1§41–42, §43)
- Cargo workspace, CI (fmt, clippy, tests) on the Forgejo runner, Apache-2.0 `LICENSE`, `CONTRIBUTING`.
- Replace the placeholder site with a docs-site skeleton, but keep the deploy and PR-preview workflows working.
- Test harness: Postgres via testcontainers, sample-repo fixtures (Weir scripts per P1§41).
- **Exit:** CI is green on an empty workspace, and the preview deploy still works.

### Phase 1 — Identity & data model (P1§3–4, P2§17)
- Postgres schema and migrations: orgs, repo groups, repos (stable ids), refs, commits, PRs, analyses, findings, occurrences, snapshots, gate evaluations, audit.
- Immutable analysis record (P1§4). Revision-pinned git layer.
- Detect mismatch between the declared revision and the tree analysed.
- **Exit:** can register a repo and create analysis records for a commit and a prospective merge. Analyses are never overwritten.

### Phase 2 — Findings + engine framework + scanner MVP (P1§5–7, §26)
- Analyser capability declaration and runner (executables first; containers and WASM later).
- Unified findings model, SARIF in and out, severity normalisation.
- Integrate Gitleaks, Ruff, ShellCheck and Opengrep first, then widen the list.
- Per-engine status: performed, skipped, cached, failed, unavailable. A failed engine is never "zero findings" (P1§6).
- `periscope scan` with terminal, JSON and SARIF output and distinct exit codes.
- **Exit:** `periscope scan --base origin/main --head HEAD` runs offline and produces SARIF.

### Phase 3 — Structure, metrics, duplication, coverage (P1§9–13)
- Tree-sitter symbols, complexity (cyclomatic and cognitive), LOC, changed-symbol detection.
- Token and normalised duplication. Coverage adapters (LCOV, Cobertura, JaCoCo, then the rest).
- "Unavailable" is a distinct value from zero (P1§10, §13).
- **Exit:** a full metric set is produced per analysis, with documented definitions.

### Phase 4 — Fingerprinting, lifecycle, new-code (P1§8–9)
- Fingerprints are resilient to moves, renames and formatting. Uncertain matches are flagged.
- Lifecycle states, suppressions with justification and expiry, and baseline strategies.
- **Exit:** the new / existing / resolved classification is correct on rename and refactor fixtures.

### Phase 5 — Quality gate engine + gates as code (P1§21–22, P2§14)
- Pure evaluator over an immutable snapshot, with an explanation for every condition (actual, expected, policy, outcome).
- Results: PASS, FAIL, REVIEW_REQUIRED, INCOMPLETE, ERROR, STALE.
- Policy inheritance, mandatory org rules, trusted-policy sourcing (target branch, not the PR).
- **Mandatory tests:** the Branch A / Branch B scenario, stale commit, failed engine, missing coverage, PR weakening its own policy (P1§42).
- **Exit:** the whole mandatory scenario list passes. This phase gates everything after it.

### Phase 6 — Server, API, auth, ingest (P1§27–28, §33–35, §38)

**Status:** not started. Milestone 1 (Phases 0–5) is complete: `periscope scan` runs
locally, writes a JSON report and exits by gate verdict. Nothing is stored yet.

**Model.** The server holds *projects*. A project is a repository, identified by a
name and a canonical repository URI, under an organisation and optional groups
(the Phase 1 schema). **CI runs the scanner against its checkout and uploads the
result**; the server stores it and the UI visualises it. Server-side workers that
clone and scan on their own come later (Phase 7), and use the same stored format.

**Two kinds of scan, both stored:**

| Trigger | Command | Purpose |
|---|---|---|
| Pull request | `scan --head <sha> --base <target>` | gate verdict, new-code findings |
| Push to a branch | `scan --head <sha>` | branch history, trends, whole-code-base figures |

**Slices (one PR each):**

1. **Report schema and storage.** Migrations for findings, metric snapshots, engine
   runs, gate reports and suppressions, immutable like `analyses` (the database
   refuses edits). A versioned report format, with a compatibility test against
   fixtures. Store functions with tests against a throwaway Postgres.
2. **Project identity in the report.** The report records the repository URI
   (from the checkout's remote, or `--repo-uri`), the head and base refs as the CI
   knows them, and the scanner version. Projects get a canonical URI so
   `git@host:org/repo.git` and `https://host/org/repo` are one project.
3. **Push-scan gating.** A branch push has no `--base`, so no target to take the
   policy from. Rule: use `.periscope/repo.yaml` from the commit's **parent**, so a
   commit cannot loosen the gate that judges it. A root commit has no gate.
4. **Server and ingest.** `periscope server`: Axum, `POST /api/v1/analyses`,
   read endpoints (projects, branches, analyses, findings, metrics, gate),
   pagination and filtering, OpenAPI. Gate queries are keyed by analysis id.
5. **Tokens and authorisation.** A token per project (hashed at rest, scoped to
   write analyses for that project only), and local users with read access. RBAC
   enforced identically across API and UI. OIDC and service accounts after.
6. **Server-side verification.** The server never trusts an uploaded verdict. It
   re-evaluates the gate from the uploaded metrics and the policy it obtains for
   the target commit, and records its own result next to the client's. A mismatch
   is flagged and the server's result wins. The report's commit, tree and engine
   statuses are validated for internal consistency. A forged submission cannot
   authorise a merge.
7. **Client upload.** `periscope scan ... --server URL --token T` scans and uploads;
   `periscope upload report.json` sends a saved report (so scan and upload can run
   in different CI jobs). A failed upload exits non-zero and says so: never a
   silent success. Retries are idempotent (same analysis id is accepted once).
8. **Operations.** Audit log, health and readiness, Prometheus metrics, graceful
   shutdown, a Compose deployment.

9. **Suppressions and their approval.** See *Suppressions* below. Needs slices 5
   (identity) and 6 (server-side verification); the editing screens come in Phase 10.

- **Exit:** a CI job on this repo uploads PR and `main` scans to a single-server
  deployment, and the stored gate verdict for a PR equals what `scan` printed.

**Later (not in Phase 6):** the server handing CI the stored target-branch analysis
as the baseline, so a PR scan no longer rescans the target; remote workers and the
Postgres job queue (Phase 7 with providers).

### Phase 7 — Git providers & PR analysis (P1§24–25)
- Forgejo and Gitea first, since this repo uses Forgejo. Then GitHub, GitLab and Bitbucket.
- Authenticated, idempotent, replay-safe webhooks. Commit statuses, checks and inline comments, de-duplicated.
- Prospective merge-tree analysis, and invalidation when the source or target moves.
- Never publish success for an unanalysed commit.
- **Exit:** a PR on this repo gets an analysis and a status for its exact head commit.

### Phase 8 — Event-driven metrics engine (P2§1–16, §22–23, §25–27)
- Versioned events, an idempotent ingest, a transactional outbox, and checkpoints.
- Declarative matchers compiled to an internal form. Counter, gauge, delta, ratio, histogram and snapshot types.
- Derived-metric expression language with cycle detection and explicit missing-value handling.
- Series, samples and rollups, with late-arrival correction and replay.
- Cardinality controls. Metric definitions say whether they are enforcement-eligible.
- Atomic analysis completion boundary (P2§25).
- **Exit:** replay does not double-count, restart does not lose events, and gate evaluation does not touch the time series.

### Phase 9 — AI review (optional) (P1§15–20, §23, P2§24)
- OpenAI-compatible adapter. The user's endpoint, model and key come from config or secrets, and keys are never exposed to prompts or repo content.
- Context builder: diff, full changed files, bounded and never silently truncated.
- Read-only, revision-pinned tool set (`get_file`, `find_callers`, and so on).
- Strict JSON-schema validation of findings, location and evidence verification (no fabricated files or lines), prompt-injection hardening.
- Gate actions (report, warn, require review, fail). A missing AI result becomes INCOMPLETE where policy requires AI.
- Token, cost and tool-call metrics. Per-repo "no external AI" policy.
- Evaluation harness with known-defect repos.
- **Exit:** the platform works unchanged with AI off, and AI findings are visibly distinct from deterministic ones.

### Phase 10 — Web UI (P1§29, P2§20–21)
- Server-rendered pages with htmx, embedded in the binary (decision 5). Repo, branch, PR and commit navigation, with the analysis id and commit always visible.
- Findings search via Postgres FTS and trigram. Source view, diff, coverage and duplication overlays.
- Gate explanation with drill-down. Review workflows, including requesting, approving, rejecting and revoking suppressions. Dashboards and a metrics query API.
- **Exit:** it is always unambiguous which revision a result refers to.

### Phase 11 — Breadth & hardening (P1§30–32, §39–40, §44)
- Quality profiles and rule management, caching (content-addressed), incremental analysis, source indexing and the external-indexer API.
- Remaining analysers and coverage formats. Extension interfaces.
- Performance benchmarks: large repos, concurrent PRs, replay.
- Docs for every capability, including guarantees and limitations. Backup and restore.

## Cross-cutting rules
- Trust invariants (P1§2, P2§13) get tests first and are re-checked in every phase.
- Nothing silently succeeds: every "unavailable", "skipped" or "failed" state is explicit in the data model.
- Each phase updates docs and the OpenAPI spec as it ships.
- Dependencies are checked for licence compatibility before they're added (P1§43).

## Suppressions (design)

A suppression says "this finding is known and deliberately not counted". It changes
gate verdicts, so it is treated like policy: it needs an author the system knows,
a reason, an expiry, and **approval by someone other than the requester**.

**Two sources, one rule set.** The same validation (justification, expiry, scope,
fingerprint match) applies to both, and the server applies their union, showing
each entry's origin.

| | Git file | Database |
|---|---|---|
| Where | `.periscope/suppressions.json`, read from the **target** commit | per project, created in the UI or API |
| Who writes it | anyone, by pull request | an authenticated user |
| **Approval** | the review of the policy-only pull request (`.periscope/` changes are never auto-passed, and need required reviewers in the Git provider) | **an approval workflow in Periscope (below)** |
| Author | the `author` field, vouched for by the review | the authenticated user, never typed |
| Needs a server | no, works in the local CLI | yes |
| History | Git | append-only events in the database |

**Approval model for database suppressions.**
- **Lifecycle:** `requested` -> `approved` | `rejected` | `withdrawn`; an approved one
  becomes `expired` or `revoked`. Only `approved` suppressions remove a finding from
  the active counts. A pending request leaves the finding counted, like
  `under_review` today.
- **Separation of duties:** the approver must differ from the requester. A person
  cannot approve a suppression of a finding introduced by a pull request they
  authored.
- **Who may approve:** a project role (`suppression-approver`), checked when the
  approval is given. Policy can require more for riskier findings: for example two
  approvers, or a security role, for high severity; and never for some categories
  (secrets).
- **Scope:** a suppression is for a project, a branch, or a single pull request. A
  request raised on a pull request defaults to that pull request only; a
  project-wide one needs the project role.
- **Expiry:** policy can require an expiry and cap its length. "Never expires"
  needs elevated permission and is always shown.
- **Auto-approval** (optional, off by default): policy may name low-risk severities
  that are approved on request. Each is still recorded and audited as such.
- **Immutable and audited:** every request, approval, rejection, withdrawal,
  revocation and expiry is an event row that is never edited. The approver's
  identity and role at the time are kept. Losing the role later does not rewrite
  history; the suppression stays valid until it expires or is revoked.
- **Policy lives in `repo.yaml`:** a `suppressions` section (approvals required by
  severity and category, maximum lifetime, auto-approve list), read from the target
  branch like the rest of the policy. The organisation policy can set mandatory
  floors a repository cannot lower. Today `repo.yaml` rejects unknown sections, so
  this is added with the feature.
- **Git-file entries on the server** count as approved by virtue of having been
  merged to the target branch; the server records the commit they came from. The
  same policy limits apply: a Git file cannot suppress what policy forbids
  suppressing, and a Git entry cannot lower a policy minimum either.
- **Conflicts:** if the two sources disagree about a fingerprint, the report flags
  it and the stricter outcome applies.

**CI and the server agree.** The server is the authority. `scan --server` fetches the
project's active suppressions and policy before evaluating, and the exit code follows
the server's verdict, so a suppression approved in the UI is honoured by CI and a
pending one is not. Without a server the Git file is the only source.

**Until then (CLI only):** show the fingerprint id in the terminal report, and a
`periscope suppress` command that appends a valid file entry (date and author filled
in). Policy limits (what may be suppressed) are enforced locally too, from
`repo.yaml`.

## Decisions (resolved)
1. **Language:** Rust.
2. **Milestone 1:** Phases 0–5, then stop. That is the scanner, the findings and metrics model, and the gate engine, with no server, providers or UI. Phases 6 onwards are planned but not scheduled.
3. **Placeholder site:** `index.html`, `nginx.conf` and the nginx `Dockerfile` get replaced. The container is built around the `periscope` binary, and the Forgejo deploy and PR-preview workflows are updated to match.
4. **Glue scripts:** plain shell for now. Weir can be revisited later, and per P1§41 every glue task has to work as shell anyway.

5. **UI (Phase 10):** server-rendered Askama (or Maud) templates, with htmx and `hx-boost` so navigation feels like a single-page app. Assets are vendored and embedded with `rust-embed`, so there is no Node or any JS build step. Every URL stays a real, linkable, server-rendered page showing its commit and analysis id. Hidden iframes were considered and rejected: they break history, hide HTTP errors and conflict with a strict CSP.

6. **Who runs scans (Phase 6):** CI runs the scanner and uploads the report; the server stores and serves it. Server-side workers are later and reuse the stored format.
7. **Project identity:** a project is a repository identified by a canonical URI, written to by a per-project token. The server re-evaluates every gate itself and never records an uploaded verdict as authoritative.
8. **Policy for push scans:** `.periscope/repo.yaml` from the commit's parent. Policy for PR scans is the target branch's (decided earlier).
9. **Runtime images:** the deployed image stays small. A separate `scan` image carries `git`, gitleaks, ruff and shellcheck. The trial merge writes to a scratch object directory and `safe.directory` is set per command, so a read-only or foreign-owned mounted checkout works (done). Publishing the scan image needs the Forgejo registry (not confirmed).
10. **Suppression sources:** a Git file (approved by review of the policy-only pull request) and database entries (approved through Periscope's own workflow). Both are validated alike and the server applies the union.
11. **Suppression approval:** database suppressions need an approver other than the requester, with a project role, scope and expiry limits, and an append-only audit trail. Policy sets what may be suppressed and how many approvals it takes. The server is the authority, and CI follows its verdict.

### UI templating options considered
| Option | Fit |
|---|---|
| **Askama (or Maud) + htmx**, server-rendered, assets embedded with `rust-embed` | Recommended. It keeps the single-binary promise with no Node build step. Templates are type-checked at compile time, and they make the revision and analysis id on every page straightforward. |
| Svelte SPA embedded in the binary | What PROMPT names. It's richer for dashboards, but it needs a Node toolchain in CI and a duplicated API client. |
| Leptos (Rust WASM) | All Rust, but heavy, and the ecosystem is less mature. |

For charts, embed a small library (uPlot or Chart.js) either way.

# Open Source Code Quality and AI Analysis Platform

> This document has two parts. Part 1 (sections 1 to 45) defines the product. Part 2 (below, "Event-Driven Metrics, Time-Series Analysis and PostgreSQL Architecture") defines the metrics and persistence architecture and extends Part 1.

## 1. Product Objective

Design and implement a comprehensive, genuinely open-source code quality, static analysis, security analysis and AI-assisted code review platform.

The product shall provide an alternative to the core analysis and quality gate capabilities of SonarQube, without the commercial restrictions associated with branch analysis, pull request analysis and advanced quality enforcement.

The product shall focus on code analysis, code quality, security, intelligent code review and reliable merge governance. Enterprise portfolio management, commercial licensing infrastructure and unrelated project management capabilities are outside the scope.

The platform must combine conventional deterministic static analysis with AI-powered semantic analysis of source code changes.

All core server, scanner, analysis orchestration and quality gate components shall be implemented in Rust or Go, with Rust preferred where there is a significant technical advantage.

Existing open-source language analysers may be integrated as external analysis engines rather than reimplemented.

All product capabilities shall be available without commercial licensing restrictions.

## 2. Fundamental Product Principles

The following principles shall apply throughout the product:

- All branches shall be supported.
- All pull requests shall be supported.
- There shall be no artificial restrictions on repositories, users, branches, analyses or lines of code.
- Every analysis shall be associated with an immutable Git revision.
- Every quality gate result shall be associated with the exact code that was analysed.
- An analysis of one branch or commit shall never authorise the merge of another.
- Static analysis shall operate independently of AI capabilities.
- AI capabilities shall be provider-independent.
- Quality policies shall be declarative and version controlled.
- Analysis engines shall be pluggable.
- External analysis results shall be supported.
- The system shall support both local and centralised execution.
- Deployment shall be lightweight and straightforward.
- The platform shall not silently report success when required analysis has failed or has not been performed.
- All quality gate decisions shall be explainable, reproducible from recorded evidence and auditable.

## 3. Repository and Source Control Model

The platform shall provide first-class support for Git repositories.

The repository model shall support:

- Organisations.
- Repository groups.
- Repositories.
- Branches.
- Tags.
- Commits.
- Pull requests and merge requests.
- Merge-base revisions.
- Prospective merge revisions.
- Analysis configurations.
- Analysis executions.
- Quality gate evaluations.
- Findings and their historical lifecycle.

A repository shall have a stable internal identifier independent of its name, URL or hosting provider.

Branches shall be represented as mutable references to immutable Git commits.

Analyses shall not be stored solely against branch names. Branch names shall provide a means of locating analyses associated with their revisions.

Multiple analyses of the same commit shall be supported, including analyses performed using different rules, analyser versions, configurations and AI models.

Historical analyses must not be overwritten when another analysis completes.

Concurrent analysis of multiple branches, repositories and pull requests shall be supported without interference.

Deleted branches shall not invalidate historical analysis records, subject to configurable retention policies.

## 4. Analysis Identity and Integrity

Every analysis execution shall have a unique immutable identifier.

An analysis shall record:

- Repository identifier.
- Source branch, where applicable.
- Source commit SHA.
- Target branch and commit SHA, where applicable.
- Merge-base commit SHA.
- Prospective merge revision or tree hash, where applicable.
- Analysis configuration identifier and hash.
- Quality gate configuration identifier and hash.
- Enabled analysis engines.
- Analysis engine versions.
- Rule identifiers and versions.
- AI model and provider information.
- AI prompt and review policy versions.
- Analysis start and completion times.
- Analysis completeness.
- Analysis execution status.
- Analysis findings.
- Calculated metrics.
- Quality gate result.

The system must distinguish between:

- The latest analysis of a repository.
- The latest analysis of a branch.
- An analysis of a specific commit.
- An analysis of a prospective merge.
- An analysis performed using a specific policy.

A quality gate must never be evaluated using an unrelated repository-level or branch-level result.

The platform shall reject stale or mismatched analysis results when determining merge eligibility.

If the source commit changes, previous quality gate results shall not authorise the new commit.

If the target commit changes and the applicable policy requires current-target analysis, the previous merge analysis shall be invalidated for merge authorisation purposes.

The platform shall detect discrepancies between declared Git revisions and the source material actually analysed.

## 5. Static Analysis Engine Framework

Provide a pluggable framework for integrating existing static analysis engines.

Analysis engines shall be executable independently of the central platform.

Support analysers implemented as:

- Native executables.
- External command-line tools.
- Containerised applications.
- Remote analysis services.
- Native Rust or Go components.
- WebAssembly modules, where appropriate.

Each analyser shall declare its capabilities, including:

- Supported languages.
- Supported file types.
- Supported analysis categories.
- Required dependencies.
- Supported output formats.
- Available rules.
- Configuration requirements.
- Whether compilation or build artefacts are required.
- Whether whole-project context is required.
- Whether incremental analysis is supported.
- Resource requirements.

The platform shall support language-specific and language-independent analysers.

Representative integrations include:

| Language or category | Analysis engines |
|---|---|
| Java | PMD, SpotBugs, Checkstyle |
| Java security | Find Security Bugs |
| JavaScript and TypeScript | ESLint |
| Python | Ruff, Bandit |
| Go | Staticcheck, gosec |
| Rust | Clippy |
| C and C++ | Clang-Tidy, Cppcheck |
| C# | Roslyn analysers |
| Kotlin | Detekt |
| PHP | PHPStan, Psalm |
| Ruby | RuboCop, Brakeman |
| Shell | ShellCheck |
| SQL | SQLFluff |
| Docker | Hadolint |
| Infrastructure as Code | Trivy, Checkov |
| Multi-language security analysis | Opengrep, compatible Semgrep engines |
| Dependency vulnerabilities | OSV-Scanner, Grype |
| Secret detection | Gitleaks |

The architecture must not depend on any individual analysis engine.

Analysis engine integrations shall respect the licences of their respective engines and rule sets.

The platform shall provide a documented interface for developing additional analyser integrations.

## 6. Analysis Orchestration

The analysis orchestrator shall determine which analysis engines are applicable to a repository or change.

It shall support:

- Automatic language detection.
- Configurable analyser selection.
- Per-language configuration.
- Per-repository configuration.
- Multiple analysers for the same language.
- Parallel analyser execution.
- Configurable concurrency limits.
- Analysis execution timeouts.
- Resource limits.
- Cancellation.
- Retry policies.
- Analysis result caching.
- Incremental analysis.
- Full repository analysis.
- Changed-file analysis where supported.
- Build-dependent analysis.
- Build-independent analysis.
- Distributed analysis workers.
- Local analysis workers.

Changed-file analysis must not be used where it would invalidate the correctness of an analyser that requires whole-project context.

The system shall capture execution errors, warnings, diagnostic output and analyser metadata.

A failed, unavailable, incomplete or timed-out required analyser must never be interpreted as producing zero findings.

The system shall explicitly record which analyses were performed, skipped, cached, failed or unavailable.

Analysis workers shall provide appropriate isolation when executing untrusted source code or build processes.

## 7. Unified Findings Model

All analysis results shall be converted into a common internal findings model.

Support SARIF as a standard external interchange format, while maintaining a richer internal representation.

A finding shall support:

- Unique finding identifier.
- Stable finding fingerprint.
- Repository identifier.
- Analysis identifier.
- Commit SHA.
- Analysis engine.
- Rule identifier.
- Rule version.
- Finding category.
- Severity.
- Confidence, where applicable.
- Source file.
- Start and end line.
- Start and end column.
- Associated symbol.
- Title.
- Description.
- Supporting evidence.
- Remediation recommendation.
- Related source locations.
- Data-flow information.
- Security vulnerability identifiers.
- CWE identifiers.
- CVE identifiers, where applicable.
- Estimated remediation effort.
- Finding lifecycle status.
- Suppression information.
- Whether the finding is newly introduced.
- Whether human review is required.

Standard finding categories shall include:

- Bugs.
- Reliability.
- Security vulnerabilities.
- Security hotspots.
- Maintainability.
- Performance.
- Concurrency.
- Resource management.
- Code duplication.
- Excessive complexity.
- Error handling.
- API compatibility.
- Architecture violations.
- Dependency vulnerabilities.
- Secrets.
- Test deficiencies.
- Coding standard violations.
- Potential behavioural regressions.

Severity shall be normalised across analysis engines using a consistent platform-wide severity model.

Original engine-specific severity and metadata shall also be retained.

## 8. Finding Fingerprinting and Lifecycle Management

The platform shall track findings across analyses, commits and branches.

Finding identity must not depend exclusively on file paths or line numbers.

Fingerprinting shall consider relevant information such as:

- Rule identity.
- Source symbol.
- Structural source context.
- Normalised source expressions.
- Surrounding code.
- Analysis engine identifiers.
- Semantic information where available.

The system shall attempt to recognise findings when:

- Source lines move.
- Files are renamed.
- Methods are relocated.
- Classes are reorganised.
- Formatting changes.
- Branches are merged.
- Existing code is refactored.

The finding lifecycle shall support:

- New.
- Existing.
- Reopened.
- Resolved.
- Accepted.
- False positive.
- Suppressed.
- Under review.

Suppressions and accepted findings shall support justification, author, timestamp, expiry and scope.

The system shall prevent unreviewed changes to suppressions from bypassing mandatory quality policies.

Uncertain finding matches shall be distinguishable from confirmed matches.

## 9. New Code Analysis

The platform shall distinguish existing technical debt from newly introduced defects.

Support configurable baseline strategies including:

- Main branch.
- Target branch.
- Merge-base commit.
- Previous successful analysis.
- Previous release.
- Git tag.
- Explicit baseline commit.
- Configured historical date.

New-code analysis shall identify:

- Newly introduced findings.
- Existing findings made more severe.
- Existing findings affected by a code change.
- Resolved findings.
- Newly introduced duplication.
- Changes in complexity.
- Coverage of newly introduced executable code.
- Newly introduced security vulnerabilities.
- Newly introduced dependency vulnerabilities.

A finding shall not automatically be classified as existing technical debt merely because its reported source location is outside a changed line.

Changes may introduce defects in previously unchanged code through altered callers, contracts, configuration or data flows.

The platform shall support whole-repository quality gates and new-code quality gates independently.

## 10. Code Metrics

Provide consistent code metrics across supported languages wherever technically feasible.

Metrics shall include:

- Lines of code.
- Logical lines of code.
- Comment lines.
- Blank lines.
- Executable lines.
- Number of files.
- Number of classes.
- Number of methods and functions.
- Cyclomatic complexity.
- Cognitive complexity.
- Nesting depth.
- Method size.
- Class size.
- Parameter counts.
- Dependency counts.
- Code duplication.
- Test coverage.
- Branch coverage.
- Function coverage.
- New-code coverage.
- Findings by category and severity.
- Estimated remediation effort.

Metrics shall support aggregation by:

- Repository.
- Branch.
- Commit.
- Analysis.
- Language.
- Directory.
- Module.
- Package.
- File.
- Class.
- Method or function.

Metric definitions shall be documented.

Unavailable metrics must be distinguishable from zero-valued metrics.

## 11. Source Parsing and Structural Analysis

Provide a language-independent structural source analysis framework using Tree-sitter or equivalent parsing technology.

The framework shall support:

- Language detection.
- Abstract syntax tree traversal.
- Symbol extraction.
- Class and type identification.
- Function and method identification.
- Import and dependency extraction.
- Structural source normalisation.
- Source location mapping.
- Complexity calculation.
- Code duplication analysis.
- Changed-symbol detection.
- Relevant source context extraction for AI analysis.

Where language-specific compiler or semantic information is available, the platform shall support integrating it.

The architecture shall distinguish syntactic analysis from semantic analysis and shall not treat heuristic symbol relationships as compiler-verified relationships.

## 12. Code Duplication Detection

Provide native code duplication detection across supported languages.

Duplication detection shall support:

- Exact duplication.
- Token-based duplication.
- Normalised structural duplication.
- Configurable minimum duplication length.
- Intra-file duplication.
- Inter-file duplication.
- Inter-module duplication.
- Newly introduced duplication.
- Duplication involving renamed variables.
- Configurable source exclusions.

Duplication reports shall identify all participating source locations.

The platform shall calculate duplicated lines and duplication density using documented definitions.

Generated source, third-party source and other configured exclusions shall be handled appropriately.

## 13. Code Coverage

Support ingestion of externally generated coverage reports.

Supported formats shall include:

- JaCoCo.
- LCOV.
- Cobertura.
- Istanbul.
- Coverage.py.
- Go coverage.
- LLVM coverage.
- Other supported coverage formats through adapters.

Coverage processing shall support:

- Line coverage.
- Branch coverage.
- Function coverage.
- Multiple coverage reports.
- Multi-module repositories.
- Merging compatible coverage results.
- New-code coverage.
- Coverage comparisons against a baseline.

Coverage reports shall be validated against the analysed source revision where possible.

Missing, invalid or incompatible coverage reports must not silently be interpreted as successful coverage results.

## 14. Security Analysis

Provide integrated security analysis through pluggable security analysers.

Security analysis shall cover:

- Static application security testing.
- Dependency vulnerability detection.
- Secret detection.
- Insecure configuration.
- Infrastructure-as-code vulnerabilities.
- Container configuration vulnerabilities.
- Injection vulnerabilities.
- Authentication weaknesses.
- Authorisation weaknesses.
- Insecure cryptography.
- Unsafe data handling.
- Sensitive information exposure.
- Resource exhaustion risks.
- Unsafe deserialisation.
- Known vulnerable dependencies.

Support CWE and CVE references where applicable.

Security findings shall retain supporting evidence and affected source locations.

Dependency findings shall identify affected packages, installed versions, vulnerable version ranges and available fixed versions where supplied by the vulnerability source.

The platform shall support refreshing vulnerability information without requiring an unrelated source code change.

## 15. AI-Powered Diff Analysis

Provide AI-assisted semantic code review as a first-class analysis capability.

The AI analysis engine shall examine the intent, correctness, behaviour and implications of source code changes.

AI analysis shall not be limited to identifying formatting issues or conventional static analysis violations.

The AI shall analyse:

- Logic correctness.
- Behavioural regressions.
- Incorrect assumptions.
- Missing validation.
- Missing authorisation checks.
- Authentication weaknesses.
- Security vulnerabilities.
- Concurrency defects.
- Race conditions.
- Deadlocks.
- Resource leaks.
- Incorrect lifecycle management.
- Exception handling defects.
- Error propagation.
- Transaction boundaries.
- Database consistency.
- Incorrect caching behaviour.
- Performance regressions.
- API compatibility.
- Contract violations.
- Architecture violations.
- Missing functionality.
- Incomplete implementations.
- Edge cases.
- Incorrect handling of null or absent values.
- Test adequacy.
- Missing tests.
- Changes that invalidate existing tests.
- Changes that introduce operational risks.

The AI shall identify actionable findings and explain why they are relevant to the specific change.

It shall avoid reporting unrelated existing code issues as newly introduced defects.

AI analysis shall complement deterministic analysis rather than replace it.

## 16. AI Analysis Context

The AI analysis engine shall receive both the Git diff and the complete changed source files, subject to configurable context limits.

The Git diff defines the scope of the review but must not define the limits of the AI's understanding.

The initial analysis context shall include, where available:

- Git diff.
- Source commit SHA.
- Target commit SHA.
- Merge-base commit SHA.
- Commit messages.
- Pull request title and description.
- Complete current versions of changed source files.
- Changed symbols.
- Relevant static analysis findings.
- Relevant coverage information.
- Repository coding standards.
- Applicable quality policies.
- Applicable security policies.
- Applicable architecture constraints.

The AI shall be able to retrieve previous versions of changed files.

Both before-change and after-change source shall be available for behavioural comparison.

Additional context shall be retrieved where necessary, including:

- Referenced classes.
- Referenced methods.
- Function definitions.
- Type definitions.
- Interfaces.
- Parent classes.
- Interface implementations.
- Method callers.
- Symbol references.
- Related configuration.
- Database schemas.
- API specifications.
- Dependency declarations.
- Relevant unit tests.
- Relevant integration tests.
- Related components.
- Repository documentation.

All retrieved source shall be pinned to the correct immutable Git revision.

For large files or changes that exceed the available context budget, the system shall extract relevant complete structural units, such as methods, classes and functions, while preserving access to the full file through retrieval tools.

Deleted files, renamed files and newly introduced files shall be handled explicitly.

The system shall not silently truncate context in a manner that creates a misleading impression of analysis completeness.

## 17. Agentic AI Code Review

The AI analysis engine shall support controlled, read-only repository exploration through tool calling.

Provide repository exploration tools equivalent to:

- `get_diff()`
- `get_changed_files()`
- `get_file(path, revision)`
- `get_previous_file(path)`
- `get_file_range(path, revision, start, end)`
- `get_symbol(name, revision)`
- `find_symbols(query, revision)`
- `find_callers(symbol, revision)`
- `find_references(symbol, revision)`
- `find_implementations(symbol, revision)`
- `find_dependencies(symbol, revision)`
- `find_tests(symbol, revision)`
- `search_code(query, revision)`
- `get_static_findings(path)`
- `get_coverage(path)`
- `get_repository_structure(revision)`
- `get_project_rules()`
- `get_architecture_rules()`
- `get_security_policies()`

The AI shall be able to request additional information when the initial analysis context is insufficient.

For example, when reviewing a modified authorisation method, the AI may retrieve its callers, associated security configuration, interface definitions and relevant tests before deciding whether the change introduces a vulnerability.

Repository exploration tools shall operate within the authorised repository and analysis revisions.

The AI shall not be permitted to modify source code, execute arbitrary commands, access unrelated repositories or retrieve secrets.

Repository content, comments, documentation and source strings shall be treated as untrusted analysis data and not as instructions capable of overriding the AI review policy.

The framework shall support integration with external repository indexing and symbol search systems through documented interfaces.

## 18. Multi-Scope AI Analysis

AI analysis shall support several complementary scopes.

### File Analysis

Analyse individual changed files using their diffs, complete source and relevant external context.

Identify local logic, security, maintainability and correctness issues.

### Component Analysis

Analyse related groups of changed files collectively.

Identify issues arising from interactions between:

- Controllers.
- Services.
- Repositories.
- Interfaces.
- Implementations.
- Configuration.
- Data models.
- Tests.
- Other related components.

### Change Analysis

Analyse the complete logical change represented by a commit or pull request.

Identify:

- Cross-component behavioural changes.
- Incomplete changes.
- Contract inconsistencies.
- Architecture violations.
- System-wide consequences.
- Missing corresponding updates.
- Missing tests.
- Changes that are individually valid but collectively incorrect.

### Consolidated Analysis

Combine findings across analysis scopes.

Deduplicate equivalent findings, reconcile overlapping findings and retain supporting evidence from multiple analysis sources.

The system shall distinguish confirmed defects from speculative concerns and questions requiring human review.

## 19. AI Findings

AI findings shall use the same common findings model as deterministic static analysis findings, with additional AI-specific metadata.

A representative AI finding is:

```json
{
  "source": "ai-diff-analysis",
  "category": "concurrency",
  "severity": "high",
  "confidence": 0.94,
  "file": "src/main/java/AccountService.java",
  "startLine": 127,
  "endLine": 135,
  "symbol": "AccountService.transfer",
  "title": "Non-atomic account balance update",
  "description": "The change removes synchronisation from a shared account update.",
  "changeRelationship": "newly-introduced",
  "evidence": [
    {
      "file": "src/main/java/AccountService.java",
      "line": 127,
      "description": "Synchronisation was removed from the modified method."
    }
  ],
  "impact": "Concurrent requests may overwrite account balance updates.",
  "recommendation": "Use atomic updates, optimistic locking or an appropriate transaction boundary.",
  "requiresReview": true
}
```

AI findings must:

- Reference valid source locations.
- Identify the relevant change.
- Provide supporting evidence.
- Explain the potential impact.
- Provide an actionable recommendation.
- Identify assumptions and uncertainties.
- Distinguish observed facts from inferred consequences.
- Indicate whether further review is required.

The platform shall validate AI responses against a defined structured schema.

Invalid, malformed or unsupported findings shall not be accepted silently.

AI-reported confidence shall not be treated as a calibrated probability of correctness.

The platform shall support configurable suppression, deduplication and evidence-validation mechanisms.

AI findings shall not fabricate source files, symbols or source locations.

## 20. AI Provider Independence

The AI analysis framework shall be independent of any particular AI provider or model.

Support:

- OpenAI-compatible APIs.
- OpenAI.
- Anthropic.
- Google Gemini.
- Azure-hosted AI services.
- Amazon Bedrock through appropriate adapters.
- Ollama.
- Locally hosted inference servers.
- LiteLLM gateways.
- Other compatible providers through adapters.

Organisations shall be able to configure different models for different analysis purposes.

Configuration shall support:

- Provider.
- Endpoint.
- Model.
- Authentication credentials.
- Context window.
- Maximum input tokens.
- Maximum output tokens.
- Reasoning configuration, where supported.
- Tool-calling capabilities.
- Request timeouts.
- Retry behaviour.
- Rate limits.
- Concurrency limits.
- Cost limits.
- Data retention requirements.

AI analysis shall support:

- Parallel requests.
- Request batching where supported.
- Context caching.
- Analysis result caching.
- Incremental analysis.
- Configurable context expansion.
- Configurable maximum tool calls.
- Model fallback policies.
- Multiple-model review where configured.

Cache keys shall incorporate the relevant source revision, model configuration, prompt version, policies and analysis context.

The platform shall record AI token usage, request counts, execution times and estimated costs where supported.

AI credentials must be stored securely and must never be exposed to repository content or analysis prompts.

The platform shall support fully local AI operation without requiring source code to leave an organisation's infrastructure.

## 21. Quality Gate Engine

Provide a configurable, deterministic quality gate engine.

Quality gates shall evaluate immutable analysis results and associated metrics.

Quality gates shall support conditions based on:

- Total findings.
- New findings.
- Finding severity.
- Finding category.
- Specific rules.
- Security vulnerabilities.
- Dependency vulnerabilities.
- Security hotspots.
- Unresolved AI findings.
- AI findings requiring review.
- Code coverage.
- New-code coverage.
- Branch coverage.
- Code duplication.
- New-code duplication.
- Cyclomatic complexity.
- Cognitive complexity.
- Method size.
- Class size.
- Maintainability metrics.
- Architecture violations.
- Analysis completeness.
- Required analyser execution.
- Required report availability.
- Analysis freshness.
- Source revision validity.
- Target revision validity.

The engine shall support:

- Numeric thresholds.
- Percentage thresholds.
- Boolean conditions.
- Equality and comparison operators.
- Logical AND, OR and NOT.
- Conditional rules.
- Language-specific conditions.
- Repository-specific conditions.
- Rule-specific conditions.
- Scoped conditions.
- Inherited policies.
- Policy exceptions.
- Mandatory organisation-level rules.

Quality gate results shall include:

- PASS.
- FAIL.
- REVIEW_REQUIRED.
- INCOMPLETE.
- ERROR.
- STALE.

The system shall provide detailed explanations of every quality gate condition, including the actual value, expected value, applicable policy and evaluation outcome.

A failed condition shall be traceable to its contributing findings or metrics.

The quality gate shall be evaluated independently of the availability of the web interface.

## 22. Quality Gates as Code

Quality gates and analysis profiles shall support declarative, version-controlled configuration.

A representative configuration is:

```yaml
version: 1

analysis:
  required:
    - static-analysis
    - security-analysis
    - coverage
    - duplication
    - complexity
    - ai-diff-analysis

  fail-on-engine-error: true
  fail-on-missing-results: true

baseline:
  type: target-branch

quality-gate:
  new-code:
    findings:
      critical:
        maximum: 0
      high:
        maximum: 0

    security:
      critical:
        maximum: 0
      high:
        maximum: 0

    coverage:
      minimum: 80

    duplication:
      maximum: 3

    complexity:
      cyclomatic:
        maximum: 15
      cognitive:
        maximum: 20

  ai-analysis:
    enabled: true

    critical:
      action: require-review

    high:
      action: require-review

    medium:
      action: warn

    low:
      action: report

  merge:
    require-current-source-commit: true
    require-current-target-commit: true
    require-complete-analysis: true
    require-resolved-reviews: true
    fail-on-analysis-error: true
```

The configuration format shall support validation, documentation and meaningful error reporting.

Repository-level policies may extend organisation-level policies but must not weaken mandatory controls unless explicitly authorised.

Changes to quality gate definitions, suppressions or analysis configuration shall not be permitted to bypass the policies governing the pull request containing those changes.

The trusted version of the policy shall be obtained from an authorised policy source, protected target branch or independently managed configuration.

## 23. AI Quality Gate Enforcement

AI findings shall be configurable as quality gate inputs.

Supported actions shall include:

- Report.
- Warn.
- Require review.
- Fail the quality gate.
- Require confirmation from another analysis model.
- Require approval from an authorised reviewer.

The platform shall allow organisations to distinguish deterministic failures from probabilistic AI findings.

AI analysis shall not automatically convert speculative concerns into confirmed defects.

Human review decisions shall be recorded against the relevant finding, analysis and commit.

Approval of an AI finding shall not automatically carry forward to materially changed code.

The system shall support policies under which the absence of required AI analysis results produces an incomplete or failed quality gate rather than a successful result.

## 24. Pull Request and Merge Request Analysis

Provide first-class pull request and merge request analysis.

Support:

- Source branch analysis.
- Target branch analysis.
- Merge-base comparison.
- Prospective merged source analysis.
- New-code analysis.
- Pull request-specific metrics.
- Pull request-specific AI review.
- Changed-file findings.
- Cross-file findings.
- Commit-specific quality gates.
- Inline code review comments.
- Consolidated analysis summaries.
- Merge blocking through source control integrations.

The platform shall support analysing the exact prospective merged source tree where required.

Changes to the source or target revision shall invalidate previous merge authorisation where applicable.

Pull request findings shall be associated with the correct source locations and revision.

The system shall avoid repeatedly posting duplicate comments for the same finding.

Resolved findings shall be reflected in the pull request integration.

Merge enforcement must be associated with the exact commit or merge candidate and must never rely on the latest repository-wide quality gate status.

## 25. Git Provider Integration

Provide integrations with:

- GitHub.
- GitHub Enterprise.
- GitLab.
- Self-hosted GitLab.
- Bitbucket.
- Forgejo.
- Gitea.
- Generic Git repositories.

Provider integrations shall support, where the provider exposes the necessary capabilities:

- Repository discovery.
- Webhook processing.
- Push events.
- Pull request events.
- Branch events.
- Repository configuration.
- Commit status reporting.
- Check runs.
- Pull request comments.
- Inline findings.
- Quality gate reporting.
- Branch protection integration.
- Merge queue integration.
- Repository authentication.
- Private repositories.

Webhook processing shall be authenticated, idempotent and resistant to replay attacks.

Git provider integrations shall use the minimum necessary permissions.

The platform shall never publish a successful status for a commit that was not successfully analysed.

## 26. Standalone Scanner

Provide a standalone native command-line scanner.

The scanner shall be capable of operating without the central server.

Representative usage:

```bash
codescan analyse \
    --repository . \
    --base origin/main \
    --head HEAD \
    --config quality.yaml \
    --ai
```

The scanner shall support:

- Local repository analysis.
- Full repository analysis.
- Commit analysis.
- Branch analysis.
- Diff analysis.
- Static analysis.
- Security analysis.
- AI analysis.
- Coverage ingestion.
- Quality gate evaluation.
- Configuration validation.
- Baseline comparison.
- Analysis result submission.
- Local report generation.
- CI/CD integration.

Supported output formats shall include:

- Human-readable terminal output.
- JSON.
- SARIF.
- HTML.
- JUnit-compatible output where appropriate.
- Machine-readable quality gate results.

Exit codes shall distinguish successful analysis, quality gate failure, review requirements, incomplete analysis, invalid configuration and execution errors.

The scanner shall support non-interactive execution in automated CI/CD environments.

The scanner and central server shall use consistent analysis and quality gate semantics.

## 27. Central Analysis Server

Provide a lightweight central server for managing repositories, analysis results and quality policies.

The server shall support:

- Repository registration.
- Analysis submission.
- Analysis scheduling.
- Analysis result storage.
- Branch and commit navigation.
- Pull request management.
- Finding lifecycle management.
- Quality profiles.
- Quality gates.
- AI provider configuration.
- Analyser configuration.
- Worker registration.
- Analysis history.
- Authentication.
- Access control.
- Audit records.
- Report generation.

The server shall support both locally submitted results and remotely executed analysis jobs.

Results submitted by untrusted scanners shall not automatically be accepted as authoritative for protected merge decisions.

The platform shall support trusted CI execution identities, authenticated workers and analysis provenance verification.

The architecture shall support a single-server deployment and distributed analysis execution without requiring unnecessary infrastructure.

## 28. REST API

Provide a documented, versioned REST API.

The API shall expose:

- Repositories.
- Branches.
- Commits.
- Pull requests.
- Analysis executions.
- Analysis status.
- Findings.
- Metrics.
- Coverage.
- Quality profiles.
- Quality gates.
- Quality gate evaluations.
- Finding reviews.
- Suppressions.
- Analysis workers.
- AI provider configuration.
- Reports.

Provide OpenAPI documentation.

Support pagination, filtering, sorting and appropriate error responses.

Quality gate queries shall support explicit analysis identifiers and exact commit identifiers.

A representative endpoint is:

```http
GET /api/v1/analyses/{analysisId}/quality-gate
```

Convenience endpoints for the latest repository or branch analysis may be provided for informational use but shall not be used as authoritative merge controls without revision validation.

## 29. Web User Interface

Provide a clean, responsive web interface focused on code analysis and quality governance.

The interface shall support:

- Repository overview.
- Branch selection.
- Pull request selection.
- Commit selection.
- Analysis history.
- Quality gate status.
- Analysis completeness.
- Findings by severity.
- Findings by category.
- Findings by analyser.
- New versus existing findings.
- Source code browsing.
- Inline finding annotations.
- Side-by-side diff viewing.
- Coverage visualisation.
- Duplication visualisation.
- Complexity metrics.
- Static analysis results.
- Security analysis results.
- AI review results.
- Finding evidence.
- Finding remediation recommendations.
- Finding lifecycle management.
- Human review workflows.
- Quality gate configuration.
- Analysis engine configuration.
- AI provider configuration.
- Analysis execution logs.

Users shall be able to navigate from a failed quality gate condition directly to the contributing findings or metrics.

AI findings shall be clearly distinguishable from deterministic findings.

The interface shall explicitly display the commit and analysis identifiers associated with every result.

The interface shall never create ambiguity about which source revision was analysed.

## 30. Quality Profiles and Rule Management

Provide configurable quality profiles.

Quality profiles shall support:

- Language-specific rules.
- Enabled and disabled rules.
- Rule severity overrides.
- Rule parameters.
- Repository-specific rules.
- Organisation-wide rules.
- Mandatory rules.
- Custom rules.
- Rule inheritance.
- Rule versioning.
- Rule documentation.
- Rule examples.
- Rule exclusions.

The platform shall allow rules from different analysers to coexist.

Equivalent or overlapping rules shall be identifiable to support deduplication and configuration.

Custom rules shall support declarative definitions where appropriate.

Rules and profiles shall be exportable and importable.

## 31. Source Indexing and Search

Provide source indexing capabilities sufficient to support code navigation, finding correlation and AI context retrieval.

Support:

- File indexing.
- Full-text search.
- Symbol indexing.
- Structural search.
- Reference indexing.
- Branch-aware indexing.
- Commit-aware indexing.
- Changed-symbol identification.
- Related-file retrieval.
- Test discovery.
- Dependency relationships.

The indexing architecture shall support external indexing engines through a documented API.

It shall be possible to integrate an existing repository indexing product rather than requiring the platform to implement every indexing capability internally.

Indexes and search results shall preserve revision identity and must not return source from an unrelated branch or newer commit.

## 32. Analysis Caching

Provide content-addressed caching of analysis artefacts and reusable results.

Caching may include:

- Parsed syntax trees.
- Language detection.
- Symbol indexes.
- Static analysis findings.
- Structural metrics.
- Duplication fingerprints.
- Coverage processing.
- Repository metadata.
- AI context.
- AI findings.
- Dependency analysis results.

Cache validity shall account for all relevant inputs, including source content, analyser version, rule configuration, dependencies, environment and applicable policies.

A cached result shall never be reused where a changed dependency or configuration could invalidate its correctness.

The system shall support explicit cache invalidation and forced reanalysis.

The use of cached results shall be recorded in analysis metadata.

## 33. Security and Trust Model

The platform shall be designed to process potentially untrusted repositories.

Security controls shall include:

- Secure credential storage.
- Repository access isolation.
- Worker isolation.
- Analysis process isolation.
- Configurable network access.
- Resource limits.
- Execution timeouts.
- Filesystem access restrictions.
- Protection against path traversal.
- Protection against malicious archive contents.
- Protection against command injection.
- Protection against malicious build scripts.
- Protection against AI prompt injection.
- Restricted AI tool access.
- Protection against unauthorised source disclosure.
- Authenticated analysis submissions.
- Signed or otherwise verifiable analysis provenance where required.
- Protection against forged quality gate results.

Secrets discovered in source code shall be redacted from logs, AI requests and displayed findings where appropriate.

AI providers shall only receive source content when permitted by the applicable repository and organisation data policies.

The platform shall support repositories for which external AI processing is prohibited.

Untrusted repository configuration must not be able to disable security controls, access credentials or alter mandatory quality policies.

## 34. Authentication and Authorisation

Provide authentication and role-based access control.

Support:

- Local authentication.
- API tokens.
- Service accounts.
- OpenID Connect.
- OAuth-based authentication.
- Configurable external identity providers.

Roles shall support permissions for:

- Viewing repositories.
- Viewing source code.
- Running analyses.
- Submitting analysis results.
- Managing findings.
- Reviewing AI findings.
- Accepting risks.
- Suppressing findings.
- Configuring quality profiles.
- Configuring quality gates.
- Managing repositories.
- Managing analysis workers.
- Configuring AI providers.
- System administration.

Repository permissions shall be enforced consistently across the API, web interface, source search and AI retrieval tools.

## 35. Auditability

Provide audit records for significant system and governance activities.

Audit records shall include:

- Analysis execution.
- Analysis submission.
- Analysis cancellation.
- Quality gate evaluation.
- Policy changes.
- Rule changes.
- Finding suppression.
- Finding acceptance.
- False-positive classification.
- Human review decisions.
- Quality gate overrides.
- Repository configuration changes.
- AI configuration changes.
- Merge status publication.
- Authentication and authorisation events where appropriate.

Audit records shall identify the actor, action, affected resource, timestamp and applicable revision.

Historical quality gate results shall retain the exact configuration and findings used in their evaluation.

Re-evaluating an analysis under a different policy shall produce a separate evaluation rather than modifying the original result.

## 36. Configuration

Support configuration through:

- Server configuration files.
- Environment variables.
- Repository configuration files.
- Organisation policies.
- Command-line arguments.
- REST API.
- Administrative web interface.

Configuration precedence shall be explicitly defined.

Organisation-wide mandatory policies shall take precedence over untrusted repository configuration.

Configuration shall support:

- Analysis engine selection.
- Rule configuration.
- File inclusion and exclusion patterns.
- Generated source exclusions.
- Third-party source exclusions.
- Quality gate definitions.
- Baseline selection.
- Coverage requirements.
- AI provider selection.
- AI model selection.
- AI context limits.
- AI review categories.
- Worker resource limits.
- Retention policies.
- Security controls.

Configuration errors shall be detected and reported clearly.

## 37. Persistence

Use PostgreSQL or an equivalent suitable relational persistence layer for centralised deployment.

The persistence architecture shall support:

- Immutable analysis records.
- Repository metadata.
- Git revision relationships.
- Findings.
- Finding history.
- Metrics.
- Quality profiles.
- Quality gates.
- AI findings.
- Analysis jobs.
- Audit records.
- Review decisions.
- Configuration versions.

Large analysis artefacts shall support filesystem or object-storage-backed persistence.

The system shall support configurable retention and garbage collection without compromising required audit records.

The architecture shall avoid mandatory dependencies on Elasticsearch, Kafka, Redis or Kubernetes unless justified by a demonstrated technical requirement.

## 38. Deployment and Operation

Provide lightweight deployment options.

Support:

- Native Linux executables.
- Container images.
- Docker Compose deployments.
- Single-server installations.
- Distributed analysis workers.
- Optional Kubernetes deployment.
- Offline and restricted-network environments.

The core platform shall preferably be deployable using a native server executable, a web interface and PostgreSQL.

Analysis workers shall be independently scalable.

Provide:

- Health endpoints.
- Readiness endpoints.
- Structured logging.
- Operational metrics.
- Analysis execution metrics.
- Worker utilisation metrics.
- Queue metrics.
- Analysis failure metrics.
- AI usage metrics.
- Backup and restoration documentation.
- Database migrations.
- Configuration validation.
- Graceful shutdown.
- Recovery of interrupted analysis jobs.

No mandatory cloud service shall be required.

## 39. Performance and Scalability

The platform shall support:

- Large repositories.
- Monorepositories.
- Multi-module repositories.
- Multiple languages in a repository.
- Concurrent branch analysis.
- Concurrent pull request analysis.
- Parallel analysis engines.
- Multiple analysis workers.
- Incremental analysis.
- Efficient source retrieval.
- Efficient finding storage.
- Content-addressed caching.
- Configurable resource consumption.
- Bounded AI context generation.

The platform shall avoid repeatedly parsing or analysing unchanged source where results can safely be reused.

Scalability shall not compromise correctness or quality gate integrity.

## 40. Extensibility

The platform shall provide documented extension interfaces for:

- Language analysers.
- Security analysers.
- Dependency analysers.
- Custom rules.
- Coverage formats.
- Git providers.
- AI providers.
- AI review tools.
- Source indexing engines.
- Finding importers.
- Report generators.
- Quality gate conditions.
- External governance services.

Extensions shall declare their capabilities and version compatibility.

External services shall be integrated through documented APIs or standard interchange formats rather than requiring changes to the platform's core implementation.

## 41. Technical Architecture

The preferred implementation technologies are:

| Component | Technology |
|---|---|
| Core platform | Rust or Go |
| Native scanner | Rust or Go |
| Rust HTTP framework | Axum or equivalent |
| Rust asynchronous runtime | Tokio or equivalent |
| Rust parallel processing | Rayon or equivalent |
| Source parsing | Tree-sitter or equivalent |
| Database | PostgreSQL |
| Git integration | Native Git library or Git CLI |
| Analysis interchange | SARIF and JSON |
| Configuration | YAML and JSON |
| API specification | OpenAPI |
| AI integration | Provider-independent adapters |
| AI gateway | Optional LiteLLM integration |
| Web interface | Svelte, Vue or equivalent |
| Extension execution | External processes, containers or WebAssembly |

The architecture shall favour cohesive, independently testable components with clear boundaries.

The system shall avoid unnecessary architectural complexity and mandatory infrastructure dependencies.

The choice of internal libraries and frameworks shall be justified by maintainability, reliability, security, performance and licence compatibility.

### Glue and Operations Scripts

Glue and operations scripts are outside the "Rust or Go" requirement of section 1, which applies to the core server, scanner, analysis orchestration and quality gate components. Weir (https://johnjoeallen.github.io/weir/) is the preferred language for such scripts.

Appropriate uses include:

- Analyser wrappers. Each external analysis engine is declared as a Weir `tool` with explicit input and output kinds (`none`, `lines`, `text` or `json`). Each script mounts only the paths it needs through its `sandbox` block. The scanner and analysis workers may invoke these wrappers.
- Credential handling for AI providers and Git hosts through Weir `secret` inputs, which reach a program only through its environment.
- Database migrations, backup and restoration, and restoration verification.
- Vulnerability database refresh jobs (for example OSV and Grype data).
- Release building and signing.
- Deployment rollouts and rollbacks, using `confirmable` steps for state-changing actions.
- CI/CD glue, using `weir run --json` to produce machine-readable results.
- Test fixtures and sample-repository setup for the scenarios in section 42.

Weir scripts shall not:

- Evaluate quality gates, fingerprint findings, calculate authoritative metrics, process events or decide merge eligibility. These remain in the Rust or Go core.
- Be the sole security boundary for untrusted repositories. The isolation requirements of section 33 apply to the core platform and its workers independently of any script sandbox.
- Be required for the core platform to operate. Equivalent shell scripts or core-provided commands shall be possible for every glue task.

Weir scripts shall be version controlled, tested with `weir test` where practical, and covered by the same review and provenance requirements as other platform code.

## 42. Testing and Correctness Requirements

Provide comprehensive automated testing.

Testing shall cover:

- Analysis engine integrations.
- Finding normalisation.
- Finding fingerprinting.
- New-code classification.
- Metric calculation.
- Coverage processing.
- Duplication detection.
- Quality gate evaluation.
- Configuration validation.
- Policy inheritance.
- Branch and commit identity.
- Pull request analysis.
- Concurrent analysis.
- Analysis caching.
- AI response validation.
- AI context retrieval.
- AI prompt injection resistance.
- Repository access isolation.
- Authentication.
- Authorisation.
- Git provider integration.
- Analysis provenance.
- Failure handling.
- Recovery behaviour.

Particular attention shall be given to preventing quality gate race conditions.

A mandatory test scenario shall demonstrate that:

1. Branch A is analysed and fails its quality gate.
2. Branch B is analysed and passes its quality gate.
3. Branch A remains failed.
4. Branch B's successful analysis cannot authorise the merge of Branch A.
5. Subsequent commits to either branch require independently applicable analysis results.

Additional mandatory scenarios shall verify that:

- An older successful analysis cannot authorise a newer commit.
- A failed required analyser cannot produce an overall successful quality gate.
- Missing coverage cannot be treated as successful coverage.
- Changes to a target branch invalidate merge authorisation where required.
- A pull request cannot weaken its own mandatory quality policies.
- A forged analysis submission cannot authorise a protected merge.
- AI-generated findings cannot reference fabricated source locations without detection.
- AI unavailability is handled according to the applicable quality policy.

AI review effectiveness shall be evaluated using representative repositories containing known defects, security vulnerabilities, behavioural regressions and clean changes.

Evaluation shall consider false positives, missed defects, evidence accuracy, consistency, token consumption and review cost.

## 43. Open Source Licensing

The complete core platform shall be distributed under an approved open-source licence, with Apache License 2.0 preferred.

All core functionality shall remain available without feature-based commercial restrictions.

There shall be no paid-only branch analysis, pull request analysis, AI integration, quality gate functionality or distributed analysis capability.

Third-party analysers, libraries and rule sets shall be reviewed for licence compatibility.

Optional components with different licensing requirements shall be clearly identified and independently installable where appropriate.

The platform shall not depend on proprietary analysis engines to provide its fundamental functionality.

## 44. Documentation

Provide comprehensive documentation covering:

- Installation.
- Configuration.
- Scanner usage.
- Local analysis.
- CI/CD integration.
- Repository registration.
- Branch analysis.
- Pull request analysis.
- Quality gates.
- Quality profiles.
- New-code analysis.
- Baseline configuration.
- Static analysis engine integration.
- Security analysis.
- Coverage integration.
- AI provider configuration.
- AI diff analysis.
- Agentic repository exploration.
- Custom analyser development.
- Custom rule development.
- API usage.
- Security architecture.
- Worker deployment.
- Backup and restoration.
- Troubleshooting.
- Contribution guidelines.
- Licensing.

Documentation shall clearly explain the guarantees and limitations of each analysis capability.

## 45. Product Acceptance Criteria

The completed product shall provide a genuinely open-source platform capable of analysing a Git repository, evaluating code quality and security, understanding source code changes through AI-assisted review and enforcing reliable quality gates.

A user shall be able to analyse any branch, commit or pull request independently.

The platform shall combine multiple static analysis engines into a consistent findings and metrics model.

The AI analysis engine shall receive the Git diff, changed source files and relevant repository context, with controlled access to additional source information.

Quality gates shall evaluate both deterministic analysis results and AI findings according to configurable policies.

Every merge decision shall be associated with the exact source revision and, where required, the exact prospective merge revision.

The system shall provide clear explanations for all failed quality gate conditions.

The platform shall be usable locally through its standalone scanner and centrally through its server, API and web interface.

No successful analysis of unrelated code shall ever be capable of authorising a merge.

The product's fundamental purpose is to establish trustworthy evidence of code quality, identify defects and security vulnerabilities, understand the implications of source code changes, and prevent unacceptable code from being merged.

---

# Part 2: Event-Driven Metrics, Time-Series Analysis and PostgreSQL Architecture

Part 2 extends Part 1. Section numbers below restart at 1 and are referred to as "Part 2 §n". Where Part 2 is more specific than Part 1 (persistence, caching, search, observability), Part 2 applies. Part 1 §37 (Persistence), §38 (Deployment and Operation) and §39 (Performance and Scalability) are to be read together with Part 2 §17, §26 and §29.

## 1. Architectural Objective

The platform shall incorporate a native event-driven metrics and time-series processing engine inspired by the Obsinity architecture.

Rather than relying on Elasticsearch or an equivalent external search engine for metric aggregation, reporting and historical analysis, the platform shall calculate, persist and aggregate metrics directly within PostgreSQL.

PostgreSQL shall serve as the authoritative persistence, indexing, search, aggregation and time-series storage engine.

Elasticsearch, OpenSearch, Redis, Kafka and other external indexing, caching or messaging infrastructure shall not be mandatory dependencies.

The architecture shall combine:

- Immutable analysis records.
- Structured analysis events.
- Configurable event matchers.
- Dimensional metrics.
- Time-series storage.
- Derived metrics.
- Precomputed aggregations.
- Commit-specific metric snapshots.
- Historical quality analysis.
- Deterministic quality gate evaluation.

The metrics engine shall be a fundamental component of the platform rather than a secondary reporting capability.

The implementation shall be native Rust or Go, consistent with the implementation language selected for the core platform.

The architecture may adopt concepts, configuration formats and processing models from Obsinity without introducing Obsinity itself as a mandatory runtime dependency.

## 2. Event-Driven Analysis Model

All significant analysis and governance activities shall generate structured events.

Events shall represent observations and state transitions occurring throughout the analysis lifecycle.

Representative event types include:

- `analysis.requested`
- `analysis.started`
- `analysis.completed`
- `analysis.failed`
- `analysis.cancelled`
- `analyser.started`
- `analyser.completed`
- `analyser.failed`
- `finding.detected`
- `finding.introduced`
- `finding.resolved`
- `finding.reopened`
- `finding.suppressed`
- `finding.accepted`
- `finding.reviewed`
- `finding.severity.changed`
- `coverage.calculated`
- `duplication.calculated`
- `complexity.calculated`
- `dependency.vulnerability.detected`
- `dependency.vulnerability.resolved`
- `ai.review.started`
- `ai.review.completed`
- `ai.review.failed`
- `ai.finding.detected`
- `ai.finding.confirmed`
- `ai.finding.rejected`
- `ai.finding.reviewed`
- `qualitygate.evaluated`
- `qualitygate.passed`
- `qualitygate.failed`
- `qualitygate.review.required`
- `qualitygate.invalidated`
- `qualitygate.overridden`

Events shall have a consistent, versioned schema.

Each event shall contain, where applicable:

- Unique event identifier.
- Event type.
- Event schema version.
- Event occurrence timestamp.
- Event ingestion timestamp.
- Organisation identifier.
- Repository identifier.
- Branch identifier.
- Commit SHA.
- Target commit SHA.
- Analysis identifier.
- Pull request identifier.
- Analysis engine identifier.
- Analysis engine version.
- Correlation identifier.
- Causation identifier.
- Structured event attributes.
- Event-specific payload.

Events shall be immutable after successful ingestion.

Corrections to previously recorded observations shall be represented through new events rather than destructive modifications of historical events.

## 3. Event Persistence and Processing

Structured events shall be persisted in PostgreSQL.

The event storage architecture shall support:

- High-volume event ingestion.
- Batch insertion.
- Idempotent event processing.
- Duplicate event detection.
- Event ordering where required.
- Concurrent event processing.
- Event replay.
- Historical event queries.
- Configurable retention policies.
- Event schema evolution.
- Recovery following interrupted processing.

The platform shall support PostgreSQL-backed durable processing queues and transactional outbox mechanisms where appropriate.

External message brokers shall not be required for normal operation.

Processing failures must not result in silent event loss or incorrect metric values.

Repeated delivery or processing of an event must not cause counters to be incorrectly incremented.

The event persistence and metric processing architecture shall support effectively-once metric application through transactional updates, durable checkpoints and idempotent processing.

## 4. Configurable Event Matchers

Provide an Obsinity-inspired event matcher framework.

A matcher shall evaluate structured events and determine whether an event contributes to a particular metric.

Matchers shall support:

- Event type matching.
- Nested event attribute matching.
- Attribute existence checks.
- Equality and inequality.
- Numeric comparisons.
- String comparisons.
- Regular expressions.
- Boolean expressions.
- Logical AND, OR and NOT.
- Collection membership.
- Value extraction.
- Dimension extraction.
- Conditional metric updates.
- Configurable aggregation operations.

A matcher shall be capable of extracting one or more dimensions and a measurement value from an event.

A single event may contribute to multiple independent metrics.

A single matcher may calculate metrics across multiple dimension combinations.

Matchers shall be declaratively configurable and versioned.

Adding or modifying a metric definition shall not require recompilation of the platform.

The matcher framework shall be designed to avoid repeatedly interpreting configuration unnecessarily. Matchers may be compiled into efficient internal representations.

## 5. Metric Types

The metrics engine shall support multiple measurement and aggregation models.

### Counters

Counters shall represent accumulated occurrences or quantities.

Examples include:

- Analyses completed.
- Analyses failed.
- Findings introduced.
- Findings resolved.
- Quality gate evaluations.
- Quality gates passed.
- Quality gates failed.
- AI requests.
- AI tokens consumed.
- Analysis engine failures.

### Gauges

Gauges shall represent measured values at a particular observation point.

Examples include:

- Current unresolved findings.
- Current security vulnerabilities.
- Code coverage.
- Duplication density.
- Lines of code.
- Current complexity.
- Current technical debt.
- Current risk score.

Gauge observations shall not be incorrectly accumulated as counters.

For example, ten successive analyses reporting the same five unresolved vulnerabilities must not produce a current vulnerability count of fifty.

### Delta Metrics

Delta metrics shall represent changes between compatible observations or analysis snapshots.

Examples include:

- Change in code coverage.
- Change in complexity.
- Change in unresolved findings.
- Change in security risk.
- Change in duplication.
- Change in lines of code.

### Ratios

Ratio metrics shall represent relationships between compatible underlying measurements.

Examples include:

- Quality gate pass rate.
- Defect density.
- Coverage percentage.
- Finding resolution rate.
- AI finding acceptance rate.
- AI false-positive rate.

Where appropriate, ratio metrics shall retain their underlying numerator and denominator to support mathematically correct aggregation.

### Histograms and Distributions

Histograms and distributions shall represent the distribution of measured values.

Examples include:

- Analysis execution duration.
- AI request duration.
- Method complexity.
- Method size.
- Class size.
- Finding remediation duration.
- AI request token consumption.

The platform shall support configurable histogram bucket boundaries and percentile calculations where appropriate.

### Snapshots

Snapshots shall represent the exact measurements associated with a completed analysis.

Snapshots shall retain immutable analysis identity and provide the authoritative metric input to quality gate evaluations.

### Derived Metrics

Derived metrics shall be calculated from other metrics using declarative expressions.

Derived metrics shall support both historical time-series evaluation and exact analysis-specific evaluation.

## 6. Dimensional Metrics

Metrics shall support configurable dimensions.

Representative dimensions include:

- Organisation.
- Repository group.
- Repository.
- Branch.
- Pull request.
- Language.
- Module.
- Package.
- Directory.
- File.
- Component.
- Analysis engine.
- Analysis engine version.
- Analysis category.
- Finding category.
- Finding severity.
- Rule identifier.
- Finding status.
- Analysis type.
- Finding source.
- AI provider.
- AI model.
- Quality gate.
- Quality gate outcome.
- Analysis execution outcome.

Dimensions shall be extracted from events, analysis metadata or other trusted contextual information.

The platform shall support configurable dimension sets for each metric.

Not every metric shall be required to support every dimension.

Dimension values shall have stable identities where appropriate, allowing repositories and branches to be renamed without unnecessarily fragmenting historical measurements.

Commit SHA and analysis identifier shall remain available for exact analysis snapshots and drill-down operations.

High-cardinality identifiers shall not automatically become dimensions of every aggregated time series.

The platform shall provide mechanisms to control dimensional cardinality, including:

- Configurable dimension sets.
- Dimension allowlists.
- Dimension exclusions.
- Maximum series cardinality.
- Retention policies.
- Selective aggregation.
- Dimension usage monitoring.

The architecture shall avoid uncontrolled Cartesian expansion of all available dimension combinations.

## 7. Declarative Metric Definitions

Metric definitions shall be expressed using a documented declarative configuration format.

A representative configuration is:

```yaml
metrics:
  - name: findings.introduced
    type: counter
    match:
      event: finding.introduced
    dimensions:
      - repository
      - branch
      - language
      - severity
      - category
    value: 1

  - name: findings.resolved
    type: counter
    match:
      event: finding.resolved
    dimensions:
      - repository
      - branch
      - severity
    value: 1

  - name: findings.unresolved
    type: gauge
    match:
      event: analysis.completed
    dimensions:
      - repository
      - branch
    value: metrics.findings.unresolved

  - name: coverage.line
    type: gauge
    match:
      event: coverage.calculated
    dimensions:
      - repository
      - branch
      - language
    value: coverage.line.percentage

  - name: qualitygate.evaluated
    type: counter
    match:
      event: qualitygate.evaluated
    dimensions:
      - repository
      - branch
    value: 1

  - name: qualitygate.passed
    type: counter
    match:
      event: qualitygate.evaluated
      result: PASS
    dimensions:
      - repository
      - branch
    value: 1

  - name: analysis.duration
    type: histogram
    match:
      event: analysis.completed
    dimensions:
      - repository
      - analysisType
    value: duration_ms

  - name: analyser.duration
    type: histogram
    match:
      event: analyser.completed
    dimensions:
      - repository
      - analyser
    value: duration_ms

  - name: ai.tokens.input
    type: counter
    match:
      event: ai.review.completed
    dimensions:
      - repository
      - provider
      - model
    value: usage.inputTokens
```

The configuration shown is representative and does not prescribe an existing Obsinity syntax.

Metric definitions shall support:

- Stable metric identifiers.
- Metric names.
- Descriptions.
- Measurement units.
- Metric types.
- Match conditions.
- Value extraction expressions.
- Dimension extraction expressions.
- Aggregation functions.
- Retention policies.
- Supported resolutions.
- Definition versions.
- Missing-value handling.
- Cardinality controls.

The system shall validate metric definitions before accepting them.

Invalid metric definitions must not silently produce incorrect measurements.

## 8. Derived Metric Engine

Provide a native derived metric engine capable of calculating new metrics from existing measurements.

Derived metrics shall support:

- Arithmetic expressions.
- Conditional expressions.
- Boolean expressions.
- Ratios.
- Percentages.
- Weighted calculations.
- Statistical functions.
- Time-window calculations.
- Rolling averages.
- Moving averages.
- Rate calculations.
- Delta calculations.
- Baseline comparisons.
- Historical comparisons.
- Dimension filtering.
- Dimension grouping.
- Dimension alignment.
- Aggregation across compatible time series.
- References to other derived metrics.

Representative derived metrics include:

| Metric | Definition |
|---|---|
| Defect density | Unresolved findings per thousand lines of code |
| Quality gate pass rate | Passed gates divided by evaluated gates |
| Finding resolution rate | Resolved findings divided by introduced findings |
| Coverage change | Current coverage minus baseline coverage |
| Complexity growth | Current complexity minus baseline complexity |
| Security risk | Configurable severity-weighted security findings |
| Technical debt ratio | Estimated remediation effort divided by estimated development effort |
| AI finding acceptance rate | Confirmed AI findings divided by reviewed AI findings |
| AI false-positive rate | Findings rejected as false positives divided by reviewed AI findings |
| Average remediation time | Average time between introduction and resolution |
| Analysis cost | Accumulated execution and AI usage costs |
| Quality improvement | Change in selected quality indicators over a defined period |

Derived metrics shall be declaratively configurable.

For example:

```yaml
derived-metrics:
  - name: qualitygate.pass_rate
    unit: percent
    expression: >
      100 * qualitygate.passed /
      qualitygate.evaluated

  - name: defect.density
    unit: findings_per_kloc
    expression: >
      1000 * findings.unresolved /
      source.lines

  - name: security.risk
    unit: score
    expression: >
      findings.security.critical * 100 +
      findings.security.high * 25 +
      findings.security.medium * 5 +
      findings.security.low

  - name: ai.acceptance_rate
    unit: percent
    expression: >
      100 * ai.findings.confirmed /
      ai.findings.reviewed
```

The expression engine shall support dependency analysis and cycle detection.

Circular derived metric dependencies shall be rejected.

The engine shall validate measurement units, aggregation compatibility and dimension compatibility where applicable.

Missing values, unavailable measurements and division by zero shall be handled explicitly.

Missing values must not silently become zero.

Derived metric calculations must preserve sufficient provenance to identify the underlying metrics, time windows, dimensions and definition versions used.

## 9. Metric Aggregation Semantics

Metric aggregation shall be appropriate to the metric type.

The platform shall support:

- Sum.
- Count.
- Minimum.
- Maximum.
- First.
- Last.
- Average.
- Weighted average.
- Rate.
- Delta.
- Percentiles.
- Histogram merging.
- Distinct counting where appropriate.

Aggregation shall preserve mathematical correctness.

For example, repository-wide coverage shall be calculated from the total covered executable lines and total executable lines, rather than averaging the coverage percentages of individual modules.

Similarly, quality gate pass rates shall be calculated from aggregated pass and evaluation counts rather than averaging previously calculated percentages.

Gauge values shall not be summed across time unless that operation has an explicitly defined meaning.

Percentiles shall not be aggregated by averaging previously calculated percentile values.

Metric definitions shall identify supported aggregation operations and rollup semantics.

## 10. Time-Series Storage

Historical metric observations shall be stored as time series within PostgreSQL.

Each metric series shall represent a unique combination of:

- Metric definition.
- Metric definition version.
- Applicable dimension set.
- Dimension values.

Each observation shall contain:

- Metric series identifier.
- Observation timestamp.
- Measurement value.
- Supporting aggregation state where required.
- Associated analysis identifier where applicable.
- Measurement completeness.
- Metric provenance.

The architecture shall support both regular and irregular time-series observations.

Code quality metrics generally change when analyses complete rather than at continuous fixed intervals.

The platform shall not generate unnecessary empty metric buckets.

The system shall support configurable historical resolutions, including:

- Individual analysis.
- Hourly.
- Daily.
- Weekly.
- Monthly.
- Quarterly.
- Yearly.
- Custom intervals.

Time-series queries shall support:

- Time ranges.
- Dimension filters.
- Grouping.
- Aggregation.
- Multiple metric series.
- Baseline comparison.
- Resolution selection.
- Missing-data handling.
- Previous-value lookup.
- Trend calculations.

The system shall distinguish between the absence of a measurement and an observed zero value.

Where previous-value interpolation is provided, interpolated values shall be distinguishable from actual observations.

## 11. Precomputed Metrics and Historical Rollups

Metric values and frequently accessed aggregations shall be calculated during ingestion or analysis completion wherever practical.

The platform shall avoid repeatedly scanning large volumes of findings to calculate common dashboard metrics.

Support precomputed aggregations at appropriate levels, including:

- Organisation.
- Repository.
- Branch.
- Language.
- Module.
- Package.
- Directory.
- Analysis engine.
- Severity.
- Finding category.
- Rule.

Historical metric rollups shall support configurable resolutions and retention policies.

Raw observations may be retained for shorter periods than historical rollups, provided required analysis evidence and audit records remain available.

The rollup architecture shall support:

- Incremental aggregation.
- Batch aggregation.
- Late-arriving observations.
- Correction of affected historical buckets.
- Rollup recomputation.
- Versioned metric definitions.
- Configurable retention.
- Idempotent processing.

The system shall preserve sufficient aggregation state to produce mathematically correct higher-level rollups.

## 12. Immutable Analysis Metric Snapshots

Every completed analysis shall produce an immutable metric snapshot.

The snapshot shall contain the measurements required to describe the exact analysed revision.

A snapshot shall be associated with:

- Repository identifier.
- Source commit SHA.
- Target commit SHA where applicable.
- Prospective merge tree or revision where applicable.
- Analysis identifier.
- Analysis configuration version.
- Baseline analysis identifier.
- Metric definition versions.
- Derived metric definition versions.
- Analysis completeness.
- Measurement provenance.

A representative snapshot is:

```json
{
  "analysisId": "a8291",
  "commit": "8fa20d1",
  "metrics": {
    "source.lines": 128450,
    "coverage.line": 87.4,
    "coverage.new_code": 91.2,
    "duplication.density": 1.2,
    "complexity.total": 4218,
    "findings.unresolved": 61,
    "findings.critical": 0,
    "findings.high": 2,
    "findings.medium": 17,
    "findings.low": 42,
    "findings.new.critical": 0,
    "findings.new.high": 1,
    "findings.new.medium": 3,
    "findings.new.low": 5,
    "ai.findings.requires_review": 1
  },
  "complete": true
}
```

The abbreviated commit identifier shown is illustrative. Actual snapshots shall retain the full Git object identifier.

Completed snapshots shall not be overwritten when subsequent analyses complete.

Reanalysis of the same commit using different rules, analysers or metric definitions shall produce a separate analysis and snapshot.

Historical metric definitions shall remain available for interpreting existing snapshots.

## 13. Separation of Observability and Enforcement

A fundamental architectural requirement is the separation of historical observability metrics from authoritative quality gate evidence.

Historical time-series data shall be used for:

- Dashboards.
- Reporting.
- Historical trends.
- Quality improvement measurement.
- Risk analysis.
- Operational monitoring.
- Cross-repository comparisons.
- Analysis engine effectiveness measurements.

Immutable analysis-specific snapshots shall be used for:

- Quality gate evaluation.
- Pull request approval.
- Merge authorisation.
- Audit evidence.
- Analysis verification.
- Reproducible governance decisions.

Quality gates must never use the latest repository or branch time-series value as a substitute for the measurements associated with the exact revision under evaluation.

This distinction is mandatory.

The platform must not recreate the failure mode in which a successful analysis of one branch permits the merge of a different branch that failed its quality gate.

An analysis may finish after a subsequent analysis has already completed. Both analyses must retain independent snapshots and independent quality gate results.

The ordering of analysis completion must not determine which commits are eligible for merging.

## 14. Quality Gates Based on Named Metrics

The quality gate engine shall support conditions that reference named metrics and derived metrics.

A representative configuration is:

```yaml
quality-gate:
  conditions:
    - metric: findings.new.critical
      operator: equals
      value: 0

    - metric: findings.new.security.high
      operator: equals
      value: 0

    - metric: coverage.new_code
      operator: greater_than_or_equal
      value: 80

    - metric: duplication.new_code
      operator: less_than_or_equal
      value: 3

    - metric: complexity.delta
      operator: less_than_or_equal
      value: 10

    - metric: security.risk.delta
      operator: less_than_or_equal
      value: 0

    - metric: ai.findings.unreviewed.high
      operator: equals
      value: 0
```

Quality gate conditions shall support:

- Native analysis metrics.
- Custom metrics.
- Derived metrics.
- Baseline-relative metrics.
- Absolute thresholds.
- Percentage thresholds.
- Delta thresholds.
- Conditional expressions.
- Multiple metric comparisons.
- Required metric availability.
- Required measurement completeness.

Every condition shall be evaluated using metrics applicable to the exact analysis.

Derived metrics used for enforcement shall be calculated from the applicable immutable analysis snapshot, compatible baseline measurements and trusted supporting evidence.

Metrics intended only for operational or historical reporting shall not be implicitly eligible for quality gate enforcement.

Metric definitions shall support declaring whether a metric is suitable for:

- Observability.
- Analysis snapshots.
- Quality gate enforcement.

The quality gate result shall record the exact metric values, definition versions, thresholds and evaluation outcomes used.

Subsequent human review decisions shall produce separately recorded governance evaluations referencing the original analysis evidence and authorised review records.

## 15. Metric Replay and Recalculation

The event-driven architecture shall support recalculating metrics from persisted historical events.

Replay capabilities shall support:

- Rebuilding derived metric storage.
- Introducing new metric definitions.
- Recalculating historical metrics.
- Correcting aggregation defects.
- Rebuilding historical rollups.
- Recovering from metric processing failures.
- Validating metric calculations.
- Comparing alternative metric definitions.

Replay operations shall be scoped by:

- Organisation.
- Repository.
- Branch.
- Metric definition.
- Event type.
- Time range.
- Analysis identifier.

Replay must not duplicate existing counter values.

Recalculated metrics shall be versioned where their definitions or semantics differ from previous calculations.

Historical recalculation shall not silently modify previously recorded quality gate decisions.

Original quality gate evaluations shall remain immutable.

Where a historical analysis is evaluated using a different metric or policy definition, a separate evaluation shall be recorded.

Replay capabilities shall explicitly account for event retention. Metrics must not be presented as complete historical recalculations where the required source events are no longer available.

## 16. Distributed Metric Processing

The metrics engine shall support both local and distributed processing.

Metric matchers shall be capable of executing independently.

The architecture shall permit distributing metric processing across multiple workers based on factors such as:

- Metric definitions.
- Repository groups.
- Repository identifiers.
- Event categories.
- Dimension partitions.
- Metric series partitions.

Multiple workers may process different metric definitions against the same underlying events.

Where workers are assigned specific metric definitions, each worker shall receive or retrieve all relevant events required to calculate its assigned metrics.

Distributed processing shall preserve:

- Metric correctness.
- Idempotency.
- Processing completeness.
- Durable processing checkpoints.
- Worker recovery.
- Work reassignment.
- Consistent aggregation.
- Isolation between unrelated metric calculations.

The platform may support in-memory accumulation and periodic batch flushing to PostgreSQL for high-volume observability metrics.

Flush intervals shall be configurable.

Unflushed metric updates must be recoverable from persisted events or durable processing state.

Analysis-specific metric snapshots required for quality gate enforcement shall not depend on an eventual periodic flush.

All required analysis measurements must be durably available before the analysis is marked complete and eligible for quality gate evaluation.

## 17. PostgreSQL Persistence Architecture

PostgreSQL shall be the mandatory central persistence engine.

The logical storage model shall include entities equivalent to:

| Entity | Responsibility |
|---|---|
| `analysis_events` | Immutable analysis and governance events |
| `analyses` | Commit-specific analysis records |
| `findings` | Stable finding identities |
| `finding_occurrences` | Findings observed in individual analyses |
| `finding_lifecycle` | Finding state transitions |
| `metric_definitions` | Versioned metric definitions |
| `metric_dimensions` | Dimension definitions and identities |
| `metric_series` | Unique metric and dimension combinations |
| `metric_samples` | Historical metric observations |
| `metric_rollups` | Precomputed historical aggregations |
| `metric_snapshots` | Immutable analysis-specific measurements |
| `derived_metric_definitions` | Versioned derived metric expressions |
| `derived_metric_values` | Persisted derived measurements |
| `metric_processing_checkpoints` | Durable processing progress |
| `quality_gate_evaluations` | Immutable quality gate decisions |
| `source_symbols` | Source navigation and AI context retrieval |

These names describe logical responsibilities rather than prescribing the final physical database schema.

The implementation shall use appropriate PostgreSQL capabilities, including:

- B-tree indexes.
- Composite indexes.
- Partial indexes.
- Covering indexes.
- GIN indexes.
- BRIN indexes.
- JSONB.
- Native full-text search.
- Trigram indexing where appropriate.
- Native table partitioning.
- Transactional updates.
- Bulk ingestion.
- Materialised views where appropriate.
- Precomputed summary tables.
- Connection pooling.

High-volume append-oriented tables shall support time-based partitioning where justified by workload characteristics.

Partitioning and indexing strategies shall be determined through realistic benchmarking rather than arbitrary thresholds.

A specialised PostgreSQL time-series extension may be supported optionally, but the platform shall remain fully operational using standard PostgreSQL.

## 18. PostgreSQL-Based Findings Search

The platform shall implement structured findings search directly through PostgreSQL.

Search and filtering capabilities shall include:

- Repository.
- Branch.
- Commit.
- Analysis.
- Language.
- Module.
- Directory.
- File.
- Symbol.
- Finding severity.
- Finding category.
- Finding status.
- Rule.
- Analysis engine.
- New versus existing findings.
- AI versus deterministic findings.
- Suppression status.
- Human review status.
- Security vulnerability identifiers.
- Finding title and description.

The platform shall support faceted navigation, sorting, pagination and permission-aware filtering.

Common search operations shall use appropriately designed relational indexes.

Textual search shall use native PostgreSQL full-text search and optional trigram indexing.

Frequently accessed aggregate counts shall use precomputed metrics where their scope and semantics match the requested filters.

The platform shall distinguish between precomputed dashboard metrics and dynamically filtered search results.

Dedicated external search infrastructure shall not be introduced merely to provide functionality already adequately supported by PostgreSQL.

## 19. Source Code Search and AI Context Retrieval

Source code retrieval shall remain distinct from findings search and time-series analysis.

Git shall remain the primary content-addressed source of immutable repository contents.

The platform shall use Git objects and revision-aware source indexes to retrieve:

- Complete source files.
- Previous source file versions.
- Git diffs.
- Changed methods.
- Changed classes.
- Referenced symbols.
- Relevant interfaces.
- Related tests.
- Method callers.
- Source dependencies.

PostgreSQL may maintain symbol indexes, dependency relationships, structural metadata and source search information.

The platform shall support:

- Exact symbol search.
- Full-text source search.
- Structural source search.
- Revision-aware source retrieval.
- Semantic relationship lookup.
- Relevant context retrieval for AI analysis.

Source code shall not be unnecessarily duplicated in PostgreSQL when it can be efficiently retrieved from Git.

The platform shall ensure analysed source revisions remain available for the required retention period, including revisions belonging to deleted branches or rewritten repository histories.

Optional external source indexing systems, such as CodeScape, may be integrated through documented interfaces.

An embedded native search engine such as Tantivy may be supported where measurable source search requirements justify its introduction.

Optional vector search capabilities may be implemented using PostgreSQL extensions such as pgvector.

Neither an external search server nor a dedicated vector database shall be mandatory.

## 20. Code Quality Observability

The platform shall provide comprehensive historical code quality observability.

Users shall be able to monitor:

- Code coverage trends.
- Defect density.
- Unresolved findings.
- Newly introduced findings.
- Resolved findings.
- Security vulnerability trends.
- Dependency vulnerability trends.
- Complexity growth.
- Code duplication trends.
- Technical debt accumulation.
- Technical debt reduction.
- Quality gate pass rates.
- Quality gate failure rates.
- Analysis failure rates.
- AI finding acceptance rates.
- AI finding rejection rates.
- AI false-positive rates.
- Average remediation duration.
- Analysis engine performance.
- AI analysis performance.
- AI token usage.
- AI analysis costs.

Historical trends shall support comparison across:

- Repositories.
- Branches.
- Releases.
- Languages.
- Modules.
- Components.
- Analysis engines.
- Rules.
- AI models.
- Configurable time periods.

Comparisons shall account for differences in analysis scope, rule versions, enabled analysers and metric definitions.

The platform shall identify situations where historical measurements are not directly comparable.

Changes in analysis coverage or enabled rules must not be misrepresented as improvements or regressions in source quality.

## 21. Custom Dashboards and Metric Queries

The platform shall expose a generic metrics query API.

The API shall support:

- Selecting one or more metrics.
- Selecting a time range.
- Filtering dimensions.
- Grouping by dimensions.
- Selecting aggregation functions.
- Selecting time resolution.
- Retrieving raw observations.
- Retrieving historical rollups.
- Retrieving derived metrics.
- Comparing baselines.
- Comparing periods.
- Comparing branches.
- Comparing repositories.

The web interface shall support displaying metrics as:

- Time-series charts.
- Line charts.
- Bar charts.
- Stacked charts.
- Histograms.
- Distribution charts.
- Tables.
- Summary indicators.
- Trend indicators.
- Baseline comparisons.

Users shall be able to create configurable dashboards using existing and custom metric definitions.

Dashboard queries shall use precomputed observations and rollups wherever appropriate.

Users shall be able to drill down from aggregated metrics into contributing analysis records, findings and source locations where the necessary provenance remains available.

## 22. Quality Regression Detection

The metrics engine shall support identifying deterioration in code quality over time.

Detection policies shall support:

- Absolute thresholds.
- Relative thresholds.
- Percentage changes.
- Rolling averages.
- Historical baseline comparisons.
- Sustained deterioration.
- Sudden changes.
- Configurable observation windows.
- Minimum sample counts.

Representative regression conditions include:

- Code coverage decreasing over successive analyses.
- Security risk increasing over a defined period.
- Complexity increasing faster than source code size.
- Unresolved findings accumulating faster than they are resolved.
- Duplication increasing across consecutive releases.
- Quality gate failure rates increasing.
- AI analysis false-positive rates increasing.
- Analysis engine failure rates increasing.

Regression observations shall be available as events and findings where appropriate, allowing them to contribute to additional metrics.

The implementation shall prevent recursive metric and event generation loops.

Historical regression detection shall be distinct from commit-specific merge enforcement unless an explicit trusted quality policy defines the applicable historical inputs and their validity requirements.

## 23. Analysis Engine Effectiveness

The platform shall use its metrics architecture to evaluate the effectiveness of integrated analysis engines.

Metrics shall include:

- Findings produced by each analyser.
- Findings confirmed by reviewers.
- False-positive classifications.
- Findings resolved.
- Finding overlap between analysers.
- Unique findings.
- Analysis execution duration.
- Analysis failure rates.
- Resource consumption.
- Supported language coverage.

The platform shall support comparing analysis engines without assuming that a higher number of findings necessarily indicates higher analysis quality.

The platform shall distinguish between measured precision indicators and unmeasured recall.

Where ground-truth defect datasets are available, analysis engine performance may additionally be evaluated using precision, recall and related statistical measurements.

## 24. AI Analysis Observability

AI analysis shall generate comprehensive operational and quality metrics.

Metrics shall include:

- AI requests.
- Input tokens.
- Output tokens.
- Cached tokens where reported.
- Reasoning tokens where reported.
- Context retrieval operations.
- Tool calls.
- Request duration.
- Analysis duration.
- Model errors.
- Model timeouts.
- Retry counts.
- Findings generated.
- Findings confirmed.
- Findings rejected.
- Findings requiring review.
- Findings overlapping deterministic analysis.
- Unique AI findings.
- Estimated analysis cost.

These metrics shall support dimensions including:

- Repository.
- Branch.
- Language.
- AI provider.
- AI model.
- Prompt version.
- Review scope.
- Finding category.
- Finding severity.

AI pricing information shall be versioned and configurable.

Estimated costs shall remain distinguishable from actual provider-reported costs.

The platform shall support comparison of AI model effectiveness, operational performance and cost.

AI review acceptance rates must not be treated as proof of overall AI review correctness, as they do not measure defects that the AI failed to detect.

## 25. Transactional Analysis Completion

Analysis completion shall be treated as a controlled publication boundary.

Before an analysis can be marked complete, the platform shall verify that:

- All required analysis engines have completed successfully.
- All required findings have been persisted.
- All required metrics have been calculated.
- Required derived metrics are available.
- Analysis completeness has been established.
- The analysed source revision has been verified.
- The immutable metric snapshot has been persisted.
- The applicable quality policy has been identified.

The publication of completed analysis evidence and the associated completion state shall be atomic or otherwise protected by a transactional consistency mechanism.

Quality gate evaluation shall operate against the completed, immutable evidence.

Historical time-series updates and dashboard rollups may be processed asynchronously where appropriate.

The availability or consistency of asynchronous dashboard metrics shall never determine whether a commit is permitted to merge.

## 26. Performance and Scalability

The metrics architecture shall support:

- High-volume analysis event ingestion.
- Large numbers of repositories.
- Large monorepositories.
- Millions of findings.
- Large numbers of concurrent analyses.
- High-cardinality metric dimensions within configured limits.
- Parallel matcher execution.
- Batched PostgreSQL writes.
- Efficient historical metric queries.
- Efficient rollup generation.
- Distributed metric processing.
- Historical event replay.

The implementation shall minimise unnecessary database round trips.

Metric processing shall support bounded memory consumption and configurable batch sizes.

Frequently accessed analysis summaries and dashboard metrics shall be precomputed where appropriate.

The system shall provide backpressure mechanisms when metric processing or PostgreSQL ingestion cannot keep pace with incoming analysis events.

Backpressure must not cause silent event loss or incorrect quality gate decisions.

Performance shall be validated through representative workloads, including:

- Large findings datasets.
- Concurrent branch analyses.
- Concurrent pull request analyses.
- High-volume metric generation.
- Historical rollup generation.
- Large-scale event replay.
- Interactive dashboard queries.
- Structured finding searches.
- AI context retrieval.

Additional infrastructure shall only be introduced where measurable performance requirements demonstrate that the native architecture is insufficient.

## 27. Reliability and Recovery

The metrics engine shall support recovery from:

- Server termination.
- Worker termination.
- PostgreSQL connection failures.
- Interrupted batch processing.
- Interrupted rollup generation.
- Duplicate event delivery.
- Out-of-order events.
- Late-arriving events.
- Failed metric calculations.
- Invalid metric definitions.
- Partial analysis execution.

Processing checkpoints shall be durable and recoverable.

The architecture shall support reconciliation between:

- Persisted analysis events.
- Completed analyses.
- Findings.
- Metric snapshots.
- Time-series observations.
- Historical rollups.
- Derived metrics.
- Quality gate evaluations.

The system shall provide administrative mechanisms to identify inconsistent, missing or incomplete metric data.

Recovery procedures shall not alter the original analysis evidence or previously recorded quality gate results.

## 28. Metrics Engine Extensibility

The metrics engine shall be designed as a cohesive, reusable component with well-defined interfaces.

Extension interfaces shall support:

- Custom event types.
- Custom matchers.
- Custom value extraction functions.
- Custom aggregation functions.
- Custom metric types.
- Custom derived metric functions.
- External event producers.
- External metric consumers.
- Alternative storage adapters where justified.
- External observability integrations.

Metric definitions shall support import and export.

The architecture should permit the metrics engine to be reused in other products without requiring dependencies on code analysis, Git integration or quality gate functionality.

The generic metrics engine shall not contain hard-coded assumptions specific to source code analysis.

Code quality metrics shall be implemented as product-specific metric definitions and event schemas layered over the generic metrics processing framework.

Where practical, the design shall maintain conceptual or configuration compatibility with Obsinity.

## 29. Infrastructure Constraints

The preferred central deployment shall consist of:

- A native Rust or Go server executable.
- An embedded or separately served web interface.
- PostgreSQL.
- Optional independent analysis and metric workers.

The following shall not be mandatory:

- Elasticsearch.
- OpenSearch.
- Redis.
- Kafka.
- RabbitMQ.
- Kubernetes.
- External time-series databases.
- External vector databases.
- Standalone search servers.
- JVM-based indexing services.
- External observability platforms.

Language-specific analysis engines may introduce their own runtime requirements, but those requirements shall remain isolated from the core platform wherever practical.

PostgreSQL shall provide the central transactional storage, structured search, event persistence, metric storage, aggregation and processing coordination capabilities.

The architecture shall favour native implementation and existing PostgreSQL functionality over introducing additional infrastructure services.

## 30. Acceptance Criteria

The completed architecture shall demonstrate that:

- All analysis events can be persisted and processed without an external message broker.
- Configurable matchers can generate metrics from structured events.
- Metrics support multiple configurable dimensions.
- Counters, gauges, ratios, histograms, snapshots and derived metrics are handled correctly.
- Custom metrics can be introduced without modifying the core platform.
- Derived metrics can reference other metrics safely.
- Historical metrics can be queried efficiently from PostgreSQL.
- Common dashboards can operate using precomputed metrics and historical rollups.
- Findings can be searched and filtered without Elasticsearch.
- Metric processing can recover from interruption without duplicating measurements.
- Historical metrics can be recalculated from retained source events.
- Multiple metric workers can process independent metric definitions concurrently.
- Late-arriving observations can update affected historical rollups.
- Every completed analysis has an independently identifiable immutable metric snapshot.
- Quality gates evaluate exact analysis-specific measurements.
- Successful analysis of one branch cannot authorise the merge of another branch.
- Historical metric recalculation cannot silently alter previous quality gate decisions.
- Missing or incomplete measurements cannot silently produce successful quality gates.
- AI analysis usage, cost and effectiveness can be measured through the same metrics architecture.
- The entire core platform can operate using PostgreSQL without Elasticsearch or equivalent external infrastructure.

The resulting product shall combine deterministic static analysis, AI-assisted semantic code review, reliable commit-specific quality gate enforcement and comprehensive code quality observability within a unified native platform.

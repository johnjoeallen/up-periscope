use std::path::PathBuf;
use std::time::Duration;

use core_model::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, CommitSha, Completeness, EngineStatus, Finding,
    MergeRevisions, MetricSnapshot, RepositoryId, TreeHash, METRIC_DEFINITIONS_VERSION,
};
use periscope_engines::{run_all, EngineDef, RunContext};
use periscope_git::{GitError, MergeOutcome, Repo};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::exit;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("git: {0}")]
    Git(#[from] GitError),
    #[error("{head} and {base} share no history, so there is no merge base")]
    NoMergeBase { head: String, base: String },
    #[error("unknown engine {0:?}")]
    UnknownEngine(String),
    #[error("policy: {0}")]
    Policy(String),
    #[error("suppressions: {0}")]
    Suppressions(String),
    #[error("baseline: {0}")]
    Baseline(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// The organisation's policy file. Independently managed: it is read from
    /// this path, never from the repository being scanned.
    pub policy_base: Option<PathBuf>,
    /// The repository's name, which policy exceptions are scoped to. Defaults
    /// to the directory name.
    pub repository_name: Option<String>,
    /// A JSON file of suppressions (accepted findings, false positives).
    pub suppressions: Option<PathBuf>,
    /// The date suppression expiry is judged against (UTC).
    pub today: core_model::Date,
    /// What to compare findings against to tell new from existing.
    pub baseline: crate::BaselineChoice,
    pub repository: PathBuf,
    /// The revision to analyse (a ref name or commit).
    pub head: String,
    /// A target revision. When set the analysis is bound to the merge base
    /// and the prospective merge, as for a pull request.
    pub base: Option<String>,
    /// Engines to run, by id. `None` runs every engine supplied.
    pub engines: Option<Vec<String>>,
    /// Engines whose success is mandatory. `None` makes every selected
    /// engine mandatory, so nothing silently succeeds.
    pub required: Option<Vec<String>>,
    pub timeout: Duration,
    pub concurrency: usize,
    pub max_file_bytes: u64,
    /// Coverage reports to ingest (LCOV, Cobertura, JaCoCo, Go).
    pub coverage: Vec<PathBuf>,
    /// Globs of files left out of structural metrics and duplication
    /// (generated or third-party code). Engines are not affected.
    pub exclude: Vec<String>,
    pub duplication: periscope_duplication::Options,
}

impl ScanOptions {
    #[must_use]
    pub fn new(repository: impl Into<PathBuf>) -> Self {
        Self {
            repository: repository.into(),
            baseline: crate::BaselineChoice::default(),
            policy_base: None,
            repository_name: None,
            suppressions: None,
            today: today_utc(),
            head: "HEAD".into(),
            base: None,
            engines: None,
            required: None,
            timeout: Duration::from_secs(300),
            concurrency: 4,
            max_file_bytes: 50 * 1024 * 1024,
            coverage: Vec::new(),
            exclude: Vec::new(),
            duplication: periscope_duplication::Options::default(),
        }
    }
}

/// Today's date in UTC, from the system clock.
#[must_use]
pub fn today_utc() -> core_model::Date {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    core_model::Date::from_unix_secs(secs)
}

/// The diff scope of a pull-request-style scan.
#[derive(Debug, Clone, Serialize)]
pub struct Scope {
    pub base_commit: CommitSha,
    pub merge_base: CommitSha,
    pub merge_conflicts: bool,
    pub changed_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineSummary {
    pub engine: String,
    pub version: Option<String>,
    pub status: EngineStatus,
    pub findings: usize,
    /// Results the engine produced that could not be imported.
    pub issues: Vec<String>,
    /// Notes that do not change completeness, such as an unverified tool version.
    pub warnings: Vec<String>,
    pub duration_ms: u128,
    pub required: bool,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub analysis: AnalysisRecord,
    pub tree: TreeHash,
    pub scope: Option<Scope>,
    /// Paths present in the revision that were not analysed, and why.
    pub skipped_paths: Vec<(String, String)>,
    pub engines: Vec<EngineSummary>,
    pub findings: Vec<Finding>,
    /// The authoritative measurements of this analysis (P2§12).
    pub snapshot: MetricSnapshot,
    pub duplication: Option<periscope_duplication::Report>,
    pub coverage: Option<crate::CoverageSection>,
    /// New / existing / resolved against the baseline, when there is one.
    pub lifecycle: Option<crate::LifecycleSection>,
    /// Suppressions applied, expired and unused, when a file was given.
    pub suppressions: Option<crate::SuppressionSection>,
    /// The quality gate verdict, for pull-request scans under a policy.
    pub gate: Option<crate::GateSection>,
}

/// Runs a scan.
///
/// # Errors
/// Fails if the revisions cannot be resolved, an engine name is unknown, or
/// the checkout cannot be written. Engine failures are *not* errors: they are
/// recorded in the report and make its completeness `Incomplete`.
pub fn scan(opts: &ScanOptions, engines: Vec<EngineDef>) -> Result<ScanReport, ScanError> {
    let available: Vec<String> = engines.iter().map(|e| e.id.clone()).collect();
    let selected: Vec<EngineDef> = match &opts.engines {
        None => engines,
        Some(ids) => ids
            .iter()
            .map(|id| {
                engines
                    .iter()
                    .find(|e| &e.id == id)
                    .cloned()
                    .ok_or_else(|| ScanError::UnknownEngine(id.clone()))
            })
            .collect::<Result<_, _>>()?,
    };
    let required: Vec<String> = opts
        .required
        .clone()
        .unwrap_or_else(|| selected.iter().map(|e| e.id.clone()).collect());

    let repo = Repo::open(&opts.repository)?;
    let head = repo.resolve(&opts.head)?;
    let tree = repo.tree_of(&head)?;

    let mut changed: Option<periscope_git::ChangedLines> = None;
    let (kind, scope) = match &opts.base {
        None => (AnalysisKind::Commit, None),
        Some(base_rev) => {
            let base = repo.resolve(base_rev)?;
            let merge_base =
                repo.merge_base(&base, &head)?
                    .ok_or_else(|| ScanError::NoMergeBase {
                        head: opts.head.clone(),
                        base: base_rev.clone(),
                    })?;
            let merged = repo.prospective_merge(&base, &head)?;
            let (merge_tree, conflicts) = match merged {
                MergeOutcome::Clean(t) => (Some(t), false),
                MergeOutcome::Conflicted => (None, true),
            };
            let changed_files = repo.changed_files(&merge_base, &head)?;
            changed = Some(repo.changed_lines(&merge_base, &head)?);
            (
                AnalysisKind::PullRequest(MergeRevisions {
                    target_branch: base_rev.clone(),
                    target_commit: base.clone(),
                    merge_base: merge_base.clone(),
                    prospective_merge_tree: merge_tree,
                }),
                Some(Scope {
                    base_commit: base,
                    merge_base,
                    merge_conflicts: conflicts,
                    changed_files,
                }),
            )
        }
    };
    // The gate's policy comes from the target branch, decided before anything
    // from the change under review is run or read.
    let plan = scope
        .as_ref()
        .map(|sc| crate::gate::plan(opts, &repo, sc, &available))
        .transpose()?;
    let patched;
    let opts = match plan.as_ref().and_then(|p| p.baseline.clone()) {
        Some(b) => {
            patched = ScanOptions {
                baseline: b,
                ..opts.clone()
            };
            &patched
        }
        None => opts,
    };

    let mut record = AnalysisRecord::requested(
        RepositoryId::new(),
        head_is_name(&opts.head).then(|| opts.head.clone()),
        head.clone(),
        kind,
        config_hash(opts, &selected, &required),
        hash(b"no-gate"),
    );

    // Analyse exactly the pinned revision, exported from Git's object store.
    let work = tempfile::tempdir()?;
    let root = work.path().join("src");
    let scratch = work.path().join("out");
    std::fs::create_dir_all(&root)?;
    std::fs::create_dir_all(&scratch)?;
    let exported = repo.export(&head, &root, opts.max_file_bytes)?;

    record.status = AnalysisStatus::Running;
    let ctx = RunContext {
        root,
        scratch,
        files: exported.files,
        timeout: opts.timeout,
        max_output: 256 * 1024 * 1024,
    };
    let required_refs: Vec<&str> = required.iter().map(String::as_str).collect();
    let outcome = run_all(&selected, &required_refs, &ctx, opts.concurrency);

    let mut findings: Vec<Finding> = outcome.findings().cloned().collect();
    let root = ctx.root.clone();
    periscope_fingerprint::Fingerprinter::new(|p| std::fs::read_to_string(root.join(p)).ok())
        .fingerprint_all(&mut findings);
    let suppressions = crate::suppressions::resolve(
        opts,
        &findings,
        plan.as_ref().and_then(|p| p.suppressions.as_deref()),
        &plan.as_ref().map(|p| p.limits.clone()).unwrap_or_default(),
    )?;
    // Suppressed findings stay in the report but leave the active counts.
    let active_mask: Vec<bool> = (0..findings.len())
        .map(|i| {
            suppressions
                .as_ref()
                .is_none_or(|s| !s.report.is_suppressed(i))
        })
        .collect();
    let active: Vec<Finding>;
    let counted: &[Finding] = if active_mask.iter().all(|a| *a) {
        &findings
    } else {
        active = findings
            .iter()
            .zip(&active_mask)
            .filter(|(_, a)| **a)
            .map(|(f, _)| f.clone())
            .collect();
        &active
    };
    let mut computed =
        crate::metrics::compute(&ctx.root, &ctx.files, opts, counted, changed.as_ref());

    let lifecycle = crate::baseline::resolve(
        opts,
        &repo,
        &selected,
        &head,
        scope.as_ref().map(|s| &s.merge_base),
        &findings,
    )?;
    if let Some(l) = &lifecycle {
        crate::baseline::add_metrics(&mut computed.metrics, &findings, &active_mask, &l.section);
        computed.reasons.extend(l.reasons.iter().cloned());
    }
    if let Some(sp) = &suppressions {
        crate::suppressions::add_metrics(&mut computed.metrics, sp);
    }

    record.status = AnalysisStatus::Completed;
    record.completeness = match outcome.completeness.clone() {
        c if computed.reasons.is_empty() => c,
        Completeness::Incomplete(mut r) => {
            r.extend(computed.reasons);
            Completeness::Incomplete(r)
        }
        _ => Completeness::Incomplete(computed.reasons),
    };
    let snapshot = MetricSnapshot {
        analysis_id: record.id,
        commit: head.clone(),
        definitions_version: METRIC_DEFINITIONS_VERSION,
        metrics: computed.metrics,
        complete: record.completeness.is_complete(),
    };

    let gate =
        plan.and_then(|p| crate::gate::evaluate(p, &record, &snapshot, &outcome, scope.as_ref()));

    let summaries = outcome
        .runs
        .iter()
        .map(|r| EngineSummary {
            engine: r.engine.clone(),
            version: r.version.clone(),
            status: r.status.clone(),
            findings: r.findings.len(),
            issues: r.issues.clone(),
            warnings: r.warnings.clone(),
            duration_ms: r.duration.as_millis(),
            required: required.contains(&r.engine),
        })
        .collect();

    Ok(ScanReport {
        analysis: record,
        tree,
        scope,
        skipped_paths: exported
            .skipped
            .into_iter()
            .map(|(p, why)| (p, why.to_owned()))
            .collect(),
        engines: summaries,
        findings,
        snapshot,
        duplication: computed.duplication,
        coverage: computed.coverage,
        lifecycle: lifecycle.map(|l| l.section),
        suppressions,
        gate,
    })
}

/// The process exit code for a report. A scan under a quality gate exits by
/// the gate's verdict; otherwise it is complete or not.
#[must_use]
pub fn exit_code(report: &ScanReport) -> u8 {
    use periscope_gate::GateResult;
    if let Some(g) = &report.gate {
        return match g.report.result {
            GateResult::Pass => exit::OK,
            GateResult::Fail => exit::GATE_FAILED,
            GateResult::ReviewRequired => exit::REVIEW_REQUIRED,
            GateResult::Incomplete | GateResult::Stale => exit::INCOMPLETE,
            GateResult::Error => exit::EXECUTION_ERROR,
        };
    }
    match &report.analysis.completeness {
        Completeness::Complete => exit::OK,
        Completeness::Incomplete(_) | Completeness::Unknown => exit::INCOMPLETE,
    }
}

fn head_is_name(head: &str) -> bool {
    head != "HEAD" && head.parse::<CommitSha>().is_err()
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Identifies the analysis configuration: which engines, which are mandatory
/// and their declared invocations, so a change to any of them is visible.
fn config_hash(opts: &ScanOptions, engines: &[EngineDef], required: &[String]) -> String {
    let mut s = String::new();
    for e in engines {
        s.push_str(&format!("{}|{}|{:?}\n", e.id, e.program, e.args));
    }
    s.push_str(&format!(
        "required={required:?};timeout={}",
        opts.timeout.as_secs()
    ));
    hash(s.as_bytes())
}

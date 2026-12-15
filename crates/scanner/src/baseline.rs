//! Baselines for new-code classification (P1§9).
//!
//! A baseline is the set of findings a change is compared against. It comes
//! from one of: the merge base of a pull-request scan (the default there), any
//! Git revision (branch, tag or commit), or a report saved from an earlier
//! scan. A baseline that is missing results is reported as such; it is never
//! quietly treated as "no findings", which would make everything look new.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use core_model::{CommitSha, Completeness, Finding, IncompleteReason, Measurement, Severity};
use periscope_engines::EngineDef;
use periscope_fingerprint::{
    classify, ClassifyOptions, LifecycleReport, Origin, FINGERPRINT_VERSION,
};
use periscope_git::Repo;
use serde::{Deserialize, Serialize};

use crate::scan::{scan, ScanError, ScanOptions};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BaselineChoice {
    /// The merge base for a `--base` scan; no baseline otherwise.
    #[default]
    Auto,
    /// Do not classify against a baseline.
    Disabled,
    /// Scan this revision (branch, tag or commit) and compare.
    Ref(String),
    /// Compare against the findings of a saved JSON report.
    Report(PathBuf),
}

/// Where the baseline came from, as recorded in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineSource {
    MergeBase,
    Revision,
    Report,
}

#[derive(Debug, Serialize)]
pub struct LifecycleSection {
    pub source: BaselineSource,
    pub baseline_commit: CommitSha,
    /// Whether the baseline's findings are complete. If not, `classification`
    /// is absent: it could not be trusted.
    pub baseline_complete: bool,
    pub notes: Vec<String>,
    pub classification: Option<LifecycleReport>,
    /// The baseline findings that are gone now (resolved).
    pub resolved: Vec<Finding>,
}

pub(crate) struct Resolved {
    pub section: LifecycleSection,
    pub reasons: Vec<IncompleteReason>,
}

struct Loaded {
    commit: CommitSha,
    source: BaselineSource,
    findings: Vec<Finding>,
    complete: bool,
    notes: Vec<String>,
}

/// Metric names that exist only with a usable baseline.
const BASELINE_METRICS: &[&str] = &[
    "findings.new",
    "findings.new.critical",
    "findings.new.high",
    "findings.new.medium",
    "findings.new.low",
    "findings.new.info",
    "findings.worsened",
    "findings.affected",
    "findings.existing",
    "findings.resolved",
];

#[derive(Deserialize)]
struct StoredReport {
    analysis: StoredAnalysis,
    #[serde(default)]
    findings: Vec<Finding>,
}

#[derive(Deserialize)]
struct StoredAnalysis {
    source_commit: CommitSha,
    completeness: Completeness,
}

/// Engine results are what findings depend on. Metric-only problems (a file
/// that could not be measured, a bad coverage report) do not make the
/// baseline's findings unreliable.
fn findings_complete(c: &Completeness) -> bool {
    match c {
        Completeness::Complete => true,
        Completeness::Unknown => false,
        Completeness::Incomplete(rs) => rs.iter().all(|r| {
            matches!(
                r,
                IncompleteReason::FilesNotAnalysed(_) | IncompleteReason::CoverageInvalid(_)
            )
        }),
    }
}

fn load_report(path: &Path) -> Result<Loaded, ScanError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ScanError::Baseline(format!("cannot read {}: {e}", path.display())))?;
    let r: StoredReport = serde_json::from_str(&text).map_err(|e| {
        ScanError::Baseline(format!(
            "{} is not a periscope JSON report: {e}",
            path.display()
        ))
    })?;
    for f in &r.findings {
        match &f.fingerprint {
            None => {
                return Err(ScanError::Baseline(format!(
                    "{}: finding {} has no fingerprint (report from an older version?)",
                    path.display(),
                    f.rule_id
                )));
            }
            Some(fp) if fp.version != FINGERPRINT_VERSION => {
                return Err(ScanError::Baseline(format!(
                    "{}: fingerprints are version {} but this build uses {}; re-scan the baseline",
                    path.display(),
                    fp.version,
                    FINGERPRINT_VERSION
                )));
            }
            Some(_) => {}
        }
    }
    Ok(Loaded {
        commit: r.analysis.source_commit,
        source: BaselineSource::Report,
        complete: findings_complete(&r.analysis.completeness),
        findings: r.findings,
        notes: Vec::new(),
    })
}

fn rescan(
    opts: &ScanOptions,
    engines: &[EngineDef],
    commit: CommitSha,
    source: BaselineSource,
) -> Result<Loaded, ScanError> {
    let mut o = opts.clone();
    o.head = commit.to_string();
    o.base = None;
    o.baseline = BaselineChoice::Disabled;
    o.coverage.clear();
    let r = scan(&o, engines.to_vec())?;
    let complete = findings_complete(&r.analysis.completeness);
    let mut notes = Vec::new();
    if !complete {
        notes.push(format!("baseline scan of {commit} was incomplete"));
    }
    Ok(Loaded {
        commit,
        source,
        findings: r.findings,
        complete,
        notes,
    })
}

/// Loads the baseline (scanning it if needed) and classifies `current`
/// against it. `head` is the commit being analysed.
pub(crate) fn resolve(
    opts: &ScanOptions,
    repo: &Repo,
    engines: &[EngineDef],
    head: &CommitSha,
    merge_base: Option<&CommitSha>,
    current: &[Finding],
) -> Result<Option<Resolved>, ScanError> {
    let loaded = match &opts.baseline {
        BaselineChoice::Disabled => return Ok(None),
        BaselineChoice::Auto => match merge_base {
            Some(mb) => rescan(opts, engines, mb.clone(), BaselineSource::MergeBase)?,
            None => return Ok(None),
        },
        BaselineChoice::Ref(r) => {
            rescan(opts, engines, repo.resolve(r)?, BaselineSource::Revision)?
        }
        BaselineChoice::Report(p) => load_report(p)?,
    };
    let mut notes = loaded.notes;

    let mut reasons = Vec::new();
    if !loaded.complete {
        let why = notes
            .first()
            .cloned()
            .unwrap_or_else(|| "the baseline report is incomplete".to_owned());
        reasons.push(IncompleteReason::BaselineIncomplete(why));
    }

    // What changed since the baseline. A commit that is not in this repository
    // (a report from elsewhere) simply has no diff, and says so.
    let (mut changed_files, mut changed_lines, mut renames) = (None, None, BTreeMap::new());
    match (
        repo.changed_files(&loaded.commit, head),
        repo.changed_lines(&loaded.commit, head),
    ) {
        (Ok(files), Ok(lines)) => {
            changed_files = Some(files.into_iter().collect::<BTreeSet<_>>());
            if lines.unparsed_files > 0 {
                notes.push(format!(
                    "{} changed file name(s) could not be parsed; lines unknown for those",
                    lines.unparsed_files
                ));
            }
            changed_lines = Some(lines.lines);
            renames = repo.renamed_files(&loaded.commit, head).unwrap_or_default();
        }
        _ => notes.push(format!(
            "baseline commit {} is not in this repository: no diff, renames not followed",
            loaded.commit
        )),
    }

    let (classification, resolved) = if loaded.complete {
        let c = classify(
            &loaded.findings,
            current,
            &ClassifyOptions {
                renames,
                changed_lines: changed_lines.as_ref(),
                changed_files: changed_files.as_ref(),
                previously_resolved: &[],
            },
        )
        .map_err(|e| ScanError::Baseline(e.to_string()))?;
        let resolved = c
            .resolved
            .iter()
            .map(|&i| loaded.findings[i].clone())
            .collect();
        (Some(c), resolved)
    } else {
        (None, Vec::new())
    };

    Ok(Some(Resolved {
        section: LifecycleSection {
            source: loaded.source,
            baseline_commit: loaded.commit,
            baseline_complete: loaded.complete,
            notes,
            classification,
            resolved,
        },
        reasons,
    }))
}

/// Adds the baseline-dependent metrics. Without a usable classification they
/// are *unavailable*, never zero.
pub(crate) fn add_metrics(
    metrics: &mut BTreeMap<String, Measurement<f64>>,
    current: &[Finding],
    active: &[bool],
    section: &LifecycleSection,
) {
    let Some(c) = &section.classification else {
        for n in BASELINE_METRICS {
            metrics.insert((*n).to_owned(), Measurement::Unavailable);
        }
        return;
    };
    let count = |n: usize| Measurement::Value(n as f64);
    // Suppressed findings are classified (identity is unaffected) but are
    // not counted, like every other active-finding metric.
    let live = || {
        current
            .iter()
            .zip(&c.classes)
            .zip(active)
            .filter(|(_, a)| **a)
            .map(|((f, k), _)| (f, k))
    };
    let is_new = |o: Origin| matches!(o, Origin::Introduced | Origin::Reopened);
    metrics.insert(
        "findings.new".into(),
        count(live().filter(|(_, k)| is_new(k.origin)).count()),
    );
    for (sev, name) in [
        (Severity::Critical, "critical"),
        (Severity::High, "high"),
        (Severity::Medium, "medium"),
        (Severity::Low, "low"),
        (Severity::Info, "info"),
    ] {
        let n = live()
            .filter(|(f, k)| f.severity == sev && is_new(k.origin))
            .count();
        metrics.insert(format!("findings.new.{name}"), count(n));
    }
    for (name, origin) in [
        ("worsened", Origin::Worsened),
        ("affected", Origin::Affected),
        ("existing", Origin::Existing),
    ] {
        let n = live().filter(|(_, k)| k.origin == origin).count();
        metrics.insert(format!("findings.{name}"), count(n));
    }
    metrics.insert("findings.resolved".into(), count(c.counts.resolved));
}

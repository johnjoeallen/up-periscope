//! Computes the metric snapshot for a checkout (P1§10, P2§12): structure,
//! complexity, duplication, coverage and finding counts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use core_model::{Finding, IncompleteReason, Language, Measurement, Severity};
use periscope_coverage::{Issue, RepoFile, Summary};
use periscope_duplication::{glob_matches, SourceFile};
use periscope_git::ChangedLines;
use periscope_structure::{analyse, StructureError};
use serde::Serialize;

use crate::scan::ScanOptions;

/// What happened to the coverage reports (P1§13).
#[derive(Debug, Serialize)]
pub struct CoverageSection {
    pub summary: Summary,
    pub issues: Vec<Issue>,
    /// Reports that could not be read, with the reason.
    pub unreadable: Vec<(String, String)>,
}

pub(crate) struct Computed {
    pub metrics: BTreeMap<String, Measurement<f64>>,
    pub reasons: Vec<IncompleteReason>,
    pub duplication: Option<periscope_duplication::Report>,
    pub coverage: Option<CoverageSection>,
}

fn v(x: impl Into<f64>) -> Measurement<f64> {
    Measurement::Value(x.into())
}

#[allow(clippy::cast_precision_loss)]
fn count(n: usize) -> Measurement<f64> {
    Measurement::Value(n as f64)
}

pub(crate) fn compute(
    root: &Path,
    files: &[String],
    opts: &ScanOptions,
    findings: &[Finding],
    changed: Option<&ChangedLines>,
) -> Computed {
    let mut m: BTreeMap<String, Measurement<f64>> = BTreeMap::new();
    let mut reasons = Vec::new();
    let excluded = |p: &str| opts.exclude.iter().any(|g| glob_matches(g, p));

    // ---- structure -------------------------------------------------------
    let mut sources: Vec<SourceFile> = Vec::new();
    let mut not_analysed: Vec<String> = Vec::new();
    let (mut code, mut comment, mut blank, mut total) = (0usize, 0usize, 0usize, 0usize);
    let (mut functions, mut types) = (0usize, 0usize);
    let (mut cyc_sum, mut cog_sum) = (0u64, 0u64);
    let (mut cyc_max, mut cog_max, mut nest_max, mut size_max, mut params_max) =
        (0u32, 0u32, 0u32, 0usize, 0usize);

    for path in files.iter().filter(|p| !excluded(p)) {
        let Some(language) = Language::of_path(path) else {
            continue;
        };
        let text = match std::fs::read_to_string(root.join(path)) {
            Ok(t) => t,
            Err(e) => {
                not_analysed.push(format!("{path}: {e}"));
                continue;
            }
        };
        match analyse(language, &text) {
            Ok(s) => {
                code += s.lines.code;
                comment += s.lines.comment;
                blank += s.lines.blank;
                total += s.lines.total;
                functions += s.functions.len();
                types += s.types.len();
                for f in &s.functions {
                    cyc_sum += u64::from(f.cyclomatic);
                    cog_sum += u64::from(f.cognitive);
                    cyc_max = cyc_max.max(f.cyclomatic);
                    cog_max = cog_max.max(f.cognitive);
                    nest_max = nest_max.max(f.max_nesting);
                    size_max = size_max.max(f.lines);
                    params_max = params_max.max(f.params);
                }
                sources.push(SourceFile {
                    path: path.clone(),
                    language,
                    text,
                });
            }
            // Languages without a parser simply have no structural metrics.
            Err(StructureError::Unsupported(_)) => {}
            Err(e) => not_analysed.push(format!("{path}: {e}")),
        }
    }
    if !not_analysed.is_empty() {
        reasons.push(IncompleteReason::FilesNotAnalysed(format!(
            "{} file(s) could not be measured, e.g. {}",
            not_analysed.len(),
            not_analysed[0]
        )));
    }

    m.insert("source.files".into(), count(files.len()));
    let measured = !sources.is_empty();
    let when = |x: Measurement<f64>| {
        if measured {
            x
        } else {
            Measurement::Unavailable
        }
    };
    m.insert("source.files.analysed".into(), count(sources.len()));
    m.insert("source.lines".into(), when(count(code)));
    m.insert("source.lines.comment".into(), when(count(comment)));
    m.insert("source.lines.blank".into(), when(count(blank)));
    m.insert("source.lines.total".into(), when(count(total)));
    m.insert("source.functions".into(), when(count(functions)));
    m.insert("source.classes".into(), when(count(types)));
    #[allow(clippy::cast_precision_loss)]
    {
        m.insert(
            "complexity.cyclomatic.total".into(),
            when(v(cyc_sum as f64)),
        );
        m.insert("complexity.cognitive.total".into(), when(v(cog_sum as f64)));
        m.insert("function.size.max".into(), when(v(size_max as f64)));
        m.insert("function.params.max".into(), when(v(params_max as f64)));
    }
    m.insert("complexity.cyclomatic.max".into(), when(v(cyc_max)));
    m.insert("complexity.cognitive.max".into(), when(v(cog_max)));
    m.insert("complexity.nesting.max".into(), when(v(nest_max)));

    // ---- duplication -----------------------------------------------------
    let dup = if measured {
        let r = periscope_duplication::detect(&sources, &opts.duplication);
        if !r.is_complete() {
            reasons.push(IncompleteReason::FilesNotAnalysed(format!(
                "duplication detection is incomplete ({} file(s) failed{})",
                r.failed.len(),
                if r.truncated {
                    ", heavily repeated code was sampled"
                } else {
                    ""
                }
            )));
        }
        m.insert("duplication.density".into(), r.density_percent);
        m.insert("duplication.lines".into(), count(r.duplicated_lines));
        m.insert("duplication.groups".into(), count(r.groups.len()));
        Some(r)
    } else {
        for k in [
            "duplication.density",
            "duplication.lines",
            "duplication.groups",
        ] {
            m.insert(k.into(), Measurement::Unavailable);
        }
        None
    };

    // ---- coverage --------------------------------------------------------
    let coverage = coverage_section(root, files, &opts.coverage, changed, &mut m, &mut reasons);

    // ---- findings --------------------------------------------------------
    m.insert("findings.total".into(), count(findings.len()));
    for (name, sev) in [
        ("critical", Severity::Critical),
        ("high", Severity::High),
        ("medium", Severity::Medium),
        ("low", Severity::Low),
        ("info", Severity::Info),
    ] {
        m.insert(
            format!("findings.{name}"),
            count(findings.iter().filter(|f| f.severity == sev).count()),
        );
    }

    Computed {
        metrics: m,
        reasons,
        duplication: dup,
        coverage,
    }
}

fn coverage_section(
    root: &Path,
    files: &[String],
    reports: &[PathBuf],
    changed: Option<&ChangedLines>,
    m: &mut BTreeMap<String, Measurement<f64>>,
    reasons: &mut Vec<IncompleteReason>,
) -> Option<CoverageSection> {
    let names = [
        "coverage.line",
        "coverage.branch",
        "coverage.function",
        "coverage.new_code",
    ];
    if reports.is_empty() {
        for k in names {
            m.insert(k.into(), Measurement::Unavailable);
        }
        return None;
    }

    let mut merged = periscope_coverage::Report::default();
    let mut unreadable = Vec::new();
    for path in reports {
        let shown = path.display().to_string();
        match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| periscope_coverage::parse_auto(&b).map_err(|e| e.to_string()))
        {
            Ok(r) => merged.merge(&r),
            Err(e) => unreadable.push((shown, e)),
        }
    }
    if !unreadable.is_empty() {
        reasons.push(IncompleteReason::CoverageInvalid(format!(
            "{} coverage report(s) unreadable, e.g. {}: {}",
            unreadable.len(),
            unreadable[0].0,
            unreadable[0].1
        )));
    }

    let repo_files: Vec<RepoFile> = files
        .iter()
        .filter_map(|p| {
            let bytes = std::fs::read(root.join(p)).ok()?;
            let lines = bytes.iter().filter(|b| **b == b'\n').count()
                + usize::from(bytes.last().is_some_and(|b| *b != b'\n'));
            Some(RepoFile {
                path: p.clone(),
                line_count: u32::try_from(lines).unwrap_or(u32::MAX),
            })
        })
        .collect();
    let validated = periscope_coverage::validate(&merged, &repo_files);
    if !validated.issues.is_empty() {
        reasons.push(IncompleteReason::CoverageInvalid(format!(
            "coverage does not match the analysed revision ({} problem(s), e.g. {:?})",
            validated.issues.len(),
            validated.issues[0]
        )));
    }

    let summary = validated.report.summary();
    m.insert("coverage.line".into(), summary.line_percent());
    m.insert("coverage.branch".into(), summary.branch_percent());
    m.insert("coverage.function".into(), summary.function_percent());
    let new_code = match changed {
        Some(c) if c.unparsed_files == 0 => validated.report.lines_coverage(&c.lines).percent(),
        _ => Measurement::Unavailable,
    };
    m.insert("coverage.new_code".into(), new_code);

    Some(CoverageSection {
        summary,
        issues: validated.issues,
        unreadable,
    })
}

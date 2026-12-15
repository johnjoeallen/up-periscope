use std::fmt::Write;

use core_model::{AnalysisKind, Completeness, EngineStatus, Measurement, Severity};

use crate::scan::ScanReport;

/// Machine-readable report.
///
/// # Errors
/// Fails only if serialisation fails.
pub fn render_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// SARIF of the findings. SARIF has no notion of engine status, so use the
/// JSON report when completeness matters.
///
/// # Errors
/// Fails only if serialisation fails.
pub fn render_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&periscope_sarif::export(&report.findings))
}

fn status_word(s: &EngineStatus) -> String {
    match s {
        EngineStatus::Performed => "performed".into(),
        EngineStatus::Cached => "cached".into(),
        EngineStatus::Skipped(why) => format!("skipped ({why})"),
        EngineStatus::Failed(why) => format!("FAILED ({why})"),
        EngineStatus::Unavailable(why) => format!("UNAVAILABLE ({why})"),
        EngineStatus::TimedOut => "TIMED OUT".into(),
    }
}

/// Human-readable report. Always states the exact analysed revision and
/// whether the analysis is complete.
#[must_use]
pub fn render_terminal(report: &ScanReport) -> String {
    let a = &report.analysis;
    let mut o = String::new();
    let _ = writeln!(o, "analysis  {}", a.id);
    let _ = writeln!(o, "commit    {}", a.source_commit);
    let _ = writeln!(o, "tree      {}", report.tree);
    if let AnalysisKind::PullRequest(m) = &a.kind {
        let _ = writeln!(o, "target    {} ({})", m.target_commit, m.target_branch);
        let _ = writeln!(o, "mergebase {}", m.merge_base);
        match (
            &m.prospective_merge_tree,
            report.scope.as_ref().is_some_and(|s| s.merge_conflicts),
        ) {
            (Some(t), _) => {
                let _ = writeln!(o, "merged    {t}");
            }
            (None, true) => {
                let _ = writeln!(o, "merged    CONFLICTS - no prospective merge tree");
            }
            (None, false) => {}
        }
        if let Some(s) = &report.scope {
            let _ = writeln!(o, "changed   {} file(s)", s.changed_files.len());
        }
    }

    let _ = writeln!(o, "\nengines");
    for e in &report.engines {
        let _ = writeln!(
            o,
            "  {:<12} {}{}  [{} finding(s), {} ms{}]",
            e.engine,
            status_word(&e.status),
            if e.required { "" } else { " (optional)" },
            e.findings,
            e.duration_ms,
            e.version
                .as_deref()
                .map(|v| format!(", {v}"))
                .unwrap_or_default(),
        );
        for i in &e.issues {
            let _ = writeln!(o, "    could not import: {i}");
        }
    }

    let _ = writeln!(
        o,
        "\nmetrics{}",
        if report.snapshot.complete {
            ""
        } else {
            " (analysis incomplete: values may be missing contributions)"
        }
    );
    for (name, value) in &report.snapshot.metrics {
        let shown = match value {
            Measurement::Value(x) if x.fract() == 0.0 => format!("{x:.0}"),
            Measurement::Value(x) => format!("{x:.1}"),
            Measurement::Unavailable => "unavailable".to_owned(),
        };
        let _ = writeln!(o, "  {name:<30} {shown}");
    }
    if let Some(c) = &report.coverage {
        for (path, why) in &c.unreadable {
            let _ = writeln!(o, "  coverage report {path} unreadable: {why}");
        }
        for issue in &c.issues {
            let _ = writeln!(o, "  coverage: {issue:?}");
        }
    }

    if !report.skipped_paths.is_empty() {
        let _ = writeln!(
            o,
            "\nnot analysed: {} path(s) (symlinks, submodules, oversized)",
            report.skipped_paths.len()
        );
    }

    let mut findings: Vec<_> = report.findings.iter().collect();
    findings.sort_by(|x, y| {
        y.severity
            .cmp(&x.severity)
            .then_with(|| x.location.cmp_path(&y.location))
    });
    let _ = writeln!(o, "\nfindings: {}", findings.len());
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let n = findings.iter().filter(|f| f.severity == sev).count();
        if n > 0 {
            let _ = writeln!(o, "  {sev:?}: {n}");
        }
    }
    for f in findings {
        let at = f.location.as_ref().map_or_else(
            || "-".to_owned(),
            |l| format!("{}:{}", l.path, l.start_line),
        );
        let _ = writeln!(
            o,
            "  {:<8} {at}  {} [{}/{}]",
            format!("{:?}", f.severity),
            f.title,
            f.engine,
            f.rule_id
        );
    }

    let _ = match &a.completeness {
        Completeness::Complete => writeln!(o, "\nresult: COMPLETE"),
        Completeness::Unknown => writeln!(o, "\nresult: INCOMPLETE (completeness unknown)"),
        Completeness::Incomplete(reasons) => {
            let _ = writeln!(
                o,
                "\nresult: INCOMPLETE - findings above may be missing results"
            );
            for r in reasons {
                let _ = writeln!(o, "  - {r:?}");
            }
            Ok(())
        }
    };
    o
}

trait CmpPath {
    fn cmp_path(&self, other: &Self) -> std::cmp::Ordering;
}

impl CmpPath for Option<core_model::Location> {
    fn cmp_path(&self, other: &Self) -> std::cmp::Ordering {
        let key =
            |l: &Option<core_model::Location>| l.as_ref().map(|l| (l.path.clone(), l.start_line));
        key(self).cmp(&key(other))
    }
}

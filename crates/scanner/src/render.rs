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
    let marks = report
        .suppressions
        .as_ref()
        .map(|s| crate::suppressions::sarif_marks(&report.findings, s))
        .unwrap_or_default();
    serde_json::to_string_pretty(&periscope_sarif::export_with_suppressions(
        &report.findings,
        &marks,
    ))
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
        for w in &e.warnings {
            let _ = writeln!(o, "    warning: {w}");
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

    let classes = report
        .lifecycle
        .as_ref()
        .and_then(|l| l.classification.as_ref())
        .map(|c| &c.classes);
    let mut findings: Vec<_> = report
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| (f, classes.map(|c| &c[i]), suppression_tag(report, i)))
        .collect();
    findings.sort_by(|(x, ..), (y, ..)| {
        y.severity
            .cmp(&x.severity)
            .then_with(|| x.location.cmp_path(&y.location))
    });
    let suppressed = findings.iter().filter(|(.., sup)| sup.removed).count();
    let _ = writeln!(o, "\nfindings: {}", findings.len() - suppressed);
    if suppressed > 0 {
        let _ = writeln!(o, "  ({suppressed} suppressed, listed below)");
    }
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let n = findings
            .iter()
            .filter(|(f, _, sup)| f.severity == sev && !sup.removed)
            .count();
        if n > 0 {
            let _ = writeln!(o, "  {sev:?}: {n}");
        }
    }
    for (f, class, sup) in findings {
        let at = f.location.as_ref().map_or_else(
            || "-".to_owned(),
            |l| format!("{}:{}", l.path, l.start_line),
        );
        let tag = class.map_or_else(String::new, |c| {
            let o = format!("{:?}", c.origin).to_lowercase();
            if matches!(
                c.matched,
                Some(periscope_fingerprint::Confidence::Uncertain(_))
            ) {
                format!("{o}? ")
            } else {
                format!("{o} ")
            }
        });
        let _ = writeln!(
            o,
            "  {:<8} {}{tag}{at}  {} [{}/{}]{}",
            format!("{:?}", f.severity),
            sup.label,
            f.title,
            f.engine,
            f.rule_id,
            // What a suppression refers to; `periscope suppress` takes it.
            f.fingerprint
                .as_ref()
                .map_or_else(String::new, |p| format!("  fp:{}", p.id)),
        );
    }
    if let Some(sp) = &report.suppressions {
        let r = &sp.report;
        let _ = writeln!(
            o,
            "\nsuppressions  {} in file (sha256 {:.12}), judged on {}",
            sp.suppressions.len(),
            sp.file_sha256,
            sp.today
        );
        for &i in &r.expired {
            let s = &sp.suppressions[i];
            let _ = writeln!(
                o,
                "  EXPIRED {} by {} (expired {}): the finding counts again",
                s.fingerprint,
                s.author,
                s.expires.map_or_else(String::new, |d| d.to_string())
            );
        }
        for x in &r.refused {
            let s = &sp.suppressions[x.suppression];
            let _ = writeln!(
                o,
                "  REFUSED {} by {}: {}; the finding counts",
                s.fingerprint, s.author, x.reason
            );
        }
        for &i in &r.unused {
            let s = &sp.suppressions[i];
            let _ = writeln!(
                o,
                "  unused  {} by {}: matches no finding, remove it",
                s.fingerprint, s.author
            );
        }
        for &i in &r.overlapping {
            let s = &sp.suppressions[i];
            let _ = writeln!(
                o,
                "  overlaps an earlier suppression: {} by {}",
                s.fingerprint, s.author
            );
        }
        let permanent = r
            .applied
            .iter()
            .flatten()
            .filter(|a| sp.suppressions[a.suppression].expires.is_none())
            .count();
        if permanent > 0 {
            let _ = writeln!(o, "  {permanent} applied suppression(s) never expire");
        }
    }
    if let Some(l) = &report.lifecycle {
        let _ = writeln!(
            o,
            "\nbaseline  {} ({})",
            l.baseline_commit,
            format!("{:?}", l.source).to_lowercase()
        );
        match &l.classification {
            Some(c) => {
                let n = &c.counts;
                let _ = writeln!(
                    o,
                    "  new {}  reopened {}  worsened {}  affected {}  existing {}  resolved {}",
                    n.introduced, n.reopened, n.worsened, n.affected, n.existing, n.resolved
                );
                if n.uncertain_matches > 0 {
                    let _ = writeln!(
                        o,
                        "  {} match(es) with the baseline are best guesses (marked ?)",
                        n.uncertain_matches
                    );
                }
            }
            None => {
                let _ = writeln!(
                    o,
                    "  baseline incomplete: new / existing cannot be told apart"
                );
            }
        }
        for f in &l.resolved {
            let at = f.location.as_ref().map_or_else(
                || "-".to_owned(),
                |l| format!("{}:{}", l.path, l.start_line),
            );
            let _ = writeln!(
                o,
                "  resolved {at}  {} [{}/{}]",
                f.title, f.engine, f.rule_id
            );
        }
        for note in &l.notes {
            let _ = writeln!(o, "  note: {note}");
        }
    }

    if let Some(g) = &report.gate {
        render_gate(&mut o, g);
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

fn render_gate(o: &mut String, g: &crate::GateSection) {
    use periscope_gate::{CheckOutcome, ExprExplanation, Outcome};
    let r = &g.report;
    let _ = writeln!(
        o,
        "\nquality gate  {}  (digest {:.12})  repository {}",
        r.gate, r.gate_digest, g.policy.repository
    );
    for (name, sha) in &g.policy.sources {
        let _ = writeln!(o, "  policy {name} (sha256 {sha:.12})");
    }
    let _ = writeln!(o, "  RESULT: {:?}", r.result);
    for c in &r.checks {
        if let CheckOutcome::Raises(why) = c.outcome {
            let _ = writeln!(o, "  {why:?}: {}: {}", c.name, c.detail);
        }
    }
    for rule in &r.rules {
        let mark = match rule.outcome {
            Outcome::Met => "met    ",
            Outcome::NotMet => "NOT MET",
            Outcome::Unknown => "unknown",
        };
        let _ = writeln!(
            o,
            "  {mark}  {} ({:?}) [{}]",
            rule.id, rule.action, rule.origin
        );
        if rule.outcome != Outcome::Met {
            if let ExprExplanation::Condition(c) = &rule.explanation {
                let actual = c
                    .actual
                    .value()
                    .map_or_else(|| "unavailable".to_owned(), ToString::to_string);
                let _ = writeln!(
                    o,
                    "           {} {} {} (actual {actual})",
                    c.metric,
                    c.operator.symbol(),
                    c.expected
                );
            }
        }
    }
    for e in &g.policy.exceptions {
        let _ = writeln!(
            o,
            "  exception in force: {} until {} approved by {}: {}",
            e.rule, e.expires, e.approved_by, e.justification
        );
    }
    for e in &g.policy.expired_exceptions {
        let _ = writeln!(
            o,
            "  exception EXPIRED: {} (was until {}), enforced again",
            e.rule, e.expired
        );
    }
    for n in &g.policy.notes {
        let _ = writeln!(o, "  note: {n}");
    }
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

struct SuppressionMark {
    /// `suppressed(accepted) ` for a recorded decision, else empty.
    label: String,
    /// Left out of the active counts.
    removed: bool,
}

fn suppression_tag(report: &ScanReport, i: usize) -> SuppressionMark {
    let Some(a) = report
        .suppressions
        .as_ref()
        .and_then(|s| s.report.applied[i])
    else {
        return SuppressionMark {
            label: String::new(),
            removed: false,
        };
    };
    let state = format!("{:?}", a.status).to_lowercase();
    if a.status.removes_from_active() {
        SuppressionMark {
            label: format!("suppressed({state}) "),
            removed: true,
        }
    } else {
        SuppressionMark {
            label: format!("{state} "),
            removed: false,
        }
    }
}

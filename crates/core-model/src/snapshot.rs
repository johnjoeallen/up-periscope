use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AnalysisId, CommitSha, Measurement};

/// Version of the built-in metric definitions (see `docs/metrics.md`). A
/// snapshot is only comparable with others of the same version.
pub const METRIC_DEFINITIONS_VERSION: u32 = 1;

/// Every metric a snapshot can contain, by definitions version 1. A quality
/// gate may only reference these: a misspelt name would otherwise read as
/// "unavailable" forever instead of being reported as the mistake it is.
/// `docs/metrics.md` describes each one.
pub const SNAPSHOT_METRICS: &[&str] = &[
    "source.files",
    "source.files.analysed",
    "source.lines",
    "source.lines.comment",
    "source.lines.blank",
    "source.lines.total",
    "source.functions",
    "source.classes",
    "complexity.cyclomatic.total",
    "complexity.cyclomatic.max",
    "complexity.cognitive.total",
    "complexity.cognitive.max",
    "complexity.nesting.max",
    "function.size.max",
    "function.params.max",
    "duplication.density",
    "duplication.lines",
    "duplication.groups",
    "coverage.line",
    "coverage.branch",
    "coverage.function",
    "coverage.new_code",
    "findings.total",
    "findings.critical",
    "findings.high",
    "findings.medium",
    "findings.low",
    "findings.info",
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
    "findings.suppressed",
    "suppressions.expired",
    "suppressions.refused",
    "suppressions.unused",
];

/// The exact measurements of one completed analysis (P2§12). Quality gates
/// read this and nothing else; historical time series never stand in for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSnapshot {
    pub analysis_id: AnalysisId,
    pub commit: CommitSha,
    pub definitions_version: u32,
    /// Metric name to value. A metric that could not be measured is
    /// `Unavailable`, never zero.
    pub metrics: BTreeMap<String, Measurement<f64>>,
    /// Whether the analysis behind these numbers was complete. An incomplete
    /// snapshot's numbers may be missing contributions.
    pub complete: bool,
}

impl MetricSnapshot {
    #[must_use]
    pub fn get(&self, name: &str) -> Measurement<f64> {
        self.metrics
            .get(name)
            .copied()
            .unwrap_or(Measurement::Unavailable)
    }
}

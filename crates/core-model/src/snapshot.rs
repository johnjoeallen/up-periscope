use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{AnalysisId, CommitSha, Measurement};

/// Version of the built-in metric definitions (see `docs/metrics.md`). A
/// snapshot is only comparable with others of the same version.
pub const METRIC_DEFINITIONS_VERSION: u32 = 1;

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

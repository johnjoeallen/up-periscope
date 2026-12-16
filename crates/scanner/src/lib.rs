//! The standalone scan flow (P1§26): pin the revisions, export exactly that
//! revision from Git, run the engines, and produce a report whose
//! completeness is explicit.

mod baseline;
mod gate;
mod metrics;
mod render;
mod scan;
mod suppressions;

pub use baseline::{BaselineChoice, BaselineSource, LifecycleSection};
pub use gate::{GateSection, PolicySummary};
pub use metrics::CoverageSection;
pub use render::{render_json, render_sarif, render_terminal};
pub use scan::{
    exit_code, scan, today_utc, EngineSummary, ScanError, ScanOptions, ScanReport, Scope,
};
pub use suppressions::{
    add_suppression, finding_in_report, policy_limits, AddError, AddRequest, SuppressionSection,
};

/// Process exit codes (P1§26). `1` is reserved for a failed quality gate,
/// which arrives with the gate engine in Phase 5.
pub mod exit {
    pub const OK: u8 = 0;
    pub const GATE_FAILED: u8 = 1;
    pub const INVALID_CONFIG: u8 = 2;
    pub const INCOMPLETE: u8 = 3;
    pub const EXECUTION_ERROR: u8 = 4;
    pub const REVIEW_REQUIRED: u8 = 5;
}

#[cfg(test)]
mod tests;

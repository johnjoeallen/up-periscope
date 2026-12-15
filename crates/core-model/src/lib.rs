//! Identity and integrity types (P1§3–4).
//!
//! Everything here is pure data with validation; there is no I/O. The types
//! make the trust invariants hard to violate: analyses are keyed by immutable
//! revisions rather than branch names, and "unavailable" is a distinct value
//! from zero.

mod analysis;
mod engine;
mod finding;
mod glob;
mod ids;
mod language;
mod measurement;
mod revision;
mod snapshot;
mod suppression;

pub use analysis::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, Completeness, IncompleteReason, MergeRevisions,
};
pub use engine::EngineStatus;
pub use finding::{
    Category, Finding, FindingId, Fingerprint, FingerprintBasis, Location, LocationError, Severity,
};
pub use glob::glob_matches;
pub use ids::{AnalysisId, RepositoryId};
pub use language::Language;
pub use measurement::Measurement;
pub use revision::{CommitSha, ObjectIdError, TreeHash};
pub use snapshot::{MetricSnapshot, METRIC_DEFINITIONS_VERSION, SNAPSHOT_METRICS};
pub use suppression::{
    Date, Suppression, SuppressionError, SuppressionLimits, SuppressionStatus, MIN_JUSTIFICATION,
};

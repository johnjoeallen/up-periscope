//! Finding identity across revisions (P1§8).
//!
//! A [`Fingerprint`](core_model::Fingerprint) deliberately ignores file
//! path, line numbers, formatting and comments, so a finding survives moved
//! lines, renamed files, relocated methods and reformatting. The [`matcher`]
//! then pairs findings of two analyses and says how sure it is: *confirmed*
//! matches are evidence-based, *uncertain* ones are a best guess and are kept
//! distinguishable (P1§8).

mod compute;
pub mod lifecycle;
pub mod matcher;
pub mod suppress;

pub use compute::Fingerprinter;
pub use lifecycle::{
    classify, Classified, ClassifyOptions, LifecycleCounts, LifecycleReport, Origin, Touch,
};
pub use matcher::{
    match_findings, Confidence, MatchError, MatchKind, MatchOptions, MatchResult, Matched,
    Uncertainty,
};

/// Bumped whenever the algorithm changes, so fingerprints of different
/// versions never compare equal by accident.
pub const FINGERPRINT_VERSION: u8 = 1;

#[cfg(test)]
mod tests;

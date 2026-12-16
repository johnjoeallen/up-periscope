//! Quality gates as code (P1§22).
//!
//! A [`Policy`] is one policy file (`.periscope/repo.yaml`, or an organisation's). [`resolve`] combines an optional
//! *base* policy (an organisation's) with an optional *repository* policy
//! into the [`periscope_gate::Gate`] that is evaluated. The combination can
//! only tighten what the base made mandatory:
//!
//! * a repository may add rules and may override a base rule that is not
//!   `mandatory`; it may not override or drop a mandatory one;
//! * a requirement the base set strictly stays strict;
//! * required engines are the union of both;
//! * exceptions to a rule can be granted only by the base policy, scoped to
//!   repositories, justified, approved and expiring.
//!
//! Which file counts as the base, and which copy of the repository policy is
//! trusted (the target branch's, not the pull request's), is the caller's
//! decision: this crate never reads a file or a clock.

mod parse;
mod resolve;

/// Where a repository's policy lives, read from the target branch's commit.
pub const POLICY_PATH: &str = ".periscope/repo.yaml";
/// Suppressions that apply under a gate live beside it, so they share its
/// protection: a pull request cannot change them without being a policy-only
/// change.
pub const SUPPRESSIONS_PATH: &str = ".periscope/suppressions.json";

pub use parse::{
    AnalysisSection, BaselineSpec, Exception, MergeSection, Policy, PolicyError, PolicyRule,
    SuppressionSection, SUPPORTED_VERSION,
};
pub use resolve::{
    resolve, suppression_limits, AppliedException, ExpiredException, ResolveContext, Resolved,
};

#[cfg(test)]
mod tests;

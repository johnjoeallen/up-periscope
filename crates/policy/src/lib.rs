//! Quality gates as code (P1§22).
//!
//! A [`Policy`] is one `quality.yaml`. [`resolve`] combines an optional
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

pub use parse::{
    AnalysisSection, BaselineSpec, Exception, MergeSection, Policy, PolicyError, PolicyRule,
    SUPPORTED_VERSION,
};
pub use resolve::{resolve, AppliedException, ExpiredException, ResolveContext, Resolved};

#[cfg(test)]
mod tests;

//! The quality gate evaluator (P1§21).
//!
//! [`evaluate`] is a pure function: the same gate and evidence always give
//! the same [`GateReport`]. It reads no clock, file, network or history. It
//! looks at one immutable analysis, and only at a *subject* that analysis was
//! actually made for:
//!
//! * the analysis must be for the subject's exact source commit, and for a
//!   pull request its exact target commit and prospective merge tree, or the
//!   result is `Stale`, whatever the numbers say;
//! * a metric that is unavailable can never satisfy a condition;
//! * an incomplete analysis can never pass;
//! * a report authorises one subject only ([`GateReport::authorises`]).
//!
//! What a verdict means in a merge is the caller's business; what it can
//! never mean is that evidence about one revision approves another.

mod eval;
mod model;
mod report;
mod validate;

pub use eval::{evaluate, EngineRun, Evidence, PolicyChange, PolicyState, Subject, POLICY_DIR};
pub use model::{Action, Condition, Expr, Gate, Operator, Requirements, Rule, WhenUnavailable};
pub use report::{
    Check, CheckOutcome, ConditionExplanation, ExprExplanation, GateReport, GateResult, Outcome,
    RuleResult,
};
pub use validate::GateError;

#[cfg(test)]
mod tests;

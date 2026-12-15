use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Equals,
    NotEquals,
    LessThan,
    LessThanOrEqual,
    GreaterThan,
    GreaterThanOrEqual,
}

impl Operator {
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Equals => "==",
            Self::NotEquals => "!=",
            Self::LessThan => "<",
            Self::LessThanOrEqual => "<=",
            Self::GreaterThan => ">",
            Self::GreaterThanOrEqual => ">=",
        }
    }

    /// Counts and percentages are floats, so equality has a small tolerance.
    pub(crate) fn holds(self, actual: f64, expected: f64) -> bool {
        const EPS: f64 = 1e-9;
        match self {
            Self::Equals => (actual - expected).abs() <= EPS,
            Self::NotEquals => (actual - expected).abs() > EPS,
            Self::LessThan => actual < expected - EPS,
            Self::LessThanOrEqual => actual <= expected + EPS,
            Self::GreaterThan => actual > expected + EPS,
            Self::GreaterThanOrEqual => actual >= expected - EPS,
        }
    }
}

/// What an unavailable metric means for a condition. It can never mean "met".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhenUnavailable {
    /// The gate cannot be decided: the result is `Incomplete`.
    #[default]
    Incomplete,
    /// The condition is simply not met.
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// A metric from `core_model::SNAPSHOT_METRICS`.
    pub metric: String,
    pub operator: Operator,
    pub value: f64,
    #[serde(default)]
    pub when_unavailable: WhenUnavailable,
}

/// A requirement built from conditions. Evaluation is three-valued: an
/// unavailable metric makes a condition *unknown*, and unknown propagates
/// unless another operand settles the question (`all` with a violated
/// operand is violated whatever the rest).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Expr {
    Condition(Condition),
    /// Every operand must hold (logical AND).
    All {
        of: Vec<Expr>,
    },
    /// At least one operand must hold (logical OR).
    Any {
        of: Vec<Expr>,
    },
    /// The operand must not hold.
    Not {
        of: Box<Expr>,
    },
    /// `then` must hold whenever `when` does; if `when` does not hold the
    /// rule is met. The conditional rule of P1§21.
    When {
        when: Box<Expr>,
        then: Box<Expr>,
    },
}

/// What happens when a rule's requirement is violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// The gate fails.
    Fail,
    /// A human must decide: `ReviewRequired`.
    RequireReview,
    /// Listed in the report; the result is unaffected.
    Warn,
    /// Recorded only.
    Report,
}

impl Action {
    /// Whether a violation, or an unknown outcome, can change the result.
    pub(crate) const fn enforcing(self) -> bool {
        matches!(self, Self::Fail | Self::RequireReview)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Unique within the gate; reports and policy exceptions refer to it.
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub requirement: Expr,
    pub action: Action,
    /// Where the rule came from (an organisation policy, a repository file),
    /// shown in explanations. Not trusted for anything.
    #[serde(default)]
    pub origin: String,
}

/// What must be true of the analysis itself before its numbers are looked at.
/// Everything defaults to the strict setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Requirements {
    pub require_current_source_commit: bool,
    pub require_current_target_commit: bool,
    pub require_complete_analysis: bool,
    pub fail_on_analysis_error: bool,
    /// A required engine that failed, was unavailable or timed out makes the
    /// gate `Incomplete`.
    pub fail_on_engine_error: bool,
    /// A required engine with no result in the evidence at all makes the
    /// gate `Incomplete`.
    pub fail_on_missing_results: bool,
}

impl Default for Requirements {
    fn default() -> Self {
        Self {
            require_current_source_commit: true,
            require_current_target_commit: true,
            require_complete_analysis: true,
            fail_on_analysis_error: true,
            fail_on_engine_error: true,
            fail_on_missing_results: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub name: String,
    #[serde(default)]
    pub requirements: Requirements,
    /// Engines that must have produced results (or been skipped as not
    /// applicable). This is checked against what the evidence says ran, not
    /// against what the scan chose to treat as required.
    #[serde(default)]
    pub required_engines: Vec<String>,
    pub rules: Vec<Rule>,
}

impl Gate {
    /// Identifies this exact gate definition, so a report can say which
    /// policy produced it and a changed policy is visible.
    ///
    /// # Panics
    /// Never: a `Gate` always serialises.
    #[must_use]
    pub fn digest(&self) -> String {
        let json = serde_json::to_vec(self).expect("a gate serialises");
        Sha256::digest(json)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

use core_model::{AnalysisId, CommitSha, Measurement};
use serde::Serialize;

use crate::eval::Subject;
use crate::model::{Action, Operator};

/// The verdict (P1§21). Only `Pass` can ever support a merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GateResult {
    Pass,
    Fail,
    ReviewRequired,
    /// Evidence is missing: an engine failed, a metric is unavailable, the
    /// analysis has not finished.
    Incomplete,
    /// The evidence is not about the subject (a newer commit, a moved target).
    Stale,
    /// The evidence or the gate is inconsistent or invalid.
    Error,
}

/// Whether a condition, rule or sub-expression holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Met,
    NotMet,
    /// Cannot be decided because a metric is unavailable.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConditionExplanation {
    pub metric: String,
    pub operator: Operator,
    pub expected: f64,
    pub actual: Measurement<f64>,
    pub outcome: Outcome,
}

/// How an expression came out, mirroring its shape so every violated
/// condition can be found.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExprExplanation {
    Condition(ConditionExplanation),
    All {
        outcome: Outcome,
        of: Vec<ExprExplanation>,
    },
    Any {
        outcome: Outcome,
        of: Vec<ExprExplanation>,
    },
    Not {
        outcome: Outcome,
        of: Box<ExprExplanation>,
    },
    When {
        outcome: Outcome,
        when: Box<ExprExplanation>,
        then: Box<ExprExplanation>,
    },
}

impl ExprExplanation {
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        match self {
            Self::Condition(c) => c.outcome,
            Self::All { outcome, .. }
            | Self::Any { outcome, .. }
            | Self::Not { outcome, .. }
            | Self::When { outcome, .. } => *outcome,
        }
    }

    /// The metrics this explanation rests on, for tracing a failure to the
    /// numbers (and from there to their findings).
    #[must_use]
    pub fn metrics(&self) -> Vec<&str> {
        let mut out = Vec::new();
        self.collect(&mut out);
        out.sort_unstable();
        out.dedup();
        out
    }

    fn collect<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Condition(c) => out.push(&c.metric),
            Self::All { of, .. } | Self::Any { of, .. } => of.iter().for_each(|e| e.collect(out)),
            Self::Not { of, .. } => of.collect(out),
            Self::When { when, then, .. } => {
                when.collect(out);
                then.collect(out);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleResult {
    pub id: String,
    pub description: String,
    pub origin: String,
    pub action: Action,
    pub outcome: Outcome,
    pub explanation: ExprExplanation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Ok,
    /// Contributes the given result.
    Raises(GateResult),
}

/// A precondition on the evidence itself, checked before any rule.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub outcome: CheckOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GateReport {
    pub result: GateResult,
    pub gate: String,
    /// Digest of the exact gate definition applied.
    pub gate_digest: String,
    /// What the verdict is *for*.
    pub subject: Subject,
    /// What it was computed from.
    pub analysis_id: AnalysisId,
    pub analysed_commit: CommitSha,
    pub checks: Vec<Check>,
    /// Empty when the evidence was stale or inconsistent: numbers about a
    /// different revision are not shown as if they answered the question.
    pub rules: Vec<RuleResult>,
}

impl GateReport {
    /// A report for a subject with no gate to evaluate: either no policy
    /// applies, or none could be built. A policy-only change still needs
    /// review, a mixed one still fails, and a missing gate with nothing
    /// else to say is an `Error`, never a pass.
    #[must_use]
    pub fn without_gate(
        subject: &Subject,
        analysis_id: AnalysisId,
        analysed_commit: &CommitSha,
        reason: &str,
    ) -> Self {
        let mut checks = crate::eval::policy_checks(&subject.policy);
        checks.insert(
            0,
            Check {
                name: "gate definition",
                outcome: CheckOutcome::Raises(GateResult::Error),
                detail: reason.to_owned(),
            },
        );
        // A policy change is judged by people regardless of whether a gate
        // could be built, so it takes precedence over the missing gate.
        let result = match &subject.policy.change {
            crate::eval::PolicyChange::PolicyOnly { .. } => GateResult::ReviewRequired,
            crate::eval::PolicyChange::Mixed { .. } => GateResult::Fail,
            crate::eval::PolicyChange::None => GateResult::Error,
        };
        if matches!(
            subject.policy.change,
            crate::eval::PolicyChange::PolicyOnly { .. }
        ) {
            checks.remove(0);
        }
        Self {
            result,
            gate: "none".into(),
            gate_digest: String::new(),
            subject: subject.clone(),
            analysis_id,
            analysed_commit: analysed_commit.clone(),
            checks,
            rules: Vec::new(),
        }
    }

    /// Whether this report is a passing verdict *for exactly this subject*.
    /// A held `Pass` is useless for any other commit, target or merge tree.
    #[must_use]
    pub fn authorises(&self, subject: &Subject) -> bool {
        self.result == GateResult::Pass && &self.subject == subject
    }

    /// The violated or undecided rules, with the checks that failed, in
    /// plain words.
    #[must_use]
    pub fn explain(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.checks {
            if let CheckOutcome::Raises(r) = c.outcome {
                out.push(format!("{r:?}: {}: {}", c.name, c.detail));
            }
        }
        for r in &self.rules {
            if r.outcome != Outcome::Met {
                out.push(format!(
                    "{:?} {} ({:?}, action {:?}): {}",
                    r.outcome, r.id, r.origin, r.action, r.description
                ));
            }
        }
        out
    }
}

/// Parts of a subject shown in explanations.
impl Subject {
    #[must_use]
    pub fn describe(&self) -> String {
        let mut s = format!("source {}", self.source_commit);
        if let Some(t) = &self.target_commit {
            s.push_str(&format!(" into target {t}"));
        }
        if let Some(m) = &self.prospective_merge_tree {
            s.push_str(&format!(" (merge tree {m})"));
        }
        s
    }
}

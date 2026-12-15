use std::collections::HashSet;

use core_model::SNAPSHOT_METRICS;

use crate::model::{Expr, Gate};

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GateError {
    #[error("the gate has no name")]
    NoName,
    #[error("the gate has no rules, so it would pass everything")]
    NoRules,
    #[error("a required engine name is empty")]
    EmptyEngineName,
    #[error("a rule has an empty id")]
    EmptyRuleId,
    #[error("rule id {0:?} is used more than once")]
    DuplicateRule(String),
    #[error("rule {rule}: unknown metric {metric:?}")]
    UnknownMetric { rule: String, metric: String },
    #[error("rule {rule}: the threshold for {metric} is not a finite number")]
    NotFinite { rule: String, metric: String },
    #[error("rule {rule}: `{kind}` has no operands")]
    NoOperands { rule: String, kind: &'static str },
    #[error("rule {rule}: nested more than {MAX_DEPTH} levels deep")]
    TooDeep { rule: String },
}

impl Gate {
    /// Every problem with the gate definition, not just the first. A gate
    /// that does not validate must not be evaluated: [`crate::evaluate`]
    /// reports it as an error.
    #[must_use]
    pub fn validate(&self) -> Vec<GateError> {
        let mut errs = Vec::new();
        if self.name.trim().is_empty() {
            errs.push(GateError::NoName);
        }
        if self.rules.is_empty() {
            errs.push(GateError::NoRules);
        }
        if self.required_engines.iter().any(|e| e.trim().is_empty()) {
            errs.push(GateError::EmptyEngineName);
        }
        let mut seen = HashSet::new();
        for r in &self.rules {
            if r.id.trim().is_empty() {
                errs.push(GateError::EmptyRuleId);
            } else if !seen.insert(r.id.as_str()) {
                errs.push(GateError::DuplicateRule(r.id.clone()));
            }
            check(&r.requirement, &r.id, 0, &mut errs);
        }
        errs
    }
}

fn check(e: &Expr, rule: &str, depth: usize, errs: &mut Vec<GateError>) {
    if depth > MAX_DEPTH {
        errs.push(GateError::TooDeep {
            rule: rule.to_owned(),
        });
        return;
    }
    match e {
        Expr::Condition(c) => {
            if !SNAPSHOT_METRICS.contains(&c.metric.as_str()) {
                errs.push(GateError::UnknownMetric {
                    rule: rule.to_owned(),
                    metric: c.metric.clone(),
                });
            }
            if !c.value.is_finite() {
                errs.push(GateError::NotFinite {
                    rule: rule.to_owned(),
                    metric: c.metric.clone(),
                });
            }
        }
        Expr::All { of } | Expr::Any { of } => {
            if of.is_empty() {
                let kind = if matches!(e, Expr::All { .. }) {
                    "all"
                } else {
                    "any"
                };
                errs.push(GateError::NoOperands {
                    rule: rule.to_owned(),
                    kind,
                });
            }
            for x in of {
                check(x, rule, depth + 1, errs);
            }
        }
        Expr::Not { of } => check(of, rule, depth + 1, errs),
        Expr::When { when, then } => {
            check(when, rule, depth + 1, errs);
            check(then, rule, depth + 1, errs);
        }
    }
}

use core_model::{glob_matches, Date, SuppressionLimits};
use periscope_gate::{Action, Gate, Requirements, Rule};
use serde::Serialize;

use crate::parse::{BaselineSpec, Exception, Policy, PolicyError};

/// What the policies are being resolved for.
#[derive(Debug, Clone, Copy)]
pub struct ResolveContext<'a> {
    /// The repository's name, matched against exception scopes.
    pub repository: &'a str,
    /// The date exceptions are judged against (UTC).
    pub today: Date,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppliedException {
    pub rule: String,
    pub scope: String,
    pub justification: String,
    pub approved_by: String,
    pub expires: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExpiredException {
    pub rule: String,
    pub approved_by: String,
    pub expired: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub gate: Gate,
    pub baseline: Option<BaselineSpec>,
    /// Exceptions in force: the rule is reported, not enforced, and says so.
    pub exceptions: Vec<AppliedException>,
    /// Exceptions that have lapsed: the rule is enforced again.
    pub expired_exceptions: Vec<ExpiredException>,
    /// What may be suppressed under the combined policies.
    pub suppression_limits: SuppressionLimits,
    /// The policies that were combined, with the hash of each text.
    pub sources: Vec<(String, String)>,
}

/// What may be suppressed under an optional base (organisation) policy and an
/// optional repository policy. The base sets floors: a repository may demand
/// more (a shorter lifetime, more forbidden categories), never less.
///
/// Needs no rules, so a policy that only restricts suppressions is usable.
///
/// # Errors
/// Fails if the repository policy loosens something the base requires.
pub fn suppression_limits(
    base: Option<&Policy>,
    repo: Option<&Policy>,
) -> Result<SuppressionLimits, PolicyError> {
    let (b, r) = (base.map(|p| &p.suppressions), repo.map(|p| &p.suppressions));
    let who = repo.map_or("repository policy", |p| p.name.as_str());
    if b.and_then(|s| s.require_expiry) == Some(true)
        && r.and_then(|s| s.require_expiry) == Some(false)
    {
        return Err(PolicyError::Inheritance(format!(
            "{who}: suppressions.require-expiry is required by the base policy and cannot be turned off"
        )));
    }
    let max = match (
        b.and_then(|s| s.max_lifetime_days),
        r.and_then(|s| s.max_lifetime_days),
    ) {
        (Some(bm), Some(rm)) if rm > bm => {
            return Err(PolicyError::Inheritance(format!(
                "{who}: suppressions.max-lifetime-days is {rm}, longer than the {bm} the base policy allows"
            )));
        }
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    };
    let mut limits = SuppressionLimits {
        require_expiry: [b, r]
            .into_iter()
            .flatten()
            .any(|s| s.require_expiry == Some(true)),
        max_lifetime_days: max,
        ..SuppressionLimits::default()
    };
    for s in [b, r].into_iter().flatten() {
        for c in &s.never_suppress_categories {
            if !limits.forbidden_categories.contains(c) {
                limits.forbidden_categories.push(*c);
            }
        }
        for v in &s.never_suppress_severities {
            if !limits.forbidden_severities.contains(v) {
                limits.forbidden_severities.push(*v);
            }
        }
    }
    Ok(limits)
}

/// Combines an optional base (organisation) policy with an optional
/// repository policy.
///
/// # Errors
/// Fails if the repository policy tries to weaken the base, grants itself an
/// exception, or the result is not a valid gate. A conflict is never
/// resolved in the weaker direction.
pub fn resolve(
    base: Option<&Policy>,
    repo: Option<&Policy>,
    ctx: &ResolveContext<'_>,
) -> Result<Resolved, PolicyError> {
    if let Some(r) = repo {
        if !r.exceptions.is_empty() {
            return Err(PolicyError::Inheritance(format!(
                "{}: exceptions can only be granted by the base policy, not by the policy of the repository they apply to",
                r.name
            )));
        }
        if let Some(m) = r.rules.iter().find(|x| x.mandatory) {
            return Err(PolicyError::Inheritance(format!(
                "{}: rule {:?} is marked mandatory, which only a base policy can do",
                r.name, m.rule.id
            )));
        }
    }

    let suppression_limits = suppression_limits(base, repo)?;

    // Rules: the base's first, then the repository's.
    let mut rules: Vec<(Rule, bool)> = Vec::new();
    if let Some(b) = base {
        for pr in &b.rules {
            let mut rule = pr.rule.clone();
            rule.origin = format!(
                "{}{}",
                b.name,
                if pr.mandatory { " (mandatory)" } else { "" }
            );
            rules.push((rule, pr.mandatory));
        }
    }
    if let Some(r) = repo {
        for pr in &r.rules {
            let mut rule = pr.rule.clone();
            rule.origin = r.name.clone();
            match rules.iter().position(|(x, _)| x.id == rule.id) {
                None => rules.push((rule, false)),
                Some(i) if rules[i].1 => {
                    // Identical is harmless; anything else could weaken it.
                    let existing = &rules[i].0;
                    if existing.requirement != rule.requirement || existing.action != rule.action {
                        return Err(PolicyError::Inheritance(format!(
                            "{}: rule {:?} is mandatory in {} and cannot be overridden; \
                             add a separate rule with another id to be stricter",
                            r.name, rule.id, existing.origin
                        )));
                    }
                }
                Some(i) => rules[i] = (rule, false),
            }
        }
    }

    // Requirements: strict unless a policy says otherwise, and a base that
    // says "strict" cannot be loosened.
    let tighten = |name: &str, b: Option<bool>, r: Option<bool>| -> Result<bool, PolicyError> {
        if b == Some(true) && r == Some(false) {
            return Err(PolicyError::Inheritance(format!(
                "{}: {name} is required by the base policy and cannot be turned off",
                repo.map_or("repository policy", |p| p.name.as_str())
            )));
        }
        Ok(r.or(b).unwrap_or(true))
    };
    let (bm, rm) = (base.map(|p| &p.merge), repo.map(|p| &p.merge));
    let (ba, ra) = (base.map(|p| &p.analysis), repo.map(|p| &p.analysis));
    let requirements = Requirements {
        require_current_source_commit: tighten(
            "merge.require-current-source-commit",
            bm.and_then(|m| m.require_current_source_commit),
            rm.and_then(|m| m.require_current_source_commit),
        )?,
        require_current_target_commit: tighten(
            "merge.require-current-target-commit",
            bm.and_then(|m| m.require_current_target_commit),
            rm.and_then(|m| m.require_current_target_commit),
        )?,
        require_complete_analysis: tighten(
            "merge.require-complete-analysis",
            bm.and_then(|m| m.require_complete_analysis),
            rm.and_then(|m| m.require_complete_analysis),
        )?,
        fail_on_analysis_error: tighten(
            "merge.fail-on-analysis-error",
            bm.and_then(|m| m.fail_on_analysis_error),
            rm.and_then(|m| m.fail_on_analysis_error),
        )?,
        fail_on_engine_error: tighten(
            "analysis.fail-on-engine-error",
            ba.and_then(|a| a.fail_on_engine_error),
            ra.and_then(|a| a.fail_on_engine_error),
        )?,
        fail_on_missing_results: tighten(
            "analysis.fail-on-missing-results",
            ba.and_then(|a| a.fail_on_missing_results),
            ra.and_then(|a| a.fail_on_missing_results),
        )?,
    };

    // Required engines only ever grow.
    let mut required_engines: Vec<String> = Vec::new();
    for e in base
        .into_iter()
        .chain(repo)
        .flat_map(|p| p.analysis.required.iter())
    {
        if !required_engines.contains(e) {
            required_engines.push(e.clone());
        }
    }

    // Exceptions, from the base only.
    let (mut applied, mut expired) = (Vec::new(), Vec::new());
    if let Some(b) = base {
        for ex in &b.exceptions {
            let Some(i) = rules.iter().position(|(r, _)| r.id == ex.rule) else {
                return Err(PolicyError::Exception {
                    rule: ex.rule.clone(),
                    problem: "there is no such rule".into(),
                });
            };
            if !glob_matches(&ex.scope, ctx.repository) {
                continue;
            }
            if ctx.today > ex.expires {
                expired.push(ExpiredException {
                    rule: ex.rule.clone(),
                    approved_by: ex.approved_by.clone(),
                    expired: ex.expires.to_string(),
                });
                continue;
            }
            apply_exception(&mut rules[i].0, ex);
            applied.push(AppliedException {
                rule: ex.rule.clone(),
                scope: ex.scope.clone(),
                justification: ex.justification.clone(),
                approved_by: ex.approved_by.clone(),
                expires: ex.expires.to_string(),
            });
        }
    }

    let name = repo
        .map(|p| p.name.clone())
        .or_else(|| base.map(|p| p.name.clone()))
        .unwrap_or_else(|| "default".into());
    let gate = Gate {
        name: name.clone(),
        requirements,
        required_engines,
        rules: rules.into_iter().map(|(r, _)| r).collect(),
    };
    let errors = gate.validate();
    if !errors.is_empty() {
        return Err(PolicyError::Gate { name, errors });
    }

    Ok(Resolved {
        gate,
        baseline: repo
            .and_then(|p| p.baseline.clone())
            .or_else(|| base.and_then(|p| p.baseline.clone())),
        exceptions: applied,
        expired_exceptions: expired,
        suppression_limits,
        sources: base
            .into_iter()
            .chain(repo)
            .map(|p| (p.name.clone(), p.source_sha256.clone()))
            .collect(),
    })
}

/// The rule stays in the gate, downgraded to `report`, with the exception
/// written into its origin so every explanation shows why it did not bite.
fn apply_exception(rule: &mut Rule, ex: &Exception) {
    rule.action = Action::Report;
    rule.origin = format!(
        "{} [EXCEPTION until {} approved by {}: {}]",
        rule.origin, ex.expires, ex.approved_by, ex.justification
    );
}

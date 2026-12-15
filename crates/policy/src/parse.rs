use core_model::{Category, Date, Severity};
use periscope_gate::{
    Action, Condition, Expr, Gate, GateError, Operator, Requirements, Rule, WhenUnavailable,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const SUPPORTED_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("{source_name}: {message}")]
    Yaml {
        source_name: String,
        message: String,
        line: Option<usize>,
        column: Option<usize>,
    },
    #[error("{0}: unsupported policy version {1} (this build reads version {SUPPORTED_VERSION})")]
    Version(String, u32),
    #[error("{0}: rule {1}: {2}")]
    Rule(String, String, String),
    #[error("{0}: {1}")]
    Invalid(String, String),
    #[error("{name}: {}", join(errors))]
    Gate {
        name: String,
        errors: Vec<GateError>,
    },
    #[error("exception for rule {rule:?}: {problem}")]
    Exception { rule: String, problem: String },
    #[error("{0}")]
    Inheritance(String),
}

/// The baseline a policy asks for (P1§9). Mapping to a revision is the
/// scanner's job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineSpec {
    MergeBase,
    TargetBranch,
    /// A branch, tag or commit.
    Revision(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalysisSection {
    pub required: Vec<String>,
    /// `None` means the policy says nothing.
    pub fail_on_engine_error: Option<bool>,
    pub fail_on_missing_results: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeSection {
    pub require_current_source_commit: Option<bool>,
    pub require_current_target_commit: Option<bool>,
    pub require_complete_analysis: Option<bool>,
    pub fail_on_analysis_error: Option<bool>,
}

/// What a policy says about suppressions. `None` and empty mean the policy is
/// silent, which is different from saying "not required" when a base policy
/// requires something.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionSection {
    pub require_expiry: Option<bool>,
    pub max_lifetime_days: Option<u32>,
    pub never_suppress_categories: Vec<Category>,
    pub never_suppress_severities: Vec<Severity>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRule {
    pub rule: Rule,
    /// A repository policy may not override or drop a mandatory rule.
    pub mandatory: bool,
}

/// Exempts one rule for matching repositories until a date. Only a base
/// policy may grant one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    pub rule: String,
    /// Glob over repository names.
    pub scope: String,
    pub justification: String,
    pub approved_by: String,
    pub expires: Date,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub name: String,
    /// SHA-256 of the text this policy was read from, for the audit trail.
    pub source_sha256: String,
    pub analysis: AnalysisSection,
    pub baseline: Option<BaselineSpec>,
    pub merge: MergeSection,
    pub suppressions: SuppressionSection,
    pub rules: Vec<PolicyRule>,
    pub exceptions: Vec<Exception>,
}

// ---- the file format ------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawPolicy {
    version: u32,
    name: Option<String>,
    #[serde(default)]
    analysis: RawAnalysis,
    baseline: Option<RawBaseline>,
    #[serde(default)]
    quality_gate: RawGate,
    #[serde(default)]
    merge: RawMerge,
    #[serde(default)]
    suppressions: RawSuppressions,
    #[serde(default)]
    exceptions: Vec<RawException>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawAnalysis {
    #[serde(default)]
    required: Vec<String>,
    fail_on_engine_error: Option<bool>,
    fail_on_missing_results: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawBaseline {
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "ref")]
    revision: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawGate {
    #[serde(default)]
    conditions: Vec<RawNode>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawSuppressions {
    require_expiry: Option<bool>,
    max_lifetime_days: Option<u32>,
    #[serde(default)]
    never_suppress: RawNeverSuppress,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawNeverSuppress {
    #[serde(default)]
    categories: Vec<Category>,
    #[serde(default)]
    severities: Vec<Severity>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawMerge {
    require_current_source_commit: Option<bool>,
    require_current_target_commit: Option<bool>,
    require_complete_analysis: Option<bool>,
    fail_on_analysis_error: Option<bool>,
    /// Reserved for AI review (Phase 9). Accepting `true` and ignoring it
    /// would let a policy believe it was enforcing something it is not.
    require_resolved_reviews: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawException {
    rule: String,
    scope: String,
    justification: String,
    approved_by: String,
    expires: Date,
}

/// A rule, or any expression nested inside one. Exactly one of the shapes
/// (`metric`, `all`, `any`, `not`, `when` with `then`) must be present.
#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawNode {
    // Rule level.
    id: Option<String>,
    description: Option<String>,
    action: Option<String>,
    mandatory: Option<bool>,
    // A condition.
    metric: Option<String>,
    operator: Option<String>,
    value: Option<f64>,
    when_unavailable: Option<String>,
    // Composites.
    all: Option<Vec<RawNode>>,
    any: Option<Vec<RawNode>>,
    not: Option<Box<RawNode>>,
    when: Option<Box<RawNode>>,
    then: Option<Box<RawNode>>,
}

/// `require-review` and `require_review` mean the same.
fn parse_enum<T: DeserializeOwned>(s: &str) -> Result<T, String> {
    serde_json::from_value(serde_json::Value::String(s.trim().replace('-', "_")))
        .map_err(|_| format!("unknown value {s:?}"))
}

impl RawNode {
    fn to_expr(&self, path: &str) -> Result<Expr, String> {
        let shapes = [
            self.metric.is_some(),
            self.all.is_some(),
            self.any.is_some(),
            self.not.is_some(),
            self.when.is_some() || self.then.is_some(),
        ];
        match shapes.iter().filter(|s| **s).count() {
            1 => {}
            0 => {
                return Err(format!(
                    "{path}: needs one of metric, all, any, not or when/then"
                ))
            }
            _ => {
                return Err(format!(
                    "{path}: combines more than one of metric, all, any, not, when/then"
                ))
            }
        }
        let loose = |present: bool, key: &str| {
            if present {
                Err(format!(
                    "{path}: `{key}` does not belong in this kind of node"
                ))
            } else {
                Ok(())
            }
        };
        if let Some(metric) = &self.metric {
            let operator = self
                .operator
                .as_deref()
                .ok_or_else(|| format!("{path}: a condition needs `operator`"))
                .and_then(|o| {
                    parse_enum::<Operator>(o).map_err(|e| format!("{path}: operator: {e}"))
                })?;
            let value = self
                .value
                .ok_or_else(|| format!("{path}: a condition needs `value`"))?;
            let when_unavailable = match &self.when_unavailable {
                Some(w) => parse_enum::<WhenUnavailable>(w)
                    .map_err(|e| format!("{path}: when-unavailable: {e}"))?,
                None => WhenUnavailable::default(),
            };
            return Ok(Expr::Condition(Condition {
                metric: metric.clone(),
                operator,
                value,
                when_unavailable,
            }));
        }
        loose(self.operator.is_some(), "operator")?;
        loose(self.value.is_some(), "value")?;
        loose(self.when_unavailable.is_some(), "when-unavailable")?;
        let list = |v: &[RawNode], key: &str| -> Result<Vec<Expr>, String> {
            v.iter()
                .enumerate()
                .map(|(i, n)| n.nested(&format!("{path}.{key}[{i}]")))
                .collect()
        };
        if let Some(v) = &self.all {
            return Ok(Expr::All {
                of: list(v, "all")?,
            });
        }
        if let Some(v) = &self.any {
            return Ok(Expr::Any {
                of: list(v, "any")?,
            });
        }
        if let Some(n) = &self.not {
            return Ok(Expr::Not {
                of: Box::new(n.nested(&format!("{path}.not"))?),
            });
        }
        match (&self.when, &self.then) {
            (Some(w), Some(t)) => Ok(Expr::When {
                when: Box::new(w.nested(&format!("{path}.when"))?),
                then: Box::new(t.nested(&format!("{path}.then"))?),
            }),
            _ => Err(format!("{path}: `when` and `then` go together")),
        }
    }

    /// A node inside an expression: no rule-level keys.
    fn nested(&self, path: &str) -> Result<Expr, String> {
        for (present, key) in [
            (self.id.is_some(), "id"),
            (self.description.is_some(), "description"),
            (self.action.is_some(), "action"),
            (self.mandatory.is_some(), "mandatory"),
        ] {
            if present {
                return Err(format!(
                    "{path}: `{key}` is only valid on a top-level condition entry"
                ));
            }
        }
        self.to_expr(path)
    }
}

impl Policy {
    /// Parses and validates one policy.
    ///
    /// `source_name` appears in error messages (a path, or `org policy`).
    ///
    /// # Errors
    /// Fails on bad YAML, unknown keys, an unsupported version, malformed or
    /// duplicate rules, unknown metrics and unsupported features. Never
    /// guesses: a policy that is wrong is not applied partially.
    pub fn from_yaml(text: &str, source_name: &str) -> Result<Self, PolicyError> {
        let raw: RawPolicy = serde_yaml_ng::from_str(text).map_err(|e| {
            let loc = e.location();
            PolicyError::Yaml {
                source_name: source_name.to_owned(),
                message: e.to_string(),
                line: loc.as_ref().map(serde_yaml_ng::Location::line),
                column: loc.as_ref().map(serde_yaml_ng::Location::column),
            }
        })?;
        let src = source_name.to_owned();
        if raw.version != SUPPORTED_VERSION {
            return Err(PolicyError::Version(src, raw.version));
        }
        if raw.merge.require_resolved_reviews == Some(true) {
            return Err(PolicyError::Invalid(
                src,
                "merge.require-resolved-reviews is not supported yet (AI review arrives in a later phase); \
                 refusing to ignore it"
                    .into(),
            ));
        }

        if raw.suppressions.max_lifetime_days == Some(0) {
            return Err(PolicyError::Invalid(
                src,
                "suppressions.max-lifetime-days must be at least 1".into(),
            ));
        }

        let baseline = raw
            .baseline
            .map(|b| match (b.kind.replace('-', "_").as_str(), b.revision) {
                ("merge_base", None) => Ok(BaselineSpec::MergeBase),
                ("target_branch", None) => Ok(BaselineSpec::TargetBranch),
                ("revision" | "ref" | "tag" | "commit", Some(r)) if !r.trim().is_empty() => {
                    Ok(BaselineSpec::Revision(r))
                }
                (k @ ("revision" | "ref" | "tag" | "commit"), _) => {
                    Err(format!("baseline type {k:?} needs a `ref`"))
                }
                ("merge_base" | "target_branch", Some(_)) => {
                    Err("`ref` only goes with baseline type revision".to_owned())
                }
                (k, _) => Err(format!(
                    "unknown baseline type {k:?} (merge-base, target-branch or revision)"
                )),
            })
            .transpose()
            .map_err(|m| PolicyError::Invalid(src.clone(), m))?;

        let mut rules = Vec::new();
        for (i, node) in raw.quality_gate.conditions.iter().enumerate() {
            let id = node
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    PolicyError::Rule(src.clone(), format!("#{}", i + 1), "needs an `id`".into())
                })?;
            let fail = |m: String| PolicyError::Rule(src.clone(), id.clone(), m);
            let action = match &node.action {
                Some(a) => parse_enum::<Action>(a).map_err(|e| fail(format!("action: {e}")))?,
                None => Action::Fail,
            };
            // The node is the rule's own expression: strip rule-level keys.
            let body = RawNode {
                id: None,
                description: None,
                action: None,
                mandatory: None,
                ..node.clone()
            };
            let requirement = body.to_expr(&id).map_err(fail)?;
            rules.push(PolicyRule {
                rule: Rule {
                    id: id.clone(),
                    description: node.description.clone().unwrap_or_default(),
                    requirement,
                    action,
                    origin: String::new(),
                },
                mandatory: node.mandatory.unwrap_or(false),
            });
        }

        // Catch unknown metrics, duplicate ids and the like at load time.
        let probe = Gate {
            name: "probe".into(),
            requirements: Requirements::default(),
            required_engines: raw.analysis.required.clone(),
            rules: rules.iter().map(|r| r.rule.clone()).collect(),
        };
        let problems: Vec<GateError> = probe
            .validate()
            .into_iter()
            .filter(|e| !matches!(e, GateError::NoRules))
            .collect();
        if !problems.is_empty() {
            return Err(PolicyError::Gate {
                name: src,
                errors: problems,
            });
        }

        let exceptions = raw
            .exceptions
            .into_iter()
            .map(|e| {
                let bad = |p: &str| PolicyError::Exception {
                    rule: e.rule.clone(),
                    problem: p.to_owned(),
                };
                if e.justification.trim().chars().count() < core_model::MIN_JUSTIFICATION {
                    return Err(bad("needs a real justification"));
                }
                if e.approved_by.trim().is_empty() {
                    return Err(bad("needs `approved-by`"));
                }
                if e.scope.trim().is_empty() {
                    return Err(bad("needs a `scope`"));
                }
                Ok(Exception {
                    rule: e.rule,
                    scope: e.scope,
                    justification: e.justification,
                    approved_by: e.approved_by,
                    expires: e.expires,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let name = raw
            .name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| source_name.to_owned());
        Ok(Self {
            name,
            source_sha256: Sha256::digest(text.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            analysis: AnalysisSection {
                required: raw.analysis.required,
                fail_on_engine_error: raw.analysis.fail_on_engine_error,
                fail_on_missing_results: raw.analysis.fail_on_missing_results,
            },
            baseline,
            merge: MergeSection {
                require_current_source_commit: raw.merge.require_current_source_commit,
                require_current_target_commit: raw.merge.require_current_target_commit,
                require_complete_analysis: raw.merge.require_complete_analysis,
                fail_on_analysis_error: raw.merge.fail_on_analysis_error,
            },
            suppressions: SuppressionSection {
                require_expiry: raw.suppressions.require_expiry,
                max_lifetime_days: raw.suppressions.max_lifetime_days,
                never_suppress_categories: raw.suppressions.never_suppress.categories,
                never_suppress_severities: raw.suppressions.never_suppress.severities,
            },
            rules,
            exceptions,
        })
    }
}

fn join(errors: &[GateError]) -> String {
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

//! Gate evaluation for pull-request scans (P1§21–22).
//!
//! The policy is read from the **target** branch's commit, never from the
//! pull request or the working tree, so a change cannot loosen the gate that
//! judges it. A change to `.periscope/` is judged by people, not by the gate,
//! and must be a pull request of its own.

use core_model::CommitSha;
use periscope_gate::{GateReport, PolicyChange, PolicyState};
use periscope_git::{GitError, Repo};
use periscope_policy::{
    resolve, AppliedException, BaselineSpec, ExpiredException, Policy, ResolveContext, Resolved,
    POLICY_PATH, SUPPRESSIONS_PATH,
};
use serde::Serialize;

use crate::scan::{ScanError, ScanOptions, Scope};
use crate::BaselineChoice;

#[derive(Debug, Serialize)]
pub struct PolicySummary {
    /// The repository name exceptions were matched against.
    pub repository: String,
    /// The policies combined, with the hash of each text.
    pub sources: Vec<(String, String)>,
    pub exceptions: Vec<AppliedException>,
    pub expired_exceptions: Vec<ExpiredException>,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct GateSection {
    pub report: GateReport,
    pub policy: PolicySummary,
}

/// Everything decided about the gate before the engines run.
pub(crate) struct Plan {
    pub resolved: Option<Resolved>,
    pub state: PolicyState,
    pub summary: PolicySummary,
    /// Whether the scan must end with a gate result.
    pub active: bool,
    /// Why no gate could be built, when one was needed.
    pub reason: String,
    /// `.periscope/suppressions.json` at the target commit, if any.
    pub suppressions: Option<Vec<u8>>,
    /// What policy allows to be suppressed.
    pub limits: core_model::SuppressionLimits,
    pub baseline: Option<BaselineChoice>,
}

pub(crate) fn plan(
    opts: &ScanOptions,
    repo: &Repo,
    scope: &Scope,
    available: &[String],
) -> Result<Plan, ScanError> {
    let change = PolicyChange::classify(&scope.changed_files);
    let mut notes = Vec::new();

    let org = match &opts.policy_base {
        None => None,
        Some(p) => {
            let text = std::fs::read_to_string(p)
                .map_err(|e| ScanError::Policy(format!("cannot read {}: {e}", p.display())))?;
            Some(
                Policy::from_yaml(&text, &p.display().to_string())
                    .map_err(|e| ScanError::Policy(e.to_string()))?,
            )
        }
    };

    // The repository's policy as it is on the branch being merged into.
    let mut problem: Option<String> = None;
    let target_policy = match repo.read_file(&scope.base_commit, POLICY_PATH) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => match Policy::from_yaml(
                &text,
                &format!("{POLICY_PATH} at {}", short(&scope.base_commit)),
            ) {
                Ok(p) => Some(p),
                Err(e) => {
                    problem = Some(e.to_string());
                    None
                }
            },
            Err(_) => {
                problem = Some(format!("{POLICY_PATH} is not valid UTF-8"));
                None
            }
        },
        Err(GitError::NotFound { .. }) => None,
        Err(e) => return Err(ScanError::Git(e)),
    };

    let repository = opts
        .repository_name
        .clone()
        .unwrap_or_else(|| default_name(opts));
    let ctx = ResolveContext {
        repository: &repository,
        today: opts.today,
    };
    let mut resolved = match (&org, &target_policy) {
        (None, None) => None,
        (o, t) => match resolve(o.as_ref(), t.as_ref(), &ctx) {
            Ok(r) => Some(r),
            Err(e) if t.is_some() => {
                // The target's own file conflicts with the organisation's
                // (perhaps the organisation tightened it since). Judge by the
                // organisation alone and say so.
                problem = Some(e.to_string());
                match o {
                    Some(_) => Some(
                        resolve(o.as_ref(), None, &ctx)
                            .map_err(|e| ScanError::Policy(e.to_string()))?,
                    ),
                    None => None,
                }
            }
            Err(e) => return Err(ScanError::Policy(e.to_string())),
        },
    };
    // A gate with no rules would pass everything; that is not a policy.
    if resolved.as_ref().is_some_and(|r| r.gate.rules.is_empty()) {
        resolved = None;
        notes.push("the resolved policy has no rules".into());
    }

    if let Some(r) = &resolved {
        for e in &r.gate.required_engines {
            if !available.contains(e) {
                return Err(ScanError::UnknownEngine(e.clone()));
            }
        }
    }

    // What may be suppressed comes from the same policies. A repository that
    // loosens an organisation floor is as untrustworthy here as anywhere: the
    // organisation's limits alone apply, and a person must look.
    let limits = match periscope_policy::suppression_limits(org.as_ref(), target_policy.as_ref()) {
        Ok(l) => l,
        Err(e) => {
            problem.get_or_insert_with(|| e.to_string());
            periscope_policy::suppression_limits(org.as_ref(), None).unwrap_or_default()
        }
    };

    let active = resolved.is_some() || problem.is_some() || change != PolicyChange::None;
    let reason = if let Some(p) = &problem {
        format!("the target branch's policy is unusable and there is no organisation policy to fall back on: {p}")
    } else {
        "no policy applies".to_owned()
    };

    // Under a gate, suppressions are part of the policy: read from the target.
    let mut suppressions = None;
    if active && resolved.is_some() {
        if opts.suppressions.is_some() {
            return Err(ScanError::Suppressions(format!(
                "with a quality gate in force, suppressions are read from {SUPPRESSIONS_PATH} on the target branch; \
                 --suppressions is not accepted"
            )));
        }
        match repo.read_file(&scope.base_commit, SUPPRESSIONS_PATH) {
            Ok(b) => suppressions = Some(b),
            Err(GitError::NotFound { .. }) => {}
            Err(e) => return Err(ScanError::Git(e)),
        }
    }

    let baseline = resolved
        .as_ref()
        .and_then(|r| r.baseline.clone())
        .and_then(|b| {
            if opts.baseline != BaselineChoice::Auto {
                return None; // an explicit flag wins
            }
            Some(match b {
                BaselineSpec::MergeBase => BaselineChoice::Auto,
                BaselineSpec::TargetBranch => BaselineChoice::Ref(scope.base_commit.to_string()),
                BaselineSpec::Revision(r) => BaselineChoice::Ref(r),
            })
        });

    let summary = PolicySummary {
        repository,
        sources: resolved
            .as_ref()
            .map(|r| r.sources.clone())
            .unwrap_or_default(),
        exceptions: resolved
            .as_ref()
            .map(|r| r.exceptions.clone())
            .unwrap_or_default(),
        expired_exceptions: resolved
            .as_ref()
            .map(|r| r.expired_exceptions.clone())
            .unwrap_or_default(),
        notes,
    };
    Ok(Plan {
        resolved,
        state: PolicyState {
            change,
            target_policy_problem: problem,
        },
        summary,
        active,
        reason,
        suppressions,
        limits,
        baseline,
    })
}

fn short(c: &CommitSha) -> &str {
    &c.as_str()[..12]
}

fn default_name(opts: &ScanOptions) -> String {
    std::fs::canonicalize(&opts.repository)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// Evaluates the planned gate against the finished analysis.
pub(crate) fn evaluate(
    plan: Plan,
    record: &core_model::AnalysisRecord,
    snapshot: &core_model::MetricSnapshot,
    outcome: &periscope_engines::Outcome,
    scope: Option<&Scope>,
) -> Option<GateSection> {
    let (target_commit, prospective_merge_tree) = match &record.kind {
        core_model::AnalysisKind::PullRequest(m) => (
            Some(m.target_commit.clone()),
            m.prospective_merge_tree.clone(),
        ),
        core_model::AnalysisKind::Commit => (None, None),
    };
    let subject = periscope_gate::Subject {
        source_commit: record.source_commit.clone(),
        target_commit,
        prospective_merge_tree,
        merge_conflicts: scope.is_some_and(|s| s.merge_conflicts),
        policy: plan.state.clone(),
    };
    let runs: Vec<periscope_gate::EngineRun> = outcome
        .runs
        .iter()
        .map(|r| periscope_gate::EngineRun {
            engine: r.engine.clone(),
            status: r.status.clone(),
        })
        .collect();
    let report = match &plan.resolved {
        Some(r) => periscope_gate::evaluate(
            &r.gate,
            &subject,
            periscope_gate::Evidence {
                analysis: record,
                snapshot,
                engines: &runs,
            },
        ),
        None if plan.active => {
            GateReport::without_gate(&subject, record.id, &record.source_commit, &plan.reason)
        }
        None => return None,
    };
    Some(GateSection {
        report,
        policy: plan.summary,
    })
}

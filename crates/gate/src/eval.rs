use core_model::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, CommitSha, Completeness, EngineStatus,
    Measurement, MetricSnapshot, TreeHash, METRIC_DEFINITIONS_VERSION,
};
use serde::Serialize;

use crate::model::{Action, Condition, Expr, Gate, WhenUnavailable};
use crate::report::{
    Check, CheckOutcome, ConditionExplanation, ExprExplanation, GateReport, GateResult, Outcome,
    RuleResult,
};

/// What a verdict is *for*: the revisions as they are now, taken from the
/// source of truth (the Git provider, the repository), never from the
/// analysis being judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Subject {
    pub source_commit: CommitSha,
    /// Set for a pull / merge request: the target branch's current commit.
    pub target_commit: Option<CommitSha>,
    /// Set when the merge result must have been analysed too.
    pub prospective_merge_tree: Option<TreeHash>,
}

/// What happened to one engine in the analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineRun {
    pub engine: String,
    pub status: EngineStatus,
}

/// The immutable evidence: one analysis, its metric snapshot and what each
/// engine did.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    pub analysis: &'a AnalysisRecord,
    pub snapshot: &'a MetricSnapshot,
    pub engines: &'a [EngineRun],
}

/// Evaluates `gate` for `subject` using `evidence`. Pure and deterministic.
#[must_use]
pub fn evaluate(gate: &Gate, subject: &Subject, evidence: Evidence<'_>) -> GateReport {
    let a = evidence.analysis;
    let req = gate.requirements;
    let mut checks = Vec::new();
    let mut push = |name: &'static str, outcome: CheckOutcome, detail: String| {
        checks.push(Check {
            name,
            outcome,
            detail,
        });
    };
    let raise = |r: GateResult| CheckOutcome::Raises(r);

    // The gate itself.
    let errors = gate.validate();
    if errors.is_empty() {
        push("gate definition", CheckOutcome::Ok, "valid".into());
    } else {
        let all: Vec<String> = errors.iter().map(ToString::to_string).collect();
        push("gate definition", raise(GateResult::Error), all.join("; "));
    }

    // The evidence is internally consistent.
    let mut problems = Vec::new();
    if evidence.snapshot.analysis_id != a.id {
        problems.push("the metric snapshot belongs to a different analysis".to_owned());
    }
    if evidence.snapshot.commit != a.source_commit {
        problems.push("the metric snapshot is for a different commit than the analysis".to_owned());
    }
    if evidence.snapshot.definitions_version != METRIC_DEFINITIONS_VERSION {
        problems.push(format!(
            "metric definitions version {} is not the supported {METRIC_DEFINITIONS_VERSION}",
            evidence.snapshot.definitions_version
        ));
    }
    if evidence.snapshot.complete != a.completeness.is_complete() {
        problems.push("the snapshot and the analysis disagree about completeness".to_owned());
    }
    if problems.is_empty() {
        push("evidence integrity", CheckOutcome::Ok, "consistent".into());
    } else {
        push(
            "evidence integrity",
            raise(GateResult::Error),
            problems.join("; "),
        );
    }

    // The analysis ran to completion.
    match a.status {
        AnalysisStatus::Completed => push("analysis status", CheckOutcome::Ok, "completed".into()),
        AnalysisStatus::Failed => push(
            "analysis status",
            raise(if req.fail_on_analysis_error {
                GateResult::Error
            } else {
                GateResult::Incomplete
            }),
            "the analysis failed".into(),
        ),
        s => push(
            "analysis status",
            raise(GateResult::Incomplete),
            format!("the analysis is {s:?}, not completed"),
        ),
    }

    // The evidence is about this subject.
    if !req.require_current_source_commit {
        push(
            "source revision",
            CheckOutcome::Ok,
            "not required by the gate".into(),
        );
    } else if a.source_commit == subject.source_commit {
        push(
            "source revision",
            CheckOutcome::Ok,
            format!("analysed {}", a.source_commit),
        );
    } else {
        push(
            "source revision",
            raise(GateResult::Stale),
            format!(
                "analysed {} but the subject is {}",
                a.source_commit, subject.source_commit
            ),
        );
    }
    check_target(&mut push, req.require_current_target_commit, subject, a);

    // The engines the policy requires actually ran.
    check_engines(&mut push, gate, evidence.engines);

    // The analysis is complete.
    match (&a.completeness, req.require_complete_analysis) {
        (Completeness::Complete, _) => {
            push("analysis completeness", CheckOutcome::Ok, "complete".into());
        }
        (_, false) => push(
            "analysis completeness",
            CheckOutcome::Ok,
            "not required by the gate".into(),
        ),
        (c, true) => push(
            "analysis completeness",
            raise(GateResult::Incomplete),
            format!("{c:?}"),
        ),
    }

    // Numbers are only shown against the right revision and a sound gate.
    let untrustworthy = checks.iter().any(|c| {
        matches!(
            c.outcome,
            CheckOutcome::Raises(GateResult::Error | GateResult::Stale)
        )
    });
    let rules = if untrustworthy {
        Vec::new()
    } else {
        gate.rules
            .iter()
            .map(|r| {
                let explanation = explain(&r.requirement, evidence.snapshot);
                RuleResult {
                    id: r.id.clone(),
                    description: r.description.clone(),
                    origin: r.origin.clone(),
                    action: r.action,
                    outcome: explanation.outcome(),
                    explanation,
                }
            })
            .collect()
    };

    let mut result = GateResult::Pass;
    let mut raise_to = |r: GateResult| {
        if rank(r) > rank(result) {
            result = r;
        }
    };
    for c in &checks {
        if let CheckOutcome::Raises(r) = c.outcome {
            raise_to(r);
        }
    }
    for r in &rules {
        match (r.outcome, r.action) {
            (Outcome::Met, _) => {}
            (Outcome::NotMet, Action::Fail) => raise_to(GateResult::Fail),
            (Outcome::NotMet, Action::RequireReview) => raise_to(GateResult::ReviewRequired),
            (Outcome::Unknown, a) if a.enforcing() => raise_to(GateResult::Incomplete),
            _ => {}
        }
    }

    GateReport {
        result,
        gate: gate.name.clone(),
        gate_digest: gate.digest(),
        subject: subject.clone(),
        analysis_id: a.id,
        analysed_commit: a.source_commit.clone(),
        checks,
        rules,
    }
}

fn check_engines(
    push: &mut impl FnMut(&'static str, CheckOutcome, String),
    gate: &Gate,
    runs: &[EngineRun],
) {
    if gate.required_engines.is_empty() {
        push(
            "required analysers",
            CheckOutcome::Ok,
            "none required".into(),
        );
        return;
    }
    let req = gate.requirements;
    let mut missing = Vec::new();
    let mut broken = Vec::new();
    for name in &gate.required_engines {
        match runs.iter().find(|r| &r.engine == name) {
            None => missing.push(name.as_str()),
            Some(r) => {
                if let Some(why) = r.status.incomplete_reason(name) {
                    broken.push(format!("{why:?}"));
                }
            }
        }
    }
    let mut problems = Vec::new();
    if req.fail_on_missing_results && !missing.is_empty() {
        problems.push(format!(
            "no result from required engine(s): {}",
            missing.join(", ")
        ));
    }
    if req.fail_on_engine_error && !broken.is_empty() {
        problems.push(broken.join("; "));
    }
    if problems.is_empty() {
        push(
            "required analysers",
            CheckOutcome::Ok,
            gate.required_engines.join(", "),
        );
    } else {
        push(
            "required analysers",
            CheckOutcome::Raises(GateResult::Incomplete),
            problems.join("; "),
        );
    }
}

fn check_target(
    push: &mut impl FnMut(&'static str, CheckOutcome, String),
    required: bool,
    subject: &Subject,
    a: &AnalysisRecord,
) {
    let stale = |detail: String| CheckOutcome::Raises(GateResult::Stale).with(detail);
    let Some(target) = &subject.target_commit else {
        push(
            "target revision",
            CheckOutcome::Ok,
            "not a pull request".into(),
        );
        push("merge tree", CheckOutcome::Ok, "not required".into());
        return;
    };
    if !required {
        push(
            "target revision",
            CheckOutcome::Ok,
            "not required by the gate".into(),
        );
        push(
            "merge tree",
            CheckOutcome::Ok,
            "not required by the gate".into(),
        );
        return;
    }
    let AnalysisKind::PullRequest(m) = &a.kind else {
        let (o, d) = stale(
            "the analysis was not of a pull request, so it did not consider the target".into(),
        );
        push("target revision", o, d);
        push("merge tree", CheckOutcome::Ok, "not evaluated".into());
        return;
    };
    if &m.target_commit == target {
        push(
            "target revision",
            CheckOutcome::Ok,
            format!("analysed against {target}"),
        );
    } else {
        let (o, d) = stale(format!(
            "analysed against target {} but the target is now {target}",
            m.target_commit
        ));
        push("target revision", o, d);
    }
    match (&subject.prospective_merge_tree, &m.prospective_merge_tree) {
        (None, _) => push("merge tree", CheckOutcome::Ok, "not required".into()),
        (Some(want), Some(got)) if want == got => {
            push(
                "merge tree",
                CheckOutcome::Ok,
                format!("analysed merge {got}"),
            );
        }
        (Some(want), Some(got)) => {
            let (o, d) = stale(format!(
                "analysed merge tree {got} but the merge now produces {want}"
            ));
            push("merge tree", o, d);
        }
        (Some(_), None) => {
            let (o, d) = stale("the analysis did not cover the prospective merge".into());
            push("merge tree", o, d);
        }
    }
}

trait With {
    fn with(self, detail: String) -> (CheckOutcome, String);
}
impl With for CheckOutcome {
    fn with(self, detail: String) -> (CheckOutcome, String) {
        (self, detail)
    }
}

/// Higher wins when several things apply. Everything but `Pass` stops a
/// merge; the order says which reason to lead with.
const fn rank(r: GateResult) -> u8 {
    match r {
        GateResult::Pass => 0,
        GateResult::ReviewRequired => 1,
        GateResult::Fail => 2,
        GateResult::Incomplete => 3,
        GateResult::Stale => 4,
        GateResult::Error => 5,
    }
}

fn explain(e: &Expr, snap: &MetricSnapshot) -> ExprExplanation {
    match e {
        Expr::Condition(c) => ExprExplanation::Condition(condition(c, snap)),
        Expr::All { of } => {
            let of: Vec<_> = of.iter().map(|x| explain(x, snap)).collect();
            let outcome = all(of.iter().map(ExprExplanation::outcome));
            ExprExplanation::All { outcome, of }
        }
        Expr::Any { of } => {
            let of: Vec<_> = of.iter().map(|x| explain(x, snap)).collect();
            let outcome = any(of.iter().map(ExprExplanation::outcome));
            ExprExplanation::Any { outcome, of }
        }
        Expr::Not { of } => {
            let inner = explain(of, snap);
            let outcome = not(inner.outcome());
            ExprExplanation::Not {
                outcome,
                of: Box::new(inner),
            }
        }
        Expr::When { when, then } => {
            let (w, t) = (explain(when, snap), explain(then, snap));
            let outcome = any([not(w.outcome()), t.outcome()].into_iter());
            ExprExplanation::When {
                outcome,
                when: Box::new(w),
                then: Box::new(t),
            }
        }
    }
}

fn condition(c: &Condition, snap: &MetricSnapshot) -> ConditionExplanation {
    let actual = snap.get(&c.metric);
    let outcome = match actual {
        Measurement::Value(v) if c.operator.holds(v, c.value) => Outcome::Met,
        Measurement::Value(_) => Outcome::NotMet,
        Measurement::Unavailable => match c.when_unavailable {
            WhenUnavailable::Fail => Outcome::NotMet,
            WhenUnavailable::Incomplete => Outcome::Unknown,
        },
    };
    ConditionExplanation {
        metric: c.metric.clone(),
        operator: c.operator,
        expected: c.value,
        actual,
        outcome,
    }
}

/// Three-valued (Kleene) logic: a violated operand settles `all`, a met one
/// settles `any`, and "unknown" survives otherwise.
fn all(it: impl Iterator<Item = Outcome>) -> Outcome {
    let mut r = Outcome::Met;
    for o in it {
        match o {
            Outcome::NotMet => return Outcome::NotMet,
            Outcome::Unknown => r = Outcome::Unknown,
            Outcome::Met => {}
        }
    }
    r
}

fn any(it: impl Iterator<Item = Outcome>) -> Outcome {
    let mut r = Outcome::NotMet;
    for o in it {
        match o {
            Outcome::Met => return Outcome::Met,
            Outcome::Unknown => r = Outcome::Unknown,
            Outcome::NotMet => {}
        }
    }
    r
}

const fn not(o: Outcome) -> Outcome {
    match o {
        Outcome::Met => Outcome::NotMet,
        Outcome::NotMet => Outcome::Met,
        Outcome::Unknown => Outcome::Unknown,
    }
}

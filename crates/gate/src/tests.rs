use std::collections::BTreeMap;

use core_model::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, CommitSha, Completeness, EngineStatus,
    IncompleteReason, Measurement, MergeRevisions, MetricSnapshot, RepositoryId, TreeHash,
    METRIC_DEFINITIONS_VERSION,
};

use crate::{
    evaluate, Action, Condition, EngineRun, Evidence, Expr, Gate, GateError, GateResult, Operator,
    Outcome, PolicyChange, PolicyState, Requirements, Rule, Subject, WhenUnavailable,
};

fn sha(c: char) -> CommitSha {
    c.to_string().repeat(40).parse().unwrap()
}

fn tree(c: char) -> TreeHash {
    c.to_string().repeat(40).parse().unwrap()
}

struct Fixture {
    analysis: AnalysisRecord,
    snapshot: MetricSnapshot,
}

impl Fixture {
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            analysis: &self.analysis,
            snapshot: &self.snapshot,
            engines: &[],
        }
    }
}

/// A completed, complete analysis of `commit` with the given metrics.
fn analysed(commit: char, metrics: &[(&str, Option<f64>)]) -> Fixture {
    let mut analysis = AnalysisRecord::requested(
        RepositoryId::new(),
        Some("branch".into()),
        sha(commit),
        AnalysisKind::Commit,
        "cfg".into(),
        "gate".into(),
    );
    analysis.status = AnalysisStatus::Completed;
    analysis.completeness = Completeness::Complete;
    let snapshot = MetricSnapshot {
        analysis_id: analysis.id,
        commit: sha(commit),
        definitions_version: METRIC_DEFINITIONS_VERSION,
        metrics: metrics
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect::<BTreeMap<String, Measurement<f64>>>(),
        complete: true,
    };
    Fixture { analysis, snapshot }
}

fn pull_request(f: &mut Fixture, target: char, merge: Option<char>) {
    f.analysis.kind = AnalysisKind::PullRequest(MergeRevisions {
        target_branch: "main".into(),
        target_commit: sha(target),
        merge_base: sha('0'),
        prospective_merge_tree: merge.map(tree),
    });
}

fn incomplete(f: &mut Fixture) {
    f.analysis.completeness =
        Completeness::Incomplete(vec![IncompleteReason::EngineFailed("ruff".into())]);
    f.snapshot.complete = false;
}

fn subject(commit: char) -> Subject {
    Subject::commit(sha(commit))
}

fn cond(metric: &str, operator: Operator, value: f64) -> Expr {
    Expr::Condition(Condition {
        metric: metric.into(),
        operator,
        value,
        when_unavailable: WhenUnavailable::Incomplete,
    })
}

fn rule(id: &str, requirement: Expr, action: Action) -> Rule {
    Rule {
        id: id.into(),
        description: format!("rule {id}"),
        requirement,
        action,
        origin: "test policy".into(),
    }
}

fn gate(rules: Vec<Rule>) -> Gate {
    Gate {
        name: "test".into(),
        requirements: Requirements::default(),
        required_engines: vec![],
        rules,
    }
}

/// new critical findings must be 0, new-code coverage at least 80.
fn standard() -> Gate {
    gate(vec![
        rule(
            "no-new-critical",
            cond("findings.new.critical", Operator::Equals, 0.0),
            Action::Fail,
        ),
        rule(
            "coverage",
            cond("coverage.new_code", Operator::GreaterThanOrEqual, 80.0),
            Action::Fail,
        ),
    ])
}

const GOOD: &[(&str, Option<f64>)] = &[
    ("findings.new.critical", Some(0.0)),
    ("coverage.new_code", Some(91.5)),
];
const BAD: &[(&str, Option<f64>)] = &[
    ("findings.new.critical", Some(2.0)),
    ("coverage.new_code", Some(91.5)),
];

// ---- the basic verdicts -----------------------------------------------------

#[test]
fn passing_analysis_passes_and_authorises_only_its_subject() {
    let f = analysed('a', GOOD);
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Pass, "{:?}", r.explain());
    assert!(r.explain().is_empty());
    assert!(r.authorises(&subject('a')));
    assert!(
        !r.authorises(&subject('b')),
        "a pass is for one commit only"
    );
    assert_eq!(r.analysis_id, f.analysis.id);
    assert_eq!(r.gate_digest, standard().digest());
}

#[test]
fn a_violated_condition_fails_and_explains_actual_expected_and_policy() {
    let f = analysed('a', BAD);
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Fail);
    assert!(!r.authorises(&subject('a')));
    let bad = r.rules.iter().find(|x| x.id == "no-new-critical").unwrap();
    assert_eq!(bad.outcome, Outcome::NotMet);
    assert_eq!(bad.origin, "test policy");
    let crate::ExprExplanation::Condition(c) = &bad.explanation else {
        panic!()
    };
    assert_eq!((c.expected, c.actual), (0.0, Measurement::Value(2.0)));
    assert_eq!(
        bad.explanation.metrics(),
        ["findings.new.critical"],
        "traceable to its metric"
    );
    assert!(
        r.explain().iter().any(|l| l.contains("no-new-critical")),
        "{:?}",
        r.explain()
    );
    assert_eq!(
        r.rules.iter().find(|x| x.id == "coverage").unwrap().outcome,
        Outcome::Met
    );
}

#[test]
fn missing_coverage_is_never_a_pass() {
    let f = analysed(
        'a',
        &[
            ("findings.new.critical", Some(0.0)),
            ("coverage.new_code", None),
        ],
    );
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Incomplete);
    assert!(!r.authorises(&subject('a')));
    let cov = r.rules.iter().find(|x| x.id == "coverage").unwrap();
    assert_eq!(cov.outcome, Outcome::Unknown);

    // An absent metric is the same as an unavailable one.
    let f = analysed('a', &[("findings.new.critical", Some(0.0))]);
    assert_eq!(
        evaluate(&standard(), &subject('a'), f.evidence()).result,
        GateResult::Incomplete
    );

    // A gate may choose to treat it as failing instead; never as passing.
    let mut g = standard();
    g.rules[1].requirement = Expr::Condition(Condition {
        metric: "coverage.new_code".into(),
        operator: Operator::GreaterThanOrEqual,
        value: 80.0,
        when_unavailable: WhenUnavailable::Fail,
    });
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Fail
    );
}

#[test]
fn zero_is_not_the_same_as_unavailable() {
    let f = analysed(
        'a',
        &[
            ("findings.new.critical", Some(0.0)),
            ("coverage.new_code", Some(0.0)),
        ],
    );
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(
        r.result,
        GateResult::Fail,
        "0% coverage is a measured failure"
    );
}

#[test]
fn a_failed_required_analyser_cannot_produce_a_pass() {
    let mut f = analysed('a', GOOD);
    incomplete(&mut f);
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Incomplete);
    assert!(!r.authorises(&subject('a')));
    assert!(r.explain().iter().any(|l| l.contains("completeness")));
    // The rules are still evaluated and explained.
    assert_eq!(r.rules.len(), 2);

    // Even a gate that does not insist on completeness cannot be fooled by
    // numbers that happen to look fine when it does insist.
    let mut lenient = standard();
    lenient.requirements.require_complete_analysis = false;
    assert_eq!(
        evaluate(&lenient, &subject('a'), f.evidence()).result,
        GateResult::Pass
    );
}

#[test]
fn analysis_in_progress_or_failed_is_not_a_pass() {
    for (status, expect) in [
        (AnalysisStatus::Requested, GateResult::Incomplete),
        (AnalysisStatus::Running, GateResult::Incomplete),
        (AnalysisStatus::Cancelled, GateResult::Incomplete),
        (AnalysisStatus::Failed, GateResult::Error),
    ] {
        let mut f = analysed('a', GOOD);
        f.analysis.status = status;
        assert_eq!(
            evaluate(&standard(), &subject('a'), f.evidence()).result,
            expect,
            "{status:?}"
        );
    }
    let mut f = analysed('a', GOOD);
    f.analysis.status = AnalysisStatus::Failed;
    let mut g = standard();
    g.requirements.fail_on_analysis_error = false;
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Incomplete
    );
}

// ---- actions ----------------------------------------------------------------

#[test]
fn actions_decide_what_a_violation_does() {
    let f = analysed('a', BAD);
    let mk = |action| {
        gate(vec![rule(
            "r",
            cond("findings.new.critical", Operator::Equals, 0.0),
            action,
        )])
    };
    assert_eq!(
        evaluate(&mk(Action::Fail), &subject('a'), f.evidence()).result,
        GateResult::Fail
    );
    assert_eq!(
        evaluate(&mk(Action::RequireReview), &subject('a'), f.evidence()).result,
        GateResult::ReviewRequired
    );
    for a in [Action::Warn, Action::Report] {
        let r = evaluate(&mk(a), &subject('a'), f.evidence());
        assert_eq!(r.result, GateResult::Pass, "{a:?} does not block");
        assert_eq!(r.rules[0].outcome, Outcome::NotMet, "but it is still shown");
        assert!(!r.explain().is_empty());
    }
}

#[test]
fn a_hard_failure_outranks_a_review_request_and_incomplete_outranks_both() {
    let g = gate(vec![
        rule(
            "review",
            cond("findings.new.high", Operator::Equals, 0.0),
            Action::RequireReview,
        ),
        rule(
            "hard",
            cond("findings.new.critical", Operator::Equals, 0.0),
            Action::Fail,
        ),
    ]);
    let f = analysed(
        'a',
        &[
            ("findings.new.high", Some(3.0)),
            ("findings.new.critical", Some(1.0)),
        ],
    );
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Fail
    );
    let only_review = analysed(
        'a',
        &[
            ("findings.new.high", Some(3.0)),
            ("findings.new.critical", Some(0.0)),
        ],
    );
    assert_eq!(
        evaluate(&g, &subject('a'), only_review.evidence()).result,
        GateResult::ReviewRequired
    );
    let unknown = analysed('a', &[("findings.new.high", Some(3.0))]);
    assert_eq!(
        evaluate(&g, &subject('a'), unknown.evidence()).result,
        GateResult::Incomplete
    );
}

#[test]
fn an_undecidable_advisory_rule_does_not_block() {
    let g = gate(vec![
        rule(
            "must",
            cond("findings.new.critical", Operator::Equals, 0.0),
            Action::Fail,
        ),
        rule(
            "nice",
            cond("coverage.branch", Operator::GreaterThanOrEqual, 70.0),
            Action::Warn,
        ),
    ]);
    let f = analysed('a', &[("findings.new.critical", Some(0.0))]);
    let r = evaluate(&g, &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Pass);
    assert_eq!(r.rules[1].outcome, Outcome::Unknown);
}

// ---- freshness: the mandatory scenarios ---------------------------------------

#[test]
fn an_older_successful_analysis_cannot_authorise_a_newer_commit() {
    let old = analysed('a', GOOD);
    assert_eq!(
        evaluate(&standard(), &subject('a'), old.evidence()).result,
        GateResult::Pass
    );
    let r = evaluate(&standard(), &subject('b'), old.evidence());
    assert_eq!(r.result, GateResult::Stale);
    assert!(!r.authorises(&subject('b')));
    assert!(
        r.rules.is_empty(),
        "numbers about another commit are not offered as an answer"
    );
    assert!(r.explain().iter().any(|l| l.contains("source revision")));
}

#[test]
fn branch_a_failure_and_branch_b_success_are_independent() {
    // 1. Branch A is analysed and fails.
    let a = analysed('a', BAD);
    let report_a = evaluate(&standard(), &subject('a'), a.evidence());
    assert_eq!(report_a.result, GateResult::Fail);

    // 2. Branch B is analysed and passes.
    let b = analysed('b', GOOD);
    let report_b = evaluate(&standard(), &subject('b'), b.evidence());
    assert_eq!(report_b.result, GateResult::Pass);

    // 3. Branch A remains failed, however often it is judged and whatever else exists.
    assert_eq!(
        evaluate(&standard(), &subject('a'), a.evidence()).result,
        GateResult::Fail
    );
    assert!(!report_a.authorises(&subject('a')));

    // 4. B's success cannot authorise A: neither as a held report ...
    assert!(report_b.authorises(&subject('b')));
    assert!(!report_b.authorises(&subject('a')));
    // ... nor by presenting B's evidence for A's merge.
    let forced = evaluate(&standard(), &subject('a'), b.evidence());
    assert_eq!(forced.result, GateResult::Stale);
    assert!(!forced.authorises(&subject('a')));

    // 5. A new commit on either branch needs its own analysis.
    for old in [&a, &b] {
        let next = evaluate(&standard(), &subject('c'), old.evidence());
        assert_eq!(next.result, GateResult::Stale);
        assert!(!next.authorises(&subject('c')));
    }
    let c = analysed('c', GOOD);
    assert!(evaluate(&standard(), &subject('c'), c.evidence()).authorises(&subject('c')));
}

#[test]
fn a_moved_target_invalidates_a_pull_request_pass() {
    let mut f = analysed('a', GOOD);
    pull_request(&mut f, 'd', Some('e'));
    let subj = |target, merge| Subject {
        target_commit: Some(sha(target)),
        prospective_merge_tree: Some(tree(merge)),
        ..subject('a')
    };
    let ok = evaluate(&standard(), &subj('d', 'e'), f.evidence());
    assert_eq!(ok.result, GateResult::Pass, "{:?}", ok.explain());
    assert!(ok.authorises(&subj('d', 'e')));

    // The target branch moved on.
    let moved = evaluate(&standard(), &subj('f', 'e'), f.evidence());
    assert_eq!(moved.result, GateResult::Stale);
    assert!(!ok.authorises(&subj('f', 'e')));

    // The same target, but the merge now produces a different tree.
    let remerged = evaluate(&standard(), &subj('d', '9'), f.evidence());
    assert_eq!(remerged.result, GateResult::Stale);
    assert!(remerged.explain().iter().any(|l| l.contains("merge tree")));
}

#[test]
fn an_analysis_that_never_considered_the_target_cannot_authorise_a_merge() {
    let subj = Subject {
        target_commit: Some(sha('d')),
        prospective_merge_tree: Some(tree('e')),
        ..subject('a')
    };
    // A plain branch analysis.
    let plain = analysed('a', GOOD);
    assert_eq!(
        evaluate(&standard(), &subj, plain.evidence()).result,
        GateResult::Stale
    );
    // A pull request analysis whose merge was not analysed (conflict, or skipped).
    let mut unmerged = analysed('a', GOOD);
    pull_request(&mut unmerged, 'd', None);
    assert_eq!(
        evaluate(&standard(), &subj, unmerged.evidence()).result,
        GateResult::Stale
    );
    // Without a merge-tree requirement the target alone suffices.
    let target_only = Subject {
        prospective_merge_tree: None,
        ..subj.clone()
    };
    assert_eq!(
        evaluate(&standard(), &target_only, unmerged.evidence()).result,
        GateResult::Pass
    );
}

#[test]
fn a_gate_can_waive_freshness_only_explicitly() {
    let old = analysed('a', GOOD);
    let mut g = standard();
    g.requirements.require_current_source_commit = false;
    let r = evaluate(&g, &subject('b'), old.evidence());
    assert_eq!(r.result, GateResult::Pass);
    assert!(r
        .checks
        .iter()
        .any(|c| c.detail.contains("not required by the gate")));
    // ... and the waiver shows in the digest, so it is a visible policy change.
    assert_ne!(g.digest(), standard().digest());
}

// ---- integrity ----------------------------------------------------------------

#[test]
fn inconsistent_evidence_is_an_error() {
    let g = standard();
    // Snapshot from another analysis of the same commit.
    let mut f = analysed('a', GOOD);
    f.snapshot.analysis_id = analysed('a', GOOD).analysis.id;
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Error
    );
    // Snapshot of another commit.
    let mut f = analysed('a', GOOD);
    f.snapshot.commit = sha('b');
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Error
    );
    // Snapshot claims completeness the analysis does not have.
    let mut f = analysed('a', GOOD);
    f.analysis.completeness = Completeness::Unknown;
    let r = evaluate(&g, &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Error);
    assert!(r.rules.is_empty());
    // Unknown metric definitions.
    let mut f = analysed('a', GOOD);
    f.snapshot.definitions_version = 99;
    assert_eq!(
        evaluate(&g, &subject('a'), f.evidence()).result,
        GateResult::Error
    );
}

#[test]
fn error_outranks_stale_and_stale_outranks_incomplete() {
    let mut f = analysed('a', GOOD);
    incomplete(&mut f);
    assert_eq!(
        evaluate(&standard(), &subject('b'), f.evidence()).result,
        GateResult::Stale
    );
    f.snapshot.commit = sha('c');
    assert_eq!(
        evaluate(&standard(), &subject('b'), f.evidence()).result,
        GateResult::Error
    );
}

#[test]
fn an_invalid_gate_is_an_error_not_a_pass() {
    let f = analysed('a', GOOD);
    let typo = gate(vec![rule(
        "r",
        cond("coverage.new-code", Operator::GreaterThan, 1.0),
        Action::Fail,
    )]);
    let r = evaluate(&typo, &subject('a'), f.evidence());
    assert_eq!(r.result, GateResult::Error);
    assert!(r.explain().iter().any(|l| l.contains("unknown metric")));
    let empty = gate(vec![]);
    assert_eq!(
        evaluate(&empty, &subject('a'), f.evidence()).result,
        GateResult::Error
    );
}

// ---- logic ---------------------------------------------------------------------

fn outcome(e: Expr, metrics: &[(&str, Option<f64>)]) -> Outcome {
    let f = analysed('a', metrics);
    let g = gate(vec![rule("r", e, Action::Warn)]);
    evaluate(&g, &subject('a'), f.evidence()).rules[0].outcome
}

#[test]
fn three_valued_logic_does_not_let_unknown_pass() {
    let yes = || cond("findings.total", Operator::Equals, 1.0);
    let no = || cond("findings.total", Operator::Equals, 2.0);
    let unknown = || cond("coverage.line", Operator::Equals, 1.0);
    let m: &[(&str, Option<f64>)] = &[("findings.total", Some(1.0))];
    let all = |v| Expr::All { of: v };
    let any = |v| Expr::Any { of: v };

    assert_eq!(outcome(all(vec![yes(), yes()]), m), Outcome::Met);
    assert_eq!(outcome(all(vec![yes(), unknown()]), m), Outcome::Unknown);
    assert_eq!(
        outcome(all(vec![no(), unknown()]), m),
        Outcome::NotMet,
        "a violation settles it"
    );
    assert_eq!(outcome(any(vec![no(), no()]), m), Outcome::NotMet);
    assert_eq!(outcome(any(vec![no(), unknown()]), m), Outcome::Unknown);
    assert_eq!(
        outcome(any(vec![yes(), unknown()]), m),
        Outcome::Met,
        "a met operand settles it"
    );
    assert_eq!(
        outcome(
            Expr::Not {
                of: Box::new(yes())
            },
            m
        ),
        Outcome::NotMet
    );
    assert_eq!(outcome(Expr::Not { of: Box::new(no()) }, m), Outcome::Met);
    assert_eq!(
        outcome(
            Expr::Not {
                of: Box::new(unknown())
            },
            m
        ),
        Outcome::Unknown,
        "not(unknown) is not a pass"
    );
}

#[test]
fn conditional_rules_apply_only_when_their_premise_holds() {
    let m: &[(&str, Option<f64>)] = &[
        ("source.lines", Some(500.0)),
        ("coverage.line", Some(40.0)),
        ("findings.total", Some(0.0)),
    ];
    let when = |premise: Expr, then: Expr| Expr::When {
        when: Box::new(premise),
        then: Box::new(then),
    };
    let big = || cond("source.lines", Operator::GreaterThan, 100.0);
    let small = || cond("source.lines", Operator::LessThan, 100.0);
    let covered = || cond("coverage.line", Operator::GreaterThanOrEqual, 80.0);

    assert_eq!(
        outcome(when(big(), covered()), m),
        Outcome::NotMet,
        "big code must be covered"
    );
    assert_eq!(
        outcome(when(small(), covered()), m),
        Outcome::Met,
        "premise false: vacuously met"
    );
    // Premise unknown, conclusion violated: cannot say.
    let unknown_premise = cond("coverage.function", Operator::Equals, 1.0);
    assert_eq!(
        outcome(when(unknown_premise, covered()), m),
        Outcome::Unknown
    );
    // Premise unknown, conclusion met: met whatever the premise.
    let ok = cond("findings.total", Operator::Equals, 0.0);
    let unknown_premise = cond("coverage.function", Operator::Equals, 1.0);
    assert_eq!(outcome(when(unknown_premise, ok), m), Outcome::Met);
}

#[test]
fn operators() {
    let m: &[(&str, Option<f64>)] = &[("findings.total", Some(5.0))];
    let check = |op, v| outcome(cond("findings.total", op, v), m) == Outcome::Met;
    assert!(check(Operator::Equals, 5.0) && !check(Operator::Equals, 5.5));
    assert!(check(Operator::NotEquals, 4.0) && !check(Operator::NotEquals, 5.0));
    assert!(check(Operator::LessThan, 6.0) && !check(Operator::LessThan, 5.0));
    assert!(check(Operator::LessThanOrEqual, 5.0) && !check(Operator::LessThanOrEqual, 4.0));
    assert!(check(Operator::GreaterThan, 4.0) && !check(Operator::GreaterThan, 5.0));
    assert!(check(Operator::GreaterThanOrEqual, 5.0) && !check(Operator::GreaterThanOrEqual, 6.0));
    // Percentages from floating point arithmetic.
    let m: &[(&str, Option<f64>)] = &[("coverage.line", Some(79.999_999_999_9))];
    assert_eq!(
        outcome(cond("coverage.line", Operator::GreaterThanOrEqual, 80.0), m),
        Outcome::Met,
        "rounding noise does not fail a gate"
    );
}

// ---- validation, serialisation, determinism ------------------------------------

#[test]
fn validation_reports_every_problem() {
    let g = Gate {
        name: " ".into(),
        requirements: Requirements::default(),
        required_engines: vec![],
        rules: vec![
            rule("a", cond("nope", Operator::Equals, 1.0), Action::Fail),
            rule(
                "a",
                cond("coverage.line", Operator::Equals, f64::NAN),
                Action::Fail,
            ),
            rule("", Expr::All { of: vec![] }, Action::Fail),
            rule(
                "deep",
                (0..40).fold(cond("coverage.line", Operator::Equals, 1.0), |e, _| {
                    Expr::Not { of: Box::new(e) }
                }),
                Action::Fail,
            ),
        ],
    };
    let errs = g.validate();
    assert!(errs.contains(&GateError::NoName));
    assert!(errs.contains(&GateError::DuplicateRule("a".into())));
    assert!(errs.contains(&GateError::EmptyRuleId));
    assert!(errs
        .iter()
        .any(|e| matches!(e, GateError::UnknownMetric { metric, .. } if metric == "nope")));
    assert!(errs
        .iter()
        .any(|e| matches!(e, GateError::NotFinite { .. })));
    assert!(errs
        .iter()
        .any(|e| matches!(e, GateError::NoOperands { .. })));
    assert!(errs.iter().any(|e| matches!(e, GateError::TooDeep { .. })));
    assert!(gate(vec![]).validate().contains(&GateError::NoRules));
    assert!(standard().validate().is_empty());
}

#[test]
fn gates_round_trip_through_json_and_reject_typos() {
    let g = standard();
    let json = serde_json::to_string(&g).unwrap();
    assert_eq!(serde_json::from_str::<Gate>(&json).unwrap(), g);
    assert!(json.contains("\"operator\":\"greater_than_or_equal\""));

    // A misspelt key must not silently drop a condition's meaning.
    let typo = json.replace("\"value\"", "\"valeu\"");
    assert!(serde_json::from_str::<Gate>(&typo).is_err());
    let typo = json.replace("\"requirement\"", "\"requirment\"");
    assert!(serde_json::from_str::<Gate>(&typo).is_err());
    // Requirements default to strict when omitted.
    let minimal = r#"{"name":"g","rules":[]}"#;
    assert_eq!(
        serde_json::from_str::<Gate>(minimal).unwrap().requirements,
        Requirements::default()
    );
    assert!(Requirements::default().require_complete_analysis);
}

#[test]
fn evaluation_is_deterministic_and_the_digest_tracks_the_policy() {
    let f = analysed('a', BAD);
    let a = evaluate(&standard(), &subject('a'), f.evidence());
    let b = evaluate(&standard(), &subject('a'), f.evidence());
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
    let mut weaker = standard();
    weaker.rules[0].requirement = cond("findings.new.critical", Operator::LessThanOrEqual, 5.0);
    assert_ne!(
        weaker.digest(),
        standard().digest(),
        "loosening a threshold changes the digest"
    );
    assert_eq!(
        evaluate(&weaker, &subject('a'), f.evidence()).result,
        GateResult::Pass
    );
    assert_ne!(
        evaluate(&weaker, &subject('a'), f.evidence()).gate_digest,
        a.gate_digest
    );
}

#[test]
fn reports_serialise_for_the_api_and_audit_log() {
    let f = analysed('a', BAD);
    let r = evaluate(&standard(), &subject('a'), f.evidence());
    let j: serde_json::Value = serde_json::to_value(&r).unwrap();
    assert_eq!(j["result"], "FAIL");
    assert_eq!(j["rules"][0]["explanation"]["type"], "condition");
    assert_eq!(j["rules"][0]["outcome"], "not_met");
    assert_eq!(j["analysed_commit"], "a".repeat(40));
}

// ---- required analysers ---------------------------------------------------------

fn runs(entries: &[(&str, EngineStatus)]) -> Vec<EngineRun> {
    entries
        .iter()
        .map(|(e, s)| EngineRun {
            engine: (*e).to_owned(),
            status: s.clone(),
        })
        .collect()
}

fn with_engines(f: &Fixture, engines: &[EngineRun]) -> GateResult {
    let mut g = standard();
    g.required_engines = vec!["gitleaks".into(), "ruff".into()];
    let ev = Evidence {
        analysis: &f.analysis,
        snapshot: &f.snapshot,
        engines,
    };
    evaluate(&g, &subject('a'), ev).result
}

#[test]
fn required_engines_must_have_run_regardless_of_what_the_scan_called_complete() {
    use core_model::EngineStatus as S;
    let f = analysed('a', GOOD); // the scan itself says Complete
    assert_eq!(
        with_engines(
            &f,
            &runs(&[("gitleaks", S::Performed), ("ruff", S::Cached)])
        ),
        GateResult::Pass
    );
    // Not applicable is not a failure.
    assert_eq!(
        with_engines(
            &f,
            &runs(&[
                ("gitleaks", S::Performed),
                ("ruff", S::Skipped("no python".into()))
            ])
        ),
        GateResult::Pass
    );
    // Absent: the scan was run without it, and called itself complete.
    assert_eq!(
        with_engines(&f, &runs(&[("gitleaks", S::Performed)])),
        GateResult::Incomplete
    );
    assert_eq!(with_engines(&f, &[]), GateResult::Incomplete);
    // Broken in every way.
    for bad in [
        S::Failed("x".into()),
        S::Unavailable("x".into()),
        S::TimedOut,
    ] {
        assert_eq!(
            with_engines(
                &f,
                &runs(&[("gitleaks", S::Performed), ("ruff", bad.clone())])
            ),
            GateResult::Incomplete,
            "{bad:?}"
        );
    }
}

#[test]
fn engine_strictness_can_be_relaxed_only_through_the_gate() {
    use core_model::EngineStatus as S;
    let f = analysed('a', GOOD);
    let mut g = standard();
    g.required_engines = vec!["ruff".into()];
    let ev = |e: &'static [EngineRun]| Evidence {
        analysis: &f.analysis,
        snapshot: &f.snapshot,
        engines: e,
    };
    let failed = Box::leak(Box::new(runs(&[("ruff", S::Failed("boom".into()))])));
    assert_eq!(
        evaluate(&g, &subject('a'), ev(failed)).result,
        GateResult::Incomplete
    );
    g.requirements.fail_on_engine_error = false;
    assert_eq!(
        evaluate(&g, &subject('a'), ev(failed)).result,
        GateResult::Pass
    );
    assert_eq!(
        evaluate(&g, &subject('a'), ev(&[])).result,
        GateResult::Incomplete,
        "still missing"
    );
    g.requirements.fail_on_missing_results = false;
    assert_eq!(
        evaluate(&g, &subject('a'), ev(&[])).result,
        GateResult::Pass
    );
}

// ---- policy files, merge conflicts -----------------------------------------------------

fn paths(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| (*s).to_owned()).collect()
}

fn with_policy(change: PolicyChange, problem: Option<&str>) -> Subject {
    Subject {
        policy: PolicyState {
            change,
            target_policy_problem: problem.map(str::to_owned),
        },
        ..subject('a')
    }
}

#[test]
fn changed_paths_are_classified_as_policy_only_mixed_or_none() {
    assert_eq!(
        PolicyChange::classify(&paths(&["src/a.py"])),
        PolicyChange::None
    );
    assert_eq!(PolicyChange::classify(&[]), PolicyChange::None);
    assert_eq!(
        PolicyChange::classify(&paths(&[".periscope/repo.yaml"])),
        PolicyChange::PolicyOnly {
            paths: paths(&[".periscope/repo.yaml"])
        }
    );
    assert!(matches!(
        PolicyChange::classify(&paths(&[".periscope/repo.yaml", "src/a.py"])),
        PolicyChange::Mixed { other_files: 1, .. }
    ));
    // The whole directory is policy, including files that do not exist yet.
    assert!(matches!(
        PolicyChange::classify(&paths(&[".periscope/suppressions.json"])),
        PolicyChange::PolicyOnly { .. }
    ));
    // Case and a leading ./ do not hide it.
    for p in [
        ".Periscope/repo.yaml",
        ".PERISCOPE/x",
        "./.periscope/repo.yaml",
    ] {
        assert!(
            matches!(
                PolicyChange::classify(&paths(&[p])),
                PolicyChange::PolicyOnly { .. }
            ),
            "{p}"
        );
    }
    // Lookalikes are not.
    for p in [
        ".periscope-old/x",
        "docs/.periscope/repo.yaml",
        ".periscopes",
        "periscope/repo.yaml",
    ] {
        assert_eq!(
            PolicyChange::classify(&paths(&[p])),
            PolicyChange::None,
            "{p}"
        );
    }
}

#[test]
fn a_policy_only_change_needs_review_and_skips_the_quality_gate() {
    // The metrics would fail the gate; they are not looked at.
    let f = analysed('a', BAD);
    let subj = with_policy(
        PolicyChange::PolicyOnly {
            paths: paths(&[".periscope/repo.yaml"]),
        },
        None,
    );
    let r = evaluate(&standard(), &subj, f.evidence());
    assert_eq!(r.result, GateResult::ReviewRequired);
    assert!(r.rules.is_empty(), "the quality gate does not apply");
    assert!(!r.authorises(&subj), "only a pass authorises");
    assert!(
        r.explain().iter().any(|l| l.contains("manual approval")),
        "{:?}",
        r.explain()
    );

    // It does not even need the analysis to be complete.
    let mut g = analysed('a', GOOD);
    incomplete(&mut g);
    assert_eq!(
        evaluate(&standard(), &subj, g.evidence()).result,
        GateResult::ReviewRequired
    );

    // But the verdict is still for the right commit and sound evidence.
    let stale = analysed('b', GOOD);
    assert_eq!(
        evaluate(&standard(), &subj, stale.evidence()).result,
        GateResult::Stale
    );
    let mut broken = analysed('a', GOOD);
    broken.snapshot.commit = sha('c');
    assert_eq!(
        evaluate(&standard(), &subj, broken.evidence()).result,
        GateResult::Error
    );
}

#[test]
fn policy_changed_together_with_code_fails_and_cannot_be_approved() {
    let f = analysed('a', GOOD);
    let subj = with_policy(
        PolicyChange::Mixed {
            policy_paths: paths(&[".periscope/repo.yaml"]),
            other_files: 3,
        },
        None,
    );
    let r = evaluate(&standard(), &subj, f.evidence());
    assert_eq!(
        r.result,
        GateResult::Fail,
        "even though every metric is fine"
    );
    assert!(!r.authorises(&subj));
    assert!(r
        .explain()
        .iter()
        .any(|l| l.contains("pull request of its own")));
    assert_eq!(r.rules.len(), 2, "the rules are still shown");
}

#[test]
fn an_unusable_target_policy_can_never_pass() {
    let f = analysed('a', GOOD);
    let subj = with_policy(PolicyChange::None, Some("line 3: bad yaml"));
    let r = evaluate(&standard(), &subj, f.evidence());
    assert_eq!(r.result, GateResult::ReviewRequired);
    assert!(r.explain().iter().any(|l| l.contains("bad yaml")));
    // A genuine violation still outranks the review request.
    let bad = analysed('a', BAD);
    assert_eq!(
        evaluate(&standard(), &subj, bad.evidence()).result,
        GateResult::Fail
    );
}

#[test]
fn a_pull_request_that_does_not_merge_cleanly_fails() {
    let mut f = analysed('a', GOOD);
    pull_request(&mut f, 'd', None);
    let subj = Subject {
        target_commit: Some(sha('d')),
        merge_conflicts: true,
        ..subject('a')
    };
    let r = evaluate(&standard(), &subj, f.evidence());
    assert_eq!(r.result, GateResult::Fail);
    assert!(r
        .explain()
        .iter()
        .any(|l| l.contains("does not merge cleanly")));
    // The same without conflicts passes.
    let ok = Subject {
        merge_conflicts: false,
        ..subj
    };
    assert_eq!(
        evaluate(&standard(), &ok, f.evidence()).result,
        GateResult::Pass
    );
}

#[test]
fn without_a_gate_a_policy_change_is_still_judged_and_nothing_else_passes() {
    let (id, c) = (analysed('a', GOOD).analysis.id, sha('a'));
    let only = with_policy(
        PolicyChange::PolicyOnly {
            paths: paths(&[".periscope/repo.yaml"]),
        },
        None,
    );
    let r = crate::GateReport::without_gate(&only, id, &c, "no policy applies");
    assert_eq!(r.result, GateResult::ReviewRequired);
    let mixed = with_policy(
        PolicyChange::Mixed {
            policy_paths: paths(&[".periscope/repo.yaml"]),
            other_files: 1,
        },
        None,
    );
    assert_eq!(
        crate::GateReport::without_gate(&mixed, id, &c, "x").result,
        GateResult::Fail
    );
    let plain = with_policy(PolicyChange::None, Some("unparseable"));
    let r = crate::GateReport::without_gate(&plain, id, &c, "no usable policy");
    assert_eq!(r.result, GateResult::Error);
    assert!(!r.authorises(&plain));
}

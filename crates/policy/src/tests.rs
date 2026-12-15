use std::collections::BTreeMap;

use core_model::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, Category, CommitSha, Completeness, Date,
    EngineStatus, Measurement, MetricSnapshot, RepositoryId, Severity, METRIC_DEFINITIONS_VERSION,
};
use periscope_gate::{evaluate, Action, EngineRun, Evidence, GateResult, Subject};

use crate::{resolve, suppression_limits, BaselineSpec, Policy, PolicyError, ResolveContext};

const ORG: &str = r"
version: 1
name: acme-org
analysis:
  required: [gitleaks, ruff]
  fail-on-engine-error: true
  fail-on-missing-results: true
baseline:
  type: target-branch
quality-gate:
  conditions:
    - id: no-new-critical
      description: no new critical findings
      mandatory: true
      metric: findings.new.critical
      operator: equals
      value: 0
    - id: coverage
      description: new code is tested
      mandatory: true
      metric: coverage.new_code
      operator: greater_than_or_equal
      value: 80
    - id: duplication
      metric: duplication.density
      operator: less_than_or_equal
      value: 3
      action: warn
merge:
  require-current-source-commit: true
  require-current-target-commit: true
  require-complete-analysis: true
  fail-on-analysis-error: true
";

fn org() -> Policy {
    Policy::from_yaml(ORG, "org").unwrap()
}

fn repo(yaml: &str) -> Policy {
    Policy::from_yaml(yaml, "repo").unwrap()
}

fn ctx(today: &str) -> ResolveContext<'static> {
    ResolveContext {
        repository: "acme/payments",
        today: today.parse().unwrap(),
    }
}

fn rule_ids(r: &crate::Resolved) -> Vec<&str> {
    r.gate.rules.iter().map(|x| x.id.as_str()).collect()
}

// ---- parsing ----------------------------------------------------------------------

#[test]
fn a_policy_parses_into_rules_and_settings() {
    let p = org();
    assert_eq!(p.name, "acme-org");
    assert_eq!(p.rules.len(), 3);
    assert!(p.rules[0].mandatory && p.rules[1].mandatory && !p.rules[2].mandatory);
    assert_eq!(p.rules[2].rule.action, Action::Warn);
    assert_eq!(
        p.rules[0].rule.action,
        Action::Fail,
        "fail is the default action"
    );
    assert_eq!(p.analysis.required, ["gitleaks", "ruff"]);
    assert_eq!(p.baseline, Some(BaselineSpec::TargetBranch));
    assert_eq!(p.source_sha256.len(), 64);
}

#[test]
fn composites_and_alternative_spellings_parse() {
    let p = repo(
        r"
version: 1
quality-gate:
  conditions:
    - id: sized
      action: require-review
      when:
        metric: source.lines
        operator: greater_than
        value: 1000
      then:
        all:
          - metric: coverage.line
            operator: greater_than_or_equal
            value: 70
            when-unavailable: fail
          - not:
              metric: findings.new.high
              operator: greater_than
              value: 0
",
    );
    assert_eq!(p.rules[0].rule.action, Action::RequireReview);
    assert!(matches!(
        p.rules[0].rule.requirement,
        periscope_gate::Expr::When { .. }
    ));
    assert_eq!(p.name, "repo", "named after its source when it has no name");
}

#[test]
fn baselines() {
    let ok = |b: &str| {
        Policy::from_yaml(&format!("version: 1\nbaseline:\n{b}"), "p").map(|p| p.baseline)
    };
    assert_eq!(
        ok("  type: merge-base").unwrap(),
        Some(BaselineSpec::MergeBase)
    );
    assert_eq!(
        ok("  type: revision\n  ref: v1.2.0").unwrap(),
        Some(BaselineSpec::Revision("v1.2.0".into()))
    );
    assert!(
        ok("  type: revision").is_err(),
        "a revision baseline needs a ref"
    );
    assert!(ok("  type: target-branch\n  ref: x").is_err());
    assert!(ok("  type: yesterday").is_err());
}

fn err(yaml: &str) -> String {
    Policy::from_yaml(yaml, "p.yaml").unwrap_err().to_string()
}

#[test]
fn mistakes_are_rejected_with_a_useful_message() {
    // Unknown keys: a typo must not silently drop a condition.
    assert!(err("version: 1\nqualty-gate: {}").contains("qualty-gate"));
    let e = err("version: 1\nquality-gate:\n  conditions:\n    - id: a\n      metric: coverage.line\n      operater: equals\n      value: 1\n");
    assert!(e.contains("operater"), "{e}");
    // Bad YAML carries a position.
    let e = Policy::from_yaml("version: 1\nquality-gate: [\n", "p.yaml").unwrap_err();
    assert!(
        matches!(e, PolicyError::Yaml { line: Some(_), .. }),
        "{e:?}"
    );
    assert!(e.to_string().starts_with("p.yaml: "));
    // Version.
    assert!(err("version: 2").contains("unsupported policy version 2"));
    assert!(err("name: x").contains("version"));
    // Rule problems name the rule.
    let rule = |body: &str| {
        err(&format!(
            "version: 1\nquality-gate:\n  conditions:\n    - id: r1\n{body}"
        ))
    };
    assert!(rule("      metric: coverage.line\n      value: 1\n").contains("operator"));
    assert!(rule("      metric: coverage.line\n      operator: equals\n").contains("value"));
    assert!(
        rule("      metric: coverage.line\n      operator: roughly\n      value: 1\n")
            .contains("operator")
    );
    assert!(rule("      metric: coverage.line\n      operator: equals\n      value: 1\n      action: panic\n").contains("action"));
    assert!(rule("      description: nothing\n").contains("needs one of"));
    assert!(rule(
        "      metric: coverage.line\n      operator: equals\n      value: 1\n      all: []\n"
    )
    .contains("more than one"));
    assert!(rule(
        "      when:\n        metric: coverage.line\n        operator: equals\n        value: 1\n"
    )
    .contains("go together"));
    assert!(rule("      not:\n        id: inner\n        metric: coverage.line\n        operator: equals\n        value: 1\n").contains("only valid on a top-level"));
    assert!(rule("      all:\n        - metric: coverage.line\n          operator: equals\n          value: 1\n      value: 3\n").contains("does not belong"));
    // Metric names are checked at load time.
    let e = rule("      metric: coverage.new-code\n      operator: equals\n      value: 1\n");
    assert!(e.contains("unknown metric"), "{e}");
    // Ids.
    assert!(err("version: 1\nquality-gate:\n  conditions:\n    - metric: coverage.line\n      operator: equals\n      value: 1\n").contains("needs an `id`"));
    let dup = "    - id: a\n      metric: coverage.line\n      operator: equals\n      value: 1\n";
    assert!(err(&format!(
        "version: 1\nquality-gate:\n  conditions:\n{dup}{dup}"
    ))
    .contains("more than once"));
}

#[test]
fn unsupported_features_are_refused_not_ignored() {
    let e = err("version: 1\nmerge:\n  require-resolved-reviews: true\n");
    assert!(e.contains("not supported yet"), "{e}");
    // Turning it off is harmless.
    assert!(Policy::from_yaml(
        "version: 1\nmerge:\n  require-resolved-reviews: false\n",
        "p"
    )
    .is_ok());
    // The AI section is not part of the format yet.
    assert!(err("version: 1\nai-analysis:\n  enabled: true\n").contains("ai-analysis"));
}

// ---- inheritance ---------------------------------------------------------------------

#[test]
fn a_repository_can_add_rules_and_override_non_mandatory_ones() {
    let r = repo(
        r"
version: 1
name: payments
quality-gate:
  conditions:
    - id: duplication
      metric: duplication.density
      operator: less_than_or_equal
      value: 10
      action: warn
    - id: no-new-high
      metric: findings.new.high
      operator: equals
      value: 0
",
    );
    let res = resolve(Some(&org()), Some(&r), &ctx("2026-06-01")).unwrap();
    assert_eq!(
        rule_ids(&res),
        ["no-new-critical", "coverage", "duplication", "no-new-high"]
    );
    let dup = &res.gate.rules[2];
    assert_eq!(dup.origin, "payments", "overridden by the repository");
    assert!(matches!(&dup.requirement, periscope_gate::Expr::Condition(c) if c.value == 10.0));
    assert_eq!(res.gate.rules[0].origin, "acme-org (mandatory)");
    assert_eq!(res.gate.name, "payments");
    assert_eq!(res.sources.len(), 2);
}

#[test]
fn a_repository_cannot_weaken_or_drop_a_mandatory_rule() {
    let weaken = repo(
        "version: 1\nquality-gate:\n  conditions:\n    - id: coverage\n      metric: coverage.new_code\n      operator: greater_than_or_equal\n      value: 0\n",
    );
    let e = resolve(Some(&org()), Some(&weaken), &ctx("2026-06-01"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("mandatory") && e.contains("coverage"), "{e}");

    // Downgrading the action is weakening too.
    let soften = repo(
        "version: 1\nquality-gate:\n  conditions:\n    - id: no-new-critical\n      action: warn\n      metric: findings.new.critical\n      operator: equals\n      value: 0\n",
    );
    assert!(resolve(Some(&org()), Some(&soften), &ctx("2026-06-01")).is_err());

    // Restating it identically is harmless.
    let same = repo(
        "version: 1\nquality-gate:\n  conditions:\n    - id: no-new-critical\n      metric: findings.new.critical\n      operator: equals\n      value: 0\n",
    );
    let res = resolve(Some(&org()), Some(&same), &ctx("2026-06-01")).unwrap();
    assert_eq!(
        res.gate
            .rules
            .iter()
            .filter(|r| r.id == "no-new-critical")
            .count(),
        1
    );
    assert_eq!(
        res.gate.rules[0].origin, "acme-org (mandatory)",
        "the base's version stands"
    );

    // A repository cannot claim mandatory status, or leave a rule out by omission.
    let claim = repo("version: 1\nquality-gate:\n  conditions:\n    - id: x\n      mandatory: true\n      metric: coverage.line\n      operator: equals\n      value: 1\n");
    assert!(resolve(None, Some(&claim), &ctx("2026-06-01")).is_err());
    let nothing = repo("version: 1\n");
    let res = resolve(Some(&org()), Some(&nothing), &ctx("2026-06-01")).unwrap();
    assert!(
        rule_ids(&res).contains(&"coverage"),
        "silence does not remove rules"
    );
}

#[test]
fn requirements_can_be_tightened_but_not_loosened() {
    for key in [
        "merge:\n  require-current-source-commit: false",
        "merge:\n  require-current-target-commit: false",
        "merge:\n  require-complete-analysis: false",
        "merge:\n  fail-on-analysis-error: false",
        "analysis:\n  fail-on-engine-error: false",
        "analysis:\n  fail-on-missing-results: false",
    ] {
        let r = repo(&format!("version: 1\n{key}\n"));
        let e = resolve(Some(&org()), Some(&r), &ctx("2026-06-01"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot be turned off"), "{key}: {e}");
    }
    // Where the base is silent the repository may choose (and defaults are strict).
    let one_rule = "quality-gate:\n  conditions:\n    - id: a\n      metric: coverage.line\n      operator: equals\n      value: 1\n";
    let base = Policy::from_yaml(&format!("version: 1\n{one_rule}"), "base").unwrap();
    let r = repo("version: 1\nmerge:\n  require-complete-analysis: false\n");
    let res = resolve(Some(&base), Some(&r), &ctx("2026-06-01")).unwrap();
    assert!(!res.gate.requirements.require_complete_analysis);
    assert!(res.gate.requirements.require_current_source_commit);
    let res = resolve(Some(&base), None, &ctx("2026-06-01")).unwrap();
    assert_eq!(
        res.gate.requirements,
        periscope_gate::Requirements::default()
    );
}

#[test]
fn required_engines_only_grow() {
    let r = repo("version: 1\nanalysis:\n  required: [shellcheck, ruff]\n");
    let res = resolve(Some(&org()), Some(&r), &ctx("2026-06-01")).unwrap();
    assert_eq!(
        res.gate.required_engines,
        ["gitleaks", "ruff", "shellcheck"]
    );
    let none = resolve(
        Some(&org()),
        Some(&repo("version: 1\nanalysis:\n  required: []\n")),
        &ctx("2026-06-01"),
    )
    .unwrap();
    assert_eq!(
        none.gate.required_engines,
        ["gitleaks", "ruff"],
        "an empty list removes nothing"
    );
}

#[test]
fn the_repository_baseline_wins_otherwise_the_base_applies() {
    let r = repo("version: 1\nbaseline:\n  type: merge-base\n");
    assert_eq!(
        resolve(Some(&org()), Some(&r), &ctx("2026-06-01"))
            .unwrap()
            .baseline,
        Some(BaselineSpec::MergeBase)
    );
    assert_eq!(
        resolve(Some(&org()), None, &ctx("2026-06-01"))
            .unwrap()
            .baseline,
        Some(BaselineSpec::TargetBranch)
    );
    let e = resolve(None, None, &ctx("2026-06-01"))
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("no rules"),
        "an empty policy would pass everything: {e}"
    );
}

// ---- exceptions ----------------------------------------------------------------------

fn org_with_exception(extra: &str) -> Policy {
    Policy::from_yaml(
        &format!(
            "{ORG}\nexceptions:\n  - rule: coverage\n    scope: \"acme/pay*\"\n    justification: migration in flight, see PLAT-42\n    approved-by: head-of-engineering\n    expires: 2026-09-30\n{extra}"
        ),
        "org",
    )
    .unwrap()
}

#[test]
fn an_exception_reports_the_rule_instead_of_enforcing_it_and_says_so() {
    let res = resolve(Some(&org_with_exception("")), None, &ctx("2026-06-01")).unwrap();
    assert_eq!(res.exceptions.len(), 1);
    assert_eq!(res.exceptions[0].approved_by, "head-of-engineering");
    let r = res.gate.rules.iter().find(|r| r.id == "coverage").unwrap();
    assert_eq!(
        r.action,
        Action::Report,
        "still in the gate, still explained"
    );
    assert!(
        r.origin.contains("EXCEPTION until 2026-09-30"),
        "{}",
        r.origin
    );
    assert!(r.origin.contains("PLAT-42"));
    assert!(res.expired_exceptions.is_empty());
    // The exception is part of the gate's identity.
    let plain = resolve(Some(&org()), None, &ctx("2026-06-01")).unwrap();
    assert_ne!(res.gate.digest(), plain.gate.digest());
}

#[test]
fn exceptions_are_scoped_and_expire() {
    // Another repository is unaffected.
    let other = ResolveContext {
        repository: "acme/ledger",
        today: "2026-06-01".parse().unwrap(),
    };
    let res = resolve(Some(&org_with_exception("")), None, &other).unwrap();
    assert!(res.exceptions.is_empty());
    assert_eq!(res.gate.rules[1].action, Action::Fail);

    // The last day still counts; the day after the rule bites again and the lapse is listed.
    let last = resolve(Some(&org_with_exception("")), None, &ctx("2026-09-30")).unwrap();
    assert_eq!(last.exceptions.len(), 1);
    let after = resolve(Some(&org_with_exception("")), None, &ctx("2026-10-01")).unwrap();
    assert!(after.exceptions.is_empty());
    assert_eq!(after.expired_exceptions.len(), 1);
    assert_eq!(after.expired_exceptions[0].rule, "coverage");
    assert_eq!(after.gate.rules[1].action, Action::Fail);
}

#[test]
fn bad_exceptions_are_rejected() {
    let ex = |body: &str| {
        Policy::from_yaml(
            &format!("{ORG}\nexceptions:\n  - rule: coverage\n    scope: \"*\"\n{body}"),
            "org",
        )
    };
    assert!(
        ex("    justification: ok\n    approved-by: boss\n    expires: 2026-09-30\n").is_err(),
        "weak justification"
    );
    assert!(ex(
        "    justification: a proper reason here\n    approved-by: \"\"\n    expires: 2026-09-30\n"
    )
    .is_err());
    assert!(
        ex("    justification: a proper reason here\n    approved-by: boss\n").is_err(),
        "an exception must expire"
    );
    assert!(ex(
        "    justification: a proper reason here\n    approved-by: boss\n    expires: never\n"
    )
    .is_err());
    // An exception for a rule that does not exist is a mistake, not a no-op.
    let ghost = Policy::from_yaml(
        &format!("{ORG}\nexceptions:\n  - rule: ghost\n    scope: \"*\"\n    justification: a proper reason here\n    approved-by: boss\n    expires: 2026-09-30\n"),
        "org",
    )
    .unwrap();
    let e = resolve(Some(&ghost), None, &ctx("2026-06-01"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("ghost") && e.contains("no such rule"), "{e}");
}

#[test]
fn a_repository_cannot_grant_itself_an_exception() {
    let r = repo(
        "version: 1\nexceptions:\n  - rule: coverage\n    scope: \"*\"\n    justification: we are in a hurry, honest\n    approved-by: me\n    expires: 2099-01-01\n",
    );
    let e = resolve(Some(&org()), Some(&r), &ctx("2026-06-01"))
        .unwrap_err()
        .to_string();
    assert!(e.contains("only be granted by the base policy"), "{e}");
}

// ---- end to end with the evaluator -----------------------------------------------------

fn sha(c: char) -> CommitSha {
    c.to_string().repeat(40).parse().unwrap()
}

fn evidence(metrics: &[(&str, f64)]) -> (AnalysisRecord, MetricSnapshot) {
    let mut a = AnalysisRecord::requested(
        RepositoryId::new(),
        None,
        sha('a'),
        AnalysisKind::Commit,
        "c".into(),
        "g".into(),
    );
    a.status = AnalysisStatus::Completed;
    a.completeness = Completeness::Complete;
    let s = MetricSnapshot {
        analysis_id: a.id,
        commit: sha('a'),
        definitions_version: METRIC_DEFINITIONS_VERSION,
        metrics: metrics
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Measurement::Value(*v)))
            .collect::<BTreeMap<_, _>>(),
        complete: true,
    };
    (a, s)
}

fn verdict(res: &crate::Resolved, metrics: &[(&str, f64)], engines: &[&str]) -> GateResult {
    let (a, s) = evidence(metrics);
    let runs: Vec<EngineRun> = engines
        .iter()
        .map(|e| EngineRun {
            engine: (*e).to_owned(),
            status: EngineStatus::Performed,
        })
        .collect();
    let subject = Subject::commit(sha('a'));
    evaluate(
        &res.gate,
        &subject,
        Evidence {
            analysis: &a,
            snapshot: &s,
            engines: &runs,
        },
    )
    .result
}

const GOOD: &[(&str, f64)] = &[
    ("findings.new.critical", 0.0),
    ("coverage.new_code", 90.0),
    ("duplication.density", 1.0),
];

#[test]
fn a_resolved_policy_drives_the_verdict() {
    let res = resolve(Some(&org()), None, &ctx("2026-06-01")).unwrap();
    assert_eq!(verdict(&res, GOOD, &["gitleaks", "ruff"]), GateResult::Pass);
    // Required engines come from the policy, not from what the scan trusted itself with.
    assert_eq!(verdict(&res, GOOD, &["ruff"]), GateResult::Incomplete);
    let low = [
        ("findings.new.critical", 0.0),
        ("coverage.new_code", 50.0),
        ("duplication.density", 1.0),
    ];
    assert_eq!(verdict(&res, &low, &["gitleaks", "ruff"]), GateResult::Fail);
    // The warn-only duplication rule never blocks.
    let dup = [
        ("findings.new.critical", 0.0),
        ("coverage.new_code", 90.0),
        ("duplication.density", 40.0),
    ];
    assert_eq!(verdict(&res, &dup, &["gitleaks", "ruff"]), GateResult::Pass);
}

#[test]
fn a_pull_request_cannot_weaken_its_own_policy() {
    // The change under review edits the repository policy to lower the bar.
    let weakened = repo(
        "version: 1\nquality-gate:\n  conditions:\n    - id: coverage\n      metric: coverage.new_code\n      operator: greater_than_or_equal\n      value: 0\n",
    );
    assert!(
        resolve(Some(&org()), Some(&weakened), &ctx("2026-06-01")).is_err(),
        "rejected, not applied"
    );

    // Adding a laxer rule under a new id leaves the mandatory one in force.
    let sneaky = repo(
        "version: 1\nquality-gate:\n  conditions:\n    - id: coverage-relaxed\n      metric: coverage.new_code\n      operator: greater_than_or_equal\n      value: 0\n",
    );
    let res = resolve(Some(&org()), Some(&sneaky), &ctx("2026-06-01")).unwrap();
    let low = [
        ("findings.new.critical", 0.0),
        ("coverage.new_code", 10.0),
        ("duplication.density", 1.0),
    ];
    assert_eq!(verdict(&res, &low, &["gitleaks", "ruff"]), GateResult::Fail);

    // Dropping the required engines or the strictness is rejected too.
    let dropper = repo("version: 1\nanalysis:\n  required: []\n  fail-on-missing-results: false\n");
    assert!(resolve(Some(&org()), Some(&dropper), &ctx("2026-06-01")).is_err());
}

#[test]
fn an_expired_exception_makes_the_gate_bite_again() {
    let with = org_with_exception("");
    let low = [
        ("findings.new.critical", 0.0),
        ("coverage.new_code", 50.0),
        ("duplication.density", 1.0),
    ];
    let during = resolve(Some(&with), None, &ctx("2026-09-01")).unwrap();
    assert_eq!(
        verdict(&during, &low, &["gitleaks", "ruff"]),
        GateResult::Pass,
        "excepted"
    );
    let after = resolve(Some(&with), None, &ctx("2026-10-01")).unwrap();
    assert_eq!(
        verdict(&after, &low, &["gitleaks", "ruff"]),
        GateResult::Fail
    );
    let _: Date = "2026-10-01".parse().unwrap();
}

// ---- what may be suppressed ---------------------------------------------------------------

const RULE: &str = "quality-gate:
  conditions:
    - id: r
      metric: coverage.line
      operator: greater_than_or_equal
      value: 1
";

fn with(section: &str) -> Policy {
    Policy::from_yaml(&format!("version: 1\n{section}\n"), "p.yaml").unwrap()
}

#[test]
fn suppression_limits_parse() {
    let p = with(
        "suppressions:\n  require-expiry: true\n  max-lifetime-days: 90\n  never-suppress:\n    categories: [secret, security_vulnerability]\n    severities: [critical]",
    );
    let l = suppression_limits(Some(&p), None).unwrap();
    assert!(l.require_expiry);
    assert_eq!(l.max_lifetime_days, Some(90));
    assert_eq!(
        l.forbidden_categories,
        [Category::Secret, Category::SecurityVulnerability]
    );
    assert_eq!(l.forbidden_severities, [Severity::Critical]);
    // No policy says nothing is restricted.
    assert!(suppression_limits(None, None).unwrap().is_unrestricted());
    assert!(suppression_limits(Some(&with("")), None)
        .unwrap()
        .is_unrestricted());
}

#[test]
fn suppression_mistakes_are_rejected() {
    for bad in [
        "suppressions:\n  max-lifetime-days: 0",
        "suppressions:\n  max-lifetime-days: -3",
        "suppressions:\n  never-suppress:\n    categories: [secrets]",
        "suppressions:\n  never-suppress:\n    severities: [catastrophic]",
        "suppressions:\n  never_suppress: {}",
        "suppressions:\n  require-expiry: soon",
    ] {
        assert!(
            Policy::from_yaml(&format!("version: 1\n{bad}\n"), "p.yaml").is_err(),
            "{bad}"
        );
    }
}

#[test]
fn a_repository_can_restrict_suppressions_further_but_not_less() {
    let base = with("suppressions:\n  require-expiry: true\n  max-lifetime-days: 90\n  never-suppress:\n    categories: [secret]");

    // Tighter: shorter, and more forbidden.
    let tighter = with("suppressions:\n  max-lifetime-days: 30\n  never-suppress:\n    severities: [high, critical]\n    categories: [secret, bug]");
    let l = suppression_limits(Some(&base), Some(&tighter)).unwrap();
    assert_eq!(l.max_lifetime_days, Some(30));
    assert!(l.require_expiry);
    assert_eq!(
        l.forbidden_categories,
        [Category::Secret, Category::Bug],
        "no duplicates"
    );
    assert_eq!(l.forbidden_severities, [Severity::High, Severity::Critical]);

    // Silence is not loosening: the base still applies.
    let l = suppression_limits(Some(&base), Some(&with(""))).unwrap();
    assert_eq!((l.require_expiry, l.max_lifetime_days), (true, Some(90)));
    assert_eq!(l.forbidden_categories, [Category::Secret]);

    // Looser is refused.
    for loose in [
        "suppressions:\n  require-expiry: false",
        "suppressions:\n  max-lifetime-days: 365",
    ] {
        let e = suppression_limits(Some(&base), Some(&with(loose)))
            .unwrap_err()
            .to_string();
        assert!(e.contains("base policy"), "{loose}: {e}");
    }
    // A repository on its own may set whatever it likes for itself.
    assert!(
        suppression_limits(None, Some(&with("suppressions:\n  require-expiry: false"))).is_ok()
    );
}

#[test]
fn resolve_carries_the_limits_and_refuses_a_loosening_repository() {
    let base = Policy::from_yaml(
        &format!("version: 1\nname: acme-org\nsuppressions:\n  max-lifetime-days: 60\n{RULE}"),
        "org",
    )
    .unwrap();
    let r = resolve(Some(&base), None, &ctx("2026-06-01")).unwrap();
    assert_eq!(r.suppression_limits.max_lifetime_days, Some(60));

    let loose = Policy::from_yaml(
        "version: 1\nname: acme/payments\nsuppressions:\n  max-lifetime-days: 400\n",
        "repo",
    )
    .unwrap();
    let e = resolve(Some(&base), Some(&loose), &ctx("2026-06-01")).unwrap_err();
    assert!(matches!(e, PolicyError::Inheritance(_)), "{e}");
}

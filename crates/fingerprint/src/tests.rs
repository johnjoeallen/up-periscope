use std::collections::BTreeMap;

use core_model::{Category, Finding, FindingId, FingerprintBasis, Location, Severity};

use std::collections::BTreeSet;

use crate::{
    classify, match_findings, ClassifyOptions, Confidence, Fingerprinter, MatchKind, MatchOptions,
    Origin, Touch, Uncertainty,
};

type Files = BTreeMap<&'static str, String>;

fn finding(rule: &str, path: &str, line: u32) -> Finding {
    Finding {
        id: FindingId::new(),
        engine: "eng".into(),
        rule_id: rule.into(),
        rule_version: None,
        category: Category::Bug,
        severity: Severity::Medium,
        engine_severity: None,
        confidence: None,
        location: Some(Location::new(path, line, line, None, None).unwrap()),
        symbol: None,
        title: format!("{rule} problem"),
        description: None,
        remediation: None,
        related_locations: vec![],
        cwe: vec![],
        cve: vec![],
        fingerprint: None,
    }
}

fn fp(files: &Files, f: &Finding) -> core_model::Fingerprint {
    Fingerprinter::new(|p| files.get(p).cloned()).fingerprint(f)
}

fn prints(files: &Files, mut fs: Vec<Finding>) -> Vec<Finding> {
    Fingerprinter::new(|p| files.get(p).cloned()).fingerprint_all(&mut fs);
    fs
}

fn files(entries: &[(&'static str, &str)]) -> Files {
    entries.iter().map(|(p, t)| (*p, (*t).to_owned())).collect()
}

const PY: &str = "\
class Svc:
    def run(self, q):
        data = fetch(q)
        eval(data)
        return data
";

// ---- fingerprints ----------------------------------------------------------

#[test]
fn survives_shifted_lines_formatting_and_comments() {
    let a = files(&[("a.py", PY)]);
    let shifted = files(&[(
        "a.py",
        &format!(
            "# new header\nimport os\n\n{}",
            PY.replace("eval(data)", "eval( data )  # flagged")
        ),
    )]);
    let before = fp(&a, &finding("S307", "a.py", 4));
    let after = fp(&shifted, &finding("S307", "a.py", 7));
    assert_eq!(before.id, after.id);
    assert_eq!(before.symbol.as_deref(), Some("Svc.run"));
    assert_eq!(before.basis, FingerprintBasis::Tokens);
}

#[test]
fn changes_when_the_flagged_code_changes_or_the_rule_differs() {
    let a = files(&[("a.py", PY)]);
    let edited = files(&[("a.py", &PY.replace("eval(data)", "eval(other)"))]);
    let base = fp(&a, &finding("S307", "a.py", 4));
    assert_ne!(base.id, fp(&edited, &finding("S307", "a.py", 4)).id);
    assert_ne!(
        base.id,
        fp(&a, &finding("S999", "a.py", 4)).id,
        "rule is part of identity"
    );
    let mut other_engine = finding("S307", "a.py", 4);
    other_engine.engine = "else".into();
    assert_ne!(base.id, fp(&a, &other_engine).id);
}

#[test]
fn ignores_path_and_enclosing_symbol() {
    let a = files(&[("a.py", PY)]);
    let moved = files(&[(
        "pkg/b.py",
        &PY.replace("Svc", "Renamed").replace("run", "go"),
    )]);
    let before = fp(&a, &finding("S307", "a.py", 4));
    let after = fp(&moved, &finding("S307", "pkg/b.py", 4));
    assert_eq!(
        before.id, after.id,
        "identity does not depend on where the code lives"
    );
    assert_eq!(after.path.as_deref(), Some("pkg/b.py"));
    assert_eq!(after.symbol.as_deref(), Some("Renamed.go"));
}

#[test]
fn unsupported_languages_fall_back_to_normalised_text() {
    let a = files(&[("x.sh", "echo hi\nrm -rf $1/*\necho done\n")]);
    let b = files(&[(
        "x.sh",
        "#!/bin/sh\n\necho hi\nrm    -rf   $1/*\necho done\n",
    )]);
    let before = fp(&a, &finding("SC2115", "x.sh", 2));
    let after = fp(&b, &finding("SC2115", "x.sh", 4));
    assert_eq!(before.basis, FingerprintBasis::Text);
    assert_eq!(before.id, after.id, "whitespace is normalised");
}

#[test]
fn findings_without_a_location_or_readable_file_still_get_identity() {
    let none = Files::new();
    let mut dep = finding("CVE-1", "unused", 1);
    dep.location = None;
    dep.title = "lodash 4.0.0 is vulnerable".into();
    let a = fp(&none, &dep);
    assert_eq!(a.basis, FingerprintBasis::NoLocation);
    assert_eq!(a.id, fp(&none, &dep).id);
    dep.title = "lodash 4.0.1 is vulnerable".into();
    assert_ne!(a.id, fp(&none, &dep).id);

    let unreadable = fp(&none, &finding("R", "gone.py", 3));
    assert_eq!(unreadable.basis, FingerprintBasis::NoLocation);
}

#[test]
fn identical_code_in_two_places_shares_an_id_but_not_context() {
    let src = "def f(a):\n    x = 1\n    eval(a)\n\ndef g(b):\n    y = 2\n    eval(a)\n";
    let f = files(&[("a.py", src)]);
    let one = fp(&f, &finding("S", "a.py", 3));
    let two = fp(&f, &finding("S", "a.py", 7));
    assert_eq!(one.id, two.id);
    assert_ne!(one.context, two.context);
    assert_ne!(one.symbol, two.symbol);
}

// ---- matching --------------------------------------------------------------

fn run(prev: Vec<Finding>, cur: Vec<Finding>, opts: &MatchOptions) -> crate::MatchResult {
    match_findings(&prev, &cur, opts).unwrap()
}

#[test]
fn unchanged_findings_match_exactly_despite_line_shifts() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &format!("import os\n\n\n{PY}"))]);
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S307", "a.py", 7)]),
        &MatchOptions::default(),
    );
    assert_eq!(r.matched.len(), 1);
    assert_eq!(
        r.matched[0].confidence,
        Confidence::Confirmed(MatchKind::Exact)
    );
    assert!(r.new.is_empty() && r.gone.is_empty());
}

#[test]
fn new_and_resolved_findings_are_reported() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &PY.replace("eval(data)", "run(data)"))]);
    // Previously flagged line 4 (eval); now line 4 is clean and line 3 is flagged for something else.
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S999", "a.py", 3)]),
        &MatchOptions::default(),
    );
    assert!(r.matched.is_empty());
    assert_eq!(r.new, [0]);
    assert_eq!(r.gone, [0]);
}

#[test]
fn moved_file_is_confirmed_without_a_rename_hint() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("moved/a.py", PY)]);
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S307", "moved/a.py", 4)]),
        &MatchOptions::default(),
    );
    assert_eq!(
        r.matched[0].confidence,
        Confidence::Confirmed(MatchKind::Moved)
    );
}

#[test]
fn renamed_file_with_a_hint_is_an_exact_match() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("b.py", PY)]);
    let mut opts = MatchOptions::default();
    opts.renames.insert("a.py".into(), "b.py".into());
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S307", "b.py", 4)]),
        &opts,
    );
    assert_eq!(
        r.matched[0].confidence,
        Confidence::Confirmed(MatchKind::Exact)
    );
}

#[test]
fn relocated_method_is_confirmed_moved() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &PY.replace("class Svc", "class Other"))]);
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S307", "a.py", 4)]),
        &MatchOptions::default(),
    );
    assert_eq!(
        r.matched[0].confidence,
        Confidence::Confirmed(MatchKind::Moved)
    );
}

#[test]
fn edited_flagged_code_is_only_an_uncertain_match() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &PY.replace("eval(data)", "eval(data, {})"))]);
    let r = run(
        prints(&a, vec![finding("S307", "a.py", 4)]),
        prints(&b, vec![finding("S307", "a.py", 4)]),
        &MatchOptions::default(),
    );
    assert_eq!(
        r.matched[0].confidence,
        Confidence::Uncertain(Uncertainty::EditedCode)
    );
    assert!(r.new.is_empty() && r.gone.is_empty());
}

const TWICE: &str = "def f(a):\n    x = 1\n    eval(a)\n\ndef g(b):\n    y = 2\n    eval(a)\n";

#[test]
fn identical_findings_are_told_apart_by_context() {
    let a = files(&[("a.py", TWICE)]);
    // Same code, with f and g swapped in position: tier 1 would pair by order and get it wrong,
    // but both live in the same scopes so exact matching by (path, symbol) is right.
    let swapped = "def g(b):\n    y = 2\n    eval(a)\n\ndef f(a):\n    x = 1\n    eval(a)\n";
    let b = files(&[("a.py", swapped)]);
    let prev = prints(&a, vec![finding("S", "a.py", 3), finding("S", "a.py", 7)]);
    let cur = prints(&b, vec![finding("S", "a.py", 3), finding("S", "a.py", 7)]);
    let r = run(prev, cur, &MatchOptions::default());
    assert_eq!(r.matched.len(), 2);
    assert!(r
        .matched
        .iter()
        .all(|m| m.confidence == Confidence::Confirmed(MatchKind::Exact)));
    let pairs: Vec<_> = r.matched.iter().map(|m| (m.previous, m.current)).collect();
    assert!(
        pairs.contains(&(0, 1)) && pairs.contains(&(1, 0)),
        "{pairs:?}"
    );
}

#[test]
fn context_disambiguates_identical_findings_that_moved() {
    let a = files(&[("a.py", TWICE)]);
    let b = files(&[("z/a.py", TWICE)]);
    let prev = prints(&a, vec![finding("S", "a.py", 3), finding("S", "a.py", 7)]);
    let cur = prints(
        &b,
        vec![finding("S", "z/a.py", 7), finding("S", "z/a.py", 3)],
    );
    let r = run(prev, cur, &MatchOptions::default());
    assert_eq!(r.matched.len(), 2);
    assert!(
        r.matched
            .iter()
            .all(|m| m.confidence == Confidence::Confirmed(MatchKind::ByContext)),
        "{:?}",
        r.matched
    );
    // prev 0 (line 3) pairs with cur 1 (line 3), prev 1 with cur 0.
    let pairs: Vec<_> = r.matched.iter().map(|m| (m.previous, m.current)).collect();
    assert!(
        pairs.contains(&(0, 1)) && pairs.contains(&(1, 0)),
        "{pairs:?}"
    );
}

#[test]
fn indistinguishable_candidates_are_paired_but_flagged_ambiguous() {
    let one = "def f(a):\n    eval(a)\n";
    let a = files(&[("a.py", one), ("b.py", one), ("c.py", one)]);
    let b = files(&[("x.py", one), ("y.py", one)]);
    let prev = prints(
        &a,
        vec![
            finding("S", "a.py", 2),
            finding("S", "b.py", 2),
            finding("S", "c.py", 2),
        ],
    );
    let cur = prints(&b, vec![finding("S", "x.py", 2), finding("S", "y.py", 2)]);
    let r = run(prev, cur, &MatchOptions::default());
    assert_eq!(r.matched.len(), 2);
    assert!(r.matched.iter().all(|m| matches!(
        m.confidence,
        Confidence::Uncertain(Uncertainty::Ambiguous) | Confidence::Confirmed(MatchKind::ByContext)
    )));
    assert_eq!(r.gone.len(), 1, "one of the three is gone");
    assert!(r.new.is_empty());
}

#[test]
fn one_of_two_identical_findings_fixed_leaves_one_matched() {
    let a = files(&[("a.py", TWICE)]);
    let b = files(&[(
        "a.py",
        &TWICE.replace("    y = 2\n    eval(a)\n", "    y = 2\n"),
    )]);
    let prev = prints(&a, vec![finding("S", "a.py", 3), finding("S", "a.py", 7)]);
    let cur = prints(&b, vec![finding("S", "a.py", 3)]);
    let r = run(prev, cur, &MatchOptions::default());
    assert_eq!(r.matched.len(), 1);
    assert_eq!(r.gone.len(), 1);
    assert_eq!(r.matched[0].previous, 0, "the one in f, which still exists");
}

#[test]
fn findings_without_fingerprints_are_rejected() {
    let f = vec![finding("S", "a.py", 1)];
    assert!(match_findings(&f, &f, &MatchOptions::default()).is_err());
}

#[test]
fn empty_inputs() {
    let r = run(vec![], vec![], &MatchOptions::default());
    assert!(r.matched.is_empty() && r.new.is_empty() && r.gone.is_empty());
}

// ---- lifecycle / new-code classification -----------------------------------

fn origins(r: &crate::LifecycleReport) -> Vec<Origin> {
    r.classes.iter().map(|c| c.origin).collect()
}

fn lines(entries: &[(&str, &[u32])]) -> BTreeMap<String, Vec<u32>> {
    entries
        .iter()
        .map(|(p, l)| ((*p).to_owned(), l.to_vec()))
        .collect()
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| (*p).to_owned()).collect()
}

#[test]
fn untouched_finding_is_existing_and_a_new_one_is_introduced() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &format!("{PY}\ndef extra(z):\n    exec(z)\n"))]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cur = prints(
        &b,
        vec![finding("S307", "a.py", 4), finding("S102", "a.py", 8)],
    );
    let cl = lines(&[("a.py", &[7, 8])]);
    let cf = set(&["a.py"]);
    let r = classify(
        &prev,
        &cur,
        &ClassifyOptions {
            changed_lines: Some(&cl),
            changed_files: Some(&cf),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(origins(&r), [Origin::Existing, Origin::Introduced]);
    assert_eq!(
        r.classes[0].touch,
        Touch::File,
        "file changed, but not these lines"
    );
    assert_eq!(r.classes[1].touch, Touch::Lines);
    assert_eq!(
        (r.counts.existing, r.counts.introduced, r.counts.resolved),
        (1, 1, 0)
    );
    assert!(r.classes[1].is_new_code() && !r.classes[0].is_new_code());
}

#[test]
fn fixed_finding_is_resolved() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &PY.replace("eval(data)", "ast.literal_eval(data)"))]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let r = classify(&prev, &[], &ClassifyOptions::default()).unwrap();
    assert_eq!(r.resolved, [0]);
    assert_eq!(r.counts.resolved, 1);
    let _ = b;
}

#[test]
fn rename_refactor_and_reformat_do_not_create_new_findings() {
    // The exit criterion: classification is right across a rename, a moved
    // method and a reformat, all in one change.
    let before = files(&[("old/svc.py", PY)]);
    let after_src = PY
        .replace("class Svc", "class Service")
        .replace("eval(data)", "eval( data )");
    let after = files(&[(
        "pkg/service.py",
        &format!("# moved\nimport os\n\n\n{after_src}"),
    )]);
    let prev = prints(&before, vec![finding("S307", "old/svc.py", 4)]);
    let cur = prints(&after, vec![finding("S307", "pkg/service.py", 8)]);
    let mut renames = BTreeMap::new();
    renames.insert("old/svc.py".to_owned(), "pkg/service.py".to_owned());
    let cl = lines(&[("pkg/service.py", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])]);
    let cf = set(&["pkg/service.py"]);
    let r = classify(
        &prev,
        &cur,
        &ClassifyOptions {
            renames,
            changed_lines: Some(&cl),
            changed_files: Some(&cf),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r.counts.introduced, 0, "{:?}", r.classes);
    assert_eq!(r.counts.resolved, 0);
    assert_eq!(
        r.classes[0].matched,
        Some(Confidence::Confirmed(MatchKind::Moved))
    );
    assert_ne!(r.classes[0].origin, Origin::Introduced);
}

#[test]
fn existing_finding_on_a_changed_line_is_affected_not_legacy() {
    let a = files(&[("a.py", PY)]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cur = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cl = lines(&[("a.py", &[4])]);
    let cf = set(&["a.py"]);
    let r = classify(
        &prev,
        &cur,
        &ClassifyOptions {
            changed_lines: Some(&cl),
            changed_files: Some(&cf),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(origins(&r), [Origin::Affected]);
}

#[test]
fn unchanged_file_and_missing_diff_are_distinguished() {
    let a = files(&[("a.py", PY)]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cur = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cf = set(&["other.py"]);
    let none = classify(
        &prev,
        &cur,
        &ClassifyOptions {
            changed_files: Some(&cf),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(none.classes[0].touch, Touch::None);
    let unknown = classify(&prev, &cur, &ClassifyOptions::default()).unwrap();
    assert_eq!(
        unknown.classes[0].touch,
        Touch::Unknown,
        "no diff is not 'unchanged'"
    );
    assert_eq!(unknown.classes[0].origin, Origin::Existing);
}

#[test]
fn higher_severity_than_the_baseline_is_worsened() {
    let a = files(&[("a.py", PY)]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let mut worse = finding("S307", "a.py", 4);
    worse.severity = Severity::Critical;
    let cur = prints(&a, vec![worse]);
    let r = classify(&prev, &cur, &ClassifyOptions::default()).unwrap();
    assert_eq!(origins(&r), [Origin::Worsened]);
    assert_eq!(r.classes[0].previous_severity, Some(Severity::Medium));
    assert!(r.classes[0].is_new_code());

    // Lower severity is not "worsened".
    let mut better = finding("S307", "a.py", 4);
    better.severity = Severity::Low;
    let cur = prints(&a, vec![better]);
    assert_eq!(
        origins(&classify(&prev, &cur, &ClassifyOptions::default()).unwrap()),
        [Origin::Existing]
    );
}

#[test]
fn uncertain_matches_are_counted_and_visible() {
    let a = files(&[("a.py", PY)]);
    let b = files(&[("a.py", &PY.replace("eval(data)", "eval(data, {})"))]);
    let prev = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cur = prints(&b, vec![finding("S307", "a.py", 4)]);
    let r = classify(&prev, &cur, &ClassifyOptions::default()).unwrap();
    assert_eq!(r.counts.uncertain_matches, 1);
    assert_eq!(
        r.classes[0].matched,
        Some(Confidence::Uncertain(Uncertainty::EditedCode))
    );
}

#[test]
fn a_finding_that_was_resolved_before_and_returns_is_reopened() {
    let a = files(&[("a.py", PY)]);
    let history = prints(&a, vec![finding("S307", "a.py", 4)]);
    let cur = prints(&a, vec![finding("S307", "a.py", 4)]);
    let r = classify(
        &[],
        &cur,
        &ClassifyOptions {
            previously_resolved: &history,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(origins(&r), [Origin::Reopened]);
    assert_eq!((r.counts.reopened, r.counts.introduced), (1, 0));
    assert!(r.classes[0].is_new_code());

    // An edited lookalike is only an uncertain match, so it stays introduced.
    let b = files(&[("a.py", &PY.replace("eval(data)", "eval(data, {})"))]);
    let cur = prints(&b, vec![finding("S307", "a.py", 4)]);
    let r = classify(
        &[],
        &cur,
        &ClassifyOptions {
            previously_resolved: &history,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(origins(&r), [Origin::Introduced]);
}

#[test]
fn classification_requires_fingerprints() {
    let f = vec![finding("S", "a.py", 1)];
    assert!(classify(&f, &f, &ClassifyOptions::default()).is_err());
}

// ---- suppressions ----------------------------------------------------------

use core_model::{Date, Suppression, SuppressionStatus};

use crate::suppress::{apply, ApplyError};

fn sup(fp: &str, status: SuppressionStatus) -> Suppression {
    Suppression {
        fingerprint: fp.to_owned(),
        status,
        justification: "reviewed with the security team".into(),
        author: "ann".into(),
        created: "2026-01-01".parse().unwrap(),
        expires: Some("2026-12-31".parse().unwrap()),
        scope: None,
    }
}

fn today() -> Date {
    "2026-06-01".parse().unwrap()
}

fn flagged() -> (Vec<Finding>, String) {
    let a = files(&[("a.py", PY)]);
    let fs = prints(&a, vec![finding("S307", "a.py", 4)]);
    let id = fs[0].fingerprint.as_ref().unwrap().id.clone();
    (fs, id)
}

#[test]
fn a_matching_suppression_applies_and_survives_a_move() {
    let (fs, id) = flagged();
    let r = apply(&fs, &[sup(&id, SuppressionStatus::FalsePositive)], today()).unwrap();
    assert!(r.is_suppressed(0));
    assert_eq!(
        r.applied[0].unwrap().status,
        SuppressionStatus::FalsePositive
    );
    assert!(r.expired.is_empty() && r.unused.is_empty());

    // The same code, moved and reformatted, has the same id.
    let moved = files(&[(
        "pkg/z.py",
        &format!("import os\n\n{}", PY.replace("eval(data)", "eval( data )")),
    )]);
    let fs2 = prints(&moved, vec![finding("S307", "pkg/z.py", 6)]);
    let r = apply(&fs2, &[sup(&id, SuppressionStatus::Accepted)], today()).unwrap();
    assert!(r.is_suppressed(0));
}

#[test]
fn editing_the_flagged_code_ends_the_suppression() {
    let (_, id) = flagged();
    let edited = files(&[("a.py", &PY.replace("eval(data)", "eval(data, {})"))]);
    let fs = prints(&edited, vec![finding("S307", "a.py", 4)]);
    let r = apply(&fs, &[sup(&id, SuppressionStatus::Accepted)], today()).unwrap();
    assert!(!r.is_suppressed(0), "the finding is now different code");
    assert_eq!(r.unused, [0], "and the old suppression is stale");
}

#[test]
fn expired_suppressions_do_not_apply_and_are_listed() {
    let (fs, id) = flagged();
    let mut s = sup(&id, SuppressionStatus::Accepted);
    s.expires = Some("2026-05-31".parse().unwrap());
    let r = apply(&fs, &[s.clone()], today()).unwrap();
    assert!(!r.is_suppressed(0));
    assert_eq!(r.expired, [0]);
    assert!(
        r.unused.is_empty(),
        "expired is reported as expired, not as unused"
    );

    // Still valid on its last day.
    let r = apply(&fs, &[s], "2026-05-31".parse().unwrap()).unwrap();
    assert!(r.is_suppressed(0));
}

#[test]
fn scope_limits_a_suppression_to_matching_paths() {
    let src = "def f(a):\n    eval(a)\n";
    let f = files(&[("legacy/a.py", src), ("src/b.py", src)]);
    let fs = prints(
        &f,
        vec![finding("S", "legacy/a.py", 2), finding("S", "src/b.py", 2)],
    );
    let id = fs[0].fingerprint.as_ref().unwrap().id.clone();
    assert_eq!(
        fs[1].fingerprint.as_ref().unwrap().id,
        id,
        "same code, same id"
    );
    let mut s = sup(&id, SuppressionStatus::Suppressed);
    s.scope = Some("legacy/*".into());
    let r = apply(&fs, &[s], today()).unwrap();
    assert!(r.is_suppressed(0));
    assert!(!r.is_suppressed(1));
}

#[test]
fn under_review_is_recorded_but_still_counts() {
    let (fs, id) = flagged();
    let r = apply(&fs, &[sup(&id, SuppressionStatus::UnderReview)], today()).unwrap();
    assert_eq!(r.applied[0].unwrap().status, SuppressionStatus::UnderReview);
    assert!(!r.is_suppressed(0));
    assert!(r.unused.is_empty());
}

#[test]
fn overlapping_suppressions_use_the_first_and_flag_the_rest() {
    let (fs, id) = flagged();
    let r = apply(
        &fs,
        &[
            sup(&id, SuppressionStatus::Accepted),
            sup(&id, SuppressionStatus::FalsePositive),
        ],
        today(),
    )
    .unwrap();
    assert_eq!(r.applied[0].unwrap().suppression, 0);
    assert_eq!(r.overlapping, [1]);
}

#[test]
fn unmatched_suppressions_are_unused() {
    let (fs, _) = flagged();
    let r = apply(
        &fs,
        &[sup(&"0".repeat(32), SuppressionStatus::Accepted)],
        today(),
    )
    .unwrap();
    assert!(!r.is_suppressed(0));
    assert_eq!(r.unused, [0]);
}

#[test]
fn an_invalid_list_is_rejected_whole() {
    let (fs, id) = flagged();
    let mut bad = sup(&id, SuppressionStatus::Accepted);
    bad.justification = "ok".into();
    let e = apply(&fs, &[sup(&id, SuppressionStatus::Accepted), bad], today()).unwrap_err();
    assert!(matches!(e, ApplyError::Invalid { index: 1, .. }), "{e:?}");

    let unprinted = vec![finding("S", "a.py", 1)];
    assert!(matches!(
        apply(&unprinted, &[], today()),
        Err(ApplyError::MissingFingerprint(_))
    ));
}

// ---- what policy allows to be suppressed ------------------------------------------------

use core_model::SuppressionLimits;

use crate::suppress::apply_with_limits;

#[test]
fn a_suppression_policy_forbids_is_refused_and_the_finding_counts() {
    let (mut fs, id) = flagged();
    fs[0].category = Category::Secret;
    let limits = SuppressionLimits {
        forbidden_categories: vec![Category::Secret],
        ..SuppressionLimits::default()
    };
    let r = apply_with_limits(
        &fs,
        &[sup(&id, SuppressionStatus::Accepted)],
        today(),
        &limits,
    )
    .unwrap();
    assert!(!r.is_suppressed(0), "the finding counts");
    assert_eq!(r.refused.len(), 1);
    assert_eq!(r.refused[0].suppression, 0);
    assert!(r.refused[0].reason.contains("Secret"), "{:?}", r.refused);
    assert!(r.unused.is_empty(), "it matched, so it is not stale");

    // The same suppression on a finding policy allows is applied.
    fs[0].category = Category::Bug;
    let r = apply_with_limits(
        &fs,
        &[sup(&id, SuppressionStatus::Accepted)],
        today(),
        &limits,
    )
    .unwrap();
    assert!(r.is_suppressed(0) && r.refused.is_empty());
}

#[test]
fn a_refused_suppression_does_not_hide_a_later_valid_one() {
    let (mut fs, id) = flagged();
    fs[0].severity = Severity::High;
    let limits = SuppressionLimits {
        max_lifetime_days: Some(30),
        ..SuppressionLimits::default()
    };
    let mut long = sup(&id, SuppressionStatus::Accepted); // 2026-01-01 .. 2026-12-31
    long.justification = "the long one, over the limit".into();
    let mut short = sup(&id, SuppressionStatus::Accepted);
    short.expires = Some("2026-01-20".parse().unwrap());
    // Judged at a date inside the short one's life.
    let r = apply_with_limits(&fs, &[long, short], "2026-01-10".parse().unwrap(), &limits).unwrap();
    assert!(r.is_suppressed(0));
    assert_eq!(r.applied[0].unwrap().suppression, 1);
    assert_eq!(
        r.refused.iter().map(|x| x.suppression).collect::<Vec<_>>(),
        [0]
    );
}

#[test]
fn an_expiry_requirement_refuses_an_open_ended_suppression() {
    let (fs, id) = flagged();
    let limits = SuppressionLimits {
        require_expiry: true,
        ..SuppressionLimits::default()
    };
    let mut s = sup(&id, SuppressionStatus::Accepted);
    s.expires = None;
    let r = apply_with_limits(&fs, &[s], today(), &limits).unwrap();
    assert!(!r.is_suppressed(0));
    assert!(r.refused[0].reason.contains("expiry"));
}

#[test]
fn unrestricted_limits_change_nothing() {
    let (fs, id) = flagged();
    let s = sup(&id, SuppressionStatus::Accepted);
    let a = apply(&fs, std::slice::from_ref(&s), today()).unwrap();
    let b = apply_with_limits(&fs, &[s], today(), &SuppressionLimits::default()).unwrap();
    assert_eq!(a.applied, b.applied);
    assert!(a.refused.is_empty() && b.refused.is_empty());
}

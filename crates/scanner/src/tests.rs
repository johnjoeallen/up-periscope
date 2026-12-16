use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use core_model::{AnalysisKind, Completeness, EngineStatus};
use periscope_engines::{EngineDef, OutputMode, Parser};
use tempfile::TempDir;

use crate::{
    exit, exit_code, render_json, render_sarif, render_terminal, scan, ScanError, ScanOptions,
};

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?}");
}

fn commit(dir: &Path, file: &str, content: &str) {
    fs::write(dir.join(file), content).unwrap();
    git(dir, &["add", file]);
    git(dir, &["commit", "-q", "-m", file]);
}

fn repo() -> TempDir {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q", "-b", "main"]);
    commit(d.path(), "a.txt", "committed\n");
    d
}

fn sh(id: &str, script: &str) -> EngineDef {
    EngineDef {
        id: id.into(),
        program: "sh".into(),
        args: vec!["-c".into(), script.into()],
        version_args: vec![],
        tested_version: None,
        output: OutputMode::Stdout,
        parser: Parser::Sarif,
        ok_exit_codes: vec![0],
        languages: vec![],
        file_extensions: vec![],
        categories: vec![],
        requires_build: false,
        requires_whole_project: false,
        supports_incremental: false,
    }
}

const SARIF: &str = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fake"}},"results":[
 {"ruleId":"r1","level":"error","message":{"text":"bad thing"},
  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.txt"},"region":{"startLine":1}}}]}]}]}"#;

fn emitting(id: &str) -> EngineDef {
    sh(id, &format!("cat <<'EOF'\n{SARIF}\nEOF"))
}

fn opts(d: &TempDir) -> ScanOptions {
    let mut o = ScanOptions::new(d.path());
    o.timeout = Duration::from_secs(10);
    o
}

#[test]
fn complete_scan_reports_findings_and_pins_the_commit() {
    let d = repo();
    let r = scan(&opts(&d), vec![emitting("fake")]).unwrap();
    assert_eq!(exit_code(&r), exit::OK);
    assert_eq!(r.findings.len(), 1);
    assert!(matches!(r.analysis.kind, AnalysisKind::Commit));
    assert!(r.analysis.completeness.is_complete());
    assert_eq!(r.analysis.source_branch, None, "HEAD is not a branch name");
}

#[test]
fn analyses_the_committed_revision_not_the_work_tree() {
    let d = repo();
    // Uncommitted edits and untracked files must be invisible to engines.
    fs::write(d.path().join("a.txt"), "DIRTY\n").unwrap();
    fs::write(d.path().join("secret.txt"), "x").unwrap();
    let engine = sh(
        "probe",
        &format!("grep -qx committed a.txt && [ ! -e secret.txt ] && cat <<'EOF'\n{SARIF}\nEOF"),
    );
    let r = scan(&opts(&d), vec![engine]).unwrap();
    assert_eq!(
        r.engines[0].status,
        EngineStatus::Performed,
        "{:?}",
        r.engines[0].status
    );
}

#[test]
fn scanning_an_older_commit_analyses_that_commit() {
    let d = repo();
    let first = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(d.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    commit(d.path(), "a.txt", "newer\n");
    let mut o = opts(&d);
    o.head = first.trim().to_owned();
    let engine = sh(
        "probe",
        &format!("grep -qx committed a.txt && cat <<'EOF'\n{SARIF}\nEOF"),
    );
    let r = scan(&o, vec![engine]).unwrap();
    assert_eq!(r.analysis.source_commit.as_str(), first.trim());
    assert_eq!(r.engines[0].status, EngineStatus::Performed);
    assert_eq!(
        r.analysis.source_branch, None,
        "a bare commit is not a branch name"
    );
}

#[test]
fn failed_engine_makes_the_scan_incomplete_and_nonzero() {
    let d = repo();
    let r = scan(&opts(&d), vec![emitting("good"), sh("bad", "exit 5")]).unwrap();
    assert_eq!(exit_code(&r), exit::INCOMPLETE);
    assert!(matches!(
        r.analysis.completeness,
        Completeness::Incomplete(_)
    ));
    assert_eq!(
        r.findings.len(),
        1,
        "good engine's findings are still reported"
    );
}

#[test]
fn optional_engines_do_not_block() {
    let d = repo();
    let mut o = opts(&d);
    o.required = Some(vec!["good".into()]);
    let r = scan(&o, vec![emitting("good"), sh("bad", "exit 5")]).unwrap();
    assert_eq!(exit_code(&r), exit::OK);
    assert!(!r.engines[1].required);
    assert!(
        matches!(r.engines[1].status, EngineStatus::Failed(_)),
        "still recorded"
    );
}

#[test]
fn engine_selection_and_unknown_engine() {
    let d = repo();
    let mut o = opts(&d);
    o.engines = Some(vec!["b".into()]);
    let r = scan(&o, vec![emitting("a"), emitting("b")]).unwrap();
    assert_eq!(r.engines.len(), 1);
    assert_eq!(r.engines[0].engine, "b");

    o.engines = Some(vec!["nope".into()]);
    assert!(matches!(
        scan(&o, vec![emitting("a")]),
        Err(ScanError::UnknownEngine(_))
    ));
}

#[test]
fn base_binds_the_scan_to_merge_base_and_prospective_merge() {
    let d = repo();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit(d.path(), "f.txt", "f\n");
    git(d.path(), &["checkout", "-q", "main"]);
    commit(d.path(), "m.txt", "m\n");
    git(d.path(), &["checkout", "-q", "feature"]);

    let mut o = opts(&d);
    o.base = Some("main".into());
    let r = scan(&o, vec![emitting("fake")]).unwrap();
    let AnalysisKind::PullRequest(m) = &r.analysis.kind else {
        panic!("expected PR analysis")
    };
    assert_eq!(m.target_branch, "main");
    assert!(m.prospective_merge_tree.is_some());
    let scope = r.scope.as_ref().unwrap();
    assert_eq!(
        scope.changed_files,
        ["f.txt"],
        "diff is against the merge base"
    );
    assert!(!scope.merge_conflicts);
    assert!(render_terminal(&r).contains("mergebase"));
}

#[test]
fn conflicting_merge_is_visible_in_the_report() {
    let d = repo();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit(d.path(), "a.txt", "feature\n");
    git(d.path(), &["checkout", "-q", "main"]);
    commit(d.path(), "a.txt", "main\n");
    git(d.path(), &["checkout", "-q", "feature"]);
    let mut o = opts(&d);
    o.base = Some("main".into());
    let r = scan(&o, vec![emitting("fake")]).unwrap();
    assert!(r.scope.as_ref().unwrap().merge_conflicts);
    assert!(render_terminal(&r).contains("CONFLICTS"));
}

#[test]
fn bad_revision_is_an_error_not_a_report() {
    let d = repo();
    let mut o = opts(&d);
    o.head = "no-such-branch".into();
    assert!(matches!(
        scan(&o, vec![emitting("fake")]),
        Err(ScanError::Git(_))
    ));
    let not_a_repo = TempDir::new().unwrap();
    assert!(scan(&opts(&not_a_repo), vec![emitting("fake")]).is_err());
}

#[test]
fn renderers_state_the_revision_and_completeness() {
    let d = repo();
    let r = scan(&opts(&d), vec![emitting("good"), sh("bad", "exit 5")]).unwrap();
    let t = render_terminal(&r);
    assert!(t.contains(r.analysis.source_commit.as_str()));
    assert!(t.contains("INCOMPLETE"));
    assert!(t.contains("FAILED"));
    assert!(t.contains("bad thing"));

    let j: serde_json::Value = serde_json::from_str(&render_json(&r).unwrap()).unwrap();
    assert_eq!(j["analysis"]["completeness"]["state"], "incomplete");
    assert_eq!(j["engines"][1]["status"]["state"], "failed");

    let s: serde_json::Value = serde_json::from_str(&render_sarif(&r).unwrap()).unwrap();
    assert_eq!(s["version"], "2.1.0");

    let ok = scan(&opts(&d), vec![emitting("good")]).unwrap();
    assert!(render_terminal(&ok).contains("result: COMPLETE"));
}

#[test]
fn config_hash_changes_with_the_configuration() {
    let d = repo();
    let a = scan(&opts(&d), vec![emitting("e")])
        .unwrap()
        .analysis
        .config_hash;
    let b = scan(&opts(&d), vec![emitting("e")])
        .unwrap()
        .analysis
        .config_hash;
    assert_eq!(a, b);
    let mut o = opts(&d);
    o.required = Some(vec![]);
    assert_ne!(
        a,
        scan(&o, vec![emitting("e")]).unwrap().analysis.config_hash
    );
}

// ---- metric snapshot -------------------------------------------------------

use core_model::Measurement;

const PY_BLOCK: &str = "\
def total(items, rate):
    result = 0
    for item in items:
        if item.active and item.price > 0:
            result = result + item.price * rate
        else:
            result = result - 1
    return result
";

fn metric(r: &crate::ScanReport, name: &str) -> Measurement<f64> {
    r.snapshot.get(name)
}

fn quiet() -> Vec<EngineDef> {
    vec![sh("quiet", "echo '{\"version\":\"2.1.0\",\"runs\":[]}'")]
}

fn small_dup(o: &mut ScanOptions) {
    o.duplication.min_tokens = 20;
    o.duplication.min_lines = 3;
}

#[test]
fn snapshot_carries_structure_and_finding_metrics() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    let r = scan(&opts(&d), vec![emitting("fake")]).unwrap();
    assert_eq!(r.snapshot.analysis_id, r.analysis.id);
    assert_eq!(r.snapshot.commit, r.analysis.source_commit);
    assert!(r.snapshot.complete);
    assert_eq!(metric(&r, "source.files"), Measurement::Value(2.0));
    assert_eq!(metric(&r, "source.files.analysed"), Measurement::Value(1.0));
    assert_eq!(metric(&r, "source.lines"), Measurement::Value(8.0));
    assert_eq!(metric(&r, "source.functions"), Measurement::Value(1.0));
    assert_eq!(
        metric(&r, "complexity.cyclomatic.max"),
        Measurement::Value(4.0),
        "1 + for + if + and"
    );
    assert_eq!(metric(&r, "findings.total"), Measurement::Value(1.0));
    assert_eq!(metric(&r, "findings.high"), Measurement::Value(1.0));
    assert_eq!(metric(&r, "findings.critical"), Measurement::Value(0.0));
}

#[test]
fn nothing_measurable_is_unavailable_not_zero() {
    let d = repo(); // only a.txt: no supported language
    let r = scan(&opts(&d), quiet()).unwrap();
    assert_eq!(metric(&r, "source.lines"), Measurement::Unavailable);
    assert_eq!(
        metric(&r, "complexity.cyclomatic.total"),
        Measurement::Unavailable
    );
    assert_eq!(metric(&r, "duplication.density"), Measurement::Unavailable);
    assert_eq!(
        metric(&r, "coverage.line"),
        Measurement::Unavailable,
        "no report given"
    );
    assert_eq!(
        metric(&r, "findings.total"),
        Measurement::Value(0.0),
        "a complete scan really found none"
    );
    assert_eq!(metric(&r, "bogus.metric"), Measurement::Unavailable);
}

#[test]
fn duplication_is_measured_across_files() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    commit(d.path(), "b.py", PY_BLOCK);
    let mut o = opts(&d);
    small_dup(&mut o);
    let r = scan(&o, quiet()).unwrap();
    assert_eq!(metric(&r, "duplication.groups"), Measurement::Value(1.0));
    assert_eq!(metric(&r, "duplication.density"), Measurement::Value(100.0));
    assert_eq!(r.duplication.as_ref().unwrap().groups[0].blocks.len(), 2);

    // Excluding a file removes it from structure and duplication.
    o.exclude = vec!["b.py".into()];
    let r = scan(&o, quiet()).unwrap();
    assert_eq!(metric(&r, "duplication.groups"), Measurement::Value(0.0));
    assert_eq!(metric(&r, "source.files.analysed"), Measurement::Value(1.0));
}

#[test]
fn unmeasurable_files_make_the_analysis_incomplete() {
    let d = repo();
    commit(d.path(), "ok.py", PY_BLOCK);
    let deep = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    commit(d.path(), "deep.py", &deep);
    let r = scan(&opts(&d), quiet()).unwrap();
    assert!(!r.snapshot.complete);
    assert_eq!(exit_code(&r), exit::INCOMPLETE);
    assert!(
        matches!(&r.analysis.completeness, Completeness::Incomplete(v)
        if v.iter().any(|x| matches!(x, core_model::IncompleteReason::FilesNotAnalysed(_))))
    );
}

const LCOV: &str =
    "SF:a.py\nDA:1,1\nDA:2,1\nDA:3,0\nDA:4,0\nDA:5,0\nDA:6,0\nDA:7,0\nDA:8,1\nend_of_record\n";

#[test]
fn coverage_report_feeds_the_snapshot() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    let report = d.path().join("../lcov.info");
    fs::write(&report, LCOV).unwrap();
    let mut o = opts(&d);
    o.coverage = vec![report.clone()];
    let r = scan(&o, quiet()).unwrap();
    fs::remove_file(&report).unwrap();
    assert!(r.snapshot.complete, "{:?}", r.analysis.completeness);
    assert_eq!(metric(&r, "coverage.line"), Measurement::Value(37.5));
    assert_eq!(
        metric(&r, "coverage.branch"),
        Measurement::Unavailable,
        "no branch data is not 0%"
    );
    assert_eq!(
        metric(&r, "coverage.new_code"),
        Measurement::Unavailable,
        "not a pull-request scan"
    );
    assert!(r.coverage.as_ref().unwrap().issues.is_empty());
}

#[test]
fn bad_missing_or_mismatched_coverage_is_incomplete_not_success() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    let scratch = TempDir::new().unwrap();
    let garbage = scratch.path().join("garbage.info");
    fs::write(&garbage, "not a coverage report").unwrap();
    let stale = scratch.path().join("stale.info");
    fs::write(&stale, "SF:a.py\nDA:500,1\nend_of_record\n").unwrap();
    let ghost = scratch.path().join("ghost.info");
    fs::write(&ghost, "SF:nope.py\nDA:1,1\nend_of_record\n").unwrap();

    for (report, expect) in [
        (garbage, "unreadable"),
        (scratch.path().join("absent.info"), "unreadable"),
        (stale, "does not match"),
        (ghost, "does not match"),
    ] {
        let mut o = opts(&d);
        o.coverage = vec![report];
        let r = scan(&o, quiet()).unwrap();
        assert_eq!(exit_code(&r), exit::INCOMPLETE, "{expect}");
        let text = format!("{:?}", r.analysis.completeness);
        assert!(text.contains(expect), "{text}");
        assert!(!r.snapshot.complete);
    }
}

#[test]
fn new_code_coverage_uses_the_pull_request_diff() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    // Append lines 9-10 only: they are the "new code".
    fs::write(d.path().join("a.py"), format!("{PY_BLOCK}x = 1\ny = 2\n")).unwrap();
    git(d.path(), &["commit", "-q", "-am", "more"]);

    let scratch = TempDir::new().unwrap();
    let lcov = scratch.path().join("c.info");
    fs::write(
        &lcov,
        "SF:a.py\nDA:1,1\nDA:2,1\nDA:9,1\nDA:10,0\nend_of_record\n",
    )
    .unwrap();
    let mut o = opts(&d);
    o.base = Some("main".into());
    o.coverage = vec![lcov];
    let r = scan(&o, quiet()).unwrap();
    assert_eq!(
        metric(&r, "coverage.new_code"),
        Measurement::Value(50.0),
        "one of the two new lines is covered"
    );
    assert!(metric(&r, "coverage.line").value().is_some());
}

#[test]
fn snapshot_is_rendered_and_serialised() {
    let d = repo();
    commit(d.path(), "a.py", PY_BLOCK);
    let r = scan(&opts(&d), quiet()).unwrap();
    let t = render_terminal(&r);
    assert!(t.contains("metrics"));
    assert!(t.contains("source.lines"));
    assert!(t.contains("coverage.line") && t.contains("unavailable"));
    let j: serde_json::Value = serde_json::from_str(&render_json(&r).unwrap()).unwrap();
    assert_eq!(j["snapshot"]["definitions_version"], 1);
    assert_eq!(
        j["snapshot"]["metrics"]["coverage.line"]["state"],
        "unavailable"
    );
    assert_eq!(j["snapshot"]["metrics"]["source.lines"]["state"], "value");
}

#[test]
fn scan_findings_carry_fingerprints_that_survive_line_shifts() {
    let d = repo(); // a.txt holds "committed"
    let first = scan(&opts(&d), vec![emitting("fake")]).unwrap();
    let fp1 = first.findings[0]
        .fingerprint
        .clone()
        .expect("fingerprinted");

    // Shift the flagged line down; the engine still reports it at line 1.
    commit(d.path(), "a.txt", "\n\n# header\ncommitted\n");
    let engine = sh(
        "fake",
        &format!(
            "cat <<'EOF'\n{}\nEOF",
            SARIF.replace("\"startLine\":1", "\"startLine\":4")
        ),
    );
    let second = scan(&opts(&d), vec![engine]).unwrap();
    let fp2 = second.findings[0].fingerprint.clone().unwrap();
    assert_ne!(fp1.line, fp2.line);
    assert_eq!(fp1.id, fp2.id, "same flagged code, different line");

    let j: serde_json::Value = serde_json::from_str(&render_json(&first).unwrap()).unwrap();
    assert_eq!(j["findings"][0]["fingerprint"]["id"], fp1.id);
}

// ---- baseline / lifecycle --------------------------------------------------

use crate::BaselineChoice;
use core_model::IncompleteReason;
use periscope_fingerprint::Origin;

/// Flags every `eval(` in a `.py` file, at its current line, so findings
/// follow the code. Fails if a file named BOOM exists.
fn grepper() -> EngineDef {
    sh(
        "grepper",
        r#"[ -f BOOM ] && exit 7
printf '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"grepper"}},"results":['
find . -name '*.py' | sort | xargs -r awk '/eval\(/ { printf "%s{\"ruleId\":\"E1\",\"level\":\"error\",\"message\":{\"text\":\"eval used\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"%s\"},\"region\":{\"startLine\":%d}}}]}", (c++?",":""), substr(FILENAME,3), FNR }'
printf ']}]}'"#,
    )
}

const TWO_EVALS: &str = "def f(a):\n    x = 1\n    eval(a)\n\ndef g(b):\n    y = 2\n    eval(b)\n";

fn feature(d: &TempDir) {
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
}

fn pr(d: &TempDir) -> ScanOptions {
    let mut o = opts(d);
    o.head = "feature".into();
    o.base = Some("main".into());
    o
}

fn count(r: &crate::ScanReport, name: &str) -> Measurement<f64> {
    r.snapshot.get(name)
}

#[test]
fn pull_request_findings_are_new_existing_or_resolved_against_the_merge_base() {
    let d = repo();
    commit(d.path(), "a.py", TWO_EVALS);
    feature(&d);
    // Shift a.py down, fix g's eval, and add a new eval elsewhere.
    commit(
        d.path(),
        "a.py",
        &format!("# header\n\n{}", TWO_EVALS.replace("eval(b)", "int(b)")),
    );
    commit(d.path(), "b.py", "def h(c):\n    return eval(c)\n");

    let r = scan(&pr(&d), vec![grepper()]).unwrap();
    assert!(r.snapshot.complete, "{:?}", r.analysis.completeness);
    let l = r.lifecycle.as_ref().expect("a PR scan has a baseline");
    assert_eq!(l.source, crate::BaselineSource::MergeBase);
    let c = l.classification.as_ref().unwrap();
    assert_eq!(
        (c.counts.introduced, c.counts.existing, c.counts.resolved),
        (1, 1, 1)
    );
    // The surviving finding moved lines but is the same finding.
    let by_file = |p: &str| {
        r.findings
            .iter()
            .position(|f| f.location.as_ref().unwrap().path == p)
            .unwrap()
    };
    assert_eq!(c.classes[by_file("b.py")].origin, Origin::Introduced);
    assert_eq!(c.classes[by_file("a.py")].origin, Origin::Existing);
    assert_eq!(l.resolved.len(), 1);

    assert_eq!(count(&r, "findings.new"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.new.high"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.existing"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.resolved"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.total"), Measurement::Value(2.0));

    let t = render_terminal(&r);
    assert!(t.contains("baseline"), "{t}");
    assert!(t.contains("introduced b.py:2"), "{t}");
    assert!(t.contains("existing a.py:5"), "{t}");
    assert!(t.contains("resolved a.py:"), "{t}");
}

#[test]
fn renamed_and_reformatted_code_is_not_reported_as_new() {
    let d = repo();
    commit(d.path(), "a.py", TWO_EVALS);
    feature(&d);
    fs::create_dir_all(d.path().join("pkg")).unwrap();
    git(d.path(), &["mv", "a.py", "pkg/a.py"]);
    fs::write(
        d.path().join("pkg/a.py"),
        TWO_EVALS
            .replace("eval(a)", "eval( a )")
            .replace("eval(b)", "eval( b )"),
    )
    .unwrap();
    git(d.path(), &["add", "-A"]);
    git(d.path(), &["commit", "-q", "-m", "mv"]);

    let r = scan(&pr(&d), vec![grepper()]).unwrap();
    let c = r.lifecycle.unwrap().classification.unwrap();
    assert_eq!(c.counts.introduced, 0, "{:?}", c.classes);
    assert_eq!(c.counts.resolved, 0);
    assert_eq!(c.counts.existing + c.counts.affected, 2);
}

#[test]
fn an_incomplete_baseline_never_yields_a_classification() {
    let d = repo();
    commit(d.path(), "a.py", TWO_EVALS);
    commit(d.path(), "BOOM", "x");
    feature(&d);
    git(d.path(), &["rm", "-q", "BOOM"]);
    git(d.path(), &["commit", "-q", "-m", "fix"]);

    let r = scan(&pr(&d), vec![grepper()]).unwrap();
    let l = r.lifecycle.as_ref().unwrap();
    assert!(!l.baseline_complete);
    assert!(l.classification.is_none(), "must not call everything new");
    assert_eq!(exit_code(&r), exit::INCOMPLETE);
    assert!(
        matches!(&r.analysis.completeness, Completeness::Incomplete(v)
        if v.iter().any(|x| matches!(x, IncompleteReason::BaselineIncomplete(_))))
    );
    assert_eq!(count(&r, "findings.new"), Measurement::Unavailable);
    assert_eq!(count(&r, "findings.resolved"), Measurement::Unavailable);
    // The current findings themselves are still reported.
    assert_eq!(count(&r, "findings.total"), Measurement::Value(2.0));
    assert!(render_terminal(&r).contains("baseline incomplete"));
}

#[test]
fn baseline_can_be_any_revision_or_a_saved_report() {
    let d = repo();
    commit(d.path(), "a.py", TWO_EVALS);
    feature(&d);
    commit(d.path(), "b.py", "def h(c):\n    return eval(c)\n");

    // An explicit revision, without --base.
    let mut o = opts(&d);
    o.head = "feature".into();
    o.baseline = BaselineChoice::Ref("main".into());
    let by_ref = scan(&o, vec![grepper()]).unwrap();
    let l = by_ref.lifecycle.as_ref().unwrap();
    assert_eq!(l.source, crate::BaselineSource::Revision);
    assert_eq!(l.classification.as_ref().unwrap().counts.introduced, 1);

    // A report saved from a scan of main.
    git(d.path(), &["checkout", "-q", "main"]);
    let mut main_opts = opts(&d);
    main_opts.head = "main".into();
    let saved = scan(&main_opts, vec![grepper()]).unwrap();
    let scratch = TempDir::new().unwrap();
    let path = scratch.path().join("main.json");
    fs::write(&path, render_json(&saved).unwrap()).unwrap();

    o.baseline = BaselineChoice::Report(path);
    let by_report = scan(&o, vec![grepper()]).unwrap();
    let l = by_report.lifecycle.as_ref().unwrap();
    assert_eq!(l.source, crate::BaselineSource::Report);
    let c = l.classification.as_ref().unwrap();
    assert_eq!((c.counts.introduced, c.counts.existing), (1, 2));
    assert_eq!(l.baseline_commit, saved.analysis.source_commit);
}

#[test]
fn no_baseline_unless_asked_for_or_implied() {
    let d = repo();
    let plain = scan(&opts(&d), vec![emitting("fake")]).unwrap();
    assert!(plain.lifecycle.is_none(), "no --base, no baseline");
    assert_eq!(count(&plain, "findings.new"), Measurement::Unavailable);
    assert!(!render_terminal(&plain).contains("baseline"));

    feature(&d);
    commit(d.path(), "a.py", "x = 1\n");
    let mut o = pr(&d);
    o.baseline = BaselineChoice::Disabled;
    assert!(scan(&o, vec![emitting("fake")])
        .unwrap()
        .lifecycle
        .is_none());
}

#[test]
fn an_unusable_baseline_report_is_an_error_not_an_empty_baseline() {
    let d = repo();
    let scratch = TempDir::new().unwrap();
    let mut o = opts(&d);

    o.baseline = BaselineChoice::Report(scratch.path().join("absent.json"));
    assert!(matches!(
        scan(&o, vec![emitting("fake")]),
        Err(ScanError::Baseline(_))
    ));

    let garbage = scratch.path().join("garbage.json");
    fs::write(&garbage, "{not json").unwrap();
    o.baseline = BaselineChoice::Report(garbage);
    assert!(matches!(
        scan(&o, vec![emitting("fake")]),
        Err(ScanError::Baseline(_))
    ));

    // A report whose findings carry no fingerprints cannot be matched.
    let old = scratch.path().join("old.json");
    let mut j: serde_json::Value = serde_json::from_str(
        &render_json(&scan(&opts(&d), vec![emitting("fake")]).unwrap()).unwrap(),
    )
    .unwrap();
    j["findings"][0]["fingerprint"] = serde_json::Value::Null;
    fs::write(&old, j.to_string()).unwrap();
    o.baseline = BaselineChoice::Report(old);
    let e = scan(&o, vec![emitting("fake")]).unwrap_err();
    assert!(e.to_string().contains("no fingerprint"), "{e}");

    o.baseline = BaselineChoice::Ref("no-such-branch".into());
    assert!(matches!(
        scan(&o, vec![emitting("fake")]),
        Err(ScanError::Git(_))
    ));
}

// ---- suppressions ----------------------------------------------------------

fn suppression_file(dir: &TempDir, entries: &[serde_json::Value]) -> std::path::PathBuf {
    let p = dir.path().join("suppressions.json");
    fs::write(
        &p,
        serde_json::json!({ "suppressions": entries }).to_string(),
    )
    .unwrap();
    p
}

fn entry(fp: &str, status: &str, expires: Option<&str>) -> serde_json::Value {
    let mut e = serde_json::json!({
        "fingerprint": fp,
        "status": status,
        "justification": "legacy code, risk accepted in review",
        "author": "ann",
        "created": "2026-01-01",
    });
    if let Some(x) = expires {
        e["expires"] = x.into();
    }
    e
}

fn fp_of(r: &crate::ScanReport, path: &str) -> String {
    r.findings
        .iter()
        .find(|f| f.location.as_ref().unwrap().path == path)
        .unwrap()
        .fingerprint
        .as_ref()
        .unwrap()
        .id
        .clone()
}

fn two_files() -> TempDir {
    let d = repo();
    commit(d.path(), "a.py", "def f(a):\n    return eval(a)\n");
    commit(
        d.path(),
        "b.py",
        "def g(b):\n    return exec(b) or eval(b)\n",
    );
    d
}

#[test]
fn suppressed_findings_leave_the_active_counts_but_stay_in_the_report() {
    let d = two_files();
    let first = scan(&opts(&d), vec![grepper()]).unwrap();
    assert_eq!(count(&first, "findings.total"), Measurement::Value(2.0));

    let s = TempDir::new().unwrap();
    let mut o = opts(&d);
    o.today = "2026-06-01".parse().unwrap();
    o.suppressions = Some(suppression_file(
        &s,
        &[entry(
            &fp_of(&first, "a.py"),
            "false_positive",
            Some("2026-12-31"),
        )],
    ));
    let r = scan(&o, vec![grepper()]).unwrap();

    assert_eq!(r.findings.len(), 2, "nothing is deleted");
    assert_eq!(count(&r, "findings.total"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.high"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.suppressed"), Measurement::Value(1.0));
    assert_eq!(count(&r, "suppressions.expired"), Measurement::Value(0.0));
    assert_eq!(count(&r, "suppressions.unused"), Measurement::Value(0.0));
    assert!(r.snapshot.complete);

    let sp = r.suppressions.as_ref().unwrap();
    assert_eq!(sp.file_sha256.len(), 64);
    let t = render_terminal(&r);
    assert!(t.contains("findings: 1"), "{t}");
    assert!(t.contains("suppressed(falsepositive)"), "{t}");
    assert!(t.contains("1 suppressed"), "{t}");

    // SARIF keeps the finding and records the decision.
    let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&r).unwrap()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    let marked: Vec<_> = results
        .iter()
        .filter(|x| x.get("suppressions").is_some())
        .collect();
    assert_eq!(marked.len(), 1);
    assert_eq!(marked[0]["suppressions"][0]["status"], "accepted");
    assert!(marked[0]["suppressions"][0]["justification"]
        .as_str()
        .unwrap()
        .contains("ann"));
}

#[test]
fn expired_suppressions_make_the_finding_count_again() {
    let d = two_files();
    let first = scan(&opts(&d), vec![grepper()]).unwrap();
    let s = TempDir::new().unwrap();
    let mut o = opts(&d);
    o.suppressions = Some(suppression_file(
        &s,
        &[entry(
            &fp_of(&first, "a.py"),
            "accepted",
            Some("2026-05-31"),
        )],
    ));
    o.today = "2026-06-01".parse().unwrap();
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(count(&r, "findings.total"), Measurement::Value(2.0));
    assert_eq!(count(&r, "findings.suppressed"), Measurement::Value(0.0));
    assert_eq!(count(&r, "suppressions.expired"), Measurement::Value(1.0));
    assert!(render_terminal(&r).contains("EXPIRED"));

    // The last day still counts as valid.
    o.today = "2026-05-31".parse().unwrap();
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(count(&r, "findings.total"), Measurement::Value(1.0));
}

#[test]
fn stale_suppressions_are_reported_as_unused() {
    let d = two_files();
    let s = TempDir::new().unwrap();
    let mut o = opts(&d);
    o.suppressions = Some(suppression_file(
        &s,
        &[entry(&"0".repeat(32), "accepted", None)],
    ));
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(count(&r, "suppressions.unused"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.total"), Measurement::Value(2.0));
    let t = render_terminal(&r);
    assert!(t.contains("unused") && t.contains("remove it"), "{t}");
}

#[test]
fn under_review_is_shown_but_still_counts() {
    let d = two_files();
    let first = scan(&opts(&d), vec![grepper()]).unwrap();
    let s = TempDir::new().unwrap();
    let mut o = opts(&d);
    o.suppressions = Some(suppression_file(
        &s,
        &[entry(&fp_of(&first, "a.py"), "under_review", None)],
    ));
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(count(&r, "findings.total"), Measurement::Value(2.0));
    assert_eq!(count(&r, "findings.suppressed"), Measurement::Value(0.0));
    let t = render_terminal(&r);
    assert!(t.contains("underreview"), "{t}");
    assert!(t.contains("never expire"), "{t}");
}

#[test]
fn a_bad_suppressions_file_is_rejected_whole() {
    let d = two_files();
    let s = TempDir::new().unwrap();
    let run = |p: std::path::PathBuf| {
        let mut o = opts(&d);
        o.suppressions = Some(p);
        scan(&o, vec![grepper()])
    };

    let good = entry(&"a".repeat(32), "accepted", None);
    let mut weak = good.clone();
    weak["justification"] = "ok".into();
    let e = run(suppression_file(&s, &[good.clone(), weak])).unwrap_err();
    assert!(
        matches!(&e, ScanError::Suppressions(m) if m.contains("justification")),
        "{e}"
    );

    let mut typo = good.clone();
    typo.as_object_mut()
        .unwrap()
        .insert("expiry".into(), "2026-01-01".into());
    assert!(matches!(
        run(suppression_file(&s, &[typo])),
        Err(ScanError::Suppressions(_))
    ));

    let mut no_author = good.clone();
    no_author.as_object_mut().unwrap().remove("author");
    assert!(matches!(
        run(suppression_file(&s, &[no_author])),
        Err(ScanError::Suppressions(_))
    ));

    let garbage = s.path().join("g.json");
    fs::write(&garbage, "nope").unwrap();
    assert!(matches!(run(garbage), Err(ScanError::Suppressions(_))));
    assert!(matches!(
        run(s.path().join("absent.json")),
        Err(ScanError::Suppressions(_))
    ));
}

#[test]
fn suppressed_new_findings_are_not_counted_as_new() {
    let d = repo();
    commit(d.path(), "a.py", "def f(a):\n    return eval(a)\n");
    feature(&d);
    commit(d.path(), "b.py", "def g(b):\n    return eval(b)\n");
    commit(d.path(), "c.py", "def h(c):\n    return eval(c) + 1\n");

    let plain = scan(&pr(&d), vec![grepper()]).unwrap();
    assert_eq!(count(&plain, "findings.new"), Measurement::Value(2.0));

    let s = TempDir::new().unwrap();
    let mut o = pr(&d);
    o.suppressions = Some(suppression_file(
        &s,
        &[entry(
            &fp_of(&plain, "b.py"),
            "accepted",
            Some("2099-01-01"),
        )],
    ));
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(count(&r, "findings.new"), Measurement::Value(1.0));
    assert_eq!(count(&r, "findings.new.high"), Measurement::Value(1.0));
    let c = r.lifecycle.unwrap().classification.unwrap();
    assert_eq!(c.counts.introduced, 2, "classification still sees both");
}

// ---- the gate's view of the snapshot -----------------------------------------

#[test]
fn every_metric_a_scan_produces_is_known_to_the_gate_and_vice_versa() {
    // A scan that exercises everything: structure, duplication, coverage,
    // a baseline and suppressions.
    let d = repo();
    commit(d.path(), "a.py", TWO_EVALS);
    feature(&d);
    commit(d.path(), "b.py", "def h(c):\n    return eval(c)\n");
    let s = TempDir::new().unwrap();
    let lcov = s.path().join("c.info");
    fs::write(&lcov, "SF:a.py\nDA:1,1\nend_of_record\n").unwrap();
    let mut o = pr(&d);
    o.coverage = vec![lcov];
    o.suppressions = Some(suppression_file(&s, &[]));
    let r = scan(&o, vec![grepper()]).unwrap();

    let produced: std::collections::BTreeSet<&str> =
        r.snapshot.metrics.keys().map(String::as_str).collect();
    let known: std::collections::BTreeSet<&str> =
        core_model::SNAPSHOT_METRICS.iter().copied().collect();
    assert_eq!(
        known.difference(&produced).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "listed for gates but never produced"
    );
    assert_eq!(
        produced.difference(&known).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "produced but not usable in a gate: add it to SNAPSHOT_METRICS"
    );
}

// ---- the quality gate in a pull-request scan ---------------------------------------

use periscope_gate::GateResult;

const POLICY: &str = "version: 1
name: repo-policy
quality-gate:
  conditions:
    - id: no-new-high
      description: no new high findings
      metric: findings.new.high
      operator: equals
      value: 0
";

const CLEAN: &str = "def f(a):\n    return a\n";
const DIRTY: &str = "def g(b):\n    return eval(b)\n";

fn commit_in(dir: &Path, file: &str, content: &str) {
    if let Some(parent) = Path::new(file).parent() {
        fs::create_dir_all(dir.join(parent)).unwrap();
    }
    commit(dir, file, content);
}

/// A repository whose `main` has clean code and, optionally, a policy.
fn gated(policy: Option<&str>) -> TempDir {
    let d = repo();
    commit(d.path(), "a.py", CLEAN);
    if let Some(p) = policy {
        commit_in(d.path(), ".periscope/repo.yaml", p);
    }
    d
}

fn branch(d: &TempDir, name: &str) {
    git(d.path(), &["checkout", "-q", "-b", name, "main"]);
}

fn pr_of(d: &TempDir, head: &str) -> ScanOptions {
    let mut o = opts(d);
    o.head = head.into();
    o.base = Some("main".into());
    o
}

fn run(d: &TempDir, head: &str) -> crate::ScanReport {
    scan(&pr_of(d, head), vec![grepper()]).unwrap()
}

fn verdict(r: &crate::ScanReport) -> GateResult {
    r.gate.as_ref().expect("a gate result").report.result
}

#[test]
fn without_any_policy_there_is_no_gate() {
    let d = gated(None);
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let r = run(&d, "f");
    assert!(r.gate.is_none());
    assert_eq!(
        exit_code(&r),
        exit::OK,
        "judged only by completeness, as before"
    );
}

#[test]
fn a_clean_change_passes_the_target_branchs_policy() {
    let d = gated(Some(POLICY));
    branch(&d, "f");
    commit(d.path(), "b.py", CLEAN);
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Pass, "{}", render_terminal(&r));
    assert_eq!(exit_code(&r), exit::OK);
    let g = r.gate.as_ref().unwrap();
    assert_eq!(g.policy.sources.len(), 1);
    assert!(g.report.authorises(&g.report.subject));
    let t = render_terminal(&r);
    assert!(
        t.contains("quality gate") && t.contains("RESULT: Pass"),
        "{t}"
    );
    let j: serde_json::Value = serde_json::from_str(&render_json(&r).unwrap()).unwrap();
    assert_eq!(j["gate"]["report"]["result"], "PASS");
}

#[test]
fn a_new_violation_fails_with_exit_1_and_says_why() {
    let d = gated(Some(POLICY));
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Fail);
    assert_eq!(exit_code(&r), exit::GATE_FAILED);
    let t = render_terminal(&r);
    assert!(t.contains("NOT MET") && t.contains("no-new-high"), "{t}");
    assert!(t.contains("findings.new.high == 0 (actual 1)"), "{t}");
    assert!(t.contains("repo-policy"), "the rule's origin is shown: {t}");
}

#[test]
fn branch_a_fails_branch_b_passes_and_neither_affects_the_other() {
    let d = gated(Some(POLICY));
    branch(&d, "a");
    commit(d.path(), "bad.py", DIRTY);
    branch(&d, "b");
    commit(d.path(), "good.py", CLEAN);

    let a = run(&d, "a");
    let b = run(&d, "b");
    assert_eq!(
        (verdict(&a), exit_code(&a)),
        (GateResult::Fail, exit::GATE_FAILED)
    );
    assert_eq!((verdict(&b), exit_code(&b)), (GateResult::Pass, exit::OK));

    // A stays failed however often it is judged, and after B's success.
    assert_eq!(verdict(&run(&d, "a")), GateResult::Fail);

    // B's pass authorises B only.
    let (ga, gb) = (
        &a.gate.as_ref().unwrap().report,
        &b.gate.as_ref().unwrap().report,
    );
    assert!(gb.authorises(&gb.subject));
    assert!(
        !gb.authorises(&ga.subject),
        "B's success cannot authorise A"
    );
    assert!(
        !ga.authorises(&ga.subject),
        "and A never authorises anything"
    );
    assert_ne!(ga.analysed_commit, gb.analysed_commit);

    // A new commit on A needs its own analysis: fixing it passes, independently of B.
    git(d.path(), &["checkout", "-q", "a"]);
    commit(d.path(), "bad.py", CLEAN);
    let a2 = run(&d, "a");
    assert_eq!(verdict(&a2), GateResult::Pass);
    let ga2 = &a2.gate.as_ref().unwrap().report;
    assert!(
        !ga2.authorises(&ga.subject),
        "the old A verdict is for the old commit"
    );
    assert!(!gb.authorises(&ga2.subject));

    // When the target moves, an old pass no longer applies.
    git(d.path(), &["checkout", "-q", "main"]);
    commit(d.path(), "later.py", CLEAN);
    let b2 = run(&d, "b");
    let gb2 = &b2.gate.as_ref().unwrap().report;
    assert_eq!(gb2.result, GateResult::Pass);
    assert!(
        !gb.authorises(&gb2.subject),
        "the target changed, so the old verdict is stale"
    );
}

#[test]
fn a_pull_request_cannot_loosen_the_policy_that_judges_it() {
    let d = gated(Some(POLICY));
    branch(&d, "f");
    // The same change adds a violation and edits the policy to allow it.
    commit(d.path(), "b.py", DIRTY);
    commit_in(
        d.path(),
        ".periscope/repo.yaml",
        &POLICY.replace("value: 0", "value: 100"),
    );
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Fail);
    assert_eq!(exit_code(&r), exit::GATE_FAILED);
    let t = render_terminal(&r);
    assert!(t.contains("pull request of its own"), "{t}");
    assert!(t.contains(".periscope/repo.yaml"), "{t}");
}

#[test]
fn a_policy_only_change_is_not_gated_but_needs_review() {
    let d = gated(Some(POLICY));
    branch(&d, "f");
    commit_in(
        d.path(),
        ".periscope/repo.yaml",
        &POLICY.replace("value: 0", "value: 100"),
    );
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::ReviewRequired);
    assert_eq!(exit_code(&r), exit::REVIEW_REQUIRED);
    assert!(
        r.gate.as_ref().unwrap().report.rules.is_empty(),
        "the quality gate does not apply"
    );
    assert!(render_terminal(&r).contains("manual approval"));
}

#[test]
fn deleting_moving_or_disguising_the_policy_is_a_policy_change() {
    // Deleting it: policy only.
    let d = gated(Some(POLICY));
    branch(&d, "del");
    git(d.path(), &["rm", "-q", ".periscope/repo.yaml"]);
    git(d.path(), &["commit", "-q", "-m", "rm"]);
    assert_eq!(verdict(&run(&d, "del")), GateResult::ReviewRequired);

    // Moving it out with other changes: rename detection must not hide the old path.
    branch(&d, "mv");
    fs::create_dir_all(d.path().join("docs")).unwrap();
    git(
        d.path(),
        &["mv", ".periscope/repo.yaml", "docs/old-policy.yaml"],
    );
    git(d.path(), &["commit", "-q", "-m", "mv"]);
    let r = run(&d, "mv");
    assert_eq!(verdict(&r), GateResult::Fail, "{}", render_terminal(&r));
    assert!(render_terminal(&r).contains(".periscope/repo.yaml"));

    // A differently-cased directory is the same directory.
    branch(&d, "case");
    commit_in(
        d.path(),
        ".PERISCOPE/repo.yaml",
        &POLICY.replace("value: 0", "value: 100"),
    );
    assert_eq!(verdict(&run(&d, "case")), GateResult::ReviewRequired);
    commit(d.path(), "b.py", DIRTY);
    assert_eq!(verdict(&run(&d, "case")), GateResult::Fail);
}

#[test]
fn adopting_a_policy_needs_review_even_though_there_is_none_yet() {
    let d = gated(None);
    branch(&d, "adopt");
    commit_in(d.path(), ".periscope/repo.yaml", POLICY);
    let r = run(&d, "adopt");
    assert_eq!(verdict(&r), GateResult::ReviewRequired);
    assert_eq!(exit_code(&r), exit::REVIEW_REQUIRED);

    commit(d.path(), "b.py", DIRTY);
    assert_eq!(
        verdict(&run(&d, "adopt")),
        GateResult::Fail,
        "not together with code"
    );
}

fn org_file(text: &str) -> (TempDir, std::path::PathBuf) {
    let d = TempDir::new().unwrap();
    let p = d.path().join("org.yaml");
    fs::write(&p, text).unwrap();
    (d, p)
}

const ORG: &str = "version: 1
name: acme-org
quality-gate:
  conditions:
    - id: org-no-new-high
      mandatory: true
      description: org rule
      metric: findings.new.high
      operator: equals
      value: 0
";

#[test]
fn an_organisation_policy_applies_without_any_repository_policy() {
    let d = gated(None);
    let (_keep, org) = org_file(ORG);
    branch(&d, "ok");
    commit(d.path(), "b.py", CLEAN);
    branch(&d, "bad");
    commit(d.path(), "b.py", DIRTY);
    let with = |head: &str| {
        let mut o = pr_of(&d, head);
        o.policy_base = Some(org.clone());
        scan(&o, vec![grepper()]).unwrap()
    };
    assert_eq!(verdict(&with("ok")), GateResult::Pass);
    let bad = with("bad");
    assert_eq!(verdict(&bad), GateResult::Fail);
    assert!(render_terminal(&bad).contains("acme-org (mandatory)"));
}

#[test]
fn a_broken_target_policy_never_passes_on_its_own() {
    let d = gated(Some("version: 1\nquality-gate: [\n"));
    let (_keep, org) = org_file(ORG);
    branch(&d, "ok");
    commit(d.path(), "b.py", CLEAN);

    // No organisation policy to fall back on: an error, not a pass.
    let r = run(&d, "ok");
    assert_eq!(verdict(&r), GateResult::Error);
    assert_eq!(exit_code(&r), exit::EXECUTION_ERROR);

    // With one, the organisation judges, and a human must still decide.
    let mut o = pr_of(&d, "ok");
    o.policy_base = Some(org.clone());
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(verdict(&r), GateResult::ReviewRequired);
    assert_eq!(exit_code(&r), exit::REVIEW_REQUIRED);
    assert!(render_terminal(&r).contains("could not be used"));
    // A real violation still fails.
    branch(&d, "bad");
    commit(d.path(), "b.py", DIRTY);
    let mut o = pr_of(&d, "bad");
    o.policy_base = Some(org);
    assert_eq!(
        verdict(&scan(&o, vec![grepper()]).unwrap()),
        GateResult::Fail
    );

    // The pull request that fixes the file is policy-only, so it is not stuck.
    git(d.path(), &["checkout", "-q", "main"]);
    branch(&d, "fix");
    commit_in(d.path(), ".periscope/repo.yaml", POLICY);
    assert_eq!(verdict(&run(&d, "fix")), GateResult::ReviewRequired);
}

#[test]
fn a_target_policy_that_conflicts_with_the_organisation_is_not_trusted() {
    // The repository's policy overrides a mandatory organisation rule.
    let loose = POLICY
        .replace("no-new-high", "org-no-new-high")
        .replace("value: 0", "value: 50");
    let d = gated(Some(&loose));
    let (_keep, org) = org_file(ORG);
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let mut o = pr_of(&d, "f");
    o.policy_base = Some(org);
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(
        verdict(&r),
        GateResult::Fail,
        "the organisation's rule applies: {}",
        render_terminal(&r)
    );
    let t = render_terminal(&r);
    assert!(
        t.contains("mandatory") && t.contains("could not be used"),
        "{t}"
    );
}

#[test]
fn suppressions_under_a_gate_come_from_the_target_branch_only() {
    // Learn the fingerprint of the finding on a throwaway branch.
    let d = gated(Some(POLICY));
    branch(&d, "probe");
    commit(d.path(), "b.py", DIRTY);
    let probe = scan(&opts(&d), vec![grepper()]).unwrap();
    let fp = probe
        .findings
        .iter()
        .find(|f| f.rule_id == "E1")
        .unwrap()
        .fingerprint
        .as_ref()
        .unwrap()
        .id
        .clone();
    let file = serde_json::json!({ "suppressions": [{
        "fingerprint": fp, "status": "accepted",
        "justification": "reviewed and accepted by security", "author": "ann",
        "created": "2026-01-01", "expires": "2099-01-01" }]})
    .to_string();

    // On a gated scan the flag is refused: a file from the working tree is the PR's.
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let mut o = pr_of(&d, "f");
    o.suppressions = Some(d.path().join("anything.json"));
    assert!(
        matches!(scan(&o, vec![grepper()]), Err(ScanError::Suppressions(m)) if m.contains("target branch"))
    );

    // Not suppressed yet: fails.
    assert_eq!(verdict(&run(&d, "f")), GateResult::Fail);

    // A PR that adds the suppression itself, with the code, is rejected.
    branch(&d, "self");
    commit(d.path(), "b.py", DIRTY);
    commit_in(d.path(), ".periscope/suppressions.json", &file);
    assert_eq!(verdict(&run(&d, "self")), GateResult::Fail);

    // Once the suppression is on main (reviewed as a policy-only change), it applies.
    git(d.path(), &["checkout", "-q", "main"]);
    commit_in(d.path(), ".periscope/suppressions.json", &file);
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Pass, "{}", render_terminal(&r));
    assert_eq!(
        r.snapshot.get("findings.suppressed"),
        Measurement::Value(1.0)
    );
}

#[test]
fn an_exception_for_this_repository_is_shown_and_expires() {
    let org = format!(
        "{ORG}exceptions:
  - rule: org-no-new-high
    scope: \"acme/legacy*\"
    justification: migration, see PLAT-42
    approved-by: head-of-engineering
    expires: 2026-12-31
"
    );
    let (_keep, org) = org_file(&org);
    let d = gated(None);
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let mut o = pr_of(&d, "f");
    o.policy_base = Some(org);
    o.repository_name = Some("acme/legacy-billing".into());
    o.today = "2026-06-01".parse().unwrap();
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(verdict(&r), GateResult::Pass, "{}", render_terminal(&r));
    assert_eq!(r.gate.as_ref().unwrap().policy.exceptions.len(), 1);
    assert!(render_terminal(&r).contains("exception in force"));

    // Another repository, or a later date, is not excepted.
    o.repository_name = Some("acme/payments".into());
    assert_eq!(
        verdict(&scan(&o, vec![grepper()]).unwrap()),
        GateResult::Fail
    );
    o.repository_name = Some("acme/legacy-billing".into());
    o.today = "2027-01-01".parse().unwrap();
    let r = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(verdict(&r), GateResult::Fail);
    assert!(render_terminal(&r).contains("EXPIRED"));
}

#[test]
fn a_pull_request_that_does_not_merge_cleanly_fails_the_gate() {
    let d = gated(Some(POLICY));
    commit(d.path(), "c.py", "x = 1\n");
    branch(&d, "f");
    commit(d.path(), "c.py", "x = 2\n");
    git(d.path(), &["checkout", "-q", "main"]);
    commit(d.path(), "c.py", "x = 3\n");
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Fail);
    assert!(render_terminal(&r).contains("does not merge cleanly"));
}

#[test]
fn a_policy_naming_an_unknown_engine_is_a_configuration_error() {
    let d = gated(Some(&format!("{POLICY}analysis:\n  required: [gitleek]\n")));
    branch(&d, "f");
    commit(d.path(), "b.py", CLEAN);
    assert!(matches!(
        scan(&pr_of(&d, "f"), vec![grepper()]),
        Err(ScanError::UnknownEngine(e)) if e == "gitleek"
    ));
}

#[test]
fn a_required_engine_that_did_not_run_makes_the_gate_incomplete() {
    let d = gated(Some(&format!("{POLICY}analysis:\n  required: [grepper]\n")));
    branch(&d, "f");
    commit(d.path(), "b.py", CLEAN);
    // The scan is asked to run nothing the policy requires.
    let mut o = pr_of(&d, "f");
    o.engines = Some(vec!["other".into()]);
    o.required = Some(vec![]);
    let other = sh("other", "echo '{\"version\":\"2.1.0\",\"runs\":[]}'");
    let r = scan(&o, vec![grepper(), other]).unwrap();
    assert!(
        r.analysis.completeness.is_complete(),
        "the scan called itself complete"
    );
    assert_eq!(verdict(&r), GateResult::Incomplete);
    assert_eq!(exit_code(&r), exit::INCOMPLETE);
}

#[test]
fn the_policys_baseline_is_used_unless_a_flag_overrides_it() {
    let policy = format!("{POLICY}baseline:\n  type: revision\n  ref: main\n");
    let d = gated(Some(&policy));
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let r = run(&d, "f");
    assert_eq!(
        r.lifecycle.as_ref().unwrap().source,
        crate::BaselineSource::Revision
    );
    let mut o = pr_of(&d, "f");
    o.baseline = BaselineChoice::Disabled;
    let r = scan(&o, vec![grepper()]).unwrap();
    assert!(r.lifecycle.is_none(), "an explicit flag wins");
    assert_eq!(
        verdict(&r),
        GateResult::Incomplete,
        "and without a baseline new findings are unavailable"
    );
}

#[test]
fn an_unverified_tool_version_is_reported_without_changing_the_result() {
    let d = repo();
    commit(d.path(), "a.py", "x = 1\n");
    let mut e = grepper();
    e.version_args = vec!["-c".into(), "echo 9.9.9".into()];
    e.tested_version = Some("1.0.0".into());
    let r = scan(&opts(&d), vec![e]).unwrap();

    assert_eq!(
        exit_code(&r),
        exit::OK,
        "a warning does not make the scan incomplete"
    );
    assert!(r.analysis.completeness.is_complete());
    assert_eq!(r.engines[0].version.as_deref(), Some("9.9.9"));
    assert_eq!(r.engines[0].warnings.len(), 1);
    let t = render_terminal(&r);
    assert!(
        t.contains("warning:") && t.contains("9.9.9") && t.contains("1.0.0"),
        "{t}"
    );
    let j: serde_json::Value = serde_json::from_str(&render_json(&r).unwrap()).unwrap();
    assert_eq!(j["engines"][0]["warnings"].as_array().unwrap().len(), 1);
}

// ---- what policy allows to be suppressed ---------------------------------------------------

fn suppression_entry(fp: &str, expires: Option<&str>) -> String {
    let mut e = serde_json::json!({
        "fingerprint": fp, "status": "accepted",
        "justification": "reviewed and accepted by security", "author": "ann",
        "created": "2026-12-01" });
    if let Some(x) = expires {
        e["expires"] = x.into();
    }
    serde_json::json!({ "suppressions": [e] }).to_string()
}

/// The fingerprint of the one finding `DIRTY` produces.
fn dirty_fingerprint(d: &TempDir) -> String {
    branch(d, "probe");
    commit(d.path(), "b.py", DIRTY);
    let probe = scan(&opts(d), vec![grepper()]).unwrap();
    git(d.path(), &["checkout", "-q", "main"]);
    probe.findings[0].fingerprint.as_ref().unwrap().id.clone()
}

#[test]
fn a_suppression_policy_forbids_is_refused_and_the_gate_still_fails() {
    let policy = format!("{POLICY}suppressions:\n  never-suppress:\n    severities: [high]\n");
    let d = gated(Some(&policy));
    let fp = dirty_fingerprint(&d);
    commit_in(
        d.path(),
        ".periscope/suppressions.json",
        &suppression_entry(&fp, Some("2099-01-01")),
    );
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);

    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Fail, "{}", render_terminal(&r));
    assert_eq!(exit_code(&r), exit::GATE_FAILED);
    let t = render_terminal(&r);
    assert!(
        t.contains("REFUSED") && t.contains("High") && t.contains("the finding counts"),
        "{t}"
    );
    assert_eq!(
        r.snapshot.get("suppressions.refused"),
        Measurement::Value(1.0)
    );
    assert_eq!(
        r.snapshot.get("findings.suppressed"),
        Measurement::Value(0.0)
    );
}

#[test]
fn a_required_expiry_refuses_an_open_ended_suppression_until_it_has_one() {
    let policy =
        format!("{POLICY}suppressions:\n  require-expiry: true\n  max-lifetime-days: 90\n");
    let d = gated(Some(&policy));
    let fp = dirty_fingerprint(&d);
    commit_in(
        d.path(),
        ".periscope/suppressions.json",
        &suppression_entry(&fp, None),
    );
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Fail);
    assert!(
        render_terminal(&r).contains("requires an expiry"),
        "{}",
        render_terminal(&r)
    );

    // Too long: created 2026-12-01, so more than 90 days takes it past 2027-03-01.
    git(d.path(), &["checkout", "-q", "main"]);
    commit_in(
        d.path(),
        ".periscope/suppressions.json",
        &suppression_entry(&fp, Some("2027-06-01")),
    );
    assert_eq!(verdict(&run(&d, "f")), GateResult::Fail);

    // Within the limit it applies.
    commit_in(
        d.path(),
        ".periscope/suppressions.json",
        &suppression_entry(&fp, Some("2027-02-01")),
    );
    let r = run(&d, "f");
    assert_eq!(verdict(&r), GateResult::Pass, "{}", render_terminal(&r));
    assert_eq!(
        r.snapshot.get("suppressions.refused"),
        Measurement::Value(0.0)
    );
}

#[test]
fn the_organisation_can_forbid_what_the_repository_would_allow() {
    // The repository says nothing; the organisation forbids suppressing high findings.
    let (_keep, org) = org_file(&format!(
        "{ORG}suppressions:\n  never-suppress:\n    severities: [high]\n"
    ));
    let d = gated(Some(POLICY));
    let fp = dirty_fingerprint(&d);
    commit_in(
        d.path(),
        ".periscope/suppressions.json",
        &suppression_entry(&fp, Some("2099-01-01")),
    );
    branch(&d, "f");
    commit(d.path(), "b.py", DIRTY);

    let without = run(&d, "f");
    assert_eq!(
        verdict(&without),
        GateResult::Pass,
        "no limit without the organisation"
    );

    let mut o = pr_of(&d, "f");
    o.policy_base = Some(org);
    let with = scan(&o, vec![grepper()]).unwrap();
    assert_eq!(
        verdict(&with),
        GateResult::Fail,
        "{}",
        render_terminal(&with)
    );
    assert!(render_terminal(&with).contains("REFUSED"));
}

#[test]
fn a_repository_loosening_the_organisations_limits_is_not_trusted() {
    let (_keep, org) = org_file(&format!("{ORG}suppressions:\n  max-lifetime-days: 30\n"));
    let policy = format!("{POLICY}suppressions:\n  max-lifetime-days: 400\n");
    let d = gated(Some(&policy));
    branch(&d, "f");
    commit(d.path(), "b.py", CLEAN);
    let mut o = pr_of(&d, "f");
    o.policy_base = Some(org);
    let r = scan(&o, vec![grepper()]).unwrap();
    // Judged by the organisation alone, and a person must look.
    assert_eq!(
        verdict(&r),
        GateResult::ReviewRequired,
        "{}",
        render_terminal(&r)
    );
    assert!(render_terminal(&r).contains("could not be used"));
}

#[test]
fn findings_show_the_fingerprint_a_suppression_refers_to() {
    let d = repo();
    commit(d.path(), "b.py", DIRTY);
    let r = scan(&opts(&d), vec![grepper()]).unwrap();
    let id = &r.findings[0].fingerprint.as_ref().unwrap().id;
    assert!(
        render_terminal(&r).contains(&format!("fp:{id}")),
        "{}",
        render_terminal(&r)
    );
}

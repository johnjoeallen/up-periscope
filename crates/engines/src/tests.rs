use std::time::Duration;

use core_model::{Completeness, EngineStatus, IncompleteReason, Severity};
use tempfile::TempDir;

use crate::{
    builtin_engines, run_all, run_engine, EngineDef, Language, OutputMode, Parser, RunContext,
};

const SARIF_ONE: &str = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fake"}},"results":[
 {"ruleId":"r1","level":"error","message":{"text":"bad"},
  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":2}}}]}]}]}"#;

fn ctx(dir: &TempDir, files: &[&str]) -> RunContext {
    RunContext {
        root: dir.path().to_path_buf(),
        scratch: dir.path().to_path_buf(),
        files: files.iter().map(|s| (*s).to_owned()).collect(),
        timeout: Duration::from_secs(5),
        max_output: 1 << 20,
    }
}

/// An engine that is really `sh -c <script>`.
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

fn emit(sarif: &str) -> String {
    format!("cat <<'EOF'\n{sarif}\nEOF")
}

#[test]
fn successful_engine_yields_findings() {
    let d = TempDir::new().unwrap();
    let r = run_engine(&sh("fake", &emit(SARIF_ONE)), &ctx(&d, &["a.py"]));
    assert_eq!(r.status, EngineStatus::Performed);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].severity, Severity::High);
    assert!(r.issues.is_empty());
}

#[test]
fn nonzero_exit_is_a_failure_not_zero_findings() {
    let d = TempDir::new().unwrap();
    let r = run_engine(&sh("fake", "echo oops >&2; exit 3"), &ctx(&d, &[]));
    assert!(
        matches!(&r.status, EngineStatus::Failed(m) if m.contains("exit code 3") && m.contains("oops"))
    );
    assert!(r.findings.is_empty());
    assert!(!r.status.produced_results());
}

#[test]
fn garbage_output_is_a_failure_not_zero_findings() {
    let d = TempDir::new().unwrap();
    for script in ["true", "echo not-json", "echo '{\"version\":\"2.1.0\"'"] {
        let r = run_engine(&sh("fake", script), &ctx(&d, &[]));
        assert!(
            matches!(r.status, EngineStatus::Failed(_)),
            "{script}: {:?}",
            r.status
        );
    }
}

#[test]
fn missing_program_is_unavailable() {
    let d = TempDir::new().unwrap();
    let mut e = sh("ghost", "");
    e.program = "periscope-no-such-tool".into();
    let r = run_engine(&e, &ctx(&d, &[]));
    assert!(matches!(r.status, EngineStatus::Unavailable(_)));
}

#[test]
fn failing_version_probe_is_unavailable() {
    let d = TempDir::new().unwrap();
    let mut e = sh("fake", &emit(SARIF_ONE));
    e.version_args = vec!["-c".into(), "exit 9".into()];
    assert!(matches!(
        run_engine(&e, &ctx(&d, &[])).status,
        EngineStatus::Unavailable(_)
    ));
    e.version_args = vec!["-c".into(), "echo 1.2.3".into()];
    assert_eq!(
        run_engine(&e, &ctx(&d, &[])).version.as_deref(),
        Some("1.2.3")
    );
}

#[test]
fn timeout_kills_and_reports() {
    let d = TempDir::new().unwrap();
    let mut c = ctx(&d, &[]);
    c.timeout = Duration::from_millis(200);
    let t = std::time::Instant::now();
    let r = run_engine(&sh("slow", "sleep 30"), &c);
    assert_eq!(r.status, EngineStatus::TimedOut);
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn oversized_output_fails() {
    let d = TempDir::new().unwrap();
    let mut c = ctx(&d, &[]);
    c.max_output = 1000;
    let r = run_engine(&sh("big", "head -c 100000 /dev/zero"), &c);
    assert!(
        matches!(&r.status, EngineStatus::Failed(m) if m.contains("exceeded")),
        "{:?}",
        r.status
    );
}

#[test]
fn engines_do_not_see_platform_secrets() {
    let d = TempDir::new().unwrap();
    std::env::set_var("PERISCOPE_TEST_SECRET", "hunter2");
    let r = run_engine(
        &sh(
            "env",
            &format!(
                "[ -z \"$PERISCOPE_TEST_SECRET\" ] || exit 7; {}",
                emit(SARIF_ONE)
            ),
        ),
        &ctx(&d, &[]),
    );
    assert_eq!(r.status, EngineStatus::Performed, "{:?}", r.status);
}

#[test]
fn file_output_mode_reads_the_result_file() {
    let d = TempDir::new().unwrap();
    let mut e = sh("filey", &format!("cat > \"$0\" <<'EOF'\n{SARIF_ONE}\nEOF"));
    e.args.push("{output}".into());
    e.output = OutputMode::File;
    let r = run_engine(&e, &ctx(&d, &[]));
    assert_eq!(r.status, EngineStatus::Performed, "{:?}", r.status);
    assert_eq!(r.findings.len(), 1);

    // An engine that exits 0 without writing its file has not produced results.
    let mut e = sh("lazy", "true");
    e.args.push("{output}".into());
    e.output = OutputMode::File;
    assert!(matches!(
        run_engine(&e, &ctx(&d, &[])).status,
        EngineStatus::Failed(_)
    ));
}

#[test]
fn unimportable_results_are_surfaced() {
    let d = TempDir::new().unwrap();
    let bad = SARIF_ONE.replace("a.py", "../../etc/passwd");
    let r = run_engine(&sh("fake", &emit(&bad)), &ctx(&d, &[]));
    assert_eq!(r.status, EngineStatus::Performed);
    assert!(r.findings.is_empty());
    assert_eq!(r.issues.len(), 1);
}

#[test]
fn required_failure_makes_the_analysis_incomplete() {
    let d = TempDir::new().unwrap();
    let defs = vec![sh("good", &emit(SARIF_ONE)), sh("bad", "exit 2")];
    let c = ctx(&d, &["a.py"]);

    let o = run_all(&defs, &["good", "bad"], &c, 2);
    assert!(matches!(&o.completeness, Completeness::Incomplete(r) if r.len() == 1));
    assert_eq!(o.findings().count(), 1);

    // Not required: the failure is still recorded, but does not block.
    let o = run_all(&defs, &["good"], &c, 2);
    assert!(o.completeness.is_complete());
    assert!(matches!(o.runs[1].status, EngineStatus::Failed(_)));
}

#[test]
fn unknown_required_engine_is_incomplete() {
    let d = TempDir::new().unwrap();
    let o = run_all(
        &[sh("good", &emit(SARIF_ONE))],
        &["missing"],
        &ctx(&d, &[]),
        1,
    );
    assert!(matches!(&o.completeness, Completeness::Incomplete(r)
        if matches!(r[0], IncompleteReason::EngineUnavailable(_))));
}

#[test]
fn partial_import_of_a_required_engine_is_incomplete() {
    let d = TempDir::new().unwrap();
    let bad = SARIF_ONE.replace("a.py", "../x");
    let o = run_all(&[sh("fake", &emit(&bad))], &["fake"], &ctx(&d, &[]), 1);
    assert!(!o.completeness.is_complete());
}

#[test]
fn language_selection_skips_inapplicable_engines_without_blocking() {
    let d = TempDir::new().unwrap();
    let mut py = sh("py", "exit 1");
    py.languages = vec![Language::Python];
    let o = run_all(&[py], &["py"], &ctx(&d, &["main.rs"]), 1);
    assert!(matches!(o.runs[0].status, EngineStatus::Skipped(_)));
    assert!(
        o.completeness.is_complete(),
        "not applicable is not a failure"
    );
}

#[test]
fn files_placeholder_passes_only_matching_files_or_skips() {
    let d = TempDir::new().unwrap();
    let mut e = sh("files", &emit(SARIF_ONE));
    e.args = vec![
        "-c".into(),
        "printf '%s\\n' \"$@\" > args.txt; cat <<'EOF'\n".to_owned() + SARIF_ONE + "\nEOF",
        "sh".into(),
        "{files}".into(),
    ];
    e.file_extensions = vec!["sh".into()];
    let r = run_engine(&e, &ctx(&d, &["a.sh", "b.py", "c.sh"]));
    assert_eq!(r.status, EngineStatus::Performed, "{:?}", r.status);
    assert_eq!(
        std::fs::read_to_string(d.path().join("args.txt")).unwrap(),
        "a.sh\nc.sh\n"
    );

    let r = run_engine(&e, &ctx(&d, &["b.py"]));
    assert!(matches!(r.status, EngineStatus::Skipped(_)));
}

#[test]
fn results_keep_engine_order_under_concurrency() {
    let d = TempDir::new().unwrap();
    let defs: Vec<_> = (0..6)
        .map(|i| {
            sh(
                &format!("e{i}"),
                &format!("sleep 0.0{}; {}", 6 - i, emit(SARIF_ONE)),
            )
        })
        .collect();
    let o = run_all(&defs, &[], &ctx(&d, &[]), 4);
    let ids: Vec<_> = o.runs.iter().map(|r| r.engine.as_str()).collect();
    assert_eq!(ids, ["e0", "e1", "e2", "e3", "e4", "e5"]);
}

#[test]
fn shellcheck_json_is_parsed() {
    let raw = br#"{"comments":[
      {"file":"x.sh","line":3,"endLine":3,"column":5,"endColumn":9,"level":"warning","code":2086,"message":"Double quote to prevent globbing"},
      {"file":"y.sh","line":1,"level":"style","code":2148,"message":"Tips depend on target shell"},
      {"file":"/etc/passwd","line":1,"level":"error","code":1,"message":"escape"}]}"#;
    let r = crate::builtin::parse_shellcheck(raw).unwrap();
    assert_eq!(r.findings.len(), 2);
    assert_eq!(r.issues.len(), 1);
    assert_eq!(r.findings[0].rule_id, "SC2086");
    assert_eq!(r.findings[0].severity, Severity::Medium);
    assert_eq!(r.findings[1].severity, Severity::Info);
    assert!(
        crate::builtin::parse_shellcheck(b"[]").is_err(),
        "plain json array is not json1"
    );
}

#[test]
fn builtin_engines_are_declared_sensibly() {
    for e in builtin_engines() {
        assert!(!e.id.is_empty() && !e.program.is_empty());
        assert!(!e.ok_exit_codes.is_empty());
        if e.output == OutputMode::File {
            assert!(e.args.iter().any(|a| a == "{output}"), "{}", e.id);
        }
    }
}

#[test]
fn the_version_is_the_version_line_when_the_tool_prints_a_banner() {
    let d = TempDir::new().unwrap();
    let mut e = sh("fake", &emit(SARIF_ONE));
    e.version_args = vec![
        "-c".into(),
        "printf 'ShellCheck - shell script analysis tool\\nversion: 0.10.0\\nlicense: GPL\\n'"
            .into(),
    ];
    assert_eq!(
        run_engine(&e, &ctx(&d, &[])).version.as_deref(),
        Some("0.10.0")
    );
}

#[test]
fn version_is_found_in_the_shapes_tools_print_it() {
    for (printed, want) in [
        ("8.24.2\n", "8.24.2"),
        ("ruff 0.17.7\n", "0.17.7"),
        (
            "ShellCheck - shell script analysis tool\nversion: 0.10.0\nlicense: GPL\n",
            "0.10.0",
        ),
        // No number-like token: the first line, as printed.
        ("\n  tool beta\n", "tool beta"),
    ] {
        let d = TempDir::new().unwrap();
        let mut e = sh("fake", &emit(SARIF_ONE));
        e.version_args = vec![
            "-c".into(),
            format!("printf '%s' '{}'", printed.replace('\'', "")),
        ];
        assert_eq!(
            run_engine(&e, &ctx(&d, &[])).version.as_deref(),
            Some(want),
            "{printed:?}"
        );
    }
}

#[test]
fn a_version_other_than_the_tested_one_is_a_warning_not_a_failure() {
    let d = TempDir::new().unwrap();
    let mut e = sh("fake", &emit(SARIF_ONE));
    e.version_args = vec!["-c".into(), "echo 1.2.3".into()];

    e.tested_version = Some("1.2.3".into());
    let run = run_engine(&e, &ctx(&d, &[]));
    assert_eq!(run.status, EngineStatus::Performed);
    assert!(run.warnings.is_empty(), "{:?}", run.warnings);

    e.tested_version = Some("1.2.4".into());
    let run = run_engine(&e, &ctx(&d, &[]));
    assert_eq!(run.status, EngineStatus::Performed, "still counts as run");
    assert_eq!(run.warnings.len(), 1);
    assert!(
        run.warnings[0].contains("1.2.3") && run.warnings[0].contains("1.2.4"),
        "{:?}",
        run.warnings
    );

    // A tool that prints nothing for its version cannot be checked.
    e.version_args = vec!["-c".into(), "true".into()];
    let run = run_engine(&e, &ctx(&d, &[]));
    assert_eq!(run.status, EngineStatus::Performed);
    assert!(
        run.warnings[0].contains("could not be determined"),
        "{:?}",
        run.warnings
    );

    // An engine with no tested version never warns.
    e.tested_version = None;
    assert!(run_engine(&e, &ctx(&d, &[])).warnings.is_empty());
}

// ---- the pinned tool versions agree everywhere ----------------------------------------

fn workspace_file(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `KEY=value` lines (tools.env), or `ARG KEY=value` lines (Dockerfile).
fn pinned(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim().strip_prefix("ARG ").unwrap_or(l.trim());
        l.strip_prefix(key)?.strip_prefix('=').map(str::to_owned)
    })
}

#[test]
fn tool_versions_are_pinned_identically_in_the_installer_the_dockerfile_and_the_wrappers() {
    let env = workspace_file("scripts/tools.env");
    let docker = workspace_file("Dockerfile");
    let tested = |def: crate::EngineDef| def.tested_version.expect("a builtin engine is pinned");

    for (tool, def) in [
        ("GITLEAKS", crate::builtin::gitleaks()),
        ("RUFF", crate::builtin::ruff()),
        ("SHELLCHECK", crate::builtin::shellcheck()),
    ] {
        let version =
            pinned(&env, &format!("{tool}_VERSION")).unwrap_or_else(|| panic!("{tool}_VERSION"));
        assert_eq!(tested(def), version, "{tool}: wrapper vs tools.env");
        let url = pinned(&env, &format!("{tool}_URL")).unwrap_or_else(|| panic!("{tool}_URL"));
        assert!(
            url.starts_with("https://") && url.contains(&version),
            "{tool}: url {url}"
        );
        let sum =
            pinned(&env, &format!("{tool}_SHA256")).unwrap_or_else(|| panic!("{tool}_SHA256"));
        assert!(
            sum.len() == 64 && sum.chars().all(|c| c.is_ascii_hexdigit()),
            "{tool}: {sum}"
        );
        // The Dockerfile pins what it installs; ShellCheck comes from apt there.
        if tool != "SHELLCHECK" {
            assert_eq!(
                pinned(&docker, &format!("{tool}_VERSION")).as_deref(),
                Some(version.as_str()),
                "{tool}: Dockerfile vs tools.env"
            );
        }
    }
    let docker_sum = pinned(&docker, "GITLEAKS_SHA256").expect("Dockerfile pins gitleaks");
    assert_eq!(
        Some(docker_sum),
        pinned(&env, "GITLEAKS_SHA256"),
        "gitleaks checksum"
    );
}

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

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
    assert!(st.success());
}

fn repo(files: &[(&str, &str)]) -> TempDir {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q", "-b", "main"]);
    for (f, c) in files {
        fs::write(d.path().join(f), c).unwrap();
        git(d.path(), &["add", f]);
    }
    git(d.path(), &["commit", "-q", "-m", "init"]);
    d
}

fn periscope(args: &[&str], path: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_periscope"));
    c.args(args);
    if let Some(p) = path {
        c.env("PATH", p);
    }
    c.output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

#[test]
fn version_flag_works() {
    let o = periscope(&["--version"], None);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("periscope "));
}

#[test]
fn applicable_engine_skipped_is_complete() {
    // No shell files: shellcheck is not applicable, so this does not depend
    // on shellcheck being installed.
    let d = repo(&[("a.txt", "x\n")]);
    let o = periscope(&["--", "scan"], None);
    assert_eq!(code(&o), 2, "missing subcommand args is a usage error");
    let o = periscope(
        &[
            "scan",
            "--repository",
            d.path().to_str().unwrap(),
            "--engines",
            "shellcheck",
        ],
        None,
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("result: COMPLETE"));
}

#[test]
fn missing_tool_is_incomplete_exit_3() {
    let d = repo(&[("run.sh", "echo hi\n")]);
    // A PATH holding only git hides shellcheck (if installed): it must be
    // reported as unavailable and make the scan incomplete, never a clean pass.
    let bin = TempDir::new().unwrap();
    let git_path =
        String::from_utf8(Command::new("which").arg("git").output().unwrap().stdout).unwrap();
    std::os::unix::fs::symlink(git_path.trim(), bin.path().join("git")).unwrap();
    let o = periscope(
        &[
            "scan",
            "--repository",
            d.path().to_str().unwrap(),
            "--engines",
            "shellcheck",
        ],
        Some(bin.path().to_str().unwrap()),
    );
    assert_eq!(
        code(&o),
        3,
        "{} / {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("UNAVAILABLE"));
}

#[test]
fn unknown_engine_is_invalid_config_exit_2() {
    let d = repo(&[("a.txt", "x\n")]);
    let o = periscope(
        &[
            "scan",
            "--repository",
            d.path().to_str().unwrap(),
            "--engines",
            "nope",
        ],
        None,
    );
    assert_eq!(code(&o), 2);
}

#[test]
fn bad_revision_is_execution_error_exit_4() {
    let d = repo(&[("a.txt", "x\n")]);
    let o = periscope(
        &[
            "scan",
            "--repository",
            d.path().to_str().unwrap(),
            "--head",
            "nope",
            "--engines",
            "shellcheck",
        ],
        None,
    );
    assert_eq!(code(&o), 4);
}

#[test]
fn json_and_sarif_outputs_to_file() {
    let d = repo(&[("a.txt", "x\n")]);
    let out = d.path().join("../report.json");
    let o = periscope(
        &[
            "scan",
            "--repository",
            d.path().to_str().unwrap(),
            "--engines",
            "shellcheck",
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code(&o), 0);
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["analysis"]["completeness"]["state"], "complete");
    fs::remove_file(out).unwrap();
}

#[test]
fn baseline_flags_are_validated() {
    let d = repo(&[("a.txt", "x\n")]);
    let p = d.path().to_str().unwrap();

    // Contradictory flags are a usage error.
    let o = periscope(
        &[
            "scan",
            "--repository",
            p,
            "--baseline-ref",
            "main",
            "--no-baseline",
        ],
        None,
    );
    assert_eq!(code(&o), 2);

    // A baseline report that cannot be read is an execution error, never an
    // empty baseline.
    let o = periscope(
        &[
            "scan",
            "--repository",
            p,
            "--baseline-report",
            "/no/such/report.json",
        ],
        None,
    );
    assert_eq!(code(&o), 4, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("baseline"));

    let o = periscope(&["scan", "--repository", p, "--baseline-ref", "nope"], None);
    assert_eq!(code(&o), 4);
}

#[test]
fn baseline_ref_reports_the_baseline_in_json() {
    let d = repo(&[("a.txt", "x\n")]);
    let p = d.path().to_str().unwrap();
    let o = periscope(
        &[
            "scan",
            "--repository",
            p,
            "--engines",
            "shellcheck",
            "--baseline-ref",
            "main",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["lifecycle"]["source"], "revision");
    assert_eq!(j["lifecycle"]["baseline_complete"], true);
    assert_eq!(j["lifecycle"]["classification"]["counts"]["introduced"], 0);
    assert_eq!(j["snapshot"]["metrics"]["findings.new"]["value"], 0.0);
}

#[test]
fn an_invalid_suppressions_file_is_a_config_error() {
    let d = repo(&[("a.txt", "x\n")]);
    let p = d.path().to_str().unwrap();
    let f = d.path().join("../periscope-bad-suppressions.json");
    fs::write(
        &f,
        r#"{"suppressions":[{"fingerprint":"0123456789abcdef0123456789abcdef","status":"accepted","justification":"ok","author":"a","created":"2026-01-01"}]}"#,
    )
    .unwrap();
    let o = periscope(
        &[
            "scan",
            "--repository",
            p,
            "--engines",
            "shellcheck",
            "--suppressions",
            f.to_str().unwrap(),
        ],
        None,
    );
    fs::remove_file(&f).unwrap();
    assert_eq!(code(&o), 2, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("justification"));
}

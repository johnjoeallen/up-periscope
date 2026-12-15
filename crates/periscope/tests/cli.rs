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

// ---- periscope suppress ---------------------------------------------------------------

const FP: &str = "0123456789abcdef0123456789abcdef";

fn suppress(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_periscope"))
        .arg("suppress")
        .arg("--repository")
        .arg(dir)
        .args(args)
        // No author from the developer's own git configuration.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

fn entries(dir: &Path) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(dir.join(".periscope/suppressions.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["suppressions"].as_array().unwrap().clone()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn suppress_writes_a_valid_entry_and_says_what_to_do_next() {
    let d = repo(&[("a.py", "x = 1\n")]);
    let o = suppress(
        d.path(),
        &[
            "--fingerprint",
            FP,
            "--status",
            "false-positive",
            "--justification",
            "a fabricated key in a test fixture",
            "--author",
            "ann",
            "--expires",
            "2099-01-01",
            "--scope",
            "tests/**",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("commit it") && out.contains("needs review"),
        "{out}"
    );

    let e = entries(d.path());
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["fingerprint"], FP);
    assert_eq!(e[0]["status"], "false_positive");
    assert_eq!(e[0]["author"], "ann");
    assert_eq!(e[0]["expires"], "2099-01-01");
    assert_eq!(e[0]["scope"], "tests/**");
    assert!(
        e[0]["created"].as_str().unwrap().starts_with("20"),
        "today's date"
    );

    // A second, different finding appends rather than replaces.
    let other = "fedcba9876543210fedcba9876543210";
    let o = suppress(
        d.path(),
        &[
            "--fingerprint",
            other,
            "--status",
            "accepted",
            "--justification",
            "known and accepted by the team",
            "--author",
            "bob",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(entries(d.path()).len(), 2);
}

#[test]
fn suppress_takes_the_author_from_git_and_refuses_to_guess() {
    let d = repo(&[("a.py", "x = 1\n")]);
    let args = [
        "--fingerprint",
        FP,
        "--status",
        "accepted",
        "--justification",
        "reviewed with security",
    ];
    let o = suppress(d.path(), &args);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("--author"), "{}", stderr(&o));
    assert!(
        !d.path().join(".periscope/suppressions.json").exists(),
        "nothing written"
    );

    git(d.path(), &["config", "user.name", "Carol"]);
    let o = suppress(d.path(), &args);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(entries(d.path())[0]["author"], "Carol");
}

#[test]
fn suppress_rejects_bad_input_and_leaves_the_file_alone() {
    let d = repo(&[("a.py", "x = 1\n")]);
    let ok = [
        "--fingerprint",
        FP,
        "--status",
        "accepted",
        "--justification",
        "reviewed with security",
        "--author",
        "ann",
    ];
    assert_eq!(suppress(d.path(), &ok).status.code(), Some(0));
    let file = d.path().join(".periscope/suppressions.json");
    let before = fs::read_to_string(&file).unwrap();

    let cases: [(&[&str], &str); 5] = [
        (
            &[
                "--fingerprint",
                "nope",
                "--status",
                "accepted",
                "--justification",
                "reviewed with security",
                "--author",
                "a",
            ],
            "fingerprint",
        ),
        (
            &[
                "--fingerprint",
                FP,
                "--status",
                "maybe",
                "--justification",
                "reviewed with security",
                "--author",
                "a",
            ],
            "status",
        ),
        (
            &[
                "--fingerprint",
                "fedcba9876543210fedcba9876543210",
                "--status",
                "accepted",
                "--justification",
                "ok",
                "--author",
                "a",
            ],
            "justification",
        ),
        (
            &[
                "--fingerprint",
                "fedcba9876543210fedcba9876543210",
                "--status",
                "accepted",
                "--justification",
                "reviewed with security",
                "--author",
                "a",
                "--expires",
                "soon",
            ],
            "date",
        ),
        // The same fingerprint and scope is already suppressed.
        (&ok, "already suppressed"),
    ];
    for (args, word) in cases {
        let o = suppress(d.path(), args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains(word), "{args:?}: {}", stderr(&o));
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            before,
            "{args:?} changed the file"
        );
    }

    // A file that is not a suppressions file is never overwritten.
    fs::write(&file, "{ not json").unwrap();
    let o = suppress(
        d.path(),
        &[
            "--fingerprint",
            "fedcba9876543210fedcba9876543210",
            "--status",
            "accepted",
            "--justification",
            "reviewed with security",
            "--author",
            "a",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&file).unwrap(), "{ not json");
}

#[test]
fn suppress_applies_the_policy_limits_and_a_report_lookup() {
    let d = repo(&[("a.py", "x = 1\n")]);
    fs::create_dir_all(d.path().join(".periscope")).unwrap();
    fs::write(
        d.path().join(".periscope/repo.yaml"),
        "version: 1\nsuppressions:\n  require-expiry: true\n  never-suppress:\n    categories: [secret]\n",
    )
    .unwrap();
    let base = [
        "--fingerprint",
        FP,
        "--status",
        "accepted",
        "--justification",
        "reviewed with security",
        "--author",
        "ann",
    ];

    // No expiry: refused by policy.
    let o = suppress(d.path(), &base);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("requires an expiry"), "{}", stderr(&o));

    // With one it is accepted, and says the category limit was not checked.
    let with_expiry = [&base[..], &["--expires", "2099-01-01"]].concat();
    let o = suppress(d.path(), &with_expiry);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(String::from_utf8_lossy(&o.stdout).contains("not checked"));

    // With a report the finding is looked up: a secret is refused, an unknown one caught.
    let report = d.path().join("report.json");
    let finding = |fp: &str, category: &str| {
        format!(
            r#"{{"id":"x","fingerprint":{{"id":"{fp}"}},"category":"{category}","severity":"high"}}"#
        )
    };
    fs::write(
        &report,
        format!(
            r#"{{"findings":[{}]}}"#,
            finding("fedcba9876543210fedcba9876543210", "secret")
        ),
    )
    .unwrap();
    let args = |fp: &'static str| {
        [
            "--fingerprint",
            fp,
            "--status",
            "accepted",
            "--justification",
            "reviewed with security",
            "--author",
            "ann",
            "--expires",
            "2099-01-01",
            "--report",
            report.to_str().unwrap(),
        ]
        .map(str::to_owned)
    };
    let run = |fp: &'static str| {
        let a = args(fp);
        suppress(d.path(), &a.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let o = run("fedcba9876543210fedcba9876543210");
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("Secret"), "{}", stderr(&o));
    let o = run("00000000000000000000000000000000");
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("no finding with fingerprint"),
        "{}",
        stderr(&o)
    );
    assert_eq!(entries(d.path()).len(), 1, "neither was written");
}

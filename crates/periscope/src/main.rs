//! The `periscope` binary. Subcommands are added phase by phase: `scan` runs
//! the standalone scanner; `serve` is a placeholder status page until the
//! real server lands (Phase 6).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use scanner::{exit, ScanOptions};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(
    name = "periscope",
    version,
    about = "Code quality and security analysis",
    long_about = "Code quality and security analysis for Git repositories.\n\n\
Periscope analyses an exact, committed revision: it runs the analysers it knows \
(gitleaks, ruff, shellcheck), measures size, complexity, duplication and coverage, \
and tells new findings from existing ones. For a pull request it can also apply a \
quality gate and say pass, fail or needs-review. Nothing is stored: each run is \
standalone.",
    after_long_help = "\
COMMON TASKS
  Scan a whole commit:        periscope scan --head main
  Check a pull request:       periscope scan --head my-branch --base main
  Save a JSON report:         periscope scan --head main --format json --output report.json
  Suppress a finding:         periscope suppress --fingerprint <id> --status false-positive \\
                                --justification \"test fixture, not a real key\"

EXIT CODES (scan)
  0  complete (and, with a gate, passed)      3  incomplete or stale: do not trust it
  1  the quality gate failed                  4  could not run (bad revision, no usable gate)
  2  invalid usage or configuration           5  review required (only .periscope/ changed)

FILES
  .periscope/repo.yaml          the repository's policy, read from the TARGET branch
  .periscope/suppressions.json  accepted findings and false positives

The analysers must be installed (scripts/install-tools.sh, or the scan container
image). A missing tool makes the scan incomplete; it never reads as zero findings.
Run `periscope <command> --help` for the details of one command; the project's
docs/ folder covers metrics, policy, suppressions and fingerprints."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyse a revision of a local Git repository.
    ///
    /// Analyses the committed files of one revision (never uncommitted edits or
    /// untracked files), runs the analysers in a sandbox, and reports findings,
    /// metrics and whether the result is complete.
    ///
    /// Without --base this is a whole-code-base scan: every finding is reported,
    /// nothing is classed as new or existing, and there is no gate verdict.
    ///
    /// With --base it is a pull-request scan. The analysis is bound to the merge
    /// base and a trial merge with the target, findings are classed as introduced,
    /// existing or resolved against the merge base, coverage of changed lines is
    /// measured, and, if a policy applies, the quality gate gives a verdict. The
    /// policy and the suppressions file come from the TARGET branch, never from
    /// the pull request, so a change cannot loosen its own gate. A change that
    /// touches only .periscope/ is not gated: it needs a person to review it.
    ///
    /// A metric that cannot be measured is reported as unavailable, never as zero.
    /// If a required analyser is missing, fails or times out, the result is
    /// INCOMPLETE (exit 3), not a pass.
    #[command(after_long_help = "\
EXAMPLES
  Whole code base at a commit:
    periscope scan --head main

  A pull request, with coverage, against the organisation's policy:
    periscope scan --head my-branch --base origin/main \\
      --coverage coverage.info --policy-base /etc/periscope/org.yaml \\
      --repo-name acme/billing

  A repository mounted read-only (for example in a container):
    periscope scan --repository /repo --head HEAD --format sarif --output scan.sarif

  Only secrets, and only that tool must succeed:
    periscope scan --engines gitleaks

EXIT CODES
  0  complete; with a gate, passed          3  incomplete or stale (not trustworthy)
  1  the quality gate failed                4  could not run, or no usable gate
  2  invalid usage or configuration         5  review required (only .periscope/ changed)

OUTPUT
  terminal  Identity (analysis id, commit, tree), each engine's status and
            version, metrics, findings tagged introduced/existing/resolved with
            their fingerprint (fp:), suppressions and the gate rules.
  json      The full record, including fingerprints and the lifecycle section.
  sarif     Findings only (SARIF 2.1.0). It cannot express completeness or the
            gate, so use json when you need those.
  The exit code is the same whichever format you choose.

WHICH REVISION
  --head is resolved to one commit and that commit is analysed, so a branch moving
  during the scan changes nothing. --base needs the target ref to exist in the
  repository: in CI, fetch it first (full history, not a shallow clone).

ANALYSERS
  gitleaks, ruff and shellcheck must be on PATH at their tested versions. A
  different version is reported as a warning. Engines run with a scrubbed
  environment (no platform credentials), a timeout and an output cap.")]
    Scan(Box<ScanArgs>),
    /// Record a decision not to count a finding.
    ///
    /// Appends one validated entry to a suppressions file; it never edits the
    /// finding or the code. The finding stays in every report, tagged with the
    /// decision, but leaves the active counts and the gate numbers.
    ///
    /// The file is a normal repository file, so the decision is approved the way
    /// any change is: by review of the pull request that adds it. Under a quality
    /// gate a suppression only applies once it is on the target branch, and a pull
    /// request that changes .periscope/ needs a person to review it. A pull
    /// request cannot suppress its own findings.
    #[command(after_long_help = "\
EXAMPLES
  A false positive, limited to one file, expiring at the end of the quarter:
    periscope suppress --fingerprint bafb602f0e84d6dc5c9b6f00be76f0ee \\
      --status false-positive --expires 2027-03-31 \\
      --scope 'src/test/**' \\
      --justification 'Test fixture: fabricated token, not a credential'

  Check the fingerprint against a saved report first (catches typos and applies
  the policy limits on category and severity):
    periscope scan --head main --format json --output report.json
    periscope suppress --report report.json --fingerprint <id> --status accepted \\
      --policy-base /etc/periscope/org.yaml --justification '...'

FINDING A FINGERPRINT
  It is shown as fp:<id> after each finding in the terminal report, and is
  findings[].fingerprint.id in the JSON report. It is a hash of the engine, the
  rule and the flagged code, not of the line or path, so it survives moves,
  renames and reformatting, and stops matching if the flagged code is edited.
  Two identical findings in one scope can share an id; one entry then covers both.

STATUSES
  accepted        a real finding you knowingly accept
  false-positive  the tool is wrong
  suppressed      hidden for another stated reason
  under-review    still counts until someone decides

LIMITS
  Policy (.periscope/repo.yaml or the organisation policy) can require an expiry,
  cap how long one may last, and forbid suppressing some categories or severities.
  An entry that breaks a limit is refused: it is reported, and the finding keeps
  counting. An entry with no expiry never expires; the report says how many.

EXIT CODES
  0  entry added                            2  invalid input, duplicate, or refused by policy
  4  the file could not be read or written  (a file that is not a suppressions file
                                             is left untouched)")]
    Suppress(Box<SuppressArgs>),
    /// Serve the status page (placeholder until the server lands).
    ///
    /// Listens on $PORT (default 8080) and answers every request with a small
    /// status page. It does not accept reports or show results yet.
    Serve,
}

#[derive(clap::Args)]
struct SuppressArgs {
    /// The finding's fingerprint: the `fp:` value in the terminal report, or
    /// `findings[].fingerprint.id` in the JSON report.
    #[arg(long)]
    fingerprint: String,
    /// accepted (a real finding you accept), false-positive, suppressed or
    /// under-review (still counts until decided).
    #[arg(long)]
    status: String,
    /// Why. At least 10 characters; this is what a reviewer reads.
    #[arg(long)]
    justification: String,
    /// Who decided (default: `git config user.name` of the repository).
    #[arg(long)]
    author: Option<String>,
    /// Last day it applies, YYYY-MM-DD. Policy may require one.
    #[arg(long)]
    expires: Option<String>,
    /// Limit it to paths matching this glob.
    #[arg(long)]
    scope: Option<String>,
    /// The suppressions file (default: .periscope/suppressions.json in the repository).
    #[arg(long)]
    file: Option<PathBuf>,
    /// The repository root, where `.periscope/` lives.
    #[arg(long, default_value = ".")]
    repository: PathBuf,
    /// A JSON scan report. With it the finding is looked up, so a fingerprint that
    /// matches nothing is caught and policy limits on category and severity apply.
    #[arg(long)]
    report: Option<PathBuf>,
    /// The organisation's policy, for limits on what may be suppressed.
    #[arg(long)]
    policy_base: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Terminal,
    Json,
    Sarif,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Repository to analyse: its root, or any folder inside it. The whole
    /// commit is analysed either way, not only that folder.
    #[arg(long, default_value = ".")]
    repository: PathBuf,
    /// Revision to analyse: a branch, tag or commit. It is resolved to one
    /// commit and exported from Git, so uncommitted changes are never analysed.
    #[arg(long, default_value = "HEAD")]
    head: String,
    /// Target revision, as for a pull request (for example origin/main). Binds
    /// the analysis to the merge base and a trial merge, classes findings as
    /// introduced, existing or resolved, measures coverage of changed lines and
    /// applies the quality gate. The ref must exist: fetch it first in CI.
    #[arg(long)]
    base: Option<String>,
    /// Engines to run, comma-separated: gitleaks, ruff, shellcheck. Default:
    /// all of them.
    #[arg(long, value_delimiter = ',')]
    engines: Option<Vec<String>>,
    /// Engines that must succeed, comma-separated. Default: every selected
    /// engine, so a missing, failed or timed-out tool makes the analysis
    /// incomplete (exit 3). Under a gate the policy can also require engines.
    #[arg(long, value_delimiter = ',')]
    require: Option<Vec<String>>,
    /// Coverage reports to ingest: LCOV, Cobertura, JaCoCo or Go cover profiles
    /// (the format is detected; repeat the flag or comma-separate). Paths in a
    /// report are matched to the commit's files; a report naming files or lines
    /// that do not exist makes the analysis incomplete.
    #[arg(long, value_delimiter = ',')]
    coverage: Vec<PathBuf>,
    /// Globs of files to leave out of structural metrics and duplication, such
    /// as generated or third-party code (comma-separated, e.g. 'vendor/**').
    /// The analysers still see these files.
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,
    /// Compare findings against this revision (branch, tag or commit) to tell
    /// new from existing; the baseline is scanned too. With --base, the merge
    /// base is used by default, or the policy's baseline setting.
    #[arg(long, conflicts_with_all = ["baseline_report", "no_baseline"])]
    baseline_ref: Option<String>,
    /// Compare findings against a JSON report saved from an earlier scan, so the
    /// baseline is not scanned again.
    #[arg(long, conflicts_with = "no_baseline")]
    baseline_report: Option<PathBuf>,
    /// Do not classify findings against a baseline: every finding is reported
    /// and none is called new or existing.
    #[arg(long)]
    no_baseline: bool,
    /// A JSON file of suppressions (accepted findings, false positives), each
    /// with justification, author, date and optional expiry and scope. Create
    /// entries with `periscope suppress`. Not allowed under a quality gate:
    /// there the file is read from .periscope/suppressions.json on the target
    /// branch.
    #[arg(long)]
    suppressions: Option<PathBuf>,
    /// The organisation's policy file (YAML). It must come from outside the
    /// repository being scanned. With --base, the repository's own policy is
    /// read from .periscope/repo.yaml on the target branch's commit.
    #[arg(long)]
    policy_base: Option<PathBuf>,
    /// The repository's name, which policy exceptions are scoped to (default:
    /// the directory name, so pass it when scanning a checkout such as /repo).
    #[arg(long)]
    repo_name: Option<String>,
    /// Per-engine timeout in seconds. An engine that runs longer is stopped and
    /// reported as timed out.
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// Report format: terminal (readable), json (the full record) or sarif
    /// (findings only). The exit code does not depend on it.
    #[arg(long, value_enum, default_value = "terminal")]
    format: Format,
    /// Write the report to this file instead of standard output. It is still
    /// written when the gate fails or the scan is incomplete.
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() {
                exit::INVALID_CONFIG
            } else {
                exit::OK
            });
        }
    };
    match cli.command {
        Command::Scan(args) => ExitCode::from(run_scan(&args)),
        Command::Suppress(args) => ExitCode::from(run_suppress(&args)),
        Command::Serve => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("periscope: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn run_suppress(args: &SuppressArgs) -> u8 {
    let fail = |code: u8, msg: String| {
        eprintln!("periscope: {msg}");
        code
    };
    let status =
        match serde_json::from_value(serde_json::Value::String(args.status.replace('-', "_"))) {
            Ok(s) => s,
            Err(_) => {
                return fail(
                    exit::INVALID_CONFIG,
                    format!(
                    "unknown status {:?} (accepted, false-positive, suppressed or under-review)",
                    args.status
                ),
                )
            }
        };
    let expires = match args.expires.as_deref().map(str::parse::<core_model::Date>) {
        None => None,
        Some(Ok(d)) => Some(d),
        Some(Err(e)) => return fail(exit::INVALID_CONFIG, e.to_string()),
    };
    let author = match args.author.clone().or_else(|| git_user(&args.repository)) {
        Some(a) if !a.trim().is_empty() => a,
        _ => {
            return fail(
                exit::INVALID_CONFIG,
                "who is deciding? pass --author, or set git config user.name".into(),
            )
        }
    };
    let limits = match scanner::policy_limits(&args.repository, args.policy_base.as_deref()) {
        Ok(l) => l,
        Err(e) => return fail(exit::INVALID_CONFIG, format!("policy: {e}")),
    };
    let finding = match &args.report {
        None => None,
        Some(r) => match scanner::finding_in_report(r, &args.fingerprint) {
            Ok(f) => Some(f),
            Err(e) => return fail(exit::INVALID_CONFIG, e),
        },
    };
    let file = args
        .file
        .clone()
        .unwrap_or_else(|| args.repository.join(".periscope/suppressions.json"));
    let entry = scanner::add_suppression(&scanner::AddRequest {
        file: &file,
        fingerprint: args.fingerprint.clone(),
        status,
        justification: args.justification.clone(),
        author,
        created: scanner::today_utc(),
        expires,
        scope: args.scope.clone(),
        limits: &limits,
        finding,
    });
    match entry {
        Ok(e) => {
            println!(
                "added to {}:\n  {} {:?} by {} on {}{}{}\n  {}",
                file.display(),
                e.fingerprint,
                e.status,
                e.author,
                e.created,
                e.expires.map_or_else(
                    || ", never expires".to_owned(),
                    |d| format!(", expires {d}")
                ),
                e.scope
                    .as_deref()
                    .map_or_else(String::new, |s| format!(", only in {s}")),
                e.justification
            );
            if args.report.is_none() && !limits.is_unrestricted() {
                println!(
                    "note: category and severity limits were not checked (no --report); \
                     a scan applies them either way"
                );
            }
            println!(
                "commit it. Under a quality gate it applies once it is on the target branch, \
                 and a change to .periscope/ needs review."
            );
            exit::OK
        }
        Err(scanner::AddError::Invalid(m)) => fail(exit::INVALID_CONFIG, m),
        Err(scanner::AddError::Io(m)) => fail(exit::EXECUTION_ERROR, m),
    }
}

fn git_user(repository: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(["config", "user.name"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn run_scan(args: &ScanArgs) -> u8 {
    let engines = periscope_engines::builtin_engines();
    let mut opts = ScanOptions::new(&args.repository);
    opts.head.clone_from(&args.head);
    opts.base.clone_from(&args.base);
    opts.engines.clone_from(&args.engines);
    opts.required.clone_from(&args.require);
    opts.timeout = Duration::from_secs(args.timeout);
    opts.baseline = match (&args.baseline_ref, &args.baseline_report, args.no_baseline) {
        (Some(r), _, _) => scanner::BaselineChoice::Ref(r.clone()),
        (_, Some(p), _) => scanner::BaselineChoice::Report(p.clone()),
        (_, _, true) => scanner::BaselineChoice::Disabled,
        _ => scanner::BaselineChoice::Auto,
    };
    opts.suppressions.clone_from(&args.suppressions);
    opts.policy_base.clone_from(&args.policy_base);
    opts.repository_name.clone_from(&args.repo_name);
    opts.coverage.clone_from(&args.coverage);
    opts.exclude.clone_from(&args.exclude);

    let report = match scanner::scan(&opts, engines) {
        Ok(r) => r,
        Err(e @ (scanner::ScanError::Suppressions(_) | scanner::ScanError::Policy(_))) => {
            eprintln!("periscope: {e}");
            return exit::INVALID_CONFIG;
        }
        Err(scanner::ScanError::UnknownEngine(e)) => {
            eprintln!("periscope: unknown engine {e:?}");
            return exit::INVALID_CONFIG;
        }
        Err(e) => {
            eprintln!("periscope: {e}");
            return exit::EXECUTION_ERROR;
        }
    };
    let rendered = match args.format {
        Format::Terminal => Ok(scanner::render_terminal(&report)),
        Format::Json => scanner::render_json(&report),
        Format::Sarif => scanner::render_sarif(&report),
    };
    let text = match rendered {
        Ok(t) => t,
        Err(e) => {
            eprintln!("periscope: cannot render report: {e}");
            return exit::EXECUTION_ERROR;
        }
    };
    let written = match &args.output {
        Some(path) => std::fs::write(path, &text),
        None => std::io::stdout().write_all(text.as_bytes()),
    };
    if let Err(e) = written {
        eprintln!("periscope: cannot write report: {e}");
        return exit::EXECUTION_ERROR;
    }
    scanner::exit_code(&report)
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// Placeholder until the real server lands (Phase 6): a static status page.
fn serve() -> std::io::Result<()> {
    let port = env_or("PORT", "8080");
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))?;
    eprintln!("periscope {VERSION} listening on :{port}");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(response().as_bytes());
    }
    Ok(())
}

fn response() -> String {
    let body = page(
        &env_or("VERSION", VERSION),
        &env_or("GIT_SHA", "unknown"),
        &env_or("CHANNEL", "local"),
    );
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn page(version: &str, sha: &str, channel: &str) -> String {
    let sha: String = sha.chars().take(12).collect();
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>up-periscope</title></head>\
<body style=\"font:16px system-ui;max-width:40em;margin:4em auto;line-height:1.5\">\
<h1>up-periscope</h1><p>Open-source code quality, security analysis and AI-assisted code review. Under construction.</p>\
<p style=\"color:#666\">version <code>{}</code> · commit <code>{}</code> · <code>{}</code></p></body></html>",
        escape(version),
        escape(&sha),
        escape(channel)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_help(args: &[&str]) -> String {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let err = cmd
            .try_get_matches_from_mut(args)
            .expect_err("--help exits through an error");
        err.to_string()
    }

    #[test]
    fn the_command_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn every_command_documents_examples_and_exit_codes() {
        for args in [
            ["periscope", "--help"].as_slice(),
            &["periscope", "scan", "--help"],
            &["periscope", "suppress", "--help"],
        ] {
            let h = long_help(args);
            assert!(h.contains("EXIT CODES"), "{args:?} lacks exit codes");
            assert!(
                h.contains("periscope scan") || h.contains("periscope suppress"),
                "{args:?} lacks an example"
            );
        }
    }

    /// The exit codes written in the help must be the ones `scan` returns.
    #[test]
    fn documented_scan_exit_codes_match_the_constants() {
        let h = long_help(&["periscope", "scan", "--help"]);
        for (code, words) in [
            (exit::OK, "0  complete"),
            (exit::GATE_FAILED, "1  the quality gate failed"),
            (exit::INVALID_CONFIG, "2  invalid usage"),
            (exit::INCOMPLETE, "3  incomplete"),
            (exit::EXECUTION_ERROR, "4  could not run"),
            (exit::REVIEW_REQUIRED, "5  review required"),
        ] {
            assert!(h.contains(words), "help is missing {words:?}");
            assert_eq!(
                words.split_whitespace().next().unwrap(),
                code.to_string(),
                "{words:?} is documented against the wrong code"
            );
        }
    }

    #[test]
    fn page_escapes_and_truncates() {
        let p = page("<1>", "0123456789abcdef", "dev");
        assert!(p.contains("&lt;1&gt;"));
        assert!(p.contains("0123456789ab<"));
        assert!(!p.contains("0123456789abc"));
    }

    #[test]
    fn response_has_correct_length() {
        let r = response();
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("content-length: {}", body.len())));
    }
}

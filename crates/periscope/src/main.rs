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
    about = "Code quality and security analysis"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyse a revision of a local Git repository.
    Scan(Box<ScanArgs>),
    /// Serve the status page (placeholder until the server lands).
    Serve,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Terminal,
    Json,
    Sarif,
}

#[derive(clap::Args)]
struct ScanArgs {
    /// Repository to analyse.
    #[arg(long, default_value = ".")]
    repository: PathBuf,
    /// Revision to analyse. The exact commit is exported from Git, so
    /// uncommitted changes are never analysed.
    #[arg(long, default_value = "HEAD")]
    head: String,
    /// Target revision. Binds the analysis to the merge base and prospective
    /// merge, as for a pull request.
    #[arg(long)]
    base: Option<String>,
    /// Engines to run (comma-separated). Default: all built-in engines.
    #[arg(long, value_delimiter = ',')]
    engines: Option<Vec<String>>,
    /// Engines that must succeed (comma-separated). Default: every selected
    /// engine, so a missing tool makes the analysis incomplete.
    #[arg(long, value_delimiter = ',')]
    require: Option<Vec<String>>,
    /// Coverage reports to ingest (LCOV, Cobertura, JaCoCo or Go; repeatable).
    #[arg(long, value_delimiter = ',')]
    coverage: Vec<PathBuf>,
    /// Globs of files to leave out of structural metrics and duplication
    /// (generated or third-party code; comma-separated).
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,
    /// Compare findings against this revision (branch, tag or commit) to tell
    /// new from existing. With --base, the merge base is used by default.
    #[arg(long, conflicts_with_all = ["baseline_report", "no_baseline"])]
    baseline_ref: Option<String>,
    /// Compare findings against a JSON report saved from an earlier scan.
    #[arg(long, conflicts_with = "no_baseline")]
    baseline_report: Option<PathBuf>,
    /// Do not classify findings against a baseline.
    #[arg(long)]
    no_baseline: bool,
    /// A JSON file of suppressions (accepted findings, false positives), each
    /// with justification, author, date and optional expiry and scope.
    #[arg(long)]
    suppressions: Option<PathBuf>,
    /// The organisation's policy file (YAML). It must come from outside the
    /// repository being scanned. With --base, the repository's own policy is
    /// read from .periscope/repo.yaml on the target branch's commit.
    #[arg(long)]
    policy_base: Option<PathBuf>,
    /// The repository's name, which policy exceptions are scoped to (default:
    /// the directory name).
    #[arg(long)]
    repo_name: Option<String>,
    /// Per-engine timeout in seconds.
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    #[arg(long, value_enum, default_value = "terminal")]
    format: Format,
    /// Write the report here instead of standard output.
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
        Command::Serve => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("periscope: {e}");
                ExitCode::FAILURE
            }
        },
    }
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

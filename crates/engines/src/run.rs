use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use core_model::{EngineStatus, Finding};
use periscope_sarif::{ImportOptions, ImportReport};

use crate::spec::{EngineDef, OutputMode, Parser};

/// Everything an engine run needs to know about the analysis.
#[derive(Debug, Clone)]
pub struct RunContext {
    /// Checkout of the exact revision under analysis.
    pub root: PathBuf,
    /// Writable directory for engine result files.
    pub scratch: PathBuf,
    /// Repository-relative paths of the files in scope.
    pub files: Vec<String>,
    pub timeout: Duration,
    /// Maximum bytes accepted from an engine's stdout, stderr or result file.
    pub max_output: usize,
}

#[derive(Debug)]
pub struct EngineRun {
    pub engine: String,
    pub version: Option<String>,
    pub status: EngineStatus,
    pub findings: Vec<Finding>,
    /// Results the engine produced that could not be imported. Non-empty
    /// means the engine's results are partial.
    pub issues: Vec<String>,
    /// Things worth knowing that do not stop the engine counting, such as a
    /// tool version this wrapper was not verified against.
    pub warnings: Vec<String>,
    pub duration: Duration,
    pub exit_code: Option<i32>,
    pub stderr_tail: String,
}

impl EngineRun {
    fn new(def: &EngineDef, status: EngineStatus) -> Self {
        Self {
            engine: def.id.clone(),
            version: None,
            status,
            findings: Vec::new(),
            issues: Vec::new(),
            warnings: Vec::new(),
            duration: Duration::ZERO,
            exit_code: None,
            stderr_tail: String::new(),
        }
    }
}

struct Captured {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    overflow: bool,
}

/// Runs one engine and reports an explicit status.
#[must_use]
pub fn run_engine(def: &EngineDef, ctx: &RunContext) -> EngineRun {
    let started = Instant::now();
    let mut run = run_inner(def, ctx);
    run.duration = started.elapsed();
    run
}

fn run_inner(def: &EngineDef, ctx: &RunContext) -> EngineRun {
    let files: Vec<&String> = if def.file_extensions.is_empty() {
        Vec::new()
    } else {
        ctx.files
            .iter()
            .filter(|f| {
                def.file_extensions
                    .iter()
                    .any(|e| f.ends_with(&format!(".{e}")))
            })
            .collect()
    };
    let wants_files = def.args.iter().any(|a| a == "{files}");
    if wants_files && files.is_empty() {
        return EngineRun::new(def, EngineStatus::Skipped("no matching files".into()));
    }

    let output_path = ctx.scratch.join(format!("{}.out", def.id));
    let mut args: Vec<String> = Vec::new();
    for a in &def.args {
        match a.as_str() {
            "{files}" => args.extend(files.iter().map(|f| (*f).clone())),
            "{root}" => args.push(path_str(&ctx.root)),
            "{output}" => args.push(path_str(&output_path)),
            other => args.push(other.replace("{root}", &path_str(&ctx.root))),
        }
    }

    let version = probe_version(def, ctx);
    let version = match version {
        Ok(v) => v,
        Err(why) => return EngineRun::new(def, EngineStatus::Unavailable(why)),
    };

    let cap = match capture(&def.program, &args, ctx, ctx.timeout) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return EngineRun::new(
                def,
                EngineStatus::Unavailable(format!("{} not found", def.program)),
            );
        }
        Err(e) => return EngineRun::new(def, EngineStatus::Unavailable(e.to_string())),
    };

    let mut run = EngineRun::new(def, EngineStatus::Performed);
    run.version = version;
    run.warnings
        .extend(version_warning(def, run.version.as_deref()));
    run.exit_code = cap.code;
    run.stderr_tail = tail(&cap.stderr);

    if cap.timed_out {
        run.status = EngineStatus::TimedOut;
        return run;
    }
    if cap.overflow {
        run.status = EngineStatus::Failed(format!("output exceeded {} bytes", ctx.max_output));
        return run;
    }
    match cap.code {
        Some(c) if def.ok_exit_codes.contains(&c) => {}
        Some(c) => {
            run.status = EngineStatus::Failed(format!("exit code {c}: {}", run.stderr_tail));
            return run;
        }
        None => {
            run.status = EngineStatus::Failed("terminated by signal".into());
            return run;
        }
    }

    let raw = match def.output {
        OutputMode::Stdout => cap.stdout,
        OutputMode::File => match read_capped(&output_path, ctx.max_output) {
            Ok(b) => b,
            Err(e) => {
                run.status = EngineStatus::Failed(format!("no result file: {e}"));
                return run;
            }
        },
    };

    match parse(def, &raw, ctx) {
        Ok(report) => {
            run.findings = report.findings;
            run.issues = report
                .issues
                .into_iter()
                .map(|i| format!("result {}: {}", i.result_index, i.reason))
                .collect();
        }
        Err(why) => run.status = EngineStatus::Failed(format!("unreadable output: {why}")),
    }
    run
}

fn parse(def: &EngineDef, raw: &[u8], ctx: &RunContext) -> Result<ImportReport, String> {
    match def.parser {
        Parser::Sarif => {
            let opts = ImportOptions {
                root: Some(path_str(&ctx.root)),
                ..ImportOptions::default()
            };
            periscope_sarif::import(raw, opts).map_err(|e| e.to_string())
        }
        Parser::ShellcheckJson => crate::builtin::parse_shellcheck(raw),
    }
}

fn probe_version(def: &EngineDef, ctx: &RunContext) -> Result<Option<String>, String> {
    if def.version_args.is_empty() {
        return Ok(None);
    }
    match capture(
        &def.program,
        &def.version_args,
        ctx,
        Duration::from_secs(10),
    ) {
        Ok(c) if c.code == Some(0) => Ok(version_of(&String::from_utf8_lossy(&c.stdout))),
        Ok(c) => Err(format!(
            "{} --version failed (exit {:?})",
            def.program, c.code
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(format!("{} not found", def.program))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// The version a tool printed. Tools print it in different shapes (`8.24.2`,
/// `ruff 0.17.7`, a banner and then `version: 0.10.0`), so this takes the first
/// number-like token, preferring a `version:` line, and falls back to the first
/// line when there is none.
fn version_of(output: &str) -> Option<String> {
    let lines = || output.lines().map(str::trim).filter(|l| !l.is_empty());
    let numeric = |line: &str| {
        line.split_whitespace()
            .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .map(str::to_owned)
    };
    lines()
        .find(|l| l.starts_with("version:"))
        .and_then(numeric)
        .or_else(|| lines().find_map(numeric))
        .or_else(|| lines().next().map(str::to_owned))
}

fn version_warning(def: &EngineDef, found: Option<&str>) -> Option<String> {
    let tested = def.tested_version.as_deref()?;
    match found {
        Some(v) if v == tested => None,
        Some(v) => Some(format!(
            "{} {v} was not verified; this release was tested with {tested}. \
             Results may differ.",
            def.program
        )),
        None => Some(format!(
            "the version of {} could not be determined; this release was tested with {tested}",
            def.program
        )),
    }
}

fn capture(
    program: &str,
    args: &[String],
    ctx: &RunContext,
    timeout: Duration,
) -> std::io::Result<Captured> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(&ctx.root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own process group, so a timeout can kill the engine's children too.
        .process_group(0)
        // Engines never see the platform's environment, in particular no
        // credentials (P1§33).
        .env_clear();
    for key in ["PATH", "HOME", "LANG", "TMPDIR"] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let cap = ctx.max_output;
    let out = child
        .stdout
        .take()
        .map(|s| std::thread::spawn(move || read_limited(s, cap)));
    let err = child
        .stderr
        .take()
        .map(|s| std::thread::spawn(move || read_limited(s, cap)));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_group(child.id());
            let _ = child.kill();
            break child.wait()?;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let (stdout, o1) = out.map_or((Vec::new(), false), |h| h.join().unwrap_or_default());
    let (stderr, o2) = err.map_or((Vec::new(), false), |h| h.join().unwrap_or_default());
    Ok(Captured {
        code: status.code(),
        stdout,
        stderr,
        timed_out,
        overflow: o1 || o2,
    })
}

/// Reads up to `cap` bytes, then keeps draining (so the child never blocks on
/// a full pipe) while reporting that the cap was exceeded.
fn read_limited(mut r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut overflow = false;
    loop {
        match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() + n > cap {
                    overflow = true;
                } else if !overflow {
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }
    (buf, overflow)
}

fn read_capped(path: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(cap as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(std::io::Error::other("result file too large"));
    }
    Ok(buf)
}

fn tail(b: &[u8]) -> String {
    let s = String::from_utf8_lossy(b);
    let t = s.trim();
    let start = t.len().saturating_sub(500);
    let start = (start..t.len())
        .find(|i| t.is_char_boundary(*i))
        .unwrap_or(t.len());
    t[start..].to_owned()
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Kills an engine's whole process group. Engines routinely spawn helpers;
/// killing only the direct child would leave them holding our pipes open.
/// Uses the shell's `kill` builtin (always present, unlike /bin/kill) because this workspace forbids unsafe code.
fn kill_group(pid: u32) {
    let _ = Command::new("sh")
        .args(["-c", &format!("kill -KILL -{pid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

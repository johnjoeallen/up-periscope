//! Built-in engine declarations. Each wraps a well-known open-source tool
//! that must be installed separately; a missing tool is reported as
//! `Unavailable`, never as a clean result.

use core_model::{Category, Finding, FindingId, Location, Severity};
use periscope_sarif::{ImportIssue, ImportReport};
use serde_json::Value;

use crate::language::Language;
use crate::spec::{EngineDef, OutputMode, Parser};

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// Secret detection. Findings are redacted so secrets never reach reports.
#[must_use]
pub fn gitleaks() -> EngineDef {
    EngineDef {
        id: "gitleaks".into(),
        program: "gitleaks".into(),
        args: strings(&[
            "dir",
            "{root}",
            "--report-format",
            "sarif",
            "--report-path",
            "{output}",
            "--redact",
            "--no-banner",
            "--exit-code",
            "0",
        ]),
        version_args: strings(&["version"]),
        tested_version: Some("8.24.2".into()),
        output: OutputMode::File,
        parser: Parser::Sarif,
        ok_exit_codes: vec![0],
        languages: vec![],
        file_extensions: vec![],
        categories: vec![Category::Secret],
        requires_build: false,
        requires_whole_project: false,
        supports_incremental: false,
    }
}

/// Python linting.
#[must_use]
pub fn ruff() -> EngineDef {
    EngineDef {
        id: "ruff".into(),
        program: "ruff".into(),
        args: strings(&[
            "check",
            "--output-format",
            "sarif",
            "--exit-zero",
            "--no-cache",
            "{root}",
        ]),
        version_args: strings(&["--version"]),
        tested_version: Some("0.17.7".into()),
        output: OutputMode::Stdout,
        parser: Parser::Sarif,
        ok_exit_codes: vec![0],
        languages: vec![Language::Python],
        file_extensions: vec![],
        categories: vec![
            Category::Bug,
            Category::CodingStandard,
            Category::Maintainability,
        ],
        requires_build: false,
        requires_whole_project: false,
        supports_incremental: true,
    }
}

/// Shell script analysis.
#[must_use]
pub fn shellcheck() -> EngineDef {
    EngineDef {
        id: "shellcheck".into(),
        program: "shellcheck".into(),
        args: strings(&["--format=json1", "{files}"]),
        version_args: strings(&["--version"]),
        tested_version: Some("0.10.0".into()),
        output: OutputMode::Stdout,
        parser: Parser::ShellcheckJson,
        // ShellCheck exits 1 when it reports findings.
        ok_exit_codes: vec![0, 1],
        languages: vec![Language::Shell],
        file_extensions: strings(&["sh", "bash", "ksh"]),
        categories: vec![
            Category::Bug,
            Category::Reliability,
            Category::CodingStandard,
        ],
        requires_build: false,
        requires_whole_project: false,
        supports_incremental: true,
    }
}

/// Opengrep is not built in yet: it needs a rule-pack distribution decision
/// (its default rules are fetched from a registry, which offline and
/// restricted-network installs cannot do).
#[must_use]
pub fn opengrep() -> Option<EngineDef> {
    None
}

#[must_use]
pub fn builtin_engines() -> Vec<EngineDef> {
    vec![gitleaks(), ruff(), shellcheck()]
}

pub(crate) fn parse_shellcheck(raw: &[u8]) -> Result<ImportReport, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    let comments = v
        .get("comments")
        .and_then(Value::as_array)
        .ok_or("missing \"comments\" array (expected --format=json1)")?;
    let mut report = ImportReport {
        findings: Vec::new(),
        issues: Vec::new(),
    };
    for (i, c) in comments.iter().enumerate() {
        match shellcheck_finding(c) {
            Ok(f) => report.findings.push(f),
            Err(reason) => report.issues.push(ImportIssue {
                engine: "shellcheck".into(),
                result_index: i,
                reason,
            }),
        }
    }
    Ok(report)
}

fn shellcheck_finding(c: &Value) -> Result<Finding, String> {
    let num = |k: &str| {
        c.get(k)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
    };
    let file = c.get("file").and_then(Value::as_str).ok_or("no file")?;
    let code = num("code").ok_or("no code")?;
    let line = num("line").ok_or("no line")?;
    let level = c.get("level").and_then(Value::as_str).unwrap_or("warning");
    let message = c
        .get("message")
        .and_then(Value::as_str)
        .ok_or("no message")?;
    let (severity, category) = match level {
        "error" => (Severity::High, Category::Bug),
        "warning" => (Severity::Medium, Category::Reliability),
        "info" => (Severity::Low, Category::CodingStandard),
        _ => (Severity::Info, Category::CodingStandard),
    };
    let location = Location::new(
        file,
        line,
        num("endLine").unwrap_or(line),
        num("column"),
        num("endColumn"),
    )
    .map_err(|e| format!("{file}: {e}"))?;
    Ok(Finding {
        id: FindingId::new(),
        engine: "shellcheck".into(),
        rule_id: format!("SC{code}"),
        rule_version: None,
        category,
        severity,
        engine_severity: Some(level.to_owned()),
        confidence: None,
        location: Some(location),
        symbol: None,
        title: message.to_owned(),
        description: Some(message.to_owned()),
        remediation: None,
        related_locations: Vec::new(),
        cwe: Vec::new(),
        cve: Vec::new(),
        fingerprint: None,
    })
}

use core_model::{Category, Finding, FindingId, Location, Severity};
use serde::Deserialize;
use serde_json::Value;

use crate::SarifError;

#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Category used when the rule's tags don't indicate one.
    pub default_category: Category,
    /// Checkout directory. Some engines (ruff, for one) report absolute
    /// `file://` URIs; those under this directory are made repository-relative.
    /// Absolute paths anywhere else are still rejected.
    pub root: Option<String>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            default_category: Category::CodingStandard,
            root: None,
        }
    }
}

/// A result that could not be converted into a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportIssue {
    pub engine: String,
    pub result_index: usize,
    pub reason: String,
}

#[derive(Debug)]
pub struct ImportReport {
    pub findings: Vec<Finding>,
    /// Results that were rejected. A non-empty list means the import was
    /// partial and callers must not treat the analysis as complete.
    pub issues: Vec<ImportIssue>,
}

#[derive(Deserialize)]
struct Log {
    version: Option<String>,
    #[serde(default)]
    runs: Vec<Run>,
}

#[derive(Deserialize)]
struct Run {
    tool: Tool,
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Deserialize)]
struct Tool {
    driver: Driver,
}

#[derive(Deserialize)]
struct Driver {
    name: String,
    version: Option<String>,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    id: String,
    #[serde(rename = "shortDescription")]
    short_description: Option<Text>,
    #[serde(rename = "fullDescription")]
    full_description: Option<Text>,
    help: Option<Text>,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: Option<Configuration>,
    properties: Option<Value>,
}

#[derive(Deserialize)]
struct Configuration {
    level: Option<String>,
}

#[derive(Deserialize)]
struct Text {
    text: Option<String>,
}

#[derive(Deserialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: Option<String>,
    #[serde(rename = "ruleIndex")]
    rule_index: Option<usize>,
    level: Option<String>,
    message: Option<Text>,
    #[serde(default)]
    locations: Vec<SarifLocation>,
    #[serde(default, rename = "relatedLocations")]
    related_locations: Vec<SarifLocation>,
    properties: Option<Value>,
}

#[derive(Deserialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical: Option<Physical>,
    #[serde(default, rename = "logicalLocations")]
    logical: Vec<Logical>,
}

#[derive(Deserialize)]
struct Logical {
    #[serde(rename = "fullyQualifiedName")]
    fully_qualified_name: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct Physical {
    #[serde(rename = "artifactLocation")]
    artifact: Option<Artifact>,
    region: Option<Region>,
}

#[derive(Deserialize)]
struct Artifact {
    uri: Option<String>,
}

#[derive(Deserialize)]
struct Region {
    #[serde(rename = "startLine")]
    start_line: Option<u32>,
    #[serde(rename = "endLine")]
    end_line: Option<u32>,
    #[serde(rename = "startColumn")]
    start_column: Option<u32>,
    #[serde(rename = "endColumn")]
    end_column: Option<u32>,
}

/// Parses SARIF 2.1.0 into findings.
///
/// # Errors
/// Fails if the document is not SARIF 2.1.0. Individual bad results are not
/// errors: they are returned in [`ImportReport::issues`].
pub fn import(json: &[u8], opts: ImportOptions) -> Result<ImportReport, SarifError> {
    let log: Log = serde_json::from_slice(json)?;
    match log.version.as_deref() {
        Some("2.1.0") => {}
        other => return Err(SarifError::Version(other.unwrap_or("<missing>").to_owned())),
    }
    let mut report = ImportReport {
        findings: Vec::new(),
        issues: Vec::new(),
    };
    for run in &log.runs {
        let engine = &run.tool.driver.name;
        for (i, result) in run.results.iter().enumerate() {
            match convert(run, result, &opts) {
                Ok(f) => report.findings.push(f),
                Err(reason) => {
                    report.issues.push(ImportIssue {
                        engine: engine.clone(),
                        result_index: i,
                        reason,
                    });
                }
            }
        }
    }
    Ok(report)
}

fn convert(run: &Run, r: &SarifResult, opts: &ImportOptions) -> Result<Finding, String> {
    let driver = &run.tool.driver;
    let rule = r.rule_index.and_then(|i| driver.rules.get(i)).or_else(|| {
        r.rule_id
            .as_deref()
            .and_then(|id| driver.rules.iter().find(|x| x.id == id))
    });
    let rule_id = r
        .rule_id
        .clone()
        .or_else(|| rule.map(|x| x.id.clone()))
        .ok_or("result has no ruleId")?;

    let sec = security_severity(r.properties.as_ref())
        .or_else(|| security_severity(rule.and_then(|x| x.properties.as_ref())));
    let level = r
        .level
        .clone()
        .or_else(|| rule.and_then(|x| x.default_configuration.as_ref()?.level.clone()))
        .unwrap_or_else(|| "warning".to_owned());
    let severity = sec.map_or_else(|| level_severity(&level), score_severity);
    let engine_severity = Some(sec.map_or_else(
        || level.clone(),
        |s| format!("{level} (security-severity {s})"),
    ));

    let mut tags = tags_of(rule.and_then(|x| x.properties.as_ref()));
    tags.extend(tags_of(r.properties.as_ref()));
    let category = category_from(&tags).unwrap_or(opts.default_category);
    let cwe = tags.iter().filter_map(|t| cwe_from(t)).collect::<Vec<_>>();

    // The result's message is the instance-specific text; rule short
    // descriptions are often templates (ruff's contain "{name}").
    let message = r.message.as_ref().and_then(|m| m.text.clone());
    let title = message
        .as_deref()
        .and_then(|m| m.lines().next())
        .map(str::to_owned)
        .filter(|t| !t.trim().is_empty())
        .or_else(|| rule.and_then(|x| x.short_description.as_ref()?.text.clone()))
        .unwrap_or_else(|| rule_id.clone());
    let multiline = message
        .as_deref()
        .filter(|m| m.trim().lines().count() > 1)
        .map(str::to_owned);
    let description = rule
        .and_then(|x| x.full_description.as_ref()?.text.clone())
        .or(multiline);

    let location = match r.locations.first() {
        Some(l) => Some(to_location(l, opts.root.as_deref())?),
        None => None,
    };
    let symbol = r.locations.first().and_then(|l| {
        l.logical
            .first()
            .and_then(|x| x.fully_qualified_name.clone().or_else(|| x.name.clone()))
    });
    let related_locations = r
        .related_locations
        .iter()
        .map(|l| to_location(l, opts.root.as_deref()))
        .collect::<Result<Vec<_>, _>>()?;

    let root = opts.root.as_deref();
    let (title, description) = (scrub(&title, root), description.map(|d| scrub(&d, root)));
    let remediation = rule
        .and_then(|x| x.help.as_ref()?.text.clone())
        .map(|h| scrub(&h, root));

    Ok(Finding {
        id: FindingId::new(),
        engine: driver.name.clone(),
        rule_id,
        rule_version: driver.version.clone(),
        category,
        severity,
        engine_severity,
        confidence: None,
        location,
        symbol,
        title,
        description,
        remediation,
        related_locations,
        cwe,
        cve: Vec::new(),
        fingerprint: None,
    })
}

fn to_location(l: &SarifLocation, root: Option<&str>) -> Result<Location, String> {
    let phys = l
        .physical
        .as_ref()
        .ok_or("location has no physicalLocation")?;
    let uri = phys
        .artifact
        .as_ref()
        .and_then(|a| a.uri.as_deref())
        .ok_or("location has no artifactLocation.uri")?;
    let (sl, el, sc, ec) = phys.region.as_ref().map_or((1, 1, None, None), |g| {
        let sl = g.start_line.unwrap_or(1);
        (sl, g.end_line.unwrap_or(sl), g.start_column, g.end_column)
    });
    let path = relative_to(uri, root);
    Location::new(path, sl, el, sc, ec).map_err(|e| format!("{uri}: {e}"))
}

fn security_severity(props: Option<&Value>) -> Option<f64> {
    let v = props?.get("security-severity")?;
    v.as_f64().or_else(|| v.as_str()?.parse().ok())
}

fn score_severity(s: f64) -> Severity {
    if s >= 9.0 {
        Severity::Critical
    } else if s >= 7.0 {
        Severity::High
    } else if s >= 4.0 {
        Severity::Medium
    } else if s > 0.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn level_severity(level: &str) -> Severity {
    match level {
        "error" => Severity::High,
        "note" => Severity::Low,
        "none" => Severity::Info,
        _ => Severity::Medium,
    }
}

fn tags_of(props: Option<&Value>) -> Vec<String> {
    props
        .and_then(|p| p.get("tags")?.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str().map(str::to_lowercase))
                .collect()
        })
        .unwrap_or_default()
}

fn category_from(tags: &[String]) -> Option<Category> {
    let has = |needle: &str| tags.iter().any(|t| t == needle);
    if has("secret") || has("secrets") {
        Some(Category::Secret)
    } else if has("security") || tags.iter().any(|t| t.starts_with("external/cwe/")) {
        Some(Category::SecurityVulnerability)
    } else if has("concurrency") {
        Some(Category::Concurrency)
    } else if has("performance") {
        Some(Category::Performance)
    } else if has("reliability") {
        Some(Category::Reliability)
    } else if has("maintainability") {
        Some(Category::Maintainability)
    } else if has("bug") || has("correctness") {
        Some(Category::Bug)
    } else {
        None
    }
}

fn cwe_from(tag: &str) -> Option<u32> {
    let rest = tag
        .strip_prefix("external/cwe/cwe-")
        .or_else(|| tag.strip_prefix("cwe-"))?;
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// Removes the checkout directory from free text. Engines like to quote the
/// absolute path they were given ("... for file /tmp/x/src/a.txt"); that path
/// is a throwaway of this machine, not part of the finding.
fn scrub(text: &str, root: Option<&str>) -> String {
    let Some(root) = root
        .map(|r| r.trim_end_matches('/'))
        .filter(|r| !r.is_empty())
    else {
        return text.to_owned();
    };
    // `root/` first so "root/a.txt" becomes "a.txt", then a bare "root".
    // Only whole path components are replaced: "/tmp/x/srcother" is untouched.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(root) {
        let after = &rest[i + root.len()..];
        out.push_str(&rest[..i]);
        match after.chars().next() {
            Some('/') => rest = &after[1..],
            Some(c) if c.is_alphanumeric() || c == '_' || c == '-' || c == '.' => {
                out.push_str(root);
                rest = after;
            }
            _ => {
                out.push('.');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Makes `uri` repository-relative if it is an absolute path under `root`.
fn relative_to<'a>(uri: &'a str, root: Option<&str>) -> &'a str {
    let path = uri.strip_prefix("file://").unwrap_or(uri);
    root.and_then(|r| {
        path.strip_prefix(r.trim_end_matches('/'))?
            .strip_prefix('/')
    })
    .unwrap_or(uri)
}

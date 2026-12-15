//! Suppressions file handling for `scan` (P1§8).
//!
//! The file is JSON: `{"suppressions": [ ... ]}`, each entry as described by
//! [`core_model::Suppression`]. A file that cannot be read, parsed or
//! validated is a configuration error: half-applying a bad list could hide
//! findings, so it is rejected whole.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use core_model::{
    Category, Date, Finding, FindingId, Measurement, Severity, Suppression, SuppressionLimits,
    SuppressionStatus,
};
use periscope_fingerprint::suppress::{apply_with_limits, SuppressionReport};
use periscope_sarif::SarifSuppression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scan::{ScanError, ScanOptions};

#[derive(Debug, Serialize)]
pub struct SuppressionSection {
    /// Hash of the file as read, so a change to the list is visible in the
    /// report and can be reviewed.
    pub file_sha256: String,
    /// The date expiry was judged against.
    pub today: Date,
    pub suppressions: Vec<Suppression>,
    pub report: SuppressionReport,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct File {
    suppressions: Vec<Suppression>,
}

/// `trusted` is the contents of `.periscope/suppressions.json` at the target
/// commit, when a quality gate is in force. It replaces `--suppressions`, which
/// the caller has already refused in that case.
pub(crate) fn resolve(
    opts: &ScanOptions,
    findings: &[Finding],
    trusted: Option<&[u8]>,
    limits: &SuppressionLimits,
) -> Result<Option<SuppressionSection>, ScanError> {
    let (name, (suppressions, sha)) = match (trusted, &opts.suppressions) {
        (Some(bytes), _) => (
            core_model_name(),
            parse(bytes, core_model_name()).map_err(ScanError::Suppressions)?,
        ),
        (None, Some(path)) => {
            let n = path.display().to_string();
            (n, load(path)?)
        }
        (None, None) => return Ok(None),
    };
    let report = apply_with_limits(findings, &suppressions, opts.today, limits)
        .map_err(|e| ScanError::Suppressions(format!("{name}: {e}")))?;
    Ok(Some(SuppressionSection {
        file_sha256: sha,
        today: opts.today,
        suppressions,
        report,
    }))
}

fn core_model_name() -> String {
    format!(
        "{} at the target commit",
        periscope_policy::SUPPRESSIONS_PATH
    )
}

fn load(path: &Path) -> Result<(Vec<Suppression>, String), ScanError> {
    let bytes = std::fs::read(path)
        .map_err(|e| ScanError::Suppressions(format!("cannot read {}: {e}", path.display())))?;
    parse(&bytes, path.display().to_string()).map_err(ScanError::Suppressions)
}

fn parse(bytes: &[u8], name: String) -> Result<(Vec<Suppression>, String), String> {
    let file: File = serde_json::from_slice(bytes).map_err(|e| format!("{name}: {e}"))?;
    let sha = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((file.suppressions, sha))
}

/// Metrics about the suppressions themselves.
#[allow(clippy::cast_precision_loss)]
pub(crate) fn add_metrics(
    metrics: &mut BTreeMap<String, Measurement<f64>>,
    section: &SuppressionSection,
) {
    let r = &section.report;
    let suppressed = (0..r.applied.len()).filter(|&i| r.is_suppressed(i)).count();
    let n = |v: usize| Measurement::Value(v as f64);
    metrics.insert("findings.suppressed".into(), n(suppressed));
    metrics.insert("suppressions.expired".into(), n(r.expired.len()));
    metrics.insert("suppressions.unused".into(), n(r.unused.len()));
    metrics.insert("suppressions.refused".into(), n(r.refused.len()));
}

/// SARIF marks for every finding with a recorded decision.
pub(crate) fn sarif_marks(
    findings: &[Finding],
    section: &SuppressionSection,
) -> HashMap<FindingId, SarifSuppression> {
    findings
        .iter()
        .zip(&section.report.applied)
        .filter_map(|(f, a)| {
            let a = (*a)?;
            let s = &section.suppressions[a.suppression];
            let status = if a.status == SuppressionStatus::UnderReview {
                "underReview"
            } else {
                "accepted"
            };
            Some((
                f.id,
                SarifSuppression {
                    status,
                    justification: format!("{:?} by {}: {}", a.status, s.author, s.justification),
                },
            ))
        })
        .collect()
}

// ---- writing a suppression (`periscope suppress`) ---------------------------------------

/// Why a suppression could not be added. The file is left exactly as it was.
#[derive(Debug, thiserror::Error)]
pub enum AddError {
    /// The request itself is wrong: a bad field, forbidden by policy, a duplicate,
    /// or an existing file that cannot be read as a suppressions file.
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

pub struct AddRequest<'a> {
    pub file: &'a Path,
    pub fingerprint: String,
    pub status: SuppressionStatus,
    pub justification: String,
    pub author: String,
    pub created: Date,
    pub expires: Option<Date>,
    pub scope: Option<String>,
    pub limits: &'a SuppressionLimits,
    /// The finding being suppressed, when known, so category and severity
    /// limits can be checked.
    pub finding: Option<(Category, Severity)>,
}

/// Appends one suppression to the file, creating it (and its directory) if
/// needed. Nothing is written unless the whole result is valid; an existing
/// file that cannot be parsed is never overwritten.
///
/// # Errors
/// [`AddError::Invalid`] if the entry is invalid, policy forbids it, it
/// duplicates a live one, or the existing file is unreadable as suppressions;
/// [`AddError::Io`] if the file cannot be written.
pub fn add_suppression(req: &AddRequest<'_>) -> Result<Suppression, AddError> {
    let entry = Suppression {
        fingerprint: req.fingerprint.clone(),
        status: req.status,
        justification: req.justification.trim().to_owned(),
        author: req.author.trim().to_owned(),
        created: req.created,
        expires: req.expires,
        scope: req.scope.clone(),
    };
    entry
        .validate()
        .map_err(|e| AddError::Invalid(e.to_string()))?;
    req.limits
        .check(&entry, req.finding)
        .map_err(AddError::Invalid)?;

    let mut file = match std::fs::read(req.file) {
        Ok(bytes) => serde_json::from_slice::<File>(&bytes).map_err(|e| {
            AddError::Invalid(format!(
                "{} exists but is not a valid suppressions file ({e}); not touching it",
                req.file.display()
            ))
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => File {
            suppressions: Vec::new(),
        },
        Err(e) => {
            return Err(AddError::Io(format!(
                "cannot read {}: {e}",
                req.file.display()
            )))
        }
    };
    for existing in &file.suppressions {
        if existing.validate().is_err() {
            return Err(AddError::Invalid(format!(
                "{} already contains an invalid entry for {}; fix it first",
                req.file.display(),
                existing.fingerprint
            )));
        }
        if existing.fingerprint == entry.fingerprint
            && existing.scope == entry.scope
            && !existing.is_expired(req.created)
        {
            return Err(AddError::Invalid(format!(
                "{} is already suppressed by an entry by {} ({}), with the same scope; \
                 edit or remove that one instead",
                entry.fingerprint, existing.author, existing.created
            )));
        }
    }
    file.suppressions.push(entry.clone());

    let mut text = serde_json::to_string_pretty(&file)
        .map_err(|e| AddError::Io(format!("cannot encode the file: {e}")))?;
    text.push('\n');
    let dir = req
        .file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)
        .map_err(|e| AddError::Io(format!("cannot create {}: {e}", dir.display())))?;
    // Write beside the file and rename, so an interruption never leaves half a
    // suppressions file.
    let tmp = req.file.with_extension("json.tmp");
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, req.file))
        .map_err(|e| AddError::Io(format!("cannot write {}: {e}", req.file.display())))?;
    Ok(entry)
}

/// The category and severity of the finding with this fingerprint in a saved
/// JSON scan report.
///
/// # Errors
/// If the report cannot be read, or holds no such finding.
pub fn finding_in_report(report: &Path, fingerprint: &str) -> Result<(Category, Severity), String> {
    #[derive(Deserialize)]
    struct Fp {
        id: String,
    }
    #[derive(Deserialize)]
    struct F {
        fingerprint: Option<Fp>,
        category: Category,
        severity: Severity,
    }
    #[derive(Deserialize)]
    struct R {
        findings: Vec<F>,
    }
    let bytes =
        std::fs::read(report).map_err(|e| format!("cannot read {}: {e}", report.display()))?;
    let r: R = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{} is not a periscope JSON report: {e}", report.display()))?;
    r.findings
        .iter()
        .find(|f| f.fingerprint.as_ref().is_some_and(|p| p.id == fingerprint))
        .map(|f| (f.category, f.severity))
        .ok_or_else(|| {
            format!(
                "no finding with fingerprint {fingerprint} in {}",
                report.display()
            )
        })
}

/// What policy allows to be suppressed, from the organisation policy and the
/// repository's `.periscope/repo.yaml` as it is in the working tree. This is
/// advice for the person writing the entry: a scan enforces the target
/// branch's policy whatever was written here.
///
/// # Errors
/// If a policy file cannot be read or parsed, or the repository's loosens the
/// organisation's.
pub fn policy_limits(
    repository: &Path,
    policy_base: Option<&Path>,
) -> Result<SuppressionLimits, String> {
    use periscope_policy::{suppression_limits, Policy, POLICY_PATH};
    let read = |path: &Path| -> Result<Policy, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Policy::from_yaml(&text, &path.display().to_string()).map_err(|e| e.to_string())
    };
    let org = policy_base.map(read).transpose()?;
    let repo_file = repository.join(POLICY_PATH);
    let repo = if repo_file.exists() {
        Some(read(&repo_file)?)
    } else {
        None
    };
    suppression_limits(org.as_ref(), repo.as_ref()).map_err(|e| e.to_string())
}

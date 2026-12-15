//! Suppressions file handling for `scan` (P1§8).
//!
//! The file is JSON: `{"suppressions": [ ... ]}`, each entry as described by
//! [`core_model::Suppression`]. A file that cannot be read, parsed or
//! validated is a configuration error: half-applying a bad list could hide
//! findings, so it is rejected whole.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use core_model::{Date, Finding, FindingId, Measurement, Suppression, SuppressionStatus};
use periscope_fingerprint::suppress::{apply, SuppressionReport};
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    suppressions: Vec<Suppression>,
}

pub(crate) fn resolve(
    opts: &ScanOptions,
    findings: &[Finding],
) -> Result<Option<SuppressionSection>, ScanError> {
    let Some(path) = &opts.suppressions else {
        return Ok(None);
    };
    let (suppressions, sha) = load(path)?;
    let report = apply(findings, &suppressions, opts.today)
        .map_err(|e| ScanError::Suppressions(format!("{}: {e}", path.display())))?;
    Ok(Some(SuppressionSection {
        file_sha256: sha,
        today: opts.today,
        suppressions,
        report,
    }))
}

fn load(path: &Path) -> Result<(Vec<Suppression>, String), ScanError> {
    let bytes = std::fs::read(path)
        .map_err(|e| ScanError::Suppressions(format!("cannot read {}: {e}", path.display())))?;
    let file: File = serde_json::from_slice(&bytes)
        .map_err(|e| ScanError::Suppressions(format!("{}: {e}", path.display())))?;
    let sha = Sha256::digest(&bytes)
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

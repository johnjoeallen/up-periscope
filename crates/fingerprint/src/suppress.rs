//! Applying suppressions to findings (P1§8).
//!
//! Matching is by fingerprint id, so a suppression follows the finding
//! through moves and reformatting but not through edits to the flagged code.
//! Nothing here deletes a finding: suppressed findings stay in the report with
//! the decision attached, and expired or unused suppressions are listed.

use core_model::{
    Date, Finding, Suppression, SuppressionError, SuppressionLimits, SuppressionStatus,
};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Applied {
    /// Index into the suppression list.
    pub suppression: usize,
    pub status: SuppressionStatus,
}

/// A suppression that matched a finding but policy does not allow it, so the
/// finding still counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refused {
    /// Index into the suppression list.
    pub suppression: usize,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct SuppressionReport {
    /// One entry per finding, in the same order.
    pub applied: Vec<Option<Applied>>,
    /// Suppressions that matched a finding but have expired: the finding counts.
    pub expired: Vec<usize>,
    /// Valid, unexpired suppressions that matched no finding. They are stale
    /// (the finding was fixed or its code changed) and should be removed.
    pub unused: Vec<usize>,
    /// Several suppressions matched one finding; the first listed won.
    pub overlapping: Vec<usize>,
    /// Matched a finding, but policy does not allow it: the finding counts.
    pub refused: Vec<Refused>,
}

impl SuppressionReport {
    /// Whether finding `i` is left out of the active counts.
    #[must_use]
    pub fn is_suppressed(&self, i: usize) -> bool {
        self.applied[i].is_some_and(|a| a.status.removes_from_active())
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    #[error("suppression {index} ({fingerprint}): {source}")]
    Invalid {
        index: usize,
        fingerprint: String,
        source: SuppressionError,
    },
    #[error("finding {0} has no fingerprint")]
    MissingFingerprint(String),
}

/// [`apply_with_limits`] with nothing restricted.
///
/// # Errors
/// As [`apply_with_limits`].
pub fn apply(
    findings: &[Finding],
    suppressions: &[Suppression],
    today: Date,
) -> Result<SuppressionReport, ApplyError> {
    apply_with_limits(findings, suppressions, today, &SuppressionLimits::default())
}

/// # Errors
/// Fails if any suppression is invalid or any finding has no fingerprint. A
/// bad suppression list is rejected whole rather than half-applied. A
/// suppression that policy does not allow is not an error: it is refused,
/// reported, and the finding counts.
pub fn apply_with_limits(
    findings: &[Finding],
    suppressions: &[Suppression],
    today: Date,
    limits: &SuppressionLimits,
) -> Result<SuppressionReport, ApplyError> {
    for (index, s) in suppressions.iter().enumerate() {
        s.validate().map_err(|source| ApplyError::Invalid {
            index,
            fingerprint: s.fingerprint.clone(),
            source,
        })?;
    }
    let mut used = vec![false; suppressions.len()];
    let mut expired = vec![false; suppressions.len()];
    let mut overlapping = vec![false; suppressions.len()];
    let mut refused: Vec<Refused> = Vec::new();
    let mut applied = Vec::with_capacity(findings.len());

    for f in findings {
        let fp = f
            .fingerprint
            .as_ref()
            .ok_or_else(|| ApplyError::MissingFingerprint(f.rule_id.clone()))?;
        let path = f.location.as_ref().map_or("", |l| l.path.as_str());
        let mut chosen: Option<Applied> = None;
        for (i, s) in suppressions.iter().enumerate() {
            if s.fingerprint != fp.id || !s.covers_path(path) {
                continue;
            }
            if s.is_expired(today) {
                expired[i] = true;
                continue;
            }
            if let Err(reason) = limits.check(s, Some((f.category, f.severity))) {
                // Counted as seen, so it is not also reported as unused.
                used[i] = true;
                if !refused.iter().any(|r| r.suppression == i) {
                    refused.push(Refused {
                        suppression: i,
                        reason,
                    });
                }
                continue;
            }
            used[i] = true;
            if chosen.is_some() {
                overlapping[i] = true;
            } else {
                chosen = Some(Applied {
                    suppression: i,
                    status: s.status,
                });
            }
        }
        applied.push(chosen);
    }

    let idx = |v: &[bool]| {
        v.iter()
            .enumerate()
            .filter(|(_, b)| **b)
            .map(|(i, _)| i)
            .collect()
    };
    let unused = (0..suppressions.len())
        .filter(|&i| !used[i] && !expired[i])
        .collect();
    Ok(SuppressionReport {
        applied,
        expired: idx(&expired),
        unused,
        overlapping: idx(&overlapping),
        refused,
    })
}

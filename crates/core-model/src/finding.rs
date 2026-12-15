//! The unified findings model (P1§7). Every engine's output, and AI review
//! later on, is converted into [`Finding`]. Lifecycle, fingerprints and
//! new-code classification arrive in Phase 4.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Platform-wide severity, normalised across engines (P1§7). The engine's own
/// severity is kept separately in [`Finding::engine_severity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Bug,
    Reliability,
    SecurityVulnerability,
    SecurityHotspot,
    Maintainability,
    Performance,
    Concurrency,
    ResourceManagement,
    Duplication,
    Complexity,
    ErrorHandling,
    ApiCompatibility,
    Architecture,
    DependencyVulnerability,
    Secret,
    TestDeficiency,
    CodingStandard,
    BehaviouralRegression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FindingId(Uuid);

impl FindingId {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for FindingId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocationError {
    #[error("path {0:?} must be relative and stay inside the repository")]
    Path(String),
    #[error("line and column numbers start at 1")]
    Zero,
    #[error("end of range precedes its start")]
    Reversed,
}

/// A repository-relative source range. Lines and columns are 1-based.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_column: Option<u32>,
    pub end_column: Option<u32>,
}

impl Location {
    /// Builds a validated location.
    ///
    /// # Errors
    /// Rejects absolute paths, `..` components, zero line/column numbers and
    /// reversed ranges, so findings can never point outside the repository.
    pub fn new(
        path: &str,
        start_line: u32,
        end_line: u32,
        start_column: Option<u32>,
        end_column: Option<u32>,
    ) -> Result<Self, LocationError> {
        let path = normalise_path(path)?;
        if start_line == 0 || end_line == 0 || start_column == Some(0) || end_column == Some(0) {
            return Err(LocationError::Zero);
        }
        if end_line < start_line
            || (end_line == start_line
                && matches!((start_column, end_column), (Some(s), Some(e)) if e < s))
        {
            return Err(LocationError::Reversed);
        }
        Ok(Self {
            path,
            start_line,
            end_line,
            start_column,
            end_column,
        })
    }
}

fn normalise_path(raw: &str) -> Result<String, LocationError> {
    let p = raw.strip_prefix("file://").unwrap_or(raw);
    let p = p.trim_start_matches("./");
    let bad = p.is_empty()
        || p.starts_with('/')
        || p.contains('\0')
        || p.contains('\\')
        || p.split('/').any(|c| c == ".." || c == ".")
        || p.as_bytes().get(1) == Some(&b':');
    if bad {
        Err(LocationError::Path(raw.to_owned()))
    } else {
        Ok(p.to_owned())
    }
}

/// What a fingerprint was derived from; weaker bases give weaker identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintBasis {
    /// Parse-tree tokens of the flagged code: robust to formatting and comments.
    Tokens,
    /// Whitespace-normalised text of the flagged lines (no parser available).
    Text,
    /// The finding has no source location; identity comes from its rule and title.
    NoLocation,
}

/// A finding's identity independent of file path, line numbers and formatting
/// (P1§8). Two findings with the same `id` are *candidates* for being the same
/// finding; the matcher decides using the other fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub version: u8,
    /// Hash of engine, rule and the flagged code.
    pub id: String,
    /// Hash of the code surrounding the finding; tells apart identical
    /// findings in different places.
    pub context: String,
    /// Enclosing function or type, when known.
    pub symbol: Option<String>,
    pub path: Option<String>,
    /// First line, kept to order findings that are otherwise identical.
    pub line: Option<u32>,
    pub basis: FingerprintBasis,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub engine: String,
    pub rule_id: String,
    pub rule_version: Option<String>,
    pub category: Category,
    pub severity: Severity,
    /// The engine's own severity label or score, kept verbatim.
    pub engine_severity: Option<String>,
    /// Engine-reported confidence in 0..=1, not a calibrated probability.
    pub confidence: Option<f32>,
    pub location: Option<Location>,
    pub symbol: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub remediation: Option<String>,
    pub related_locations: Vec<Location>,
    pub cwe: Vec<u32>,
    pub cve: Vec<String>,
    /// Stable identity across revisions; set by the fingerprinter.
    pub fingerprint: Option<Fingerprint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn location_accepts_and_normalises() {
        let l = Location::new("./src/a.rs", 3, 5, Some(1), None).unwrap();
        assert_eq!(l.path, "src/a.rs");
        assert_eq!(
            Location::new("file://x/y.py", 1, 1, None, None)
                .unwrap()
                .path,
            "x/y.py"
        );
    }

    #[test]
    fn location_rejects_escapes_and_bad_ranges() {
        for p in ["/etc/passwd", "../x", "a/../../b", "", "C:/x", "a\\b"] {
            assert!(
                matches!(
                    Location::new(p, 1, 1, None, None),
                    Err(LocationError::Path(_))
                ),
                "{p}"
            );
        }
        assert_eq!(
            Location::new("a", 0, 1, None, None),
            Err(LocationError::Zero)
        );
        assert_eq!(
            Location::new("a", 5, 4, None, None),
            Err(LocationError::Reversed)
        );
        assert_eq!(
            Location::new("a", 2, 2, Some(9), Some(3)),
            Err(LocationError::Reversed)
        );
    }
}

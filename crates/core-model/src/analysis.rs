use serde::{Deserialize, Serialize};

use crate::{AnalysisId, CommitSha, RepositoryId, TreeHash};

/// The revisions a pull-request analysis is bound to (P1§4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRevisions {
    pub target_branch: String,
    pub target_commit: CommitSha,
    pub merge_base: CommitSha,
    /// Tree of the prospective merge, when it was computed and merged cleanly.
    pub prospective_merge_tree: Option<TreeHash>,
}

/// What was analysed. Branch names are informational only; the commit is the
/// identity (P1§3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnalysisKind {
    /// A specific commit, optionally reached via a branch.
    Commit,
    /// A pull request / merge request: source commit against a target.
    PullRequest(MergeRevisions),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisStatus {
    Requested,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    EngineFailed(String),
    EngineUnavailable(String),
    EngineTimedOut(String),
    MissingRequiredReport(String),
    /// Source files that could not be measured (unreadable, too large, too
    /// deeply nested), so metrics derived from them are partial.
    FilesNotAnalysed(String),
    /// A supplied coverage report was unreadable or did not match the revision.
    CoverageInvalid(String),
    /// The baseline findings are missing results, so new / existing /
    /// resolved cannot be classified reliably.
    BaselineIncomplete(String),
    RevisionMismatch,
}

/// Whether the evidence is complete enough to evaluate a gate. `Unknown`
/// (not yet established) is never treated as `Complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "reasons", rename_all = "snake_case")]
pub enum Completeness {
    Unknown,
    Complete,
    Incomplete(Vec<IncompleteReason>),
}

impl Completeness {
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// Immutable identity of one analysis execution (P1§4). Another analysis of
/// the same commit gets its own record; records are never overwritten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRecord {
    pub id: AnalysisId,
    pub repository: RepositoryId,
    pub source_branch: Option<String>,
    pub source_commit: CommitSha,
    pub kind: AnalysisKind,
    /// Hash of the analysis configuration used.
    pub config_hash: String,
    /// Hash of the quality gate configuration used.
    pub gate_config_hash: String,
    pub status: AnalysisStatus,
    pub completeness: Completeness,
}

impl AnalysisRecord {
    /// A new record in `Requested` state with unknown completeness.
    #[must_use]
    pub fn requested(
        repository: RepositoryId,
        source_branch: Option<String>,
        source_commit: CommitSha,
        kind: AnalysisKind,
        config_hash: String,
        gate_config_hash: String,
    ) -> Self {
        Self {
            id: AnalysisId::new(),
            repository,
            source_branch,
            source_commit,
            kind,
            config_hash,
            gate_config_hash,
            status: AnalysisStatus::Requested,
            completeness: Completeness::Unknown,
        }
    }

    /// Whether this analysis covers exactly `commit`. Used to refuse stale or
    /// mismatched results (P1§4).
    #[must_use]
    pub fn is_for_commit(&self, commit: &CommitSha) -> bool {
        &self.source_commit == commit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(c: char) -> CommitSha {
        c.to_string().repeat(40).parse().unwrap()
    }

    fn record(commit: CommitSha) -> AnalysisRecord {
        AnalysisRecord::requested(
            RepositoryId::new(),
            Some("main".into()),
            commit,
            AnalysisKind::Commit,
            "c".into(),
            "g".into(),
        )
    }

    #[test]
    fn new_record_is_not_complete() {
        let r = record(sha('a'));
        assert_eq!(r.status, AnalysisStatus::Requested);
        assert!(!r.completeness.is_complete());
    }

    #[test]
    fn reanalysis_of_same_commit_gets_distinct_id() {
        assert_ne!(record(sha('a')).id, record(sha('a')).id);
    }

    #[test]
    fn record_only_matches_its_own_commit() {
        let r = record(sha('a'));
        assert!(r.is_for_commit(&sha('a')));
        assert!(!r.is_for_commit(&sha('b')));
    }

    #[test]
    fn incomplete_is_not_complete() {
        let c = Completeness::Incomplete(vec![IncompleteReason::EngineFailed("ruff".into())]);
        assert!(!c.is_complete());
    }
}

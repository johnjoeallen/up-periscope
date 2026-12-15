//! PostgreSQL persistence (P1§37, P2§17).
//!
//! Immutability of analysis records is enforced by the database itself (see
//! `migrations/0001_identity.sql`), not only by this crate, so a bug or a
//! direct SQL client cannot rewrite history.

use core_model::{
    AnalysisId, AnalysisKind, AnalysisRecord, AnalysisStatus, CommitSha, Completeness,
    MergeRevisions, RepositoryId,
};
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};
use sqlx::Row;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("stored value is invalid: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Branch,
    Tag,
}

impl RefKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Branch => "branch",
            Self::Tag => "tag",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Connects to PostgreSQL.
    ///
    /// # Errors
    /// Fails if the database is unreachable.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new().max_connections(8).connect(url).await?;
        Ok(Self { pool })
    }

    /// Applies any pending migrations.
    ///
    /// # Errors
    /// Fails if a migration cannot be applied.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// # Errors
    /// Fails on a duplicate slug or a database error.
    pub async fn create_organisation(&self, slug: &str, name: &str) -> Result<Uuid, StoreError> {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO organisations (id, slug, name) VALUES ($1, $2, $3)")
            .bind(id)
            .bind(slug)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(id)
    }

    /// # Errors
    /// Fails on a duplicate slug or a database error.
    pub async fn create_repository_group(
        &self,
        organisation: Uuid,
        parent: Option<Uuid>,
        slug: &str,
        name: &str,
    ) -> Result<Uuid, StoreError> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO repository_groups (id, organisation_id, parent_id, slug, name) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(organisation)
        .bind(parent)
        .bind(slug)
        .bind(name)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    /// Registers a repository under a new stable identifier.
    ///
    /// # Errors
    /// Fails on a duplicate name within the organisation or a database error.
    pub async fn register_repository(
        &self,
        organisation: Uuid,
        group: Option<Uuid>,
        name: &str,
        clone_url: &str,
    ) -> Result<RepositoryId, StoreError> {
        let id = RepositoryId::new();
        sqlx::query(
            "INSERT INTO repositories (id, organisation_id, group_id, name, clone_url) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id.as_uuid())
        .bind(organisation)
        .bind(group)
        .bind(name)
        .bind(clone_url)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    /// Records that a commit is known to the repository. Idempotent.
    ///
    /// # Errors
    /// Fails if the repository does not exist.
    pub async fn record_commit(
        &self,
        repo: RepositoryId,
        sha: &CommitSha,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO commits (repository_id, sha) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(repo.as_uuid())
        .bind(sha.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Points a branch or tag at a commit, creating or moving it.
    ///
    /// # Errors
    /// Fails if the repository does not exist.
    pub async fn set_ref(
        &self,
        repo: RepositoryId,
        kind: RefKind,
        name: &str,
        commit: &CommitSha,
    ) -> Result<(), StoreError> {
        self.record_commit(repo, commit).await?;
        sqlx::query(
            "INSERT INTO refs (repository_id, kind, name, commit_sha) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (repository_id, kind, name) \
             DO UPDATE SET commit_sha = EXCLUDED.commit_sha, updated_at = now()",
        )
        .bind(repo.as_uuid())
        .bind(kind.as_str())
        .bind(name)
        .bind(commit.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Removes a branch or tag. Commits and analyses are unaffected (P1§3).
    ///
    /// # Errors
    /// Fails on a database error.
    pub async fn delete_ref(
        &self,
        repo: RepositoryId,
        kind: RefKind,
        name: &str,
    ) -> Result<bool, StoreError> {
        let r =
            sqlx::query("DELETE FROM refs WHERE repository_id = $1 AND kind = $2 AND name = $3")
                .bind(repo.as_uuid())
                .bind(kind.as_str())
                .bind(name)
                .execute(&self.pool)
                .await?;
        Ok(r.rows_affected() > 0)
    }

    /// The commit a branch or tag currently points at.
    ///
    /// # Errors
    /// Fails on a database error or a malformed stored id.
    pub async fn resolve_ref(
        &self,
        repo: RepositoryId,
        kind: RefKind,
        name: &str,
    ) -> Result<Option<CommitSha>, StoreError> {
        let row = sqlx::query(
            "SELECT commit_sha FROM refs WHERE repository_id = $1 AND kind = $2 AND name = $3",
        )
        .bind(repo.as_uuid())
        .bind(kind.as_str())
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| parse_sha(&r, "commit_sha")).transpose()
    }

    /// Persists a new analysis record. Never replaces an existing one: each
    /// analysis has its own identifier, even for the same commit.
    ///
    /// # Errors
    /// Fails if the repository does not exist or the record violates a
    /// database constraint.
    pub async fn create_analysis(&self, a: &AnalysisRecord) -> Result<(), StoreError> {
        let (kind, merge) = match &a.kind {
            AnalysisKind::Commit => ("commit", None),
            AnalysisKind::PullRequest(m) => ("pull_request", Some(m)),
        };
        let mut tx = self.pool.begin().await?;
        for sha in std::iter::once(&a.source_commit)
            .chain(merge.map(|m| &m.target_commit))
            .chain(merge.map(|m| &m.merge_base))
        {
            sqlx::query(
                "INSERT INTO commits (repository_id, sha) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(a.repository.as_uuid())
            .bind(sha.as_str())
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO analyses (id, repository_id, source_branch, source_commit, kind, \
             target_branch, target_commit, merge_base, prospective_merge_tree, config_hash, \
             gate_config_hash, status, completeness) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(a.id.as_uuid())
        .bind(a.repository.as_uuid())
        .bind(a.source_branch.as_deref())
        .bind(a.source_commit.as_str())
        .bind(kind)
        .bind(merge.map(|m| m.target_branch.as_str()))
        .bind(merge.map(|m| m.target_commit.as_str()))
        .bind(merge.map(|m| m.merge_base.as_str()))
        .bind(
            merge
                .and_then(|m| m.prospective_merge_tree.as_ref())
                .map(core_model::TreeHash::as_str),
        )
        .bind(&a.config_hash)
        .bind(&a.gate_config_hash)
        .bind(status_str(a.status))
        .bind(
            serde_json::to_value(&a.completeness)
                .map_err(|e| StoreError::Corrupt(e.to_string()))?,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// # Errors
    /// Fails on a database error or a malformed stored record.
    pub async fn get_analysis(&self, id: AnalysisId) -> Result<Option<AnalysisRecord>, StoreError> {
        let row = sqlx::query(&format!("{SELECT_ANALYSIS} WHERE id = $1"))
            .bind(id.as_uuid())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| analysis_from_row(&r)).transpose()
    }

    /// Every analysis of exactly this commit, oldest first.
    ///
    /// # Errors
    /// Fails on a database error or a malformed stored record.
    pub async fn analyses_for_commit(
        &self,
        repo: RepositoryId,
        commit: &CommitSha,
    ) -> Result<Vec<AnalysisRecord>, StoreError> {
        let rows = sqlx::query(&format!(
            "{SELECT_ANALYSIS} WHERE repository_id = $1 AND source_commit = $2 \
             ORDER BY requested_at, id"
        ))
        .bind(repo.as_uuid())
        .bind(commit.as_str())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(analysis_from_row).collect()
    }

    /// Moves a requested analysis to running.
    ///
    /// # Errors
    /// Fails if the transition is not allowed.
    pub async fn start_analysis(&self, id: AnalysisId) -> Result<(), StoreError> {
        sqlx::query("UPDATE analyses SET status = 'running', started_at = now() WHERE id = $1")
            .bind(id.as_uuid())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Moves an analysis to a terminal status, recording its completeness.
    ///
    /// # Errors
    /// Fails if the transition is not allowed, the analysis is already
    /// terminal, or `Completed` is requested with unknown completeness.
    pub async fn finish_analysis(
        &self,
        id: AnalysisId,
        status: AnalysisStatus,
        completeness: &Completeness,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE analyses SET status = $2, completeness = $3, finished_at = now() WHERE id = $1",
        )
        .bind(id.as_uuid())
        .bind(status_str(status))
        .bind(serde_json::to_value(completeness).map_err(|e| StoreError::Corrupt(e.to_string()))?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

const SELECT_ANALYSIS: &str = "SELECT id, repository_id, source_branch, source_commit, kind, \
    target_branch, target_commit, merge_base, prospective_merge_tree, config_hash, \
    gate_config_hash, status, completeness FROM analyses";

const fn status_str(s: AnalysisStatus) -> &'static str {
    match s {
        AnalysisStatus::Requested => "requested",
        AnalysisStatus::Running => "running",
        AnalysisStatus::Completed => "completed",
        AnalysisStatus::Failed => "failed",
        AnalysisStatus::Cancelled => "cancelled",
    }
}

fn parse_status(s: &str) -> Result<AnalysisStatus, StoreError> {
    Ok(match s {
        "requested" => AnalysisStatus::Requested,
        "running" => AnalysisStatus::Running,
        "completed" => AnalysisStatus::Completed,
        "failed" => AnalysisStatus::Failed,
        "cancelled" => AnalysisStatus::Cancelled,
        other => return Err(StoreError::Corrupt(format!("status {other:?}"))),
    })
}

fn parse_sha(row: &PgRow, col: &str) -> Result<CommitSha, StoreError> {
    let s: String = row.try_get(col)?;
    s.parse()
        .map_err(|e| StoreError::Corrupt(format!("{col}: {e}")))
}

fn opt_sha(row: &PgRow, col: &str) -> Result<Option<CommitSha>, StoreError> {
    let s: Option<String> = row.try_get(col)?;
    s.map(|s| {
        s.parse()
            .map_err(|e| StoreError::Corrupt(format!("{col}: {e}")))
    })
    .transpose()
}

fn analysis_from_row(row: &PgRow) -> Result<AnalysisRecord, StoreError> {
    let kind: String = row.try_get("kind")?;
    let kind = match kind.as_str() {
        "commit" => AnalysisKind::Commit,
        "pull_request" => {
            let missing = |c: &str| StoreError::Corrupt(format!("pull request without {c}"));
            let tree: Option<String> = row.try_get("prospective_merge_tree")?;
            AnalysisKind::PullRequest(MergeRevisions {
                target_branch: row
                    .try_get::<Option<String>, _>("target_branch")?
                    .ok_or_else(|| missing("target_branch"))?,
                target_commit: opt_sha(row, "target_commit")?
                    .ok_or_else(|| missing("target_commit"))?,
                merge_base: opt_sha(row, "merge_base")?.ok_or_else(|| missing("merge_base"))?,
                prospective_merge_tree: tree
                    .map(|t| {
                        t.parse()
                            .map_err(|e| StoreError::Corrupt(format!("tree: {e}")))
                    })
                    .transpose()?,
            })
        }
        other => return Err(StoreError::Corrupt(format!("kind {other:?}"))),
    };
    let completeness: serde_json::Value = row.try_get("completeness")?;
    Ok(AnalysisRecord {
        id: AnalysisId::from_uuid(row.try_get("id")?),
        repository: RepositoryId::from_uuid(row.try_get("repository_id")?),
        source_branch: row.try_get("source_branch")?,
        source_commit: parse_sha(row, "source_commit")?,
        kind,
        config_hash: row.try_get("config_hash")?,
        gate_config_hash: row.try_get("gate_config_hash")?,
        status: parse_status(&row.try_get::<String, _>("status")?)?,
        completeness: serde_json::from_value(completeness)
            .map_err(|e| StoreError::Corrupt(format!("completeness: {e}")))?,
    })
}

#[cfg(test)]
mod tests;

//! These tests need a PostgreSQL server. Set `PERISCOPE_TEST_DATABASE_URL` to
//! an admin connection, e.g.
//!
//! ```text
//! docker run -d --rm -p 55432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:17
//! PERISCOPE_TEST_DATABASE_URL=postgres://postgres@localhost:55432/postgres cargo test -p store
//! ```
//!
//! Each test creates and uses its own throwaway database. A missing variable
//! fails the tests rather than skipping them: unrun tests must not look green.

use core_model::{
    AnalysisKind, AnalysisRecord, AnalysisStatus, CommitSha, Completeness, IncompleteReason,
    MergeRevisions, RepositoryId,
};
use sqlx::Connection;
use uuid::Uuid;

use super::{RefKind, Store};

fn sha(c: char) -> CommitSha {
    c.to_string().repeat(40).parse().unwrap()
}

struct Env {
    store: Store,
    repo: RepositoryId,
}

async fn env() -> Env {
    let admin = std::env::var("PERISCOPE_TEST_DATABASE_URL").expect(
        "PERISCOPE_TEST_DATABASE_URL must point at a PostgreSQL server (see store/src/tests.rs)",
    );
    let db = format!("t_{}", Uuid::now_v7().simple());
    let mut conn = sqlx::PgConnection::connect(&admin).await.unwrap();
    sqlx::query(&format!("CREATE DATABASE {db}"))
        .execute(&mut conn)
        .await
        .unwrap();
    let (base, _) = admin.rsplit_once('/').unwrap();
    let store = Store::connect(&format!("{base}/{db}")).await.unwrap();
    store.migrate().await.unwrap();
    let org = store.create_organisation("acme", "Acme").await.unwrap();
    let repo = store
        .register_repository(org, None, "app", "https://example.com/app.git")
        .await
        .unwrap();
    Env { store, repo }
}

fn commit_analysis(repo: RepositoryId, commit: CommitSha, branch: &str) -> AnalysisRecord {
    AnalysisRecord::requested(
        repo,
        Some(branch.into()),
        commit,
        AnalysisKind::Commit,
        "cfg".into(),
        "gate".into(),
    )
}

#[tokio::test]
async fn migrate_is_idempotent() {
    let e = env().await;
    e.store.migrate().await.unwrap();
}

#[tokio::test]
async fn commit_analysis_round_trips() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    assert_eq!(e.store.get_analysis(a.id).await.unwrap(), Some(a));
}

#[tokio::test]
async fn pull_request_analysis_round_trips() {
    let e = env().await;
    let mut a = commit_analysis(e.repo, sha('a'), "feature");
    a.kind = AnalysisKind::PullRequest(MergeRevisions {
        target_branch: "main".into(),
        target_commit: sha('b'),
        merge_base: sha('c'),
        prospective_merge_tree: Some(sha('d').as_str().parse().unwrap()),
    });
    e.store.create_analysis(&a).await.unwrap();
    assert_eq!(e.store.get_analysis(a.id).await.unwrap(), Some(a));
}

#[tokio::test]
async fn same_commit_can_be_analysed_many_times() {
    let e = env().await;
    let a1 = commit_analysis(e.repo, sha('a'), "main");
    let a2 = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a1).await.unwrap();
    e.store.create_analysis(&a2).await.unwrap();
    let all = e
        .store
        .analyses_for_commit(e.repo, &sha('a'))
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert!(e
        .store
        .analyses_for_commit(e.repo, &sha('b'))
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn analyses_cannot_be_deleted() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    let r = sqlx::query("DELETE FROM analyses WHERE id = $1")
        .bind(a.id.as_uuid())
        .execute(e.store.pool())
        .await;
    assert!(r.unwrap_err().to_string().contains("immutable"));
    assert!(e.store.get_analysis(a.id).await.unwrap().is_some());
}

#[tokio::test]
async fn identity_cannot_be_rewritten() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    e.store.record_commit(e.repo, &sha('b')).await.unwrap();
    let r = sqlx::query("UPDATE analyses SET source_commit = $2 WHERE id = $1")
        .bind(a.id.as_uuid())
        .bind(sha('b').as_str())
        .execute(e.store.pool())
        .await;
    assert!(r.unwrap_err().to_string().contains("immutable"));
}

#[tokio::test]
async fn lifecycle_moves_forward_then_freezes() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    e.store.start_analysis(a.id).await.unwrap();
    e.store
        .finish_analysis(a.id, AnalysisStatus::Completed, &Completeness::Complete)
        .await
        .unwrap();

    let got = e.store.get_analysis(a.id).await.unwrap().unwrap();
    assert_eq!(got.status, AnalysisStatus::Completed);
    assert!(got.completeness.is_complete());

    // A completed analysis cannot be changed, even to another terminal state.
    let again = e
        .store
        .finish_analysis(a.id, AnalysisStatus::Failed, &Completeness::Unknown)
        .await;
    assert!(again.unwrap_err().to_string().contains("immutable"));
    let got = e.store.get_analysis(a.id).await.unwrap().unwrap();
    assert_eq!(got.status, AnalysisStatus::Completed);
}

#[tokio::test]
async fn cannot_skip_running() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    let r = e
        .store
        .finish_analysis(a.id, AnalysisStatus::Completed, &Completeness::Complete)
        .await;
    assert!(r
        .unwrap_err()
        .to_string()
        .contains("invalid analysis status transition"));
}

#[tokio::test]
async fn cannot_complete_with_unknown_completeness() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    e.store.start_analysis(a.id).await.unwrap();
    let r = e
        .store
        .finish_analysis(a.id, AnalysisStatus::Completed, &Completeness::Unknown)
        .await;
    assert!(r.is_err(), "completed requires established completeness");
}

#[tokio::test]
async fn incomplete_analysis_keeps_its_reasons() {
    let e = env().await;
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();
    e.store.start_analysis(a.id).await.unwrap();
    let c = Completeness::Incomplete(vec![IncompleteReason::EngineFailed("ruff".into())]);
    e.store
        .finish_analysis(a.id, AnalysisStatus::Completed, &c)
        .await
        .unwrap();
    let got = e.store.get_analysis(a.id).await.unwrap().unwrap();
    assert_eq!(got.completeness, c);
    assert!(!got.completeness.is_complete());
}

#[tokio::test]
async fn database_rejects_bad_object_ids_and_unpinned_pull_requests() {
    let e = env().await;
    let bad = sqlx::query("INSERT INTO commits (repository_id, sha) VALUES ($1, 'main')")
        .bind(e.repo.as_uuid())
        .execute(e.store.pool())
        .await;
    assert!(bad.is_err());

    e.store.record_commit(e.repo, &sha('a')).await.unwrap();
    let unpinned = sqlx::query(
        "INSERT INTO analyses (id, repository_id, source_commit, kind, config_hash, gate_config_hash) \
         VALUES ($1, $2, $3, 'pull_request', 'c', 'g')",
    )
    .bind(Uuid::now_v7())
    .bind(e.repo.as_uuid())
    .bind(sha('a').as_str())
    .execute(e.store.pool())
    .await;
    assert!(
        unpinned.is_err(),
        "a PR analysis must pin target and merge-base"
    );
}

#[tokio::test]
async fn moving_or_deleting_a_branch_leaves_analyses_intact() {
    let e = env().await;
    e.store
        .set_ref(e.repo, RefKind::Branch, "main", &sha('a'))
        .await
        .unwrap();
    let a = commit_analysis(e.repo, sha('a'), "main");
    e.store.create_analysis(&a).await.unwrap();

    e.store
        .set_ref(e.repo, RefKind::Branch, "main", &sha('b'))
        .await
        .unwrap();
    assert_eq!(
        e.store
            .resolve_ref(e.repo, RefKind::Branch, "main")
            .await
            .unwrap(),
        Some(sha('b'))
    );
    // The old commit's analysis does not follow the branch to the new commit.
    assert_eq!(
        e.store
            .analyses_for_commit(e.repo, &sha('a'))
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(e
        .store
        .analyses_for_commit(e.repo, &sha('b'))
        .await
        .unwrap()
        .is_empty());

    assert!(e
        .store
        .delete_ref(e.repo, RefKind::Branch, "main")
        .await
        .unwrap());
    assert_eq!(
        e.store
            .resolve_ref(e.repo, RefKind::Branch, "main")
            .await
            .unwrap(),
        None
    );
    assert!(e.store.get_analysis(a.id).await.unwrap().is_some());
}

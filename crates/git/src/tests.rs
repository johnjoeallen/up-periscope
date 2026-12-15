use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

use super::*;

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} failed");
}

fn commit_file(dir: &Path, path: &str, content: &str, msg: &str) {
    fs::write(dir.join(path), content).unwrap();
    git(dir, &["add", path]);
    git(dir, &["commit", "-q", "-m", msg]);
}

fn init() -> (TempDir, Repo) {
    let d = TempDir::new().unwrap();
    git(d.path(), &["init", "-q", "-b", "main"]);
    commit_file(d.path(), "a.txt", "base\n", "base");
    let r = Repo::open(d.path()).unwrap();
    (d, r)
}

#[test]
fn resolve_pins_a_name_to_a_commit() {
    let (d, r) = init();
    let before = r.resolve("main").unwrap();
    commit_file(d.path(), "a.txt", "next\n", "next");
    let after = r.resolve("main").unwrap();
    assert_ne!(before, after, "branch name is mutable");
    assert_eq!(r.read_file(&before, "a.txt").unwrap(), b"base\n");
    assert_eq!(r.read_file(&after, "a.txt").unwrap(), b"next\n");
}

#[test]
fn rejects_option_like_and_unknown_revisions() {
    let (_d, r) = init();
    assert!(matches!(
        r.resolve("--output=/tmp/x"),
        Err(GitError::InvalidRevision(_))
    ));
    assert!(matches!(
        r.resolve("nope"),
        Err(GitError::InvalidRevision(_))
    ));
    assert!(matches!(r.resolve(""), Err(GitError::InvalidRevision(_))));
}

#[test]
fn rejects_path_traversal() {
    let (_d, r) = init();
    let c = r.resolve("main").unwrap();
    for p in ["../x", "/etc/passwd", "a/../b", "", "a\\b", "./a"] {
        assert!(
            matches!(r.read_file(&c, p), Err(GitError::InvalidPath(_))),
            "{p}"
        );
    }
    assert!(matches!(
        r.read_file(&c, "missing"),
        Err(GitError::NotFound { .. })
    ));
}

#[test]
fn branches_are_independent_commits() {
    let (d, r) = init();
    git(d.path(), &["checkout", "-q", "-b", "branch-a"]);
    commit_file(d.path(), "a.txt", "A\n", "a");
    git(d.path(), &["checkout", "-q", "main"]);
    git(d.path(), &["checkout", "-q", "-b", "branch-b"]);
    commit_file(d.path(), "b.txt", "B\n", "b");
    let a = r.resolve("branch-a").unwrap();
    let b = r.resolve("branch-b").unwrap();
    assert_ne!(a, b);
    assert!(
        r.read_file(&a, "b.txt").is_err(),
        "A must not see B's files"
    );
    assert!(r.read_file(&b, "a.txt").is_ok());
    assert_eq!(r.read_file(&b, "a.txt").unwrap(), b"base\n");
}

#[test]
fn merge_base_and_clean_prospective_merge() {
    let (d, r) = init();
    let base = r.resolve("main").unwrap();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit_file(d.path(), "f.txt", "f\n", "feature");
    git(d.path(), &["checkout", "-q", "main"]);
    commit_file(d.path(), "m.txt", "m\n", "main moves");
    let target = r.resolve("main").unwrap();
    let source = r.resolve("feature").unwrap();

    assert_eq!(r.merge_base(&target, &source).unwrap(), Some(base));
    let MergeOutcome::Clean(tree) = r.prospective_merge(&target, &source).unwrap() else {
        panic!("expected clean merge");
    };
    assert_ne!(tree, r.tree_of(&source).unwrap());
    assert_ne!(tree, r.tree_of(&target).unwrap());
    // Nothing moved: the in-memory merge touched no refs.
    assert_eq!(r.resolve("main").unwrap(), target);
}

#[test]
fn conflicting_merge_has_no_tree() {
    let (d, r) = init();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit_file(d.path(), "a.txt", "feature\n", "f");
    git(d.path(), &["checkout", "-q", "main"]);
    commit_file(d.path(), "a.txt", "main\n", "m");
    let target = r.resolve("main").unwrap();
    let source = r.resolve("feature").unwrap();
    assert_eq!(
        r.prospective_merge(&target, &source).unwrap(),
        MergeOutcome::Conflicted
    );
}

#[test]
fn unrelated_histories_have_no_merge_base() {
    let (d, r) = init();
    git(d.path(), &["checkout", "-q", "--orphan", "other"]);
    commit_file(d.path(), "o.txt", "o\n", "orphan");
    let main = r.resolve("main").unwrap();
    let other = r.resolve("other").unwrap();
    assert_eq!(r.merge_base(&main, &other).unwrap(), None);
}

#[test]
fn changed_files_and_diff() {
    let (d, r) = init();
    let base = r.resolve("main").unwrap();
    commit_file(d.path(), "a.txt", "changed\n", "edit");
    commit_file(d.path(), "new.txt", "new\n", "add");
    let head = r.resolve("main").unwrap();
    let mut files = r.changed_files(&base, &head).unwrap();
    files.sort();
    assert_eq!(files, ["a.txt", "new.txt"]);
    assert!(r.diff(&base, &head).unwrap().contains("+changed"));
}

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

#[test]
fn export_writes_the_commit_not_the_work_tree() {
    let (d, r) = init();
    fs::create_dir_all(d.path().join("sub")).unwrap();
    commit_file(d.path(), "sub/run.sh", "#!/bin/sh\n", "script");
    git(d.path(), &["update-index", "--chmod=+x", "sub/run.sh"]);
    git(d.path(), &["commit", "-q", "-m", "exec"]);
    std::os::unix::fs::symlink("/etc/passwd", d.path().join("link")).unwrap();
    git(d.path(), &["add", "link"]);
    git(d.path(), &["commit", "-q", "-m", "link"]);
    let head = r.resolve("HEAD").unwrap();
    // Dirty the work tree afterwards: it must not leak into the export.
    fs::write(d.path().join("a.txt"), "DIRTY\n").unwrap();
    fs::write(d.path().join("untracked.txt"), "x").unwrap();

    let out = TempDir::new().unwrap();
    let rep = r.export(&head, out.path(), 1 << 20).unwrap();
    assert_eq!(
        fs::read_to_string(out.path().join("a.txt")).unwrap(),
        "base\n"
    );
    assert!(!out.path().join("untracked.txt").exists());
    assert!(
        !out.path().join("link").exists(),
        "symlinks are not materialised"
    );
    assert!(rep.skipped.contains(&("link".to_owned(), "symlink")));
    let mut files = rep.files.clone();
    files.sort();
    assert_eq!(files, ["a.txt", "sub/run.sh"]);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(out.path().join("sub/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o111,
        0o111
    );
}

#[test]
fn export_skips_oversized_files() {
    let (_d, r) = init();
    let head = r.resolve("HEAD").unwrap();
    let out = TempDir::new().unwrap();
    let rep = r.export(&head, out.path(), 2).unwrap();
    assert!(rep.files.is_empty());
    assert_eq!(rep.skipped, [("a.txt".to_owned(), "too large")]);
}

#[test]
fn changed_lines_lists_added_and_modified_lines_only() {
    let (d, r) = init();
    fs::write(d.path().join("a.txt"), "l1\nl2\nl3\nl4\nl5\n").unwrap();
    git(d.path(), &["add", "a.txt"]);
    git(d.path(), &["commit", "-q", "-m", "five lines"]);
    let base = r.resolve("main").unwrap();
    // Modify line 2, append two lines, add a file, delete another.
    fs::write(d.path().join("a.txt"), "l1\nCHANGED\nl3\nl4\nl5\nl6\nl7\n").unwrap();
    fs::write(d.path().join("new.txt"), "x\ny\n").unwrap();
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-q", "-m", "edit"]);
    let head = r.resolve("main").unwrap();

    let c = r.changed_lines(&base, &head).unwrap();
    assert_eq!(c.lines["a.txt"], [2, 6, 7]);
    assert_eq!(c.lines["new.txt"], [1, 2]);
    assert_eq!(c.unparsed_files, 0);
}

#[test]
fn changed_lines_ignores_deletions_and_flags_quoted_names() {
    let (d, r) = init();
    let base = r.resolve("main").unwrap();
    git(d.path(), &["rm", "-q", "a.txt"]);
    fs::write(d.path().join("we\"ird.txt"), "x\n").unwrap();
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-q", "-m", "x"]);
    let head = r.resolve("main").unwrap();
    let c = r.changed_lines(&base, &head).unwrap();
    assert!(c.lines.is_empty(), "{:?}", c.lines);
    assert_eq!(
        c.unparsed_files, 1,
        "a file Git quoted is counted, not silently skipped"
    );
}

#[test]
fn renamed_files_maps_old_to_new() {
    let (d, r) = init();
    fs::write(
        d.path().join("big.txt"),
        "one\ntwo\nthree\nfour\nfive\nsix\n",
    )
    .unwrap();
    git(d.path(), &["add", "."]);
    git(d.path(), &["commit", "-q", "-m", "big"]);
    let base = r.resolve("main").unwrap();
    fs::create_dir_all(d.path().join("sub")).unwrap();
    git(d.path(), &["mv", "big.txt", "sub/renamed.txt"]);
    git(d.path(), &["commit", "-q", "-m", "mv"]);
    let head = r.resolve("main").unwrap();
    let m = r.renamed_files(&base, &head).unwrap();
    assert_eq!(
        m.get("big.txt").map(String::as_str),
        Some("sub/renamed.txt")
    );
    assert_eq!(m.len(), 1);
}

// ---- repositories we are not allowed to write to, or do not own --------------------------

/// Every path under `dir` with its size, so any write shows up.
fn snapshot(dir: &Path) -> Vec<(std::path::PathBuf, u64)> {
    fn walk(d: &Path, out: &mut Vec<(std::path::PathBuf, u64)>) {
        for e in fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            let m = e.metadata().unwrap();
            out.push((p.clone(), if m.is_dir() { 0 } else { m.len() }));
            if m.is_dir() {
                walk(&p, out);
            }
        }
    }
    let mut v = Vec::new();
    walk(dir, &mut v);
    v.sort();
    v
}

fn diverged() -> (TempDir, Repo, CommitSha, CommitSha) {
    let (d, r) = init();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit_file(d.path(), "f.txt", "feature\n", "feature");
    git(d.path(), &["checkout", "-q", "main"]);
    commit_file(d.path(), "m.txt", "main\n", "main");
    let target = r.resolve("main").unwrap();
    let source = r.resolve("feature").unwrap();
    (d, r, target, source)
}

#[test]
fn the_prospective_merge_writes_nothing_to_the_repository() {
    let (d, r, target, source) = diverged();
    let before = snapshot(&d.path().join(".git"));
    let MergeOutcome::Clean(tree) = r.prospective_merge(&target, &source).unwrap() else {
        panic!("expected a clean merge");
    };
    assert_eq!(tree.as_str().len(), 40);
    assert_eq!(
        snapshot(&d.path().join(".git")),
        before,
        "the object store changed"
    );
}

#[test]
fn the_prospective_merge_works_on_a_read_only_repository() {
    use std::os::unix::fs::PermissionsExt;
    let (d, r, target, source) = diverged();
    let git_dir = d.path().join(".git");
    let paths: Vec<_> = snapshot(&git_dir).into_iter().map(|(p, _)| p).collect();
    let chmod = |mode_dir: u32, mode_file: u32| {
        for p in paths.iter().chain(std::iter::once(&git_dir)) {
            let is_dir = fs::metadata(p).unwrap().is_dir();
            fs::set_permissions(
                p,
                fs::Permissions::from_mode(if is_dir { mode_dir } else { mode_file }),
            )
            .unwrap();
        }
    };
    chmod(0o555, 0o444);
    let result = r.prospective_merge(&target, &source);
    let read = r.read_file(&target, "m.txt");
    chmod(0o755, 0o644); // so the temp dir can be removed
    assert!(matches!(result.unwrap(), MergeOutcome::Clean(_)));
    assert_eq!(read.unwrap(), b"main\n");
}

#[test]
fn a_conflicting_merge_is_still_reported_without_touching_the_repository() {
    let (d, r) = init();
    git(d.path(), &["checkout", "-q", "-b", "feature"]);
    commit_file(d.path(), "a.txt", "feature\n", "feature");
    git(d.path(), &["checkout", "-q", "main"]);
    commit_file(d.path(), "a.txt", "main\n", "main");
    let before = snapshot(&d.path().join(".git"));
    let out = r
        .prospective_merge(&r.resolve("main").unwrap(), &r.resolve("feature").unwrap())
        .unwrap();
    assert_eq!(out, MergeOutcome::Conflicted);
    assert_eq!(snapshot(&d.path().join(".git")), before);
}

#[test]
fn a_repository_owned_by_someone_else_can_still_be_scanned() {
    // Git's own switch for pretending the repository has a different owner.
    let (d, _) = init();
    let refused = Command::new("git")
        .arg("-C")
        .arg(d.path())
        .args(["rev-parse", "HEAD"])
        .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "precondition: plain git refuses this repository"
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("dubious ownership"));

    let r = Repo::open(d.path())
        .unwrap()
        .with_env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1");
    let head = r.resolve("HEAD").unwrap();
    assert_eq!(r.read_file(&head, "a.txt").unwrap(), b"base\n");
    let dest = TempDir::new().unwrap();
    assert_eq!(
        r.export(&head, dest.path(), 1 << 20).unwrap().files.len(),
        1
    );
}

#[test]
fn trust_is_given_to_the_named_repository_only() {
    let (_a, _) = init();
    let (b, _) = init();
    let refused = Command::new("git")
        .arg("-C")
        .arg(b.path())
        .args(["rev-parse", "HEAD"])
        .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    // The first repository's trust does not reach the second: each Repo trusts
    // only the directory it was opened on.
    let r = Repo::open(b.path())
        .unwrap()
        .with_env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1");
    assert!(r.resolve("HEAD").is_ok());
    let elsewhere = Command::new("git")
        .arg("-C")
        .arg(b.path())
        .args([
            "-c",
            &format!("safe.directory={}", _a.path().display()),
            "rev-parse",
            "HEAD",
        ])
        .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
        .output()
        .unwrap();
    assert!(
        !elsewhere.status.success(),
        "trusting another directory must not help"
    );
}

#[test]
fn a_subdirectory_of_the_repository_can_be_named() {
    let (d, _) = init();
    fs::create_dir_all(d.path().join("src/deep")).unwrap();
    commit_file(d.path(), "src/deep/x.txt", "x\n", "deep");
    let r = Repo::open(d.path().join("src/deep")).unwrap();
    let head = r.resolve("HEAD").unwrap();
    assert_eq!(r.read_file(&head, "src/deep/x.txt").unwrap(), b"x\n");
    let dest = TempDir::new().unwrap();
    let rep = r.export(&head, dest.path(), 1 << 20).unwrap();
    assert_eq!(
        rep.files.len(),
        2,
        "the whole commit is exported, not just the subdirectory"
    );
    assert!(dest.path().join("a.txt").exists());
}

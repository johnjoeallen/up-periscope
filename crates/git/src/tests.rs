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

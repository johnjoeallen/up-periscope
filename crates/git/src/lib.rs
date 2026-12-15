//! Revision-pinned, read-only Git access (P1§3, P1§16, P2§19).
//!
//! Wraps the `git` CLI. Safety properties:
//! - Reads of file content take a full [`CommitSha`], never a ref name, so
//!   what is read cannot drift to another branch or a newer commit.
//! - User-supplied refs are only accepted through [`Repo::resolve`], which
//!   rejects option-like input and passes `--end-of-options`.
//! - Paths are validated: no absolute paths, `..`, or NUL bytes.
//! - Every command runs with a scrubbed config and no prompts or pagers.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use core_model::{CommitSha, TreeHash};

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("failed to run git: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("git {args} failed: {stderr}")]
    Failed { args: String, stderr: String },
    #[error("invalid revision {0:?}")]
    InvalidRevision(String),
    #[error("invalid path {0:?}")]
    InvalidPath(String),
    #[error("git returned an unexpected object id: {0}")]
    BadObjectId(#[from] core_model::ObjectIdError),
    #[error("path {path:?} does not exist at {commit}")]
    NotFound { commit: CommitSha, path: String },
}

/// The result of merging a source commit into a target commit in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Merged cleanly; the resulting tree is the prospective merge tree.
    Clean(TreeHash),
    /// The merge has conflicts; no authoritative merge tree exists.
    Conflicted,
}

/// What [`Repo::export`] wrote and what it deliberately left out.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// Repository-relative paths of the regular files written.
    pub files: Vec<String>,
    /// Entries not exported, with the reason (symlink, submodule, too large,
    /// unsafe path).
    pub skipped: Vec<(String, &'static str)>,
}

/// Lines added or modified between two commits, in the later commit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ChangedLines {
    /// Path -> changed line numbers (1-based, ascending).
    pub lines: std::collections::BTreeMap<String, Vec<u32>>,
    /// Files whose names Git quoted (unusual characters) and that were not
    /// parsed. If non-zero, line-level results are incomplete.
    pub unparsed_files: usize,
}

#[derive(Debug, Clone)]
pub struct Repo {
    dir: PathBuf,
    /// The directory Git is told to trust (see [`Repo::command`]).
    trusted: PathBuf,
    /// Extra environment, only ever set by tests.
    #[cfg(test)]
    env: Vec<(String, String)>,
}

impl Repo {
    /// Opens the repository at `dir` (a work tree or a bare repository).
    ///
    /// # Errors
    /// Fails if `dir` is not a Git repository.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, GitError> {
        let dir = dir.into();
        let trusted = repository_root(&dir);
        let repo = Self {
            dir,
            trusted,
            #[cfg(test)]
            env: Vec::new(),
        };
        repo.git(&["rev-parse", "--git-dir"])?;
        Ok(repo)
    }

    #[cfg(test)]
    fn with_env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.to_owned(), value.to_owned()));
        self
    }

    /// A `git` command for this repository.
    ///
    /// The directory the caller named is trusted for Git's ownership check
    /// (`safe.directory`), for this command only. Without that, a checkout
    /// mounted into a container, or owned by another user, is refused with
    /// "dubious ownership". The caller chose the path, so its own `.git`
    /// configuration is trusted; the *contents of commits* are not, and nothing
    /// here runs them (no hooks, no filters, no file monitor).
    fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C")
            .arg(&self.dir)
            .args([
                "-c",
                "core.pager=cat",
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "core.fsmonitor=false",
            ])
            .arg("-c")
            .arg(format!("safe.directory={}", self.trusted.display()))
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C");
        #[cfg(test)]
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn run(&self, args: &[&str]) -> Result<Output, GitError> {
        Ok(self.command().args(args).output()?)
    }

    fn git(&self, args: &[&str]) -> Result<Vec<u8>, GitError> {
        let out = self.run(args)?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(failed(args, &out))
        }
    }

    fn git_text(&self, args: &[&str]) -> Result<String, GitError> {
        Ok(String::from_utf8_lossy(&self.git(args)?).trim().to_owned())
    }

    /// Resolves a ref name or revision expression to the commit it names now.
    /// This is the only place a mutable name becomes an immutable [`CommitSha`].
    ///
    /// # Errors
    /// Fails if the revision looks like an option or does not name a commit.
    pub fn resolve(&self, rev: &str) -> Result<CommitSha, GitError> {
        if rev.is_empty() || rev.starts_with('-') || rev.contains('\0') || rev.contains('\n') {
            return Err(GitError::InvalidRevision(rev.to_owned()));
        }
        let spec = format!("{rev}^{{commit}}");
        let out = self.run(&[
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ])?;
        if !out.status.success() {
            return Err(GitError::InvalidRevision(rev.to_owned()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().parse()?)
    }

    /// The tree object of a commit.
    ///
    /// # Errors
    /// Fails if the commit is not in the repository.
    pub fn tree_of(&self, commit: &CommitSha) -> Result<TreeHash, GitError> {
        let spec = format!("{commit}^{{tree}}");
        Ok(self
            .git_text(&["rev-parse", "--verify", "--end-of-options", &spec])?
            .parse()?)
    }

    /// The best common ancestor of two commits, if they share history.
    ///
    /// # Errors
    /// Fails if either commit is missing.
    pub fn merge_base(&self, a: &CommitSha, b: &CommitSha) -> Result<Option<CommitSha>, GitError> {
        let out = self.run(&["merge-base", "--end-of-options", a.as_str(), b.as_str()])?;
        match out.status.code() {
            Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().parse()?)),
            Some(1) => Ok(None),
            _ => Err(failed(&["merge-base"], &out)),
        }
    }

    /// Merges `source` into `target` in memory (no refs or work tree touched)
    /// to obtain the prospective merge tree (P1§24).
    ///
    /// # Errors
    /// Fails if either commit is missing or `git merge-tree` errors.
    pub fn prospective_merge(
        &self,
        target: &CommitSha,
        source: &CommitSha,
    ) -> Result<MergeOutcome, GitError> {
        let args = [
            "merge-tree",
            "--write-tree",
            "--no-messages",
            target.as_str(),
            source.as_str(),
        ];
        // `merge-tree --write-tree` has to write the merged tree objects
        // somewhere. They go to a scratch directory that reads through to the
        // repository's own, so the repository is never written to (it may be a
        // read-only mount) and no stray objects are left in it. The merged
        // tree's id is returned; its objects are discarded with the scratch.
        let objects = self.git_text(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ])?;
        let scratch = tempfile::tempdir()?;
        let out = self
            .command()
            .args(args)
            .env("GIT_OBJECT_DIRECTORY", scratch.path())
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &objects)
            .output()?;
        match out.status.code() {
            Some(0) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let tree = text.lines().next().unwrap_or_default().trim();
                Ok(MergeOutcome::Clean(tree.parse()?))
            }
            Some(1) => Ok(MergeOutcome::Conflicted),
            _ => Err(failed(&args, &out)),
        }
    }

    /// Reads a file as it was at exactly `commit`.
    ///
    /// # Errors
    /// Fails on an invalid path, or if the path does not exist at that commit.
    pub fn read_file(&self, commit: &CommitSha, path: &str) -> Result<Vec<u8>, GitError> {
        validate_path(path)?;
        let spec = format!("{commit}:{path}");
        let out = self.run(&["cat-file", "blob", &spec])?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(GitError::NotFound {
                commit: commit.clone(),
                path: path.to_owned(),
            })
        }
    }

    /// Paths changed between `base` and `head` (added, modified, deleted).
    ///
    /// # Errors
    /// Fails if either commit is missing.
    pub fn changed_files(
        &self,
        base: &CommitSha,
        head: &CommitSha,
    ) -> Result<Vec<String>, GitError> {
        let raw = self.git(&[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            base.as_str(),
            head.as_str(),
            "--",
        ])?;
        Ok(raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect())
    }

    /// Writes the files of `commit` into the empty directory `dest`, straight
    /// from Git's object store, so the result is exactly that revision and
    /// not the work tree. Only regular files are written: symlinks and
    /// submodules are skipped (they could point outside `dest`), as are files
    /// over `max_file_bytes` and paths that fail validation (P1§33).
    ///
    /// # Errors
    /// Fails if the commit is missing or `dest` cannot be written.
    pub fn export(
        &self,
        commit: &CommitSha,
        dest: &Path,
        max_file_bytes: u64,
    ) -> Result<ExportReport, GitError> {
        let listing = self.git(&["ls-tree", "-r", "-z", "--full-tree", "-l", commit.as_str()])?;
        let mut child = self
            .command()
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));

        let mut report = ExportReport::default();
        for entry in listing.split(|b| *b == 0).filter(|e| !e.is_empty()) {
            let entry = String::from_utf8_lossy(entry);
            // "<mode> <type> <object> <size>\t<path>", size is "-" for submodules.
            let Some((meta, path)) = entry.split_once('\t') else {
                continue;
            };
            let mut parts = meta.split_whitespace();
            let (Some(mode), Some(_kind), Some(object), Some(size)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let skip = |report: &mut ExportReport, why| report.skipped.push((path.to_owned(), why));
            match mode {
                "120000" => skip(&mut report, "symlink"),
                "160000" => skip(&mut report, "submodule"),
                _ if validate_path(path).is_err() => skip(&mut report, "unsafe path"),
                _ if size.parse::<u64>().map_or(true, |n| n > max_file_bytes) => {
                    skip(&mut report, "too large");
                }
                _ => {
                    writeln!(stdin, "{object}")?;
                    stdin.flush()?;
                    let mut header = String::new();
                    stdout.read_line(&mut header)?;
                    let n: usize = header
                        .split_whitespace()
                        .nth(2)
                        .and_then(|n| n.parse().ok())
                        .ok_or_else(|| GitError::Failed {
                            args: "cat-file --batch".into(),
                            stderr: format!("unexpected header {header:?}"),
                        })?;
                    let mut data = vec![0u8; n + 1]; // payload plus trailing newline
                    stdout.read_exact(&mut data)?;
                    data.truncate(n);
                    let target = dest.join(path);
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&target, &data)?;
                    #[cfg(unix)]
                    if mode == "100755" {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
                    }
                    report.files.push(path.to_owned());
                }
            }
        }
        drop(stdin);
        let _ = child.wait();
        Ok(report)
    }

    /// The lines added or modified going from `base` to `head`.
    ///
    /// # Errors
    /// Fails if either commit is missing.
    pub fn changed_lines(
        &self,
        base: &CommitSha,
        head: &CommitSha,
    ) -> Result<ChangedLines, GitError> {
        let raw = self.git(&[
            "-c",
            "core.quotepath=off",
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            base.as_str(),
            head.as_str(),
            "--",
        ])?;
        Ok(parse_changed_lines(&String::from_utf8_lossy(&raw)))
    }

    /// Files renamed or copied-and-removed between `base` and `head`, as
    /// old path -> new path (Git's rename detection, 60% similarity).
    ///
    /// # Errors
    /// Fails if either commit is missing.
    pub fn renamed_files(
        &self,
        base: &CommitSha,
        head: &CommitSha,
    ) -> Result<std::collections::BTreeMap<String, String>, GitError> {
        let raw = self.git(&[
            "diff",
            "--name-status",
            "-z",
            "-M60%",
            "--diff-filter=R",
            base.as_str(),
            head.as_str(),
            "--",
        ])?;
        // With -z each entry is "R<score>\0old\0new\0".
        let mut parts = raw.split(|b| *b == 0).filter(|p| !p.is_empty());
        let mut out = std::collections::BTreeMap::new();
        while let Some(status) = parts.next() {
            if !status.starts_with(b"R") {
                continue;
            }
            let (Some(old), Some(new)) = (parts.next(), parts.next()) else {
                break;
            };
            out.insert(
                String::from_utf8_lossy(old).into_owned(),
                String::from_utf8_lossy(new).into_owned(),
            );
        }
        Ok(out)
    }

    /// The unified diff between two commits.
    ///
    /// # Errors
    /// Fails if either commit is missing.
    pub fn diff(&self, base: &CommitSha, head: &CommitSha) -> Result<String, GitError> {
        let raw = self.git(&[
            "diff",
            "--no-color",
            "--no-ext-diff",
            base.as_str(),
            head.as_str(),
            "--",
        ])?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }
}

fn parse_changed_lines(diff: &str) -> ChangedLines {
    let mut out = ChangedLines::default();
    let mut file: Option<String> = None;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            file = None;
            if rest == "/dev/null" {
                continue; // deleted file: no added lines
            }
            if rest.starts_with('"') {
                out.unparsed_files += 1;
            } else if let Some(p) = rest.strip_prefix("b/") {
                file = Some(p.to_owned());
            }
        } else if let (Some(f), Some(h)) = (&file, line.strip_prefix("@@ ")) {
            // "-a,b +c,d @@": the new-side range is c..c+d (d defaults to 1).
            let Some(new) = h.split_whitespace().find(|t| t.starts_with('+')) else {
                continue;
            };
            let (start, count) = new[1..]
                .split_once(',')
                .map_or((new[1..].to_owned(), "1".to_owned()), |(a, b)| {
                    (a.to_owned(), b.to_owned())
                });
            if let (Ok(s), Ok(c)) = (start.parse::<u32>(), count.parse::<u32>()) {
                out.lines.entry(f.clone()).or_default().extend(s..s + c);
            }
        }
    }
    out
}

fn failed(args: &[&str], out: &Output) -> GitError {
    GitError::Failed {
        args: args.join(" "),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    }
}

/// Rejects paths that could escape the repository tree.
fn validate_path(path: &str) -> Result<(), GitError> {
    let bad = path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.split('/').any(|c| c == ".." || c == ".");
    if bad {
        Err(GitError::InvalidPath(path.to_owned()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;

/// The directory to trust for Git's ownership check: the working tree that
/// contains `dir`, or `dir` itself for a bare repository.
fn repository_root(dir: &Path) -> PathBuf {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    dir.ancestors()
        .find(|d| d.join(".git").exists())
        .map_or_else(|| dir.clone(), Path::to_path_buf)
}

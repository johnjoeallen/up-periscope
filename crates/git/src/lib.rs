//! Revision-pinned, read-only Git access (P1§3, P1§16, P2§19).
//!
//! Wraps the `git` CLI. Safety properties:
//! - Reads of file content take a full [`CommitSha`], never a ref name, so
//!   what is read cannot drift to another branch or a newer commit.
//! - User-supplied refs are only accepted through [`Repo::resolve`], which
//!   rejects option-like input and passes `--end-of-options`.
//! - Paths are validated: no absolute paths, `..`, or NUL bytes.
//! - Every command runs with a scrubbed config and no prompts or pagers.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

#[derive(Debug, Clone)]
pub struct Repo {
    dir: PathBuf,
}

impl Repo {
    /// Opens the repository at `dir` (a work tree or a bare repository).
    ///
    /// # Errors
    /// Fails if `dir` is not a Git repository.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, GitError> {
        let repo = Self { dir: dir.into() };
        repo.git(&["rev-parse", "--git-dir"])?;
        Ok(repo)
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn run(&self, args: &[&str]) -> Result<Output, GitError> {
        Ok(Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "core.pager=cat", "-c", "protocol.ext.allow=never"])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .output()?)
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
        let out = self.run(&args)?;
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

use core_model::Category;

use crate::Language;

/// Where an engine writes its results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Stdout,
    /// A file whose path replaces `{output}` in the arguments.
    File,
}

/// How to turn an engine's output into findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parser {
    Sarif,
    ShellcheckJson,
}

/// A declared analysis engine: capabilities plus how to invoke it (P1§5).
///
/// Argument placeholders: `{root}` is the repository checkout, `{output}` is
/// the result file (for [`OutputMode::File`]) and `{files}` expands to the
/// matching files, one argument each.
#[derive(Debug, Clone)]
pub struct EngineDef {
    pub id: String,
    pub program: String,
    pub args: Vec<String>,
    pub version_args: Vec<String>,
    /// The version this wrapper was verified against. A different version is
    /// still run, but the run carries a warning: tools change what they
    /// report between releases, and an unverified version must not look like
    /// a verified one.
    pub tested_version: Option<String>,
    pub output: OutputMode,
    pub parser: Parser,
    /// Exit codes that mean "ran successfully" (many linters exit 1 when they
    /// find something). Any other code is a failure.
    pub ok_exit_codes: Vec<i32>,
    /// Empty means language-independent.
    pub languages: Vec<Language>,
    /// For engines that take explicit files: only files with these
    /// extensions are passed, and the engine is skipped if there are none.
    pub file_extensions: Vec<String>,
    pub categories: Vec<Category>,
    pub requires_build: bool,
    pub requires_whole_project: bool,
    pub supports_incremental: bool,
}

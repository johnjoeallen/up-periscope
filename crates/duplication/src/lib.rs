//! Native code duplication detection (P1§12).
//!
//! Tokens come from Tree-sitter with comments removed, so whitespace,
//! formatting and comment differences never hide a clone. Two modes:
//!
//! * [`Mode::Exact`] compares token text.
//! * [`Mode::Normalised`] abstracts identifiers and literals, so clones with
//!   renamed variables or changed constants are found too.
//!
//! Definitions (also in `docs/metrics.md`): a *duplicated line* is a line
//! holding at least one token of a duplicated block; *density* is duplicated
//! lines divided by code lines.

mod detect;
mod glob;

pub use detect::{detect, Block, Group, Mode, Options, Report, SourceFile, Unanalysed};
pub use glob::matches as glob_matches;

#[cfg(test)]
mod tests;

//! Syntactic structure and metrics via Tree-sitter (P1§10–11).
//!
//! Everything here is *syntactic*: symbols and complexity come from parse
//! trees, not from a compiler, and are never presented as semantic facts
//! (P1§11). Metric definitions are in `docs/metrics.md`.

mod analyse;
mod lang;
mod lines;

pub use analyse::{
    analyse, FileStructure, FunctionKind, FunctionMetrics, StructureError, TypeInfo,
};
pub use lines::LineCounts;

#[cfg(test)]
mod tests;

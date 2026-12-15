//! SARIF 2.1.0 interchange (P1§7). Import never drops data silently: any
//! result that cannot be converted is reported in [`ImportReport::issues`].

mod export;
mod import;

pub use export::{export, export_with_suppressions, SarifSuppression};
pub use import::{import, ImportIssue, ImportOptions, ImportReport};

#[derive(Debug, thiserror::Error)]
pub enum SarifError {
    #[error("not valid SARIF JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported SARIF version {0:?}; only 2.1.0 is supported")]
    Version(String),
}

#[cfg(test)]
mod tests;

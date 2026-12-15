use std::collections::BTreeSet;

pub use core_model::Language;

/// Languages present in a list of repository-relative paths, by file name.
#[must_use]
pub fn detect_languages<S: AsRef<str>>(files: &[S]) -> BTreeSet<Language> {
    files
        .iter()
        .filter_map(|f| Language::of_path(f.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_by_extension_and_name() {
        let l = detect_languages(&[
            "a/b.py",
            "x.SH",
            "Dockerfile",
            "svc/Dockerfile.dev",
            "README",
        ]);
        assert_eq!(
            l.into_iter().collect::<Vec<_>>(),
            [Language::Python, Language::Shell, Language::Dockerfile]
        );
    }
}

use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Language {
    Python,
    Shell,
    JavaScript,
    TypeScript,
    Java,
    Kotlin,
    Go,
    Rust,
    C,
    Cpp,
    CSharp,
    Php,
    Ruby,
    Sql,
    Dockerfile,
    Terraform,
}

impl Language {
    fn of(path: &str) -> Option<Self> {
        let name = path.rsplit('/').next().unwrap_or(path);
        if name == "Dockerfile" || name.starts_with("Dockerfile.") || name.ends_with(".dockerfile")
        {
            return Some(Self::Dockerfile);
        }
        let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
        Some(match ext.as_str() {
            "py" | "pyi" => Self::Python,
            "sh" | "bash" | "zsh" | "ksh" => Self::Shell,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "go" => Self::Go,
            "rs" => Self::Rust,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" => Self::Cpp,
            "cs" => Self::CSharp,
            "php" => Self::Php,
            "rb" => Self::Ruby,
            "sql" => Self::Sql,
            "tf" | "tfvars" => Self::Terraform,
            _ => return None,
        })
    }
}

/// Languages present in a list of repository-relative paths, by file name.
#[must_use]
pub fn detect_languages<S: AsRef<str>>(files: &[S]) -> BTreeSet<Language> {
    files
        .iter()
        .filter_map(|f| Language::of(f.as_ref()))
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

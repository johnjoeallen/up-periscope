/// Minimal glob used for exclusion patterns: `*` matches any run of characters (including `/`), `?` one
/// character; everything else is literal.
#[must_use]
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::glob_matches as matches;

    #[test]
    fn globs() {
        assert!(matches("vendor/*", "vendor/a/b.py"));
        assert!(matches("*_pb2.py", "x/y_pb2.py"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("*.py", "a.rs"));
        assert!(matches("*", ""));
        assert!(!matches("a", "ab"));
    }
}

use core_model::Language;

use crate::{analyse, FunctionKind, StructureError};

fn f(lang: Language, src: &str, name: &str) -> crate::FunctionMetrics {
    let s = analyse(lang, src).unwrap();
    assert!(!s.has_syntax_errors, "snippet has syntax errors:\n{src}");
    s.functions
        .into_iter()
        .find(|m| m.name == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

// ---- lines -----------------------------------------------------------------

#[test]
fn line_counts_partition_the_file() {
    let src = "# header\n\nx = 1  # trailing\n\"\"\"doc\n\nstring\"\"\"\n";
    let s = analyse(Language::Python, src).unwrap();
    let l = s.lines;
    assert_eq!(l.total, 6);
    assert_eq!(l.code + l.comment + l.blank, l.total);
    assert_eq!(l.comment, 1, "only the header is comment-only");
    assert_eq!(l.blank, 1);
    assert_eq!(
        l.code, 4,
        "trailing comments and multi-line strings are code"
    );
}

#[test]
fn block_comments_count_every_line() {
    let src = "/* a\n\n b */\nfn main() {}\n";
    let l = analyse(Language::Rust, src).unwrap().lines;
    assert_eq!((l.total, l.comment, l.code, l.blank), (4, 3, 1, 0));
}

#[test]
fn empty_source_has_no_lines() {
    let s = analyse(Language::Go, "").unwrap();
    assert_eq!(s.lines.total, 0);
    assert!(s.functions.is_empty());
}

// ---- python ----------------------------------------------------------------

const PY: &str = "\
def simple(a, b):
    return a + b

def branchy(x, y):
    if x > 0:
        for i in range(x):
            if i % 2 == 0 and y:
                print(i)
    elif x < 0:
        return -1
    else:
        return 0
    return y or x

class C:
    def method(self, p):
        try:
            return p
        except ValueError:
            return None

def outer():
    def inner(z):
        if z:
            return 1
    return inner
";

#[test]
fn python_complexity() {
    let m = f(Language::Python, PY, "simple");
    assert_eq!(
        (m.cyclomatic, m.cognitive, m.max_nesting, m.params),
        (1, 0, 0, 2)
    );

    let m = f(Language::Python, PY, "branchy");
    // cyclomatic: 1 + if, for, if, and, elif, or = 7
    assert_eq!(m.cyclomatic, 7);
    // cognitive: if(+1) for(+2) if(+3) and(+1) elif(+1) else(+1) or(+1) = 10
    assert_eq!(m.cognitive, 10);
    assert_eq!(m.max_nesting, 3);
    assert_eq!(m.params, 2);
}

#[test]
fn python_methods_and_nested_functions_are_separate() {
    let s = analyse(Language::Python, PY).unwrap();
    let m = s.functions.iter().find(|m| m.name == "method").unwrap();
    assert_eq!(m.kind, FunctionKind::Method);
    assert_eq!(m.qualified_name, "C.method");
    assert_eq!((m.cyclomatic, m.cognitive), (2, 1));
    assert_eq!(s.types.len(), 1);
    assert_eq!(s.types[0].qualified_name, "C");

    let outer = s.functions.iter().find(|m| m.name == "outer").unwrap();
    assert_eq!(
        outer.cyclomatic, 1,
        "inner's branches do not count towards outer"
    );
    let inner = s.functions.iter().find(|m| m.name == "inner").unwrap();
    assert_eq!(inner.qualified_name, "outer.inner");
    assert_eq!(inner.kind, FunctionKind::Function);
    assert_eq!(inner.cyclomatic, 2);
}

#[test]
fn logical_operator_runs_count_once_cognitively() {
    let src = "def g(a, b, c, d):\n    return a and b and c or d\n";
    let m = f(Language::Python, src, "g");
    assert_eq!(m.cyclomatic, 4, "three operators");
    assert_eq!(m.cognitive, 2, "a-and-b-and-c is one run, then or");
}

// ---- rust ------------------------------------------------------------------

const RS: &str = "\
fn plain(a: i32) -> i32 { a }

fn many(x: Option<i32>, v: &[i32]) -> i32 {
    let mut t = 0;
    for i in v {
        if *i > 0 && t < 100 {
            t += i;
        } else if *i < -5 {
            t -= 1;
        } else {
            t = 0;
        }
    }
    match x {
        Some(n) => t + n,
        None => t,
    }
}

struct S;
impl S {
    fn m(&self) -> i32 { 1 }
}
";

#[test]
fn rust_complexity() {
    let m = f(Language::Rust, RS, "plain");
    assert_eq!((m.cyclomatic, m.cognitive, m.params), (1, 0, 1));

    let m = f(Language::Rust, RS, "many");
    // cyclomatic: 1 + for, if, &&, else-if, 2 match arms = 7
    assert_eq!(m.cyclomatic, 7);
    // cognitive: for(+1) if(+2) &&(+1) else-if(+1) else(+1) match(+1) = 7
    assert_eq!(m.cognitive, 7);
    assert_eq!(m.max_nesting, 2);
    assert_eq!(m.params, 2);
}

#[test]
fn rust_impl_methods() {
    let s = analyse(Language::Rust, RS).unwrap();
    let m = s.functions.iter().find(|m| m.name == "m").unwrap();
    assert_eq!(m.kind, FunctionKind::Method);
    assert_eq!(m.qualified_name, "S.m");
    assert_eq!(m.params, 1, "self counts as a parameter");
    assert_eq!(
        s.types.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["S"],
        "impl blocks are not types"
    );
}

#[test]
fn rust_closures_count_towards_the_enclosing_function() {
    let src = "fn c(v: Vec<i32>) -> usize {\n    v.iter().filter(|x| { if **x > 0 { true } else { false } }).count()\n}\n";
    let m = f(Language::Rust, src, "c");
    assert_eq!(m.cyclomatic, 2);
    assert_eq!(m.cognitive, 3, "if at nesting 1 (+2) and else (+1)");
}

// ---- javascript ------------------------------------------------------------

const JS: &str = "\
function plain(a) { return a; }

function sw(x, y) {
  switch (x) {
    case 1: return 1;
    case 2: return 2;
    default: return 0;
  }
}

const arrow = (a, b) => a > b ? a : b;

class K {
  m(q) {
    if (q) { return 1; } else if (q === 2) { return 2; } else { return 3; }
  }
}

function cb(xs) {
  return xs.map(x => { if (x) { return 1; } return 0; });
}
";

#[test]
fn javascript_complexity() {
    assert_eq!(f(Language::JavaScript, JS, "plain").cyclomatic, 1);

    let m = f(Language::JavaScript, JS, "sw");
    assert_eq!(m.cyclomatic, 3, "two cases, default is free");
    assert_eq!(m.cognitive, 1, "one switch");

    let m = f(Language::JavaScript, JS, "arrow");
    assert_eq!(
        (m.cyclomatic, m.cognitive, m.params),
        (2, 1, 2),
        "named by its variable"
    );

    let m = f(Language::JavaScript, JS, "m");
    assert_eq!(m.kind, FunctionKind::Method);
    assert_eq!(m.qualified_name, "K.m");
    assert_eq!((m.cyclomatic, m.cognitive), (3, 3), "if, else-if, else");
}

#[test]
fn javascript_anonymous_callbacks_count_towards_the_caller() {
    let m = f(Language::JavaScript, JS, "cb");
    assert_eq!(m.cyclomatic, 2);
    assert_eq!(
        m.cognitive, 2,
        "the if sits one level deep inside the callback"
    );
}

// ---- go --------------------------------------------------------------------

const GO: &str = "\
package p

func plain(a int) int { return a }

func g(xs []int, ok bool) int {
	t := 0
	for _, x := range xs {
		if x > 0 && ok {
			t += x
		} else if x < 0 {
			t--
		} else {
			t = 0
		}
	}
	switch t {
	case 1:
		return 1
	case 2:
		return 2
	default:
		return 0
	}
}

type T struct{}

func (T) M(a int, b int) int { return a }
";

#[test]
fn go_complexity() {
    assert_eq!(f(Language::Go, GO, "plain").cyclomatic, 1);
    let m = f(Language::Go, GO, "g");
    // cyclomatic: 1 + for, if, &&, else-if, 2 cases = 7
    assert_eq!(m.cyclomatic, 7);
    // cognitive: for(+1) if(+2) &&(+1) else-if(+1) else(+1) switch(+1) = 7
    assert_eq!(m.cognitive, 7);
    let m = f(Language::Go, GO, "M");
    assert_eq!(m.params, 2);
}

// ---- java ------------------------------------------------------------------

const JAVA: &str = "\
class A {
  int plain(int a) { return a; }

  int j(int x, boolean ok) {
    int t = 0;
    for (int i = 0; i < x; i++) {
      if (i > 0 && ok) {
        t += i;
      } else if (i < 0) {
        t--;
      } else {
        t = 0;
      }
    }
    switch (t) {
      case 1: return 1;
      case 2: return 2;
      default: return 0;
    }
  }
}
";

#[test]
fn java_complexity() {
    let m = f(Language::Java, JAVA, "plain");
    assert_eq!((m.cyclomatic, m.kind), (1, FunctionKind::Method));
    let m = f(Language::Java, JAVA, "j");
    // cyclomatic: 1 + for, if, &&, else-if, 2 cases = 7 (default is free)
    assert_eq!(m.cyclomatic, 7);
    assert_eq!(m.cognitive, 7);
    assert_eq!(m.qualified_name, "A.j");
}

// ---- failure modes ---------------------------------------------------------

#[test]
fn syntax_errors_are_flagged_not_hidden() {
    let s = analyse(Language::Python, "def broken(:\n    pass\n").unwrap();
    assert!(s.has_syntax_errors);
}

#[test]
fn unsupported_and_pathological_inputs_are_errors() {
    assert_eq!(
        analyse(Language::Sql, "select 1").unwrap_err(),
        StructureError::Unsupported(Language::Sql)
    );
    let deep = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    assert_eq!(
        analyse(Language::Python, &deep).unwrap_err(),
        StructureError::TooDeep
    );
}

#[test]
fn function_line_spans() {
    let m = f(Language::Python, PY, "simple");
    assert_eq!((m.start_line, m.end_line, m.lines), (1, 2, 2));
}

// ---- tokens ----------------------------------------------------------------

#[test]
fn tokens_skip_comments_and_keep_order_and_lines() {
    let src = "x = 1  # note\n# whole line\ny = x + 2\n";
    let t = crate::tokenise(Language::Python, src).unwrap();
    let texts: Vec<_> = t.iter().map(|k| &src[k.start_byte..k.end_byte]).collect();
    assert_eq!(texts, ["x", "=", "1", "y", "=", "x", "+", "2"]);
    assert_eq!(t[0].start_line, 1);
    assert_eq!(t[3].start_line, 3);
    assert!(t[0].is_identifier() && !t[0].is_literal());
    assert!(t[2].is_literal());
}

#[test]
fn tokenise_rejects_unsupported_languages() {
    assert!(crate::tokenise(Language::Sql, "select 1").is_err());
}

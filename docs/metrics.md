# Metric definitions

These are the definitions the platform implements (P1§10). All structural
metrics are **syntactic**: they come from Tree-sitter parse trees, not from a
compiler, so they describe what the source text says and never claim
compiler-verified semantics.

A metric that cannot be computed is **unavailable**, never zero. Unsupported
languages, files over 10 MiB and pathologically deep syntax trees are errors
the caller records as unavailable. A file with syntax errors is still measured
but flagged `has_syntax_errors`; its numbers are best-effort.

Supported languages: Python, Rust, JavaScript, Go, Java.

## Lines

Every physical line is exactly one of **code**, **comment** or **blank**, so
`code + comment + blank = total`.

- **code**: the line contains at least one non-comment token. This includes
  lines inside multi-line strings (and Python docstrings) and lines with a
  trailing comment.
- **comment**: the line holds only comment text, including every line of a
  block comment.
- **blank**: the line is empty or whitespace.

## Cyclomatic complexity

`1 + the number of decision points` in the function. Decision points:

| Language | Counted |
|---|---|
| all | each `&&`/`||` (Python `and`/`or`, JavaScript also `??`), each conditional expression / ternary |
| Python | `if`, `elif`, `for`, `while`, `except`, `case` |
| Rust | `if` (including `if let`), `while`, `for`, `loop`, each `match` arm |
| JavaScript | `if`, `for`, `for-in/of`, `while`, `do`, each `case` (not `default`), `catch` |
| Go | `if`, `for`, each `case` (expression, type, select; not `default`) |
| Java | `if`, `for`, enhanced `for`, `while`, `do`, `catch`, each `case` (not `default`) |

`else`, `finally` and `default` are not decision points.

## Cognitive complexity

An approximation of the SonarSource cognitive complexity specification:

- **+1 plus the current nesting level** for each `if`, loop, `switch`/`match`,
  `catch`/`except` and conditional expression.
- **+1, no nesting penalty** for each `else if`/`elif` and for each plain `else`.
- **+1 for each run of the same logical operator**: `a && b && c` is one,
  `a && b || c` is two.
- Closures, lambdas and anonymous callbacks add one nesting level to what they
  contain but nothing themselves.

Not implemented: the recursion increment and labelled `break`/`continue`/`goto`.

## Nesting depth

The deepest nesting of control structures in a function. A function with no
control flow has depth 0; an `if` inside a `for` inside the function has depth 2.
An `else if` does not deepen nesting.

## Functions, methods and types

- A **function** is a named function-like node. A **method** is one defined
  directly inside a class, struct, `impl`, trait or interface. Functions nested
  inside another function are functions, not methods.
- Qualified names join the enclosing names with `.` (`C.method`, `outer.inner`).
  Rust `impl` blocks name their target type but are not themselves types.
- JavaScript arrow and function expressions take the name of the variable,
  property or assignment target they are bound to. Unbound ones are anonymous.
- **Anonymous** functions (lambdas, callbacks, Go function literals, Rust
  closures) have no entry of their own: their complexity is added to the
  enclosing function. **Named nested functions** have their own entry and are
  *not* added to the enclosing function.
- **Size** is the number of physical lines the function spans, from its first
  to last line.
- **Parameters** is the number of declared parameters, including `self` and
  receivers declared in the parameter list. Go method receivers are not counted.

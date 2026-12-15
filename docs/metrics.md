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

## The metric snapshot

Every analysis produces one immutable **snapshot**: a map from metric name to
a value or *unavailable*, plus `definitions_version` (currently 1) and whether
the analysis was complete. Quality gates read the snapshot and nothing else.
An incomplete snapshot's numbers may be missing contributions.

| Metric | Meaning |
|---|---|
| `source.files` / `source.files.analysed` | files in the revision / files measured structurally |
| `source.lines`, `.comment`, `.blank`, `.total` | line counts over analysed files (`source.lines` is code lines) |
| `source.functions`, `source.classes` | counts over analysed files |
| `complexity.cyclomatic.total` / `.max` | sum / largest per function |
| `complexity.cognitive.total` / `.max` | sum / largest per function |
| `complexity.nesting.max`, `function.size.max`, `function.params.max` | largest over all functions |
| `duplication.density` / `.lines` / `.groups` | see Duplication |
| `coverage.line` / `.branch` / `.function` | see Coverage; unavailable without a report |
| `coverage.new_code` | coverage of changed executable lines; only for scans with `--base` |
| `findings.total`, `.critical`, `.high`, `.medium`, `.low`, `.info` | *active* findings by normalised severity (suppressed ones excluded) |
| `findings.suppressed`, `suppressions.expired`, `suppressions.unused`, `suppressions.refused` | only with suppressions; `refused` counts entries policy does not allow. See `docs/fingerprints.md` |
| `findings.new` (and `.new.critical` … `.new.info`) | findings introduced or reopened relative to the baseline |
| `findings.worsened`, `.affected`, `.existing`, `.resolved` | see `docs/fingerprints.md`; `worsened` is not counted in `findings.new` |

The `findings.new*`, `.worsened`, `.affected`, `.existing` and `.resolved`
metrics exist only when a baseline was requested or implied. If the baseline
was unusable they are *unavailable*; without a baseline they are absent.

Structural metrics cover only languages with a parser; files in other
languages count in `source.files` but not in `source.files.analysed`. If no
file could be measured, structural metrics are unavailable, not zero. A file
that cannot be measured (unreadable, too large, too deeply nested) makes the
analysis incomplete. Files matching `--exclude` globs are left out of
structural metrics and duplication (engines still scan them).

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

## Duplication

Token-based, over Tree-sitter tokens with comments removed, so whitespace,
formatting and comment differences never hide a clone.

- **Exact** mode compares token text. **Normalised** mode (the default)
  abstracts identifiers and literals, so renamed variables and changed
  constants still match.
- A **duplicated block** is a run of at least `min_tokens` tokens (default 100)
  spanning at least `min_lines` lines (default 10) that occurs at least twice,
  within one file or across files and modules. Blocks that are copies of one
  another form a **group**; every participating location is reported.
- A **duplicated line** is a line holding at least one token of a duplicated
  block. **Density** is duplicated lines divided by code lines, as a
  percentage.
- Overlapping repeats within one file (periodic code) are not reported.
- Files matching an exclusion glob (generated or third-party code) are
  skipped and listed. Files with no parser are skipped and listed; neither
  makes the result incomplete.
- A file that cannot be tokenised (too large, too deeply nested) makes the
  result **incomplete**: it may hold duplication that was not found.
- A window repeated more than `max_occurrences` times (default 32) is sampled
  with one occurrence per file, which still finds clones between files but not
  every pair. The result is then flagged **truncated** and incomplete.
- Density is **unavailable** (not zero) when there are no code lines or the
  result is incomplete.
- Detection is purely syntactic: it does not know whether two blocks are
  semantically equivalent.

## Coverage

Coverage is ingested from reports produced by other tools: LCOV, Cobertura,
JaCoCo (XML) and Go cover profiles. The format is detected from the content.
XML is parsed without expanding entities or fetching DTDs.

- **Line coverage**: covered executable lines / executable lines. A line is
  executable if the report lists it; it is covered if its hit count is above
  zero. **Function coverage**: functions with a hit count above zero / functions
  the report lists. **Branch coverage**: covered branches / branches.
- Percentages are always computed from summed totals across all files, never by
  averaging per-file or per-module percentages.
- A kind of coverage the report does not carry (for example branches in an LCOV
  file without `BRDA` records) is **unavailable**, not 0%.
- **Merging** reports adds line and function hit counts, so combining unit and
  integration runs of one revision gives their union. Branch identities cannot
  be compared between tools, so merged branch coverage takes the larger
  observation per line: a lower bound, never an overstatement.
- **Go profiles** record statement blocks; every line a block spans takes the
  block's count, and a line shared by several blocks takes the largest.
- **New-code coverage** is the coverage of the changed executable lines only;
  changed lines that are not executable are ignored. It is unavailable when no
  changed line is executable.
- A report that cannot be parsed, or is truncated, is an error, never an empty
  successful result.

### Validation against the analysed revision

Report paths are mapped onto the revision's files (exact match, then the
longest repository path that is a suffix of an absolute report path, then a
unique file whose path ends with the report's relative path, as for Java
packages). A report is **inconsistent** if it names a file that is not in the
revision, a path that fits several files, or a line number past the end of the
file (generated from different source). Only matched, in-range files are kept,
and every problem is listed rather than ignored.

Coverage is measured over the files a report lists. Source files that no report
mentions are not counted as uncovered; a policy that needs that must supply the
list of files that should have coverage.

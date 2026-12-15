# Finding fingerprints and matching

A finding's **fingerprint** is its identity across revisions (P1§8). Line
numbers and file paths change constantly, so they are not part of it.

## What a fingerprint contains

- `id`: a hash of the algorithm version, the engine, the rule and the *flagged
  code*. The flagged code is the Tree-sitter tokens (kind and text, comments
  excluded) overlapping the finding's lines, so reformatting, comments and
  line shifts do not change it. For languages without a parser it is the
  whitespace-normalised text of the flagged lines. For a finding with no
  location (for example a dependency vulnerability) it is the finding's title.
  Flagged ranges longer than 200 lines are cut at 200.
- `context`: a hash of the eight tokens either side of the flagged code. Used
  only to tell apart identical findings.
- `symbol`: the innermost enclosing function or type (`Svc.run`), when known.
- `path`, `line`: where the finding is *now*. Used for matching, not identity.
- `basis`: `tokens`, `text` or `no_location`, the strength of the evidence.

The `id` is also exported in SARIF as `partialFingerprints["periscope/v1"]`.
Fingerprints of different algorithm versions never compare equal.

## Matching two analyses

Findings of an earlier and a later analysis are paired in tiers, each using
only what earlier tiers left over:

| Tier | Same | Result |
|---|---|---|
| 1 | `id`, file and symbol | **confirmed**, `exact` |
| 2 | `id`, one finding on each side | **confirmed**, `moved` (file moved, or method relocated) |
| 3 | `id`, several on a side | **confirmed**, `by_context` where the surroundings agree; the rest **uncertain**, `ambiguous` |
| 4 | engine, rule, file and symbol, but edited code | **uncertain**, `edited_code` |

A renamed file is treated as the same file when the caller supplies Git's
rename map (`Repo::renamed_files`), which turns tier 2 into tier 1.

What is left over is **new** (only in the later analysis) or **gone** (only in
the earlier one, i.e. resolved).

*Confirmed* matches rest on identical flagged code. *Uncertain* matches are a
best guess and are always reported as such; a caller must not use them to
carry a suppression or approval forward as if the identity were established.

## Limits

- A finding whose code was both edited and moved to another file is reported as
  gone plus new.
- Identical findings in one scope cannot be told apart; which one a match pairs
  with is arbitrary, though the counts are right.
- A finding in a file that could not be read gets `no_location` identity from
  its title, which is weak.

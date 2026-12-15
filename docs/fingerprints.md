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

## Lifecycle and new code

`classify` compares the findings of a **baseline** with the current ones and
labels every current finding:

| Origin | Meaning |
|---|---|
| `introduced` | not in the baseline |
| `reopened` | not in the baseline, but *confirmed*-matches a finding resolved earlier |
| `worsened` | in the baseline with a lower severity |
| `affected` | in the baseline, and a changed line is within the finding's range |
| `existing` | in the baseline, and not touched by a changed line |

Baseline findings with no counterpart are **resolved**. Every classified
finding also says how it was matched (`confirmed` or `uncertain`) and its
`touch`: `lines`, `file` (the file changed, but not those lines), `none`, or
`unknown` (no diff available).

A finding outside the changed lines is **not** treated as harmless: a change
elsewhere can alter callers, contracts or configuration, which is why `touch`
is reported instead of being used to hide findings. Gates decide what to do
with `existing` findings in changed files.

### Baselines in `periscope scan`

| Flag | Baseline |
|---|---|
| (with `--base`) | the merge base, scanned with the same engines |
| `--baseline-ref REV` | any branch, tag or commit, scanned with the same engines |
| `--baseline-report FILE` | the findings of a saved JSON report |
| `--no-baseline` | none |

If the baseline's findings are incomplete (an engine failed or timed out on
it), or the report cannot be read, or its fingerprints are missing or of a
different version, `scan` does not guess: an unreadable report is an
execution error, and an incomplete baseline makes the analysis incomplete with
the new / existing metrics **unavailable**. Calling everything "new" because
the baseline was missing results would be wrong in the other direction too.

Not yet implemented: previous successful analysis, previous release, a
configured date, suppressions and accepted / false-positive states. Those need
stored history (Phase 6) or the suppression model, which is the next slice.

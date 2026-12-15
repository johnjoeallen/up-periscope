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

Not yet implemented: previous successful analysis, previous release and a
configured date. They need stored history, which arrives with the server
(Phase 6). `reopened` is reachable through the library only until then.

## Suppressions

`periscope scan --suppressions FILE` reads accepted findings, false positives
and other suppressions:

```json
{ "suppressions": [ {
    "fingerprint": "0123456789abcdef0123456789abcdef",
    "status": "false_positive",
    "justification": "generated parser; reviewed in SEC-123",
    "author": "ann",
    "created": "2026-01-10",
    "expires": "2026-06-30",
    "scope": "legacy/*"
} ] }
```

- `fingerprint` is the finding's id: the `fp:` value in the terminal report, or
  `findings[].fingerprint.id` in the JSON report.
- `status`: `accepted`, `false_positive`, `suppressed` or `under_review`.
  The first three take the finding out of the active counts. `under_review`
  records the decision in progress, and the finding still counts.
- `justification` (at least 10 characters), `author` and `created` are
  required. `expires` (the last day it applies) and `scope` (a path glob) are
  optional. An entry without `expires` never expires, and the report says how
  many applied suppressions are like that.
- Unknown fields are rejected, so a misspelt `expires` cannot silently mean
  "forever". Any invalid entry rejects the whole file (exit code 2) instead of
  being half-applied.

A suppression matches by fingerprint id, so it follows the finding through
moves and reformatting, and **ends when the flagged code is edited** (the id
changes). Edited-code matches in the lifecycle are only uncertain, and are
never allowed to carry a suppression over.

Suppressed findings are never deleted. They stay in every report, tagged with
the decision; SARIF output carries them with a `suppressions` entry (kind
`external`). `findings.*` and `findings.new*` count only active findings;
`findings.suppressed` counts the rest. The report also lists:

- **expired** suppressions, whose finding counts again;
- **unused** suppressions that match nothing (the finding was fixed or its
  code changed), which should be removed;
- **overlapping** suppressions for one finding (the first listed applies);
- the SHA-256 of the suppressions file and the date expiry was judged on, so a
  change to the list is visible.

### Writing one

```
periscope scan --head my-branch --format json --output report.json    # find the fingerprint
periscope suppress --fingerprint 0123456789abcdef0123456789abcdef \
    --status false-positive --justification "generated parser; reviewed in SEC-123" \
    --expires 2026-06-30 --scope 'legacy/*' --report report.json
```

`suppress` appends one entry to `.periscope/suppressions.json` (or `--file`),
filling in today's date and, unless `--author` is given, `git config user.name`.
It writes nothing unless the whole result is valid: a bad field, a duplicate of
a live entry with the same scope, a file that is not a suppressions file, or
something policy forbids are all errors (exit code 2) and leave the file as it
was. With `--report` it looks the finding up, so a fingerprint that matches
nothing is caught and the category and severity limits below are checked.

Commit the file. Under a quality gate it takes effect once it is on the
**target** branch, and a pull request that changes `.periscope/` needs review.

### What may be suppressed

Policy limits it, in the `suppressions` section of `.periscope/repo.yaml` or the
organisation policy:

```yaml
suppressions:
  require-expiry: true          # every suppression must say when it ends
  max-lifetime-days: 90         # and not more than this long after it was created
  never-suppress:
    categories: [secret, security_vulnerability]
    severities: [critical]
```

The organisation's limits are floors. A repository may require a shorter
lifetime or forbid more, never less; a repository policy that loosens them is
not trusted (the organisation's limits apply and a person must review).

A suppression policy forbids is **refused**, not an error: the finding keeps
counting, and the report lists it as `REFUSED` with the reason. It is counted in
`suppressions.refused`. Limits apply in scans that have a policy, which today
means pull-request scans.

What is *not* enforced yet: **who** may add a suppression. For the Git file that
is the review of the pull request that changes `.periscope/` (require reviewers
on that path in your Git provider). Approval inside Periscope is part of the
server work (see `PLAN.md`).

# Contributing

up-periscope ships as a single binary, `periscope`, built from the Cargo workspace in `crates/`.

## Workflow

- `main` is protected and always green. Everything lands by pull request.
- Work on a short-lived branch off `main`, and keep each PR to one slice of the work in [PLAN.md](PLAN.md).
  Branch names carry the phase: `phase1/…`, `docs/…`, `ci/…`, `fix/…`.
- PRs are squash-merged and the branch is deleted afterwards.

## Before you push

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs the same checks with `docker build --target check .`.

## Principles

- A failed, missing or incomplete analysis is never reported as success. Make "unavailable" and "zero" distinct values.
- Quality gates read immutable analysis snapshots only, never time-series values.
- New dependencies must have a licence compatible with Apache-2.0.

## Licence

By contributing you agree your work is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).

# The analysers

`periscope scan` drives three open-source tools. They are not bundled in the
binary: each must be installed on the machine that runs the scan. A missing one
shows as `unavailable` in the report and makes the scan incomplete (exit 3),
never "no findings".

| Tool | Finds | Pinned version | Debian |
|---|---|---|---|
| gitleaks | committed secrets | 8.24.2 | 8.16.0 (older than the pin) |
| ruff | Python problems | 0.17.7 | not packaged |
| shellcheck | shell script problems | 0.10.0 | 0.10.0 |

## Installing locally

```
scripts/install-tools.sh            # into ~/.local/bin
scripts/install-tools.sh --force    # also replace a copy you installed yourself
scripts/uninstall-tools.sh
```

- Linux x86_64 only for now. It needs `curl`, `tar`, `xz` and `sha256sum`.
- Every download is checked against its SHA-256 in `scripts/tools.env` before
  anything is installed. gitleaks and ruff publish their checksums and the pins
  match; ShellCheck publishes none, so its pin was recorded when the version
  was chosen.
- It will not overwrite a tool it did not install unless you pass `--force`.
- Re-running is safe: tools already at the pinned version are left alone.
- What it installed is recorded in `~/.local/share/periscope-tools/installed`.
  `uninstall-tools.sh` removes exactly those files, and leaves any you have
  changed since.
- `PERISCOPE_BIN_DIR` and `XDG_DATA_HOME` change the locations.
- If `~/.local/bin` is not on your `PATH`, or another copy comes earlier, the
  script says so.

The Docker `engines` stage installs the same pinned versions for CI, and the
`scan` stage is the image to run scans in: `docker build --target scan -t periscope-scan .`
(see [the CI example](ci-example.md)).

## Versions

Each wrapper records the version it was verified against. If the installed tool
is a different version, the scan still runs it and the engine line carries a
warning:

```
  shellcheck   performed  [0 finding(s), 30 ms, 0.9.0]
    warning: shellcheck 0.9.0 was not verified; this release was tested with 0.10.0. Results may differ.
```

A warning does not make the analysis incomplete or change a gate verdict. It is
also in the JSON report (`engines[].warnings`). Tools change what they report
between releases, so an unverified version should be visible, not silent.

The versions are pinned in three places (`scripts/tools.env`, the `Dockerfile`
and `crates/engines/src/builtin.rs`), and a test fails if they disagree.

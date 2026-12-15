# Running a pull-request scan in CI (example)

> **Untested on a Forgejo runner.** Each step is something the repository's own
> `engines` Docker stage already does, but this exact workflow has not been run.
> Treat it as a starting point.

The `engines` stage of the `Dockerfile` produces an image with `periscope`,
`git`, gitleaks, ruff and shellcheck installed, which is what a scan needs.

```yaml
name: periscope
on:
  pull_request:

jobs:
  scan:
    runs-on: docker-cli
    steps:
      - name: Prepare job tools
        run: apk add --no-cache nodejs git

      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # the merge base needs history

      - name: Fetch the target branch
        run: git fetch origin "${{ github.base_ref }}:refs/remotes/origin/${{ github.base_ref }}"

      - name: Build the scanner image
        run: docker build --target engines -t periscope-scan .

      - name: Scan the pull request
        run: |
          docker run --rm -v "$PWD:/repo:ro" periscope-scan \
            periscope scan --repository /repo \
              --head "${{ github.sha }}" \
              --base "origin/${{ github.base_ref }}" \
              --repo-name "${{ github.repository }}" \
              --format json --output /dev/stdout > periscope.json
        # The step fails on the exit code: 1 gate failed, 3 incomplete or stale,
        # 5 review required (a .periscope/ change: a person must approve).

      - uses: actions/upload-artifact@v3
        if: always()
        with:
          name: periscope-report
          path: periscope.json
```

Notes:

- Scan the **head commit** of the pull request, not the merge ref the runner may
  have checked out, or the report will describe a different revision than the
  one a reviewer sees.
- Exit code 5 is meant to stop the job so that a human approves the change.
  Combine it with required reviewers on `.periscope/` in the Git provider.
- Provide the organisation policy with `--policy-base` from a location the pull
  request cannot change (a separate repository checkout or a runner secret
  file), never from the repository being scanned.
- The mounted checkout is read-only; the scan reads commits from Git and
  exports files itself.

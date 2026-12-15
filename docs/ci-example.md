# Running a pull-request scan in CI (example)

> **Not yet run on a Forgejo runner.** The pieces are each tested: the scanner
> image builds and scans a mounted repository (including read-only), and the
> exit codes are as described. This exact workflow, and the published image it
> uses, have not been exercised. Treat it as a starting point.

## The scanner image

`docker build --target scan -t periscope-scan .` produces an image with
`periscope`, `git`, gitleaks, ruff and shellcheck at the pinned versions, so a
job installs nothing. Its entrypoint is `periscope`, and its working directory
is `/repo`.

`.forgejo/workflows/publish-scan-image.yml` pushes it to the Forgejo container
registry when a `v*` tag is pushed. That needs the registry enabled and two
repository secrets, `REGISTRY_USER` and `REGISTRY_TOKEN`; the workflow fails if
they are missing. Until it has run, build the image yourself.

## A job that uses it

```yaml
name: periscope
on:
  pull_request:

jobs:
  scan:
    runs-on: docker-cli
    container:
      image: git.triplej.ignition.classesarecode.net/triplej/periscope-scan:latest
      # credentials: { username: ..., password: ... }   # if the registry is private
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # the merge base needs history

      - name: Fetch the target branch
        run: git fetch origin "${{ github.base_ref }}:refs/remotes/origin/${{ github.base_ref }}"

      - name: Scan the pull request
        run: |
          periscope scan \
            --head "${{ github.event.pull_request.head.sha }}" \
            --base "origin/${{ github.base_ref }}" \
            --repo-name "${{ github.repository }}" \
            --format json --output periscope.json
        # The step fails on the exit code: 1 gate failed, 3 incomplete or stale,
        # 5 review required (a .periscope/ change: a person must approve).

      - uses: actions/upload-artifact@v3
        if: always()
        with:
          name: periscope-report
          path: periscope.json
```

Notes:

- The image has no `latest` until the publish workflow has run; use a version
  tag once there is one.
- Scan the **head commit** of the pull request, not the merge ref the runner may
  have checked out, or the report will describe a different revision than the
  one a reviewer sees.
- The job runs as root, as CI job containers usually must. The scan itself never
  writes to the repository: the trial merge uses a scratch directory, so a
  read-only mount also works. Git's ownership check is satisfied for the one
  directory you name.
- Exit code 5 is meant to stop the job so that a human approves the change.
  Combine it with required reviewers on `.periscope/` in the Git provider.
- Provide the organisation policy with `--policy-base` from a location the pull
  request cannot change (a separate repository checkout or a runner secret
  file), never from the repository being scanned.

## Running the image by hand

```
docker run --rm -v "$PWD:/repo:ro" periscope-scan scan --head HEAD
docker run --rm -v "$PWD:/repo:ro" periscope-scan scan --head my-branch --base main --repo-name org/name
```

Without `--repo-name` the repository is named after its directory, which is
`repo` inside the container, so exception scopes in a policy will not match.

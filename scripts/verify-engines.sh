#!/bin/sh
# End-to-end check that the built-in engine wrappers work against the real
# tools: builds a small repository containing known problems, scans it, and
# asserts every engine ran and found something. Needs gitleaks, ruff, git,
# periscope and shellcheck on PATH. Used by the Dockerfile `engines` stage.
# The secrets in the fixture are fabricated, and are written here in pieces
# so that this file itself holds no secret-shaped text for a scan to flag.
# The fixture scripts below are written with single quotes on purpose: they
# are meant to contain unexpanded `$1` and friends for shellcheck to find.
# shellcheck disable=SC2016
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q -b main
git config user.name ci
git config user.email ci@example.com

printf 'import os\ndef f():\n    y = undefined_name\n' > bad.py
printf '#!/bin/bash\nrm -rf $1/*\n' > run.sh
aws_key="AKIA""Z7Q3M5N2X8K4P6R1"
slack_token="xox""b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
printf 'key = "%s"\nslack = "%s"\n' "$aws_key" "$slack_token" > conf.txt
printf 'SF:bad.py\nDA:1,1\nDA:3,0\nend_of_record\n' > /tmp/verify-cov.info
git add .
git commit -q -m fixture

periscope scan --repository . --coverage /tmp/verify-cov.info --format json --output report.json || {
  rc=$?
  cat report.json 2>/dev/null || true
  echo "scan exited $rc" >&2
  exit 1
}

python3 - report.json <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["analysis"]["completeness"]["state"] == "complete", r["analysis"]["completeness"]
by = {e["engine"]: e for e in r["engines"]}
for name in ("gitleaks", "ruff", "shellcheck"):
    e = by[name]
    assert e["status"]["state"] == "performed", (name, e["status"])
    assert e["findings"] > 0, f"{name} found nothing in a fixture with known problems"
    assert not e["issues"], (name, e["issues"])
    assert not e["warnings"], f"{name} is not the pinned version: {e['warnings']}"
snap = r["snapshot"]["metrics"]
assert snap["source.lines"]["value"] == 3, snap["source.lines"]
assert snap["coverage.line"]["value"] == 50.0, snap["coverage.line"]
assert snap["coverage.branch"]["state"] == "unavailable"
assert r["snapshot"]["complete"] is True
for f in r["findings"]:
    p = f["location"]["path"]
    assert not p.startswith("/"), p
print("engines verified:", {k: v["findings"] for k, v in by.items()})
PY

# New-code classification against a real merge base: on a branch, move the
# Python file (a rename plus a reformat), fix the shell finding and add one
# new shell finding. The moved findings must not look new.
git checkout -q -b feature
mkdir pkg
git mv bad.py pkg/bad.py
printf 'import os\ndef f():\n    y = undefined_name   # moved\n' > pkg/bad.py
printf '#!/bin/bash\nrm -rf "${1:?}"/*\n' > run.sh
printf '#!/bin/bash\necho $2\n' > new.sh
git add -A
git commit -q -m feature

periscope scan --repository . --head feature --base main --format json --output pr.json || {
  rc=$?
  echo "PR scan exited $rc" >&2
  exit 1
}

python3 - pr.json <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["analysis"]["completeness"]["state"] == "complete", r["analysis"]["completeness"]
l = r["lifecycle"]
assert l["source"] == "merge_base" and l["baseline_complete"], l
c = l["classification"]["counts"]
cls = l["classification"]["classes"]
for f, k in zip(r["findings"], cls):
    p = f["location"]["path"]
    if p == "pkg/bad.py":
        assert k["origin"] != "introduced", (f["rule_id"], k)
    if p == "new.sh":
        assert k["origin"] == "introduced", (f["rule_id"], k)
assert c["introduced"] >= 1, c
assert c["resolved"] >= 1, c
m = r["snapshot"]["metrics"]
assert m["findings.new"]["value"] == c["introduced"] + c["reopened"], m["findings.new"]
print("lifecycle verified:", c)
PY

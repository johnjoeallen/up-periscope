#!/bin/sh
# End-to-end check that the built-in engine wrappers work against the real
# tools: builds a small repository containing known problems, scans it, and
# asserts every engine ran and found something. Needs gitleaks, ruff,
# shellcheck, git and periscope on PATH. Used by the Dockerfile `engines`
# stage; secrets in the fixture are fabricated and generated at run time.
set -eu

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q -b main
git config user.name ci
git config user.email ci@example.com

printf 'import os\ndef f():\n    y = undefined_name\n' > bad.py
printf '#!/bin/bash\nrm -rf $1/*\n' > run.sh
printf 'key = "AKIAZ7Q3M5N2X8K4P6R1"\nslack = "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"\n' > conf.txt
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

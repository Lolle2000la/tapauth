#!/usr/bin/env bash
# Guard: every required status-check context must still match a job `name:` in
# one of the CI workflows.
#
# This list is the canonical record of which checks the merge-queue ruleset
# requires. The ruleset itself is configured in GitHub (ruleset `16779046`, name
# `main`), so it cannot be read from the repository: keep this array in step with
# the ruleset and with the job `name:` values in `.github/workflows/ci.yml` and
# `.github/workflows/ci-android.yml` whenever either side changes.
#
# Renaming a required job is otherwise silent. The ruleset keeps waiting for a
# check name that nothing reports, so the required check never leaves `Pending`
# and every queued entry stalls until `check_response_timeout_minutes` expires.
#
# No third-party dependencies: bash arrays and grep -F. Runs in milliseconds.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
workflows=(
  "$repo_root/.github/workflows/ci.yml"
  "$repo_root/.github/workflows/ci-android.yml"
)

# Exactly the eight contexts the ruleset requires, in ruleset order.
contexts=(
  'Code Quality & Format Checks'
  'Production Build Override Scan'
  'Build and Test Workspace Modules'
  'Build Android Native Libraries and APKs'
  'Build Ubuntu Debian Package (.deb)'
  'Build Fedora RPM Package (.rpm)'
  'Build Arch Linux Package (.pkg.tar.zst)'
  'Real-Android E2E Tests (Ubuntu, Fedora, Arch)'
)

for f in "${workflows[@]}"; do
  if [[ ! -r $f ]]; then
    echo "error: cannot read $f" >&2
    exit 2
  fi
done

if ((${#contexts[@]} == 0)); then
  echo "error: this script declares no required status-check contexts" >&2
  exit 1
fi

python3 - "${workflows[@]}" -- "${contexts[@]}" <<'PY'
import sys
import yaml

args = sys.argv[1:]
sep = args.index("--")
workflow_paths = args[:sep]
required_contexts = args[sep + 1 :]

parsed = []
for wf_path in workflow_paths:
    with open(wf_path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        print(f"error: {wf_path} did not parse as a YAML mapping", file=sys.stderr)
        sys.exit(2)
    parsed.append((wf_path, data))

errors = 0
for context in required_contexts:
    matches = []
    for wf_path, data in parsed:
        jobs = data.get("jobs") or {}
        for job_id, job in jobs.items():
            if isinstance(job, dict) and job.get("name") == context:
                matches.append((wf_path, data, job_id, job))

    if len(matches) != 1:
        errors = 1
        print(
            f"error: required check '{context}' matched {len(matches)} job(s) across workflows (expected 1).",
            file=sys.stderr,
        )
        continue

    wf_path, data, job_id, job = matches[0]
    on_cfg = data.get("on", data.get(True))
    if not isinstance(on_cfg, dict):
        errors = 1
        print(f"error: {wf_path} 'on:' trigger must be a mapping for '{context}'.", file=sys.stderr)
        continue

    for trigger in ("pull_request", "merge_group"):
        if trigger not in on_cfg:
            errors = 1
            print(f"error: {wf_path} (job '{job_id}' / '{context}') is missing '{trigger}' trigger.", file=sys.stderr)
        else:
            tval = on_cfg[trigger]
            if isinstance(tval, dict) and ("paths" in tval or "paths-ignore" in tval):
                errors = 1
                print(
                    f"error: {wf_path} '{trigger}' has paths/paths-ignore filter, which can skip required check '{context}'.",
                    file=sys.stderr,
                )

    if "if" in job:
        errors = 1
        print(f"error: {wf_path} job '{job_id}' ('{context}') has job-level 'if:', which can skip required check.", file=sys.stderr)
    if job.get("continue-on-error") is True:
        errors = 1
        print(f"error: {wf_path} job '{job_id}' ('{context}') sets 'continue-on-error: true'.", file=sys.stderr)
    strategy = job.get("strategy")
    if isinstance(strategy, dict) and "matrix" in strategy:
        errors = 1
        print(f"error: {wf_path} job '{job_id}' ('{context}') uses 'strategy.matrix', changing reported check names.", file=sys.stderr)

sys.exit(errors)
PY

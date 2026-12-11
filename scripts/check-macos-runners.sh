#!/usr/bin/env bash
# Fails when a workflow asks for more than one hosted macOS runner, or when a
# job that uploads release archives runs Node tooling before its uploads.
#
# Why one macOS runner: hosted macOS arm64 runners are capacity constrained.
# A job that gets no runner is cancelled after about 15 minutes without
# running a step ("The job was not acquired by Runner of type hosted even
# after multiple attempts"), and the whole run fails. With N macOS jobs a run
# needs N runners, so it passes with probability p^N instead of p. Put new
# macOS work in the existing `macos` job of .github/workflows/assurance.yml.
#
# Why uploads before Node: the archives the release uses must be sealed
# before any npm package runs in the same job. Move setup-node and npm steps
# after the last upload-artifact of the job.
#
# Each matrix entry with a macOS `os:` counts as one runner. A `runs-on:`
# that is an expression other than `${{ matrix.os }}` fails: it cannot be
# counted from the file.
#
# Usage: scripts/check-macos-runners.sh [workflows-dir]
set -euo pipefail

dir="${1:-.github/workflows}"
shopt -s nullglob
files=("$dir"/*.yml "$dir"/*.yaml)
if [[ ${#files[@]} -eq 0 ]]; then
  echo "error: no workflows in ${dir}" >&2
  exit 1
fi

python3 -I - "${files[@]}" <<'PY'
import re
import sys

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
RUNS_ON = re.compile(r"^    runs-on:\s*(.+?)\s*$")
MATRIX_OS = re.compile(r"^\s*-?\s*os:\s*(\S+)\s*$")
UPLOAD = re.compile(r"^\s*-?\s*uses:\s*actions/upload-artifact@")
NODE = re.compile(r"^\s*-?\s*(uses:\s*actions/setup-node@|run:\s*npm\s|run:\s*npx\s)")
ARTIFACT = re.compile(r"^\s*name:\s*(mcp-|verify-|release-assets-)")

errors = []
for path in sys.argv[1:]:
    lines = open(path, encoding="utf-8").read().split("\n")
    jobs, current, in_jobs = {}, None, False
    for number, line in enumerate(lines, 1):
        if line.startswith("jobs:"):
            in_jobs = True
            continue
        if in_jobs and line and not line.startswith(" ") and not line.startswith("#"):
            in_jobs = False
        if not in_jobs:
            continue
        match = JOB.match(line)
        if match:
            current = match.group(1)
            jobs[current] = []
            continue
        if current is not None:
            jobs[current].append((number, line))

    macos = []
    for name, body in jobs.items():
        runs_on = [(n, RUNS_ON.match(l).group(1)) for n, l in body if RUNS_ON.match(l)]
        for number, value in runs_on:
            if "macos" in value.lower():
                macos.append(f"{path}:{number}: job {name} ({value})")
            elif "${{" in value:
                if value.replace(" ", "") != "${{matrix.os}}":
                    errors.append(f"{path}:{number}: job {name}: runs-on {value} cannot be counted; use a literal runner or ${{{{ matrix.os }}}}")
                    continue
                for n, l in body:
                    m = MATRIX_OS.match(l)
                    if m and "macos" in m.group(1).lower():
                        macos.append(f"{path}:{n}: job {name} matrix entry ({m.group(1)})")

        uploads = [n for n, l in body if UPLOAD.match(l)]
        releases = any(ARTIFACT.match(l) for n, l in body)
        nodes = [n for n, l in body if NODE.match(l)]
        if releases and uploads and nodes and min(nodes) < max(uploads):
            errors.append(
                f"{path}:{min(nodes)}: job {name} runs Node tooling before its last upload-artifact "
                f"(line {max(uploads)}); release archives must be uploaded before any npm package runs in the job"
            )

    if len(macos) > 1:
        errors.append(
            f"{path}: {len(macos)} macOS runners requested, at most 1 allowed. Hosted macOS arm64 runners "
            "are capacity constrained and a job without a runner is cancelled after about 15 minutes, "
            "failing the run; move this work into the single macOS job:\n    " + "\n    ".join(macos)
        )

for error in errors:
    print(f"error: {error}", file=sys.stderr)
sys.exit(1 if errors else 0)
PY
echo "macOS runners: at most one per workflow; release uploads come before Node tooling"

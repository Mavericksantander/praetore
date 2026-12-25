#!/usr/bin/env python3
"""The release that the install guides pin is one release, and a current one.

README.md (the prompt for an assistant) and docs/install-prebuilt.md write
down a release: its version, its commit and its SHA256SUMS. Nothing in a
build reads them, so this does:

  * every release link and praetore-mcp archive named in a tracked guide is
    of one version, and only the two pages above hold digests or the commit;
  * both pages hold the same digest list, with every archive they name;
  * that version is the workspace version or the CHANGELOG release before it.
    The digests exist only after the tag, so they cannot be in the release's
    own commit; the next version bump is what fails until they are updated.

With --published it also compares the list with SHA256SUMS of that GitHub
release, and the commit with the one its tag points to.

    python3 -I scripts/check-install-docs.py [--published] [ROOT]

Exit codes: 0 the guides agree; 1 they do not; 2 usage; 3 the release could
not be read (with --published).
"""

import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

REPOSITORY = "https://github.com/Mavericksantander/praetore"
PAGES = ("README.md", "docs/install-prebuilt.md")
# Records of a past date, not guides.
HISTORY = ("CHANGELOG.md", "docs/IMPLEMENTATION_MAP.md", "docs/audits/", "docs/adr/")
VERSION = r"(\d+\.\d+\.\d+)"
PINNED = re.compile(rf"/releases/(?:tag|download)/v{VERSION}|praetore-(?:mcp|verify)-v{VERSION}-")
REPORTED = re.compile(rf"`praetore-mcp {VERSION}`(?:\.|, and)")
ARCHIVE = re.compile(rf"praetore-mcp-v{VERSION}-[a-z0-9_-]+\.tar\.gz")
# A line of a digest list, found by its second column so that a digest with a
# wrong character is still a line of the list.
DIGEST = re.compile(r"^ *(\S+)  (praetore-(?:mcp|verify)\S*)$", re.M)
COMMIT = re.compile(r"\b[0-9a-f]{40}\b")


def guides(root):
    listed = subprocess.run(
        ["git", "-C", root, "ls-files", "-z", "--", "*.md"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [name for name in listed.split("\0") if name and not name.startswith(HISTORY)]


def allowed_versions(root):
    """The workspace version, and the CHANGELOG release before it."""
    manifest = (root / "Cargo.toml").read_text(encoding="utf-8")
    section = manifest.split("[workspace.package]", 1)[1]
    workspace = re.search(rf'^version = "{VERSION}', section, re.M).group(1)
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    released = re.findall(rf"^## {VERSION}(?: - .*)?$", changelog, re.M)
    return [workspace] + [version for version in released if version != workspace][:1]


def check(root):
    """The problems found, and the pinned (version, commit, digests)."""
    problems = []
    versions, digests, commits = {}, {}, {}
    for name in guides(root):
        text = (root / name).read_text(encoding="utf-8")
        for match in [*PINNED.finditer(text), *REPORTED.finditer(text)]:
            versions.setdefault(next(filter(None, match.groups())), set()).add(name)
        listed = DIGEST.findall(text)
        if name in PAGES:
            digests[name] = listed
            commits[name] = set(COMMIT.findall(text))
            missing = {m.group() for m in ARCHIVE.finditer(text)} - {file for _, file in listed}
            if missing:
                problems.append(f"{name}: no digest for {', '.join(sorted(missing))}")
            for digest, file in listed:
                if not re.fullmatch(r"[0-9a-f]{64}", digest):
                    problems.append(f"{name}: not a SHA-256 digest for {file}: {digest}")
        elif listed or PINNED.search(text):
            problems.append(f"{name}: pins a release; link to docs/install-prebuilt.md instead")

    if len(versions) != 1:
        found = "; ".join(f"v{v} in {', '.join(sorted(n))}" for v, n in sorted(versions.items()))
        problems.append(f"the guides must name one release, found: {found or 'none'}")
    if not digests.get(PAGES[0]) or digests.get(PAGES[0]) != digests.get(PAGES[1]):
        problems.append(f"{PAGES[0]} and {PAGES[1]} must hold the same digest list")
    named = set().union(*commits.values()) if commits else set()
    if len(named) != 1 or not all(commits.values()):
        problems.append(f"both pages must name one release commit, found: {sorted(named)}")
    allowed = allowed_versions(root)
    for version in versions:
        if version not in allowed:
            problems.append(
                f"the guides install v{version}, but the releases they may name are "
                f"{' and '.join('v' + v for v in allowed)}: take the digests from "
                f"{REPOSITORY}/releases/download/v{allowed[-1]}/SHA256SUMS"
            )
    if problems:
        return problems, None
    return [], (next(iter(versions)), next(iter(named)), digests[PAGES[0]])


def published(version):
    """SHA256SUMS and the commit of the release, as (digests, commit)."""
    url = f"{REPOSITORY}/releases/download/v{version}/SHA256SUMS"
    with urllib.request.urlopen(url, timeout=60) as answer:
        sums = [tuple(line.split("  ", 1)) for line in answer.read().decode().splitlines()]
    refs = subprocess.run(
        ["git", "ls-remote", REPOSITORY, f"refs/tags/v{version}^{{}}"],
        check=True, capture_output=True, text=True, timeout=60,
    ).stdout.split()
    return sums, refs[0] if refs else None


def main(arguments):
    compare = "--published" in arguments
    rest = [a for a in arguments if a != "--published"]
    if len(rest) > 1 or any(a.startswith("-") for a in rest):
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(rest[0]) if rest else pathlib.Path(__file__).resolve().parent.parent
    problems, pin = check(root)
    if pin and compare:
        version, commit, digests = pin
        try:
            sums, tagged = published(version)
        except (urllib.error.URLError, OSError, subprocess.SubprocessError) as error:
            print(f"check-install-docs: could not read release v{version}: {error}", file=sys.stderr)
            return 3
        if sums != digests:
            problems.append(f"the digest list is not SHA256SUMS of v{version}: {sums}")
        if tagged != commit:
            problems.append(f"the guides name commit {commit}, the tag v{version} is at {tagged}")
    for problem in problems:
        print(f"check-install-docs: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"check-install-docs: the guides pin v{pin[0]}" + (", as published" if compare else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

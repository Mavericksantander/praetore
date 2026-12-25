#!/usr/bin/env python3
"""Self-test for check-install-docs.py: this repository passes, and each way
its guides can go wrong is refused with the reason for it.

    python3 -I scripts/test-check-install-docs.py [path/to/check-install-docs.py]
"""

import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE / "check-install-docs.py"
README, PAGE = "README.md", "docs/install-prebuilt.md"
GUIDE = "crates/praetore-mcp/GUIDE.md"
FILES = [README, PAGE, GUIDE, "docs/operations.md", "Cargo.toml", "CHANGELOG.md"]


def run(edits):
    """The checker's exit code and stderr on a copy with EDITS applied."""
    with tempfile.TemporaryDirectory() as work:
        root = pathlib.Path(work)
        for name in FILES:
            text = (HERE.parent / name).read_text(encoding="utf-8")
            if name in edits:
                changed = edits[name](text)
                assert changed != text, f"the edit of {name} changed nothing"
                text = changed
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", root, "init", "-q"], check=True)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        done = subprocess.run(
            [sys.executable, "-I", SCRIPT, root], capture_output=True, text=True, check=False
        )
        return done.returncode, done.stderr


PINNED = re.search(r"/releases/tag/v(\S+?)\)", (HERE.parent / PAGE).read_text()).group(1)
COMMIT = re.search(r"\b[0-9a-f]{40}\b", (HERE.parent / PAGE).read_text()).group()
FIRST = re.compile(r"^( *)([0-9a-f]{64})(  praetore-mcp)", re.M)


def digest(change):
    return lambda text: FIRST.sub(lambda m: m[1] + change(m[2]) + m[3], text, count=1)


def workspace(version):
    """The workspace at VERSION, with a CHANGELOG section for it on top."""
    return {
        "Cargo.toml": lambda t: re.sub(r'(?m)^version = "[^"]+"', f'version = "{version}"', t, count=1),
        "CHANGELOG.md": lambda t: t.replace("## Unreleased\n", f"## Unreleased\n\n## {version} - 2030-01-01\n", 1),
    }


def two_bumps(text):
    return text.replace("## Unreleased\n", "## Unreleased\n\n## 99.0.1\n\n## 99.0.0 - 2030-01-01\n", 1)


flip = lambda d: ("0" if d[0] != "0" else "1") + d[1:]
other = lambda t: t.replace(COMMIT, "0" * 40)
CASES = [
    ("this repository", {}, None),
    ("the next version bump, guides at the last release", workspace("99.0.0"), None),
    ("two releases behind", {**workspace("99.0.1"), "CHANGELOG.md": two_bumps}, "the releases they may name are v99.0.1 and v99.0.0"),
    ("a digest changed in one page", {README: digest(flip)}, "must hold the same digest list"),
    ("a digest that is not hex, in both", {p: digest(lambda d: "G" + d[1:]) for p in (README, PAGE)}, "not a SHA-256 digest"),
    ("no digest for an archive", {p: lambda t: FIRST.sub("", t, count=1) for p in (README, PAGE)}, "no digest for praetore-mcp-v"),
    ("no digest list at all", {p: lambda t: re.sub(r"(?m)^ *[0-9a-f]{64}  .*\n", "", t) for p in (README, PAGE)}, "must hold the same digest list"),
    ("another commit in one page", {README: other}, "must name one release commit"),
    ("a link to another release", {PAGE: lambda t: t.replace(f"/releases/tag/v{PINNED}", "/releases/tag/v0.0.1", 1)}, "must name one release"),
    ("the version the binary reports", {README: lambda t: t.replace(f"`praetore-mcp {PINNED}`", "`praetore-mcp 0.0.1`", 1)}, "must name one release"),
    ("another guide pins the release", {GUIDE: lambda t: t + f"\npraetore-mcp-v{PINNED}-x86_64-apple-darwin.tar.gz\n"}, f"{GUIDE}: pins a release"),
]

failures = 0
for label, edits, reason in CASES:
    code, errors = run(edits)
    good = code == 0 if reason is None else code == 1 and reason in errors
    failures += not good
    print(f"{'PASS' if good else 'FAIL'}: {label} (exit {code})")
    if not good:
        print("  " + errors.replace("\n", "\n  "))
sys.exit(1 if failures else 0)

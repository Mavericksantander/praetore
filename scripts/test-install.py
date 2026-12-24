#!/usr/bin/env python3
"""Self-test of install.sh against a local release server.

    python3 -I scripts/test-install.py [path/to/install.sh]

Serves fake releases on 127.0.0.1 (no other network access) and runs the
installer on each, with a fake `uname` for the platforms. Every refusal must
leave the copy that was installed before exactly as it was, and no temporary
file behind. Exit code 0 when every check passes.
"""

import hashlib
import http.server
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SCRIPT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(ROOT, "install.sh")
TARGETS = {
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
}
LATEST = "v9.8.7"
files = {}


def archive(name, reports, member="praetore-mcp"):
    body = f"#!/bin/sh\necho '{reports}'\n".encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        info = tarfile.TarInfo(f"{name}/{member}")
        info.size, info.mode = len(body), 0o755
        tar.addfile(info, io.BytesIO(body))
    return out.getvalue()


def release(tag, reports=None, member="praetore-mcp", listed=None, drop=()):
    """`listed` replaces the bytes SHA256SUMS is computed from."""
    sums = ""
    for target in TARGETS.values():
        name = f"praetore-mcp-{tag}-{target}"
        data = archive(name, reports or f"praetore-mcp {tag[1:]}", member)
        files[f"/releases/download/{tag}/{name}.tar.gz"] = data
        if "line" not in drop:
            sums += f"{hashlib.sha256(listed or data).hexdigest()}  {name}.tar.gz\n"
    sums += f"{'0' * 64}  praetore-verify\n"
    if "sums" not in drop:
        files[f"/releases/download/{tag}/SHA256SUMS"] = sums.encode()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", f"/releases/tag/{LATEST}")
            self.end_headers()
            return
        data = b"page" if self.path == f"/releases/tag/{LATEST}" else files.get(self.path)
        self.send_response(200 if data is not None else 404)
        self.send_header("Content-Length", str(len(data or b"")))
        self.end_headers()
        self.wfile.write(data or b"")

    def log_message(self, *args):
        pass


release(LATEST)
release("v1.0.0")
release("v1.0.1", listed=b"another archive")
release("v1.0.2", drop=("line",))
release("v1.0.3", drop=("sums",))
release("v1.0.4", member="other")
release("v1.0.5", reports="praetore-mcp 1.0.0")

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}/releases"
failures = 0


def check(label, ok, detail=""):
    global failures
    failures += not ok
    print(f"{'PASS' if ok else 'FAIL'}: {label}" + ("" if ok else f"\n  {detail}"))


def install(system=("Linux", "x86_64"), old=None, script=None, on_path=False, **env):
    """Runs the installer in a fresh HOME; returns (result, bytes, extra files)."""
    with tempfile.TemporaryDirectory() as work:
        tools, home = os.path.join(work, "tools"), os.path.join(work, "home")
        bin_dir = os.path.join(home, ".local", "bin")
        os.makedirs(tools)
        os.makedirs(bin_dir)
        with open(os.path.join(tools, "uname"), "w") as f:
            f.write(f'#!/bin/sh\n[ "$1" = -s ] && echo {system[0]} || echo {system[1]}\n')
        os.chmod(f.name, 0o755)
        target = os.path.join(bin_dir, "praetore-mcp")
        if old is not None:
            with open(target, "wb") as f:
                f.write(old)
        path = f"{tools}:{os.environ['PATH']}" + (f":{os.path.realpath(bin_dir)}" if on_path else "")
        full = {"HOME": home, "PATH": path, "PRAETORE_RELEASES_URL": url, **env}
        text = open(SCRIPT, encoding="utf-8").read() if script is None else script
        # On stdin, as `curl ... | sh` runs it.
        done = subprocess.run(["sh"], input=text, env=full, capture_output=True, text=True, timeout=60)
        data = open(target, "rb").read() if os.path.exists(target) else None
        extra = [n for n in os.listdir(bin_dir) if n != "praetore-mcp"] + [
            n for n in os.listdir(home) if n != ".local"
        ]
        return done, data, extra


for system, target in TARGETS.items():
    done, data, extra = install(system)
    check(f"latest release on {' '.join(system)}", done.returncode == 0 and data is not None and not extra, done)
    check(f"  downloads {target}", f"praetore-mcp-{LATEST}-{target}" in done.stderr, done.stderr)

done, data, _ = install(old=b"old copy", PRAETORE_VERSION="v1.0.0")
check("a chosen version replaces the older copy", done.returncode == 0 and b"praetore-mcp 1.0.0" in (data or b""), done)
check("says when the directory is not on PATH", "is not on PATH" in done.stderr, done.stderr)
done, _, _ = install(on_path=True)
check("says nothing about PATH when it is", "is not on PATH" not in done.stderr, done.stderr)

for label, code, reason, options in [
    ("an archive that is not the one listed", 1, "digest mismatch", {"PRAETORE_VERSION": "v1.0.1"}),
    ("an archive SHA256SUMS does not list", 1, "does not list", {"PRAETORE_VERSION": "v1.0.2"}),
    ("a release without SHA256SUMS", 3, "could not download", {"PRAETORE_VERSION": "v1.0.3"}),
    ("an archive without the binary", 1, "does not hold", {"PRAETORE_VERSION": "v1.0.4"}),
    ("a binary of another version", 1, "reports 'praetore-mcp 1.0.0'", {"PRAETORE_VERSION": "v1.0.5"}),
    ("a release that does not exist", 3, "could not download", {"PRAETORE_VERSION": "v7.7.7"}),
    ("a tag that is not a version", 2, "not a release tag", {"PRAETORE_VERSION": "../../x"}),
    ("Linux ARM", 2, "no release binary for Linux aarch64", {"system": ("Linux", "aarch64")}),
]:
    done, data, extra = install(old=b"old copy", **options)
    check(f"refuses {label} (exit {code})", done.returncode == code and reason in done.stderr, done)
    check("  and leaves the installed copy and the directory alone", data == b"old copy" and not extra, (data, extra))

whole = open(SCRIPT, encoding="utf-8").read()
cut = whole[: whole.rindex('main "$@"')]
done, data, extra = install(old=b"old copy", script=cut)
check("a script cut before its last line does nothing", data == b"old copy" and not extra, done)

print("all checks passed" if not failures else f"{failures} check(s) failed")
sys.exit(1 if failures else 0)

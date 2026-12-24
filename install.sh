#!/bin/sh
# Installs the praetore-mcp binary of a published release, without Rust:
#
#   curl -fsSL https://raw.githubusercontent.com/Mavericksantander/praetore/main/install.sh | sh
#
# It downloads the archive for this machine and SHA256SUMS from the GitHub
# release, refuses an archive whose digest is not the one listed, checks that
# the binary runs and reports the release's version, and only then puts it in
# place, replacing an older copy in one step. It changes no shell startup
# file, no MCP client configuration and no other file, and it needs no root.
#
# The archive and SHA256SUMS come from the same release: the digest finds a
# damaged or swapped archive, not a compromised release. For that, check the
# Sigstore signature (docs/operations.md, "Release artifact integrity").
#
#   PRAETORE_VERSION      release tag to install (default: the latest release)
#   PRAETORE_INSTALL_DIR  directory for the binary (default: ~/.local/bin)
#   PRAETORE_RELEASES_URL releases page (default: GitHub; the self-test sets it)
#
# Exit codes: 0 installed; 1 refused (digest, archive or version); 2 this
# machine or a setting is not supported; 3 a download failed.
set -eu

say() { printf '%s\n' "praetore-mcp install: $*" >&2; }
die() { code=$1; shift; say "$*"; exit "$code"; }

# The digest of FILE, with the tool this system has.
digest() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"
  else die 2 "neither sha256sum nor shasum is available to check the download"
  fi | cut -d ' ' -f 1
}

fetch() { curl -fsSL --retry 3 --proto "$protocols" -o "$2" "$1" || die 3 "could not download $1"; }

# Called on the last line, so a script cut in transit does nothing.
main() {
  releases=${PRAETORE_RELEASES_URL:-https://github.com/Mavericksantander/praetore/releases}
  protocols='=https'
  [ -z "${PRAETORE_RELEASES_URL:-}" ] || protocols='=http,https'
  command -v curl >/dev/null 2>&1 || die 2 "curl is required"

  case "$(uname -s) $(uname -m)" in
    "Darwin arm64") target=aarch64-apple-darwin ;;
    "Darwin x86_64") target=x86_64-apple-darwin ;;
    "Linux x86_64") target=x86_64-unknown-linux-gnu ;;
    *) die 2 "no release binary for $(uname -s) $(uname -m); build it with: cargo install --git https://github.com/Mavericksantander/praetore praetore-mcp --locked" ;;
  esac

  version=${PRAETORE_VERSION:-}
  if [ -z "$version" ]; then
    latest=$(curl -fsSL --retry 3 --proto "$protocols" -o /dev/null -w '%{url_effective}' "$releases/latest") ||
      die 3 "could not find the latest release at $releases/latest"
    version=${latest##*/}
  fi
  printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
    die 2 "not a release tag (vX.Y.Z): $version"

  dir=${PRAETORE_INSTALL_DIR:-"$HOME/.local/bin"}
  mkdir -p "$dir" || die 2 "cannot create $dir"
  dir=$(cd "$dir" && pwd -P)
  # Inside the target directory: the final rename stays on one filesystem.
  work=$(mktemp -d "$dir/.praetore-install.XXXXXX") || die 2 "cannot write in $dir"
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM

  name=praetore-mcp-$version-$target
  say "downloading $name"
  fetch "$releases/download/$version/SHA256SUMS" "$work/SHA256SUMS"
  fetch "$releases/download/$version/$name.tar.gz" "$work/archive"

  want=$(awk -v file="$name.tar.gz" '$2 == file { print $1 }' "$work/SHA256SUMS")
  [ -n "$want" ] || die 1 "SHA256SUMS of $version does not list $name.tar.gz; nothing installed"
  got=$(digest "$work/archive")
  [ "$got" = "$want" ] || die 1 "digest mismatch for $name.tar.gz: SHA256SUMS lists $want, the download is $got; nothing installed"

  tar -xzf "$work/archive" -C "$work" "$name/praetore-mcp" ||
    die 1 "$name.tar.gz does not hold $name/praetore-mcp; nothing installed"
  reported=$("$work/$name/praetore-mcp" --version) ||
    die 1 "the binary does not run on this machine (on Linux it needs a recent glibc); nothing installed"
  [ "$reported" = "praetore-mcp ${version#v}" ] ||
    die 1 "the binary of $version reports '$reported'; nothing installed"

  mv -f "$work/$name/praetore-mcp" "$dir/praetore-mcp"
  say "installed $reported in $dir/praetore-mcp (sha256 of the archive checked)"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "$dir is not on PATH; add it to your shell startup file: export PATH=\"$dir:\$PATH\"" ;;
  esac
  found=$(command -v praetore-mcp || true)
  if [ -n "$found" ] && [ "$found" != "$dir/praetore-mcp" ]; then
    say "warning: another copy comes first on PATH: $found"
  fi
  say "next: praetore-mcp init"
}

main "$@"

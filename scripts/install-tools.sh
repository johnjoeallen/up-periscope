#!/bin/sh
# Installs the analysers Periscope drives (gitleaks, ruff, shellcheck) at the
# pinned versions in tools.env, into ~/.local/bin by default.
#
#   scripts/install-tools.sh            install what is missing or at another version
#   scripts/install-tools.sh --force    also replace a tool this script did not install
#
# Each download is checked against its pinned SHA-256 before anything is
# installed. What was installed is recorded, so uninstall-tools.sh removes only
# that and never a tool you installed yourself.
#
# Environment: PERISCOPE_BIN_DIR (default ~/.local/bin) and XDG_DATA_HOME
# (default ~/.local/share) for the record of what was installed.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# tools.env is plain KEY=value lines (a test checks them against the Dockerfile and
# the wrappers). Periscope's own shellcheck run does not follow sourced files, on
# purpose, so it is not followed here either.
# shellcheck disable=SC1091
. "$here/tools.env"

bin_dir=${PERISCOPE_BIN_DIR:-$HOME/.local/bin}
state_dir=${XDG_DATA_HOME:-$HOME/.local/share}/periscope-tools
manifest=$state_dir/installed
force=0

case "${1:-}" in
    "") ;;
    --force) force=1 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac

die() { echo "error: $*" >&2; exit 1; }

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    die "only linux x86_64 is supported here (this is $(uname -s) $(uname -m)); install the tools at the versions in tools.env yourself"
fi
for t in curl tar sha256sum xz; do
    command -v "$t" >/dev/null 2>&1 || die "$t is required"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
mkdir -p "$bin_dir" "$state_dir"
touch "$manifest"

sha_of() { sha256sum "$1" | cut -d' ' -f1; }
recorded() { grep -q "^$1	" "$manifest"; }

# install_tool NAME VERSION URL SHA256 PATH-IN-ARCHIVE VERSION-COMMAND...
install_tool() {
    name=$1 version=$2 url=$3 sum=$4 member=$5
    shift 5
    target=$bin_dir/$name

    if [ -e "$target" ] && ! recorded "$name" && [ "$force" -eq 0 ]; then
        echo "skip     $name: $target exists and was not installed by this script (use --force to replace it)"
        return 0
    fi
    if [ -x "$target" ] && recorded "$name"; then
        have=$("$target" "$@" 2>/dev/null | head -n 3 | tr '\n' ' ') || have=
        case "$have" in
            *"$version"*) echo "ok       $name $version already installed"; return 0 ;;
        esac
    fi

    echo "fetch    $name $version"
    archive=$work/$name.archive
    curl -fsSL --proto '=https' --tlsv1.2 -o "$archive" "$url" || die "download failed: $url"
    got=$(sha_of "$archive")
    [ "$got" = "$sum" ] || die "$name: checksum mismatch (expected $sum, got $got); $name was not installed"

    dir=$work/$name.x
    mkdir -p "$dir"
    tar -xf "$archive" -C "$dir" || die "$name: cannot unpack the archive"
    [ -f "$dir/$member" ] || die "$name: $member not in the archive"

    # Replace atomically, so an interrupted install never leaves half a binary.
    install -m 755 "$dir/$member" "$target.new"
    mv -f "$target.new" "$target"

    grep -v "^$name	" "$manifest" > "$manifest.tmp" || true
    printf '%s\t%s\t%s\t%s\n' "$name" "$version" "$target" "$(sha_of "$target")" >> "$manifest.tmp"
    mv -f "$manifest.tmp" "$manifest"
    echo "install  $name $version -> $target"
}

install_tool gitleaks   "$GITLEAKS_VERSION"   "$GITLEAKS_URL"   "$GITLEAKS_SHA256"   gitleaks                        version
install_tool ruff       "$RUFF_VERSION"       "$RUFF_URL"       "$RUFF_SHA256"       ruff-x86_64-unknown-linux-gnu/ruff --version
install_tool shellcheck "$SHELLCHECK_VERSION" "$SHELLCHECK_URL" "$SHELLCHECK_SHA256" "shellcheck-v$SHELLCHECK_VERSION/shellcheck" --version

case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) echo; echo "note: $bin_dir is not on your PATH; add it to run the tools from any shell" ;;
esac
# A copy earlier on PATH wins over the one just installed.
for t in gitleaks ruff shellcheck; do
    found=$(command -v "$t" 2>/dev/null || true)
    if [ -n "$found" ] && [ "$found" != "$bin_dir/$t" ]; then
        echo "note: $found comes before $bin_dir/$t on your PATH and will be used instead"
    fi
done

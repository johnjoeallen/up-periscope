#!/bin/sh
# Removes what install-tools.sh installed, and nothing else.
#
# A tool is removed only if it is still the exact file that was installed. If
# you have since replaced it, it is left alone and reported.
#
# Environment: PERISCOPE_BIN_DIR and XDG_DATA_HOME, as for install-tools.sh.
set -eu

state_dir=${XDG_DATA_HOME:-$HOME/.local/share}/periscope-tools
manifest=$state_dir/installed

case "${1:-}" in
    "") ;;
    -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
esac

if [ ! -s "$manifest" ]; then
    echo "nothing to remove: no record of installed tools at $manifest"
    exit 0
fi

kept=0
remaining=$(mktemp)
trap 'rm -f "$remaining"' EXIT INT TERM
tab=$(printf '\t')
while IFS="$tab" read -r name version path sum; do
    [ -n "$name" ] || continue
    if [ ! -e "$path" ]; then
        echo "gone     $name: $path is already absent"
    elif [ "$(sha256sum "$path" | cut -d' ' -f1)" = "$sum" ]; then
        rm -f "$path"
        echo "remove   $name $version ($path)"
    else
        echo "kept     $name: $path has changed since it was installed, leaving it"
        printf '%s\t%s\t%s\t%s\n' "$name" "$version" "$path" "$sum" >> "$remaining"
        kept=$((kept + 1))
    fi
done < "$manifest"

if [ "$kept" -eq 0 ]; then
    rm -f "$manifest"
    rmdir "$state_dir" 2>/dev/null || true
else
    mv -f "$remaining" "$manifest"
fi

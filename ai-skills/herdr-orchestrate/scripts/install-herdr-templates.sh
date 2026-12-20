#!/bin/sh
# install-herdr-templates.sh - generate Herdr (hc) templates from the
# herdr-orchestrate harness and role files. POSIX sh port of
# Install-HerdrTemplates.ps1 for Linux and macOS; same rules:
#   - one template per harness and role: <harness>-<role>.md
#   - read-only roles (edits: no) also get roles/_read-only.md
#   - templates carry "managed-by: herdr-orchestrate"; only those are
#     updated or removed, your own templates are left alone
#   - harnesses whose program is not installed are skipped
# Author: jjw(@thejjw)  Last Edit: 2026-12

set -eu

MARKER=herdr-orchestrate
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_root=$(dirname -- "$script_dir")
dest=${XDG_CONFIG_HOME:-$HOME/.config}/herdr-core/templates
only_harness=
only_role=
include_missing=0
force=0
dry_run=0

usage() {
    cat <<'EOF'
Usage: install-herdr-templates.sh [options]
  --dest DIR          template folder (default: ~/.config/herdr-core/templates)
  --harness a,b       only these harnesses (default: all)
  --role a,b          only these roles (default: all)
  --include-missing   also write templates for harnesses not installed
  --force             overwrite same-named templates not managed by this script
  --dry-run           show what would change, change nothing
  --source DIR        folder holding harnesses/ and roles/ (default: skill folder)
Prints one line per template: Added, Updated, Unchanged, Removed or Skipped.
EOF
}

while [ $# -gt 0 ]; do
    case $1 in
        --dest) dest=$2; shift 2 ;;
        --harness) only_harness=$2; shift 2 ;;
        --role) only_role=$2; shift 2 ;;
        --include-missing) include_missing=1; shift ;;
        --force) force=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        --source) source_root=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# header_value FILE KEY: value of "key: value" inside the leading --- block.
header_value() {
    awk -v key="$2" '
        NR == 1 { if ($0 ~ /^---[ \t\r]*$/) { inh = 1; next } else exit }
        inh && /^---[ \t\r]*$/ { exit }
        inh {
            sub(/\r$/, "")
            i = index($0, ":")
            if (i > 1) {
                k = substr($0, 1, i - 1); v = substr($0, i + 1)
                gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v)
                if (k == key) { print v; exit }
            }
        }' "$1"
}

# body FILE: text after the header, without leading/trailing blank lines.
body() {
    awk '
        { sub(/\r$/, "") }
        NR == 1 && /^---[ \t]*$/ { inh = 1; next }
        inh { if ($0 ~ /^---[ \t]*$/) inh = 0; next }
        { lines[++n] = $0 }
        END {
            s = 1; while (s <= n && lines[s] ~ /^[ \t]*$/) s++
            e = n; while (e >= s && lines[e] ~ /^[ \t]*$/) e--
            for (i = s; i <= e; i++) print lines[i]
        }' "$1"
}

# in_list ITEM LIST: true when LIST is empty or contains ITEM (comma separated).
in_list() {
    [ -z "$2" ] && return 0
    case ",$2," in *",$1,"*) return 0 ;; esac
    return 1
}

is_managed() {
    [ -f "$1" ] && [ "$(header_value "$1" managed-by)" = "$MARKER" ]
}

harness_dir=$source_root/harnesses
role_dir=$source_root/roles
for d in "$harness_dir" "$role_dir"; do
    [ -d "$d" ] || { echo "source folder not found: $d" >&2; exit 1; }
done

# Reject unknown names in the filters.
for pair in "harness:$only_harness:$harness_dir" "role:$only_role:$role_dir"; do
    kind=${pair%%:*}; rest=${pair#*:}; list=${rest%%:*}; dir=${rest#*:}
    old_ifs=$IFS; IFS=,
    for w in $list; do
        [ -f "$dir/$w.md" ] || { IFS=$old_ifs; echo "unknown $kind '$w'" >&2; exit 1; }
    done
    IFS=$old_ifs
done

command -v sh >/dev/null 2>&1 || echo "warning: sh is not on PATH; Herdr cannot start templates" >&2

if [ ! -d "$dest" ]; then
    if [ "$dry_run" = 1 ]; then echo "Would create $dest"; else mkdir -p "$dest"; fi
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM
read_only_text=
[ -f "$role_dir/_read-only.md" ] && read_only_text=$(body "$role_dir/_read-only.md")

for hfile in "$harness_dir"/*.md; do
    [ -f "$hfile" ] || continue
    h=$(basename "$hfile" .md)
    case $h in *[!a-z0-9-]*|-*) echo "invalid source name '$h'" >&2; exit 1 ;; esac
    command=$(header_value "$hfile" command)
    [ -n "$command" ] || { echo "harnesses/$h.md has no command" >&2; exit 1; }
    in_list "$h" "$only_harness" || continue
    probe=$(header_value "$hfile" probe)
    [ -n "$probe" ] || probe=${command%% *}
    installed=0
    command -v "$probe" >/dev/null 2>&1 && installed=1

    for rfile in "$role_dir"/*.md; do
        [ -f "$rfile" ] || continue
        r=$(basename "$rfile" .md)
        case $r in _*) continue ;; *[!a-z0-9-]*|-*) echo "invalid source name '$r'" >&2; exit 1 ;; esac
        in_list "$r" "$only_role" || continue
        name=$h-$r
        path=$dest/$name.md
        if [ "$installed" = 0 ] && [ "$include_missing" = 0 ]; then
            echo "Skipped   $name ($probe not found)"; continue
        fi

        {
            echo '---'
            echo "description: $h $r: $(header_value "$rfile" description)"
            echo "command: $command"
            for key in ready submit stop paste_gap_ms; do
                v=$(header_value "$hfile" "$key")
                [ -n "$v" ] && echo "$key: $v"
            done
            echo "managed-by: $MARKER"
            echo '---'
            if [ "$(header_value "$rfile" edits)" = no ] && [ -n "$read_only_text" ]; then
                printf '%s\n\n' "$read_only_text"
            fi
            body "$rfile"
        } > "$tmp"

        action=Added
        if [ -f "$path" ]; then
            if ! is_managed "$path" && [ "$force" = 0 ]; then
                echo "Skipped   $name (not managed by herdr-orchestrate; use --force)"; continue
            fi
            if cmp -s "$tmp" "$path"; then echo "Unchanged $name"; continue; fi
            action=Updated
        fi
        if [ "$dry_run" = 1 ]; then echo "Would add/update $name"; continue; fi
        cp "$tmp" "$path"
        echo "$action   $name"
    done
done

# Remove managed templates whose harness or role no longer exists.
if [ -d "$dest" ]; then
    for f in "$dest"/*.md; do
        [ -f "$f" ] || continue
        is_managed "$f" || continue
        name=$(basename "$f" .md)
        found=0
        for hfile in "$harness_dir"/*.md; do
            h=$(basename "$hfile" .md)
            case $name in "$h"-*) [ -f "$role_dir/${name#"$h"-}.md" ] && found=1 ;; esac
        done
        [ "$found" = 1 ] && continue
        if [ "$dry_run" = 1 ]; then echo "Would remove $name"; continue; fi
        rm -f "$f"
        echo "Removed   $name (no longer in the sources)"
    done
fi

#!/bin/sh
# install-herdr-templates.sh - generate Herdr (hc) templates from the
# herdr-orchestrate harness and role files. POSIX sh port of
# Install-HerdrTemplates.ps1 for Linux and macOS; same rules, same bytes:
#   - one template per harness and role: <harness>-<role>.md
#   - read-only roles (edits: no) also get roles/_read-only.md
#   - templates carry "managed-by: herdr-orchestrate"; only those are
#     updated or removed, your own templates are left alone
#   - harnesses whose program is not installed are skipped
#   - header keys and values are case-sensitive, the first occurrence of a
#     key wins, a UTF-8 BOM and CRLF line endings are ignored
# Author: jjw(@thejjw)  Last Edit: 2026-12

set -eu
# Byte-wise awk and [a-z] patterns, whatever the user's locale.
LC_ALL=C
export LC_ALL

MARKER=herdr-orchestrate
# Header keys copied from a harness file into its templates (Herdr template settings).
PASS_KEYS='ready submit stop paste_gap_ms'
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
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
Filter names are lowercase and case-sensitive. A filtered run removes no stale
templates; run without filters to clean up.
EOF
}

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

# need_value OPTION ARGS...: fail unless the option has a value.
need_value() {
    [ $# -ge 2 ] || { printf 'missing value for %s\n' "$1" >&2; usage >&2; exit 2; }
}

while [ $# -gt 0 ]; do
    case $1 in
        --dest) need_value "$@"; dest=$2; shift 2 ;;
        --harness) need_value "$@"; only_harness=${only_harness:+$only_harness,}$2; shift 2 ;;
        --role) need_value "$@"; only_role=${only_role:+$only_role,}$2; shift 2 ;;
        --include-missing) include_missing=1; shift ;;
        --force) force=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        --source) need_value "$@"; source_root=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
done

# report ACTION TEXT: one result line.
report() {
    printf '%-9s %s\n' "$1" "$2"
}

# The one parser for source and template files; Read-SourceFile in
# Install-HerdrTemplates.ps1 follows the same rules. Files are named in ARGV
# and read with getline, so empty files and paths with backslashes work.
#   mode=value  FILE         print header KEY (nothing if missing or unclosed)
#   mode=check  FILE...      report the first file whose header never closes; exit 1
#   mode=body   FILE         succeed only for a nonempty trimmed body
#   mode=render H R [RO]     print the template for harness file H, role file R
#                            and the shared read-only rules RO
AWK_PROG='
# load(FILE, ID): header into hv[ID, key] (first wins), trimmed body into
# body[ID], unclosed[ID] = 1 when a --- header never closes. CRLF and a UTF-8
# BOM are ignored; only spaces and tabs count as blank.
function load(file, id,    line, n, st, r, i, k, s, e) {
    n = 0; st = 0
    while ((r = (getline line < file)) > 0) {
        n++
        sub(/\r$/, "", line)
        if (n == 1) {
            sub(/^\357\273\277/, "", line)
            if (line ~ /^---[ \t]*$/) { st = 1; continue }
        }
        if (st == 1) {
            if (line ~ /^---[ \t]*$/) { st = 2; continue }
            i = index(line, ":")
            if (i > 1) {
                k = substr(line, 1, i - 1)
                gsub(/^[ \t]+|[ \t]+$/, "", k)
                if (!((id, k) in hv)) {
                    hv[id, k] = substr(line, i + 1)
                    gsub(/^[ \t]+|[ \t]+$/, "", hv[id, k])
                }
            }
            continue
        }
        bl[id, ++bn[id]] = line
    }
    if (r < 0) { print "cannot read " file; exit 2 }
    close(file)
    unclosed[id] = (st == 1)
    s = 1; e = bn[id] + 0
    while (s <= e && bl[id, s] ~ /^[ \t]*$/) s++
    while (e >= s && bl[id, e] ~ /^[ \t]*$/) e--
    body[id] = ""
    for (i = s; i <= e; i++) body[id] = body[id] (i > s ? "\n" : "") bl[id, i]
}
function val(id, k) {
    return ((id, k) in hv) ? hv[id, k] : ""
}
BEGIN {
    if (mode == "value") {
        load(ARGV[1], 1)
        if (!unclosed[1] && val(1, key) != "") print val(1, key)
    } else if (mode == "body") {
        load(ARGV[1], 1)
        exit (body[1] == "")
    } else if (mode == "check") {
        for (a = 1; a < ARGC; a++) {
            load(ARGV[a], a)
            if (unclosed[a]) { print "unclosed header in " ARGV[a]; exit 1 }
        }
    } else if (mode == "render") {
        load(ARGV[1], "h"); load(ARGV[2], "r")
        ro = ""
        if (ARGC > 3) { load(ARGV[3], "o"); ro = body["o"] }
        printf "---\ndescription: %s %s: %s\ncommand: %s\n", hname, rname, val("r", "description"), val("h", "command")
        n = split(passkeys, pk, " ")
        for (i = 1; i <= n; i++) if (val("h", pk[i]) != "") printf "%s: %s\n", pk[i], val("h", pk[i])
        printf "managed-by: %s\n---\n", marker
        # Body: the shared read-only rules (read-only roles), a blank line, the role text.
        out = (val("r", "edits") == "no") ? ro : ""
        if (body["r"] != "") out = out (out != "" ? "\n\n" : "") body["r"]
        if (out != "") print out
    }
    exit
}'

# header_value FILE KEY
header_value() {
    awk -v mode=value -v key="$2" "$AWK_PROG" "$1"
}

is_managed() {
    [ -f "$1" ] && [ "$(header_value "$1" managed-by)" = "$MARKER" ]
}

# in_list ITEM LIST: true when LIST is empty or contains ITEM (space separated).
in_list() {
    [ -z "$2" ] && return 0
    case " $2 " in *" $1 "*) return 0 ;; esac
    return 1
}

# check_name FILE: the file name is a valid harness or role name, or exit.
check_name() {
    n=${1##*/}
    n=${n%.md}
    case $n in
        ''|-*|*[!a-z0-9-]*) die "invalid source name '$n': use a-z, 0-9 and -" ;;
    esac
}

# check_filter KIND LIST KNOWN: validate comma-separated LIST against space-
# separated KNOWN names; sets filter_out to the normalized space-separated list.
check_filter() {
    filter_out=
    old_ifs=$IFS
    IFS=,
    set -f
    for w in $2; do
        [ -n "$w" ] || continue
        # die exits, so IFS and set -f need no restoring on these paths.
        case $w in -*|*[!a-z0-9-]*) die "unknown $1 '$w'" ;; esac
        case " $3 " in
            *" $w "*) filter_out=${filter_out:+$filter_out }$w ;;
            *) die "unknown $1 '$w'" ;;
        esac
    done
    set +f
    IFS=$old_ifs
}

[ -n "$dest" ] || die "empty destination"
[ -n "$source_root" ] || die "empty source folder"
harness_dir=$source_root/harnesses
role_dir=$source_root/roles
read_only=$role_dir/_read-only.md
for d in "$harness_dir" "$role_dir"; do
    [ -d "$d" ] || die "source folder not found: $d"
done

# Validate every source before writing anything.
known_harnesses=
known_roles=
set --
for hfile in "$harness_dir"/*.md; do
    [ -f "$hfile" ] || continue
    check_name "$hfile"
    h=${hfile##*/}
    h=${h%.md}
    known_harnesses=${known_harnesses:+$known_harnesses }$h
    set -- "$@" "$hfile"
done
for rfile in "$role_dir"/*.md; do
    [ -f "$rfile" ] || continue
    case ${rfile##*/} in _*) continue ;; esac
    check_name "$rfile"
    r=${rfile##*/}
    r=${r%.md}
    known_roles=${known_roles:+$known_roles }$r
    set -- "$@" "$rfile"
done
if [ -f "$read_only" ]; then set -- "$@" "$read_only"; else read_only=; fi
# An empty source set would mark every managed template as stale.
[ -n "$known_harnesses" ] || die "no harnesses found in $harness_dir"
[ -n "$known_roles" ] || die "no roles found in $role_dir"
bad=$(awk -v mode=check "$AWK_PROG" "$@") || die "$bad"
needs_read_only=0
for r in $known_roles; do
    case $(header_value "$role_dir/$r.md" edits) in
        yes) ;;
        no) needs_read_only=1 ;;
        *) die "roles/$r.md must specify edits: yes or edits: no" ;;
    esac
done
if [ "$needs_read_only" = 1 ]; then
    [ -n "$read_only" ] && awk -v mode=body "$AWK_PROG" "$read_only" ||
        die "missing or empty instructions in $role_dir/_read-only.md"
fi
for h in $known_harnesses; do
    [ -n "$(header_value "$harness_dir/$h.md" command)" ] || die "harnesses/$h.md has no command"
done
check_filter harness "$only_harness" "$known_harnesses"
only_harness=$filter_out
check_filter role "$only_role" "$known_roles"
only_role=$filter_out

expected=
for h in $known_harnesses; do
    for r in $known_roles; do
        case " $expected " in
            *" $h-$r "*) die "ambiguous template name '$h-$r'" ;;
        esac
        expected=${expected:+$expected }$h-$r
    done
done

command -v sh >/dev/null 2>&1 || echo "warning: sh is not on PATH; Herdr cannot start templates" >&2

if [ ! -d "$dest" ]; then
    if [ "$dry_run" = 1 ]; then printf 'Would create %s\n' "$dest"; else mkdir -p -- "$dest"; fi
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# Names were validated above, so the known lists are safe to split on spaces.
for h in $known_harnesses; do
    hfile=$harness_dir/$h.md
    in_list "$h" "$only_harness" || continue
    probe=$(header_value "$hfile" probe)
    if [ -z "$probe" ]; then
        probe=$(header_value "$hfile" command)
        probe=${probe%% *}
    fi
    installed=0
    if command -v "$probe" >/dev/null 2>&1; then installed=1; fi

    for r in $known_roles; do
        rfile=$role_dir/$r.md
        in_list "$r" "$only_role" || continue
        name=$h-$r
        path=$dest/$name.md
        if [ "$installed" = 0 ] && [ "$include_missing" = 0 ]; then
            report Skipped "$name ($probe not found)"
            continue
        fi

        awk -v mode=render -v hname="$h" -v rname="$r" -v marker="$MARKER" -v passkeys="$PASS_KEYS" \
            "$AWK_PROG" "$hfile" "$rfile" ${read_only:+"$read_only"} > "$tmp"

        action=Added
        if [ -f "$path" ]; then
            if ! is_managed "$path" && [ "$force" = 0 ]; then
                report Skipped "$name (not managed by herdr-orchestrate; use --force)"
                continue
            fi
            if cmp -s -- "$tmp" "$path"; then report Unchanged "$name"; continue; fi
            action=Updated
        fi
        if [ "$dry_run" = 1 ]; then
            if [ "$action" = Added ]; then report "Would add" "$name"; else report "Would update" "$name"; fi
            continue
        fi
        cat "$tmp" > "$path"
        report "$action" "$name"
    done
done

# Remove managed templates whose harness or role no longer exists
# (skipped on filtered runs so --harness/--role only touch matching templates).
if [ -z "$only_harness" ] && [ -z "$only_role" ] && [ -d "$dest" ]; then
    for f in "$dest"/*.md; do
        [ -f "$f" ] || continue
        is_managed "$f" || continue
        name=${f##*/}
        name=${name%.md}
        case $name in
            *[!a-z0-9-]*) ;;
            *) case " $expected " in *" $name "*) continue ;; esac ;;
        esac
        if [ "$dry_run" = 1 ]; then report "Would remove" "$name"; continue; fi
        rm -f -- "$f"
        report Removed "$name (no longer in the sources)"
    done
fi

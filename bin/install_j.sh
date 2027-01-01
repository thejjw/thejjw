#!/bin/bash
# ---------------------------------------------------------------------------
# One-shot environment bootstrap
# Installs packages, nvm/node, and embeds functions into ~/.bashrc.
# ---------------------------------------------------------------------------
# 2026.4-2026.7 @thejjw

set -e

FORCE_REINSTALL=false
INSTALL_GHOSTTY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force)
      FORCE_REINSTALL=true
      shift
      ;;
    --ghostty)
      INSTALL_GHOSTTY=true
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--force] [--ghostty]"
      exit 0
      ;;
    *)
      echo "install_j.sh: unknown argument: $1" >&2
      echo "Usage: $0 [--force] [--ghostty]" >&2
      exit 1
      ;;
  esac
done

PACKAGES="age gnupg pinentry-curses tmux build-essential git cmatrix fonts-noto-cjk curl wget ripgrep jq parallel zstd xz-utils lzip webp btop bubblewrap socat fd-find fzf"
NVM_VERSION="v0.41.0"
NVM_INSTALL_URL="https://raw.githubusercontent.com/nvm-sh/nvm/${NVM_VERSION}/install.sh"
UV_INSTALL_URL="https://astral.sh/uv/install.sh"

# >>> config file helpers >>>
# Filter a config file into a sibling, then atomically replace the target, not
# the user's dotfiles symlink. Refuse dangling links, loops and special files.
update_config_file() (
  local file="$1" link tmp input=/dev/null mode=600
  shift
  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" ]] || { echo "install_j.sh: not a regular file: $file" >&2; return 1; }
    while [[ -L "$file" ]]; do
      link="$(readlink "$file")" || return 1
      if [[ "$link" == /* ]]; then
        file="$link"
      else
        file="$(dirname "$file")/$link"
      fi
    done
    input="$file"
    mode="$(_jjw_file_mode "$file")" || return 1
  fi

  tmp="$(mktemp "${file}.tmp.XXXXXX")" || return 1
  trap 'rm -f -- "$tmp"' EXIT
  "$@" < "$input" > "$tmp" || return 1
  chmod "$mode" "$tmp" && mv -f -- "$tmp" "$file"
)

# Drop only complete, non-overlapping sections. Keep a user's unterminated
# final line intact and never publish partial output from a malformed profile.
remove_profile_section() {
  local profile_file="$1" start_marker="$2" end_marker="$3" last
  [[ -e "$profile_file" || -L "$profile_file" ]] || return 0
  [[ -f "$profile_file" ]] || { echo "install_j.sh: invalid profile: $profile_file" >&2; return 1; }
  grep -Fxq -e "$start_marker" -e "$end_marker" "$profile_file" || {
    [[ $? == 1 ]] && return 0
    return 1
  }

  last="$(tail -c 1 "$profile_file")" || return 1
  if ! update_config_file "$profile_file" awk -v start="$start_marker" -v end="$end_marker" \
      -v partial="${last:+1}" '
    $0 == start { if (skip) exit 1; skip = 1; next }
    $0 == end   { if (!skip) exit 1; skip = 0; next }
    !skip { printf "%s%s", sep, $0; sep = ORS; kept = NR }
    END {
      if (skip) exit 1
      if (kept && (kept < NR || !partial)) print ""
    }
  '; then
    echo "install_j.sh: cannot remove $start_marker from $profile_file; check section markers" >&2
    return 1
  fi
}
# <<< config file helpers <<<

# >>> jjw-aikeys runtime >>>

# Print the encrypted API-key vault format header.
_jjw_aikeys_header() {
  printf '%s' 'JJW-AIKEYS-V1'
}

# Print ordered primary|alias|alias-description rows for every managed key.
_jjw_aikeys_spec() {
  printf '%s\n' \
    'DEEPSEEK_API_KEY||' \
    'ZAI_API_KEY||' \
    'MINIMAX_CODE_API_KEY||' \
    'KIMI_CODE_PLAN_API_KEY||' \
    'QWEN_TOKEN_PLAN_API_KEY|BAILIAN_TOKEN_PLAN_API_KEY|Qwen and Bailian aliases' \
    'GEMINI_API_KEY||' \
    'NVIDIA_API_KEY||' \
    'OPENROUTER_API_KEY||' \
    'CORAL_SUBSCRIPTION_KEY||'
}

# Print the encrypted API-key vault path for the active user.
_jjw_aikeys_path() {
  printf '%s/jjw/aikeys.age' "${XDG_CONFIG_HOME:-${HOME}/.config}"
}

# Return a file mode using GNU stat on Linux or BSD stat on macOS.
_jjw_file_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null
}

# Return success only for an API-key name supported by the vault format.
_jjw_aikeys_name_allowed() {
  local wanted="$1" primary alias alias_description
  while IFS='|' read -r primary alias alias_description; do
    if [[ "$wanted" == "$primary" || ( -n "$alias" && "$wanted" == "$alias" ) ]]; then
      return 0
    fi
  done < <(_jjw_aikeys_spec)
  return 1
}

# Validate a decrypted vault payload completely before any values are exported.
_jjw_aikeys_validate() {
  local payload="$1" line name value seen='|' first=true count=0
  local primary alias alias_description primary_value alias_value

  while IFS= read -r line || [[ -n "$line" ]]; do
    if $first; then
      first=false
      if [[ "$line" != "$(_jjw_aikeys_header)" ]]; then
        echo "cloakj: unsupported or malformed vault payload" >&2
        return 1
      fi
      continue
    fi

    if [[ "$line" != *=* || "$line" == *$'\r'* ]]; then
      echo "cloakj: malformed vault entry" >&2
      return 1
    fi
    name="${line%%=*}"
    value="${line#*=}"
    if ! _jjw_aikeys_name_allowed "$name"; then
      echo "cloakj: unsupported vault entry: $name" >&2
      return 1
    fi
    if [[ -z "$value" ]]; then
      echo "cloakj: empty vault entry: $name" >&2
      return 1
    fi
    case "$seen" in
      *"|${name}|"*)
        echo "cloakj: duplicate vault entry: $name" >&2
        return 1
        ;;
    esac
    seen="${seen}${name}|"
    count=$((count + 1))
  done <<< "$payload"

  if $first || (( count == 0 )); then
    echo "cloakj: vault contains no API keys" >&2
    return 1
  fi

  while IFS='|' read -r primary alias alias_description; do
    [[ -n "$alias" ]] || continue
    primary_value="$(_jjw_aikeys_value "$payload" "$primary" 2>/dev/null || true)"
    alias_value="$(_jjw_aikeys_value "$payload" "$alias" 2>/dev/null || true)"
    if [[ -n "$primary_value" || -n "$alias_value" ]]; then
      if [[ -z "$primary_value" || -z "$alias_value" ]]; then
        echo "cloakj: ${alias_description} must both be present" >&2
        return 1
      fi
      if [[ "$primary_value" != "$alias_value" ]]; then
        echo "cloakj: ${alias_description} do not match" >&2
        return 1
      fi
    fi
  done < <(_jjw_aikeys_spec)
}

# Print one named value from an already validated vault payload.
_jjw_aikeys_value() {
  local payload="$1" wanted="$2" line name
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" == *=* ]] || continue
    name="${line%%=*}"
    if [[ "$name" == "$wanted" ]]; then
      printf '%s' "${line#*=}"
      return 0
    fi
  done <<< "$payload"
  return 1
}

# Export every entry from an already validated payload into the current shell.
_jjw_aikeys_export() {
  local payload="$1" line name value count=0
  _jjw_aikeys_validate "$payload" || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" == *=* ]] || continue
    name="${line%%=*}"
    value="${line#*=}"
    if ! export "$name=$value"; then
      echo "cloakj: cannot export vault entry: $name" >&2
      return 1
    fi
    count=$((count + 1))
  done <<< "$payload"
  JJW_AIKEYS_LOADED_COUNT="$count"
}

# Read one API key without echoing it; compatible with Bash and zsh.
_jjw_read_hidden() {
  local prompt="$1" value
  if [[ ! -r /dev/tty ]]; then
    echo "cloakj: an interactive terminal is required" >&2
    return 1
  fi
  if [[ -n "${ZSH_VERSION:-}" ]]; then
    IFS= read -r -s "value?${prompt}" < /dev/tty || return 1
  else
    IFS= read -r -s -p "$prompt" value < /dev/tty || return 1
  fi
  printf '\n' > /dev/tty
  printf '%s' "$value"
}

# Prompt for a missing or replaceable key and print the selected value.
_jjw_cloak_value() {
  local name="$1" current="$2" force="$3" entered
  if [[ -n "$current" ]] && ! $force; then
    printf '%s' "$current"
    return 0
  fi
  if [[ -n "$current" ]]; then
    entered="$(_jjw_read_hidden "Enter $name (blank keeps stored value): ")" || return 1
    printf '%s' "${entered:-$current}"
  else
    entered="$(_jjw_read_hidden "Enter $name (blank skips): ")" || return 1
    printf '%s' "$entered"
  fi
}

# Reject unsafe vault paths and enforce owner-only permissions.
_jjw_aikeys_check_path() {
  local file="$1" dir mode
  dir="${file%/*}"
  if [[ -L "$dir" || ! -d "$dir" ]]; then
    echo "cloakj: vault directory must be a regular directory: $dir" >&2
    return 1
  fi
  mode="$(_jjw_file_mode "$dir")" || {
    echo "cloakj: cannot inspect vault directory permissions: $dir" >&2
    return 1
  }
  if [[ "$mode" != "700" ]]; then
    echo "cloakj: insecure permissions on $dir (expected 700, found $mode)" >&2
    return 1
  fi
  if [[ -L "$file" || ! -f "$file" ]]; then
    echo "cloakj: vault must be a regular file: $file" >&2
    return 1
  fi
  mode="$(_jjw_file_mode "$file")" || {
    echo "cloakj: cannot inspect vault permissions: $file" >&2
    return 1
  }
  if [[ "$mode" != "600" ]]; then
    echo "cloakj: insecure permissions on $file (expected 600, found $mode)" >&2
    return 1
  fi
}

# Decrypt aikeys.age and load every stored key into the current shell session.
uncloakj() {
  local file payload had_xtrace=false count
  if (( $# > 1 )); then
    echo "Usage: uncloakj" >&2
    return 1
  fi
  case "${1:-}" in
    '') ;;
    -h|--help)
      echo "Usage: uncloakj"
      return 0
      ;;
    *)
      echo "uncloakj: unknown argument: $1" >&2
      echo "Usage: uncloakj" >&2
      return 1
      ;;
  esac

  file="$(_jjw_aikeys_path)"
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    echo "uncloakj: no encrypted API-key vault found; starting cloakj" >&2
    cloakj
    return $?
  fi
  command -v age >/dev/null 2>&1 || {
    echo "uncloakj: age is required (install with 'apt install age' or 'brew install age')" >&2
    return 1
  }
  _jjw_aikeys_check_path "$file" || return 1

  case "$-" in *x*) had_xtrace=true; set +x ;; esac
  if ! payload="$(age --decrypt "$file")"; then
    unset payload
    $had_xtrace && set -x
    echo "uncloakj: vault decryption failed" >&2
    return 1
  fi
  if ! _jjw_aikeys_validate "$payload"; then
    unset payload
    $had_xtrace && set -x
    return 1
  fi
  if ! _jjw_aikeys_export "$payload"; then
    unset payload JJW_AIKEYS_LOADED_COUNT
    $had_xtrace && set -x
    return 1
  fi
  count="${JJW_AIKEYS_LOADED_COUNT:-0}"
  unset payload JJW_AIKEYS_LOADED_COUNT
  $had_xtrace && set -x
  echo "uncloakj: loaded $count API key(s) into the current shell session"
}

# Create or update the passphrase-encrypted API-key vault.
cloakj() {
  local force=false file dir old_payload='' payload tmp='' had_xtrace=false
  local primary alias alias_description current selected count
  if (( $# > 1 )); then
    echo "Usage: cloakj [--force]" >&2
    return 1
  fi
  case "${1:-}" in
    '') ;;
    --force) force=true ;;
    -h|--help)
      echo "Usage: cloakj [--force]"
      return 0
      ;;
    *)
      echo "cloakj: unknown argument: $1" >&2
      echo "Usage: cloakj [--force]" >&2
      return 1
      ;;
  esac

  command -v age >/dev/null 2>&1 || {
    echo "cloakj: age is required (install with 'apt install age' or 'brew install age')" >&2
    return 1
  }
  file="$(_jjw_aikeys_path)"
  dir="${file%/*}"
  if [[ -L "$dir" ]]; then
    echo "cloakj: refusing symlinked vault directory: $dir" >&2
    return 1
  fi
  if [[ ! -d "$dir" ]]; then
    (umask 077; mkdir -p "$dir") || return 1
    chmod 700 "$dir" || return 1
  else
    local dir_mode
    dir_mode="$(_jjw_file_mode "$dir")" || return 1
    if [[ "$dir_mode" != "700" ]]; then
      chmod 700 "$dir" || {
        echo "cloakj: cannot secure vault directory permissions: $dir" >&2
        return 1
      }
    fi
  fi
  if [[ -e "$file" || -L "$file" ]]; then
    _jjw_aikeys_check_path "$file" || return 1
  fi

  case "$-" in *x*) had_xtrace=true; set +x ;; esac
  if [[ -f "$file" ]]; then
    if ! old_payload="$(age --decrypt "$file")"; then
      unset old_payload
      $had_xtrace && set -x
      echo "cloakj: existing vault decryption failed" >&2
      return 1
    fi
    if ! _jjw_aikeys_validate "$old_payload"; then
      unset old_payload
      $had_xtrace && set -x
      return 1
    fi
  fi

  payload="$(_jjw_aikeys_header)"
  count=0
  while IFS='|' read -r primary alias alias_description; do
    current="$(_jjw_aikeys_value "$old_payload" "$primary" 2>/dev/null || true)"
    if [[ -z "$current" && -n "$alias" ]]; then
      current="$(_jjw_aikeys_value "$old_payload" "$alias" 2>/dev/null || true)"
    fi
    selected="$(_jjw_cloak_value "$primary" "$current" "$force")" || {
      unset old_payload payload primary alias alias_description current selected tmp
      $had_xtrace && set -x
      return 1
    }
    if [[ -n "$selected" ]]; then
      payload="${payload}"$'\n'"${primary}=${selected}"
      count=$((count + 1))
      if [[ -n "$alias" ]]; then
        payload="${payload}"$'\n'"${alias}=${selected}"
        count=$((count + 1))
      fi
    fi
  done < <(_jjw_aikeys_spec)

  if (( count == 0 )); then
    unset old_payload payload primary alias alias_description current selected
    $had_xtrace && set -x
    echo "cloakj: no API keys were provided" >&2
    return 1
  fi
  if ! _jjw_aikeys_validate "$payload"; then
    unset old_payload payload primary alias alias_description current selected
    $had_xtrace && set -x
    return 1
  fi

  if [[ -f "$file" && "$payload" == "$old_payload" ]] && ! $force; then
    if ! _jjw_aikeys_export "$payload"; then
      unset old_payload payload primary alias alias_description current selected JJW_AIKEYS_LOADED_COUNT
      $had_xtrace && set -x
      return 1
    fi
    unset old_payload payload primary alias alias_description current selected JJW_AIKEYS_LOADED_COUNT
    $had_xtrace && set -x
    echo "cloakj: vault unchanged; loaded existing keys into the current shell session"
    return 0
  fi

  tmp="$(umask 077; mktemp "${dir}/.aikeys.age.XXXXXX")" || {
    unset old_payload payload primary alias alias_description current selected tmp
    $had_xtrace && set -x
    return 1
  }
  if ! (
    trap 'rm -f "$tmp"; exit 1' HUP INT TERM
    printf '%s\n' "$payload" | age --passphrase > "$tmp"
  ); then
    rm -f "$tmp"
    unset old_payload payload primary alias alias_description current selected
    $had_xtrace && set -x
    echo "cloakj: vault encryption failed; existing vault was not changed" >&2
    return 1
  fi
  if ! chmod 600 "$tmp" || ! mv "$tmp" "$file"; then
    rm -f "$tmp"
    unset old_payload payload primary alias alias_description current selected
    $had_xtrace && set -x
    echo "cloakj: failed to replace vault; existing vault was not changed" >&2
    return 1
  fi
  if ! _jjw_aikeys_export "$payload"; then
    unset old_payload payload primary alias alias_description current selected JJW_AIKEYS_LOADED_COUNT
    $had_xtrace && set -x
    echo "cloakj: vault stored, but one or more keys could not be loaded into this shell" >&2
    return 1
  fi
  unset old_payload payload primary alias alias_description current selected JJW_AIKEYS_LOADED_COUNT
  $had_xtrace && set -x
  echo "cloakj: stored and loaded $count API key(s) in $file"
}

# Unlock the encrypted vault in the parent shell when a required value is absent.
_jjw_prepare_secret() {
  local current="$1" vault
  [[ -n "$current" ]] && return 0
  vault="$(_jjw_aikeys_path)"
  if [[ -e "$vault" || -L "$vault" ]]; then
    uncloakj
  fi
}

# Resolve a session value first, then the legacy plaintext store when no vault exists.
_jjw_secret() {
  local name="$1" current="$2" vault dir file dir_mode mode value
  if [[ -n "$current" ]]; then
    printf '%s' "$current"
    return 0
  fi
  vault="$(_jjw_aikeys_path)"
  if [[ -e "$vault" || -L "$vault" ]]; then
    echo "secret: required key is missing from encrypted vault; run cloakj" >&2
    return 1
  fi

  dir="${XDG_CONFIG_HOME:-${HOME}/.config}/jjw/s"
  file="${dir}/${name}"
  dir_mode="$(_jjw_file_mode "$dir")" || {
    echo "secret: cannot inspect directory permissions: $dir" >&2
    return 1
  }
  if [[ "$dir_mode" != "700" ]]; then
    echo "secret: insecure permissions on $dir (expected 700, found $dir_mode)" >&2
    return 1
  fi
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo "secret: missing regular file: $file" >&2
    return 1
  fi
  mode="$(_jjw_file_mode "$file")" || {
    echo "secret: cannot inspect permissions: $file" >&2
    return 1
  }
  if [[ "$mode" != "600" ]]; then
    echo "secret: insecure permissions on $file (expected 600, found $mode)" >&2
    return 1
  fi
  IFS= read -r value < "$file" || true
  if [[ -z "$value" ]]; then
    echo "secret: empty credential file: $file" >&2
    return 1
  fi
  printf '%s' "$value"
}

# <<< jjw-aikeys runtime <<<

# >>> libjxl runtime >>>
# Install the libjxl CLI tools (cjxl/djxl/jxlinfo).
#
#   install_libjxl_static_tools [--force]   static tarball only; non-zero on failure
#   install_libjxl_tools [--force]          static tarball, else Homebrew/apt package
#
# The published static tarballs are fully linked (no dynamic loader), so they
# run on any Linux amd64/arm64 without distro detection. The apt fallback
# (libjxl-tools) is much older than the static build, so it is a last resort.
install_libjxl_static_tools() {
  local force=false url archive tmp_dir b rc
  local -a want=(cjxl djxl jxlinfo)

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force) force=true; shift ;;
      -h|--help) echo "Usage: install_libjxl_static_tools [--force]"; return 0 ;;
      *) echo "install_libjxl_static_tools: unknown argument: $1" >&2; return 2 ;;
    esac
  done

  # The static tarballs are Linux ELF builds; on macOS the tools come from
  # Homebrew, so bail out before downloading or writing to /usr/local/bin.
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "libjxl: the static tarball is Linux-only (this is $(uname -s))" >&2
    return 1
  fi

  if command -v cjxl >/dev/null 2>&1 && ! $force; then
    echo "libjxl: cjxl already present at $(command -v cjxl) -- skipping (use --force to reinstall)"
    return 0
  fi

  # Static tarballs are published per architecture. macOS reports "arm64" and
  # Linux reports "aarch64", so only the Linux spelling matches here.
  case "$(uname -m)" in
    x86_64|amd64) url="https://github.com/libjxl/libjxl/releases/latest/download/jxl-linux-x86_64-static.tar.lz" ;;
    aarch64)      url="https://github.com/libjxl/libjxl/releases/latest/download/jxl-linux-aarch64-static.tar.lz" ;;
    *) echo "libjxl: no static tarball for $(uname -m)" >&2; return 1 ;;
  esac

  # The asset is lzip-compressed (.tar.lz).
  # PACKAGES also lists lzip, but that install runs after this
  # function, so provision it here.
  if ! command -v lzip >/dev/null 2>&1; then
    echo "libjxl: lzip missing; installing it for release extraction"
    sudo apt-get install -y lzip >/dev/null 2>&1 \
      || { sudo apt-get update >/dev/null 2>&1 && sudo apt-get install -y lzip; } \
      || { echo "libjxl: lzip is required to extract the static release" >&2; return 1; }
  fi

  tmp_dir="$(mktemp -d)" || return 1
  archive="${tmp_dir}/jxl.tar.lz"

  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 -o "$archive" "$url" || { rm -rf "$tmp_dir"; return 1; }
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$archive" "$url" || { rm -rf "$tmp_dir"; return 1; }
  else
    echo "libjxl: curl/wget missing; installing curl for release download"
    sudo apt-get install -y curl >/dev/null 2>&1 \
      || { sudo apt-get update >/dev/null 2>&1 && sudo apt-get install -y curl; } \
      || { echo "libjxl: curl or wget is required to download the static release" >&2; rm -rf "$tmp_dir"; return 1; }
    curl -fL --retry 3 -o "$archive" "$url" || { rm -rf "$tmp_dir"; return 1; }
  fi

  # Read through the archive padding so lzip can verify the complete stream.
  # Scope pipefail to extraction; interactive callers need not have enabled it.
  if ! (set -o pipefail; lzip -dc "$archive" | tar -xi -C "$tmp_dir"); then
    echo "libjxl: extraction failed" >&2
    rm -rf "$tmp_dir"
    return 1
  fi

  # Validate the entire release before replacing any working tools. Usage
  # exits are fine, but 126/127 indicate an executable or loader failure.
  for b in "${want[@]}"; do
    if [[ -L "$tmp_dir/tools" || ! -f "$tmp_dir/tools/$b" || -L "$tmp_dir/tools/$b" ]]; then
      echo "libjxl: ${b} not found in tarball as a regular file" >&2
      rm -rf "$tmp_dir"
      return 1
    fi
    rc=0
    "$tmp_dir/tools/$b" --help >/dev/null 2>&1 || rc=$?
    if [[ "$rc" -eq 126 || "$rc" -eq 127 ]]; then
      echo "libjxl: ${b} failed to run (rc=${rc})" >&2
      rm -rf "$tmp_dir"
      return 1
    fi
  done
  for b in "${want[@]}"; do
    sudo install -m 0755 "$tmp_dir/tools/$b" /usr/local/bin/ || { rm -rf "$tmp_dir"; return 1; }
  done
  rm -rf "$tmp_dir"
  echo "libjxl: static tools installed to /usr/local/bin (${want[*]})"
}

install_libjxl_tools() {
  local -a args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force) args=(--force); shift ;;
      -h|--help) echo "Usage: install_libjxl_tools [--force]"; return 0 ;;
      *) echo "install_libjxl_tools: unknown argument: $1" >&2; return 2 ;;
    esac
  done
  if ! install_libjxl_static_tools "${args[@]}"; then
    case "$(uname -s)" in
      Darwin)
        command -v brew >/dev/null 2>&1 || { echo "libjxl: brew is required on macOS" >&2; return 1; }
        echo "libjxl: installing the jpeg-xl tools via Homebrew" >&2
        brew install jpeg-xl || return 1
        ;;
      *)
        echo "libjxl: static install unavailable; using the libjxl-tools apt package (older than the static build)" >&2
        command -v apt-get >/dev/null 2>&1 || { echo "libjxl: apt-get not found" >&2; return 1; }
        sudo apt-get install -y libjxl-tools \
          || { sudo apt-get update && sudo apt-get install -y libjxl-tools; } \
          || return 1
        ;;
    esac
  fi
  echo "libjxl: cjxl resolves to $(command -v cjxl)"
}
# <<< libjxl runtime <<<

# Use zsh profile on macOS, bash profile elsewhere.
if [[ "$(uname -s)" == "Darwin" ]]; then
  PROFILE="${HOME}/.zshrc"
  # The static tarball is Linux-only; on macOS the tools come from Homebrew.
  install_libjxl_tools || echo "libjxl: tools unavailable; continuing" >&2
else
  PROFILE="${HOME}/.bashrc"

  if ! which apt >/dev/null; then
    echo "apt not found, skipping apt-based package installation."
  else
    sudo apt-get update
    if $FORCE_REINSTALL; then
      install_libjxl_tools --force || echo "libjxl: tools unavailable; continuing" >&2
    else
      install_libjxl_tools || echo "libjxl: tools unavailable; continuing" >&2
    fi
    # PACKAGES is intentionally split into separate apt arguments.
    # shellcheck disable=SC2086
    sudo apt-get install -y $PACKAGES
  fi
fi

if [[ ( -e "$PROFILE" || -L "$PROFILE" ) && ! -f "$PROFILE" ]]; then
  echo "install_j.sh: invalid profile: $PROFILE" >&2
  exit 1
fi

# >>> AVIF runtime >>>
# Older libavif packages may provide avifenc without the animation quality flags.
check_avif_encoder() {
  local help option
  help=$(avifenc --help 2>&1) || return 1
  for option in --qcolor --qalpha --repetition-count --duration --timescale; do
    if [[ "$help" != *"$option"* ]]; then
      echo "AVIF: avifenc lacks $option; install a newer libavif CLI" >&2
      return 1
    fi
  done
}

# Install the optional archive tools after the base packages (including webp).
install_avif_tools() {
  local tool need_avif=false
  if $FORCE_REINSTALL || ! command -v avifdec >/dev/null ||
     ! check_avif_encoder 2>/dev/null; then
    need_avif=true
  fi

  if [[ "$(uname -s)" == Darwin ]]; then
    if command -v brew >/dev/null; then
      if ! command -v webpmux >/dev/null || ! command -v anim_dump >/dev/null; then
        brew install webp || return 1
      fi
      if ! command -v ffmpeg >/dev/null; then
        brew install ffmpeg || return 1
      fi
      if $need_avif; then
        if $FORCE_REINSTALL && brew list --versions libavif >/dev/null 2>&1; then
          brew reinstall libavif || return 1
        else
          brew install libavif || return 1
        fi
      fi
    fi
  elif command -v apt-get >/dev/null; then
    if ! command -v ffmpeg >/dev/null; then
      sudo apt-get install -y ffmpeg || return 1
    fi
    if $need_avif; then
      local -a options=()
      if $FORCE_REINSTALL; then options+=(--reinstall); fi
      sudo apt-get install -y "${options[@]}" libavif-bin || return 1
    fi
  fi

  # Some webp builds omit anim_dump even when webpmux is present.
  for tool in webpmux anim_dump avifenc avifdec ffmpeg; do
    if ! command -v "$tool" >/dev/null; then
      echo "AVIF: missing $tool on PATH" >&2
      return 1
    fi
  done
  check_avif_encoder
}

install_avif_tools || echo "AVIF: archive tools unavailable; continuing" >&2
# <<< AVIF runtime <<<

# age, GnuPG, and terminal pinentry support are default packages. The apt path
# installs them with PACKAGES; macOS and other Homebrew-based systems install
# age and GnuPG here. Homebrew's GnuPG formula includes pinentry.
if ! command -v age >/dev/null 2>&1 && command -v brew >/dev/null 2>&1; then
  brew install age
fi
if ! command -v gpg >/dev/null 2>&1 && command -v brew >/dev/null 2>&1; then
  brew install gnupg
fi
if ! command -v age >/dev/null 2>&1; then
  echo "install_j.sh: age is required; install it with 'apt install age' or 'brew install age'" >&2
  exit 1
fi

# Never feed the shell a partial response, even when curl fails after writing
# a valid prefix. Keep the temporary file and cleanup trap local to this call.
_jjw_run_installer() (
  local url="$1" script
  shift
  script="$(mktemp)" || return 1
  trap 'rm -f -- "$script"' EXIT
  curl --proto '=https' --tlsv1.2 -fsSL -o "$script" "$url" || return 1
  [[ -s "$script" ]] || { echo "Empty installer: $url" >&2; return 1; }
  "$@" < "$script"
)

# ---------------------------------------------------------------------------
# Ghostty terminal - Ubuntu only, opt-in via --ghostty
# ---------------------------------------------------------------------------
if $INSTALL_GHOSTTY; then
  if [[ "$(uname -s)" != "Linux" ]] || ! grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
    echo "ghostty: skipping -- Ubuntu Linux required (detected: $(uname -s)/$(grep '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2 || echo unknown))"
  elif command -v ghostty &>/dev/null && ! $FORCE_REINSTALL; then
    echo "ghostty: already installed -- skipping (use --force to reinstall)"
  else
    echo "ghostty: installing via mkasberg/ghostty-ubuntu..."
    _jjw_run_installer https://raw.githubusercontent.com/mkasberg/ghostty-ubuntu/HEAD/install.sh /bin/bash
    echo "ghostty: done"
  fi
fi

# ---------------------------------------------------------------------------
# node install via nvm
# ---------------------------------------------------------------------------

if command -v node &>/dev/null && command -v npm &>/dev/null; then
  echo "node $(node -v) / npm $(npm -v) already installed -- skipping nvm"
else
  _jjw_run_installer "$NVM_INSTALL_URL" bash
  # Match nvm's install directory, including XDG and custom locations.
  if [[ -z "${NVM_DIR:-}" ]]; then
    NVM_DIR="${XDG_CONFIG_HOME:+$XDG_CONFIG_HOME/nvm}"
    export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  fi
  # shellcheck disable=SC1091
  source "$NVM_DIR/nvm.sh"
  nvm install --lts
fi

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------
if command -v python3 &>/dev/null || command -v python &>/dev/null; then
  echo "python already present -- skipping installation"
else
  echo "python not found: installing via native package manager..."
  if command -v apt-get &>/dev/null; then
    sudo apt-get update
    sudo apt-get install -y python3 python3-pip python3-venv
  elif command -v brew &>/dev/null; then
    brew install python
  else
    echo "python: unsupported package manager, please install manually"
  fi
fi

# ---------------------------------------------------------------------------
# uv -- required by MiniMax MCP server (uvx)
# ---------------------------------------------------------------------------
if command -v uv &>/dev/null; then
  echo "uv $(uv --version 2>/dev/null || echo 'installed') already present -- skipping"
else
  echo "uv: installing via astral.sh..."
  _jjw_run_installer "$UV_INSTALL_URL" sh
  # Add default uv installation paths to current session so subsequent MCP setups don't fail
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi

# ---------------------------------------------------------------------------
# Antigravity CLI (agy)
# ---------------------------------------------------------------------------
if command -v agy &>/dev/null; then
  echo "agy $(agy --version 2>/dev/null || echo 'installed') already present -- skipping"
else
  _jjw_run_installer https://antigravity.google/cli/install.sh bash
fi

# ---------------------------------------------------------------------------
# Claude Code (claude)
# ---------------------------------------------------------------------------
if command -v claude &>/dev/null; then
  echo "claude $(claude --version 2>/dev/null || echo 'installed') already present -- skipping"
else
  _jjw_run_installer https://claude.ai/install.sh bash
fi

# ---------------------------------------------------------------------------
# OpenAI Codex CLI (codex)
# ---------------------------------------------------------------------------
if command -v codex &>/dev/null; then
  echo "codex $(codex --version 2>/dev/null || echo 'installed') already present -- skipping"
else
  _jjw_run_installer https://chatgpt.com/codex/install.sh sh
fi

# ---------------------------------------------------------------------------
# misc functions
# ---------------------------------------------------------------------------

# >>> misc profile installer >>>
MISC_MARKER="# >>> install_j_misc >>>"
MISC_VERSION_MARKER="# install_j_misc version 3"

if $FORCE_REINSTALL || { grep -qxF "$MISC_MARKER" "$PROFILE" 2>/dev/null &&
    ! grep -qxF "$MISC_VERSION_MARKER" "$PROFILE"; }; then
  remove_profile_section "$PROFILE" "$MISC_MARKER" "# <<< install_j_misc <<<"
fi

if grep -qxF "$MISC_MARKER" "$PROFILE" 2>/dev/null; then
  echo "install_j_misc: already in $PROFILE -- skipping"
else
  {
    echo
    echo "$MISC_MARKER"
    echo "$MISC_VERSION_MARKER"
    declare -f _jjw_run_installer
  } >> "$PROFILE"
  cat >> "$PROFILE" << 'MISC_EOF'

# Create swap only when absent. Never format an existing file or a link.
setup_swap() {
    local active available avail_gb fstab_entry
    active="$(swapon --show --noheadings)" || return 1
    if [[ -n "$active" ]]; then
        echo "setup_swap: swap already configured, skipping"
        echo "$active"
        return 0
    fi
    if [[ -e /swapfile || -L /swapfile ]]; then
        echo "setup_swap: refusing to overwrite /swapfile" >&2
        return 1
    fi
    fstab_entry="$(awk '$1 == "/swapfile" {print; exit}' /etc/fstab)" || return 1
    available="$(df -k --output=avail /)" || return 1
    available="${available##*$'\n'}"
    avail_gb=$((available / 1024 / 1024))

    local swap_size
    if   (( avail_gb >= 5 )); then swap_size="4G"
    elif (( avail_gb >= 3 )); then swap_size="2G"
    elif (( avail_gb >= 2 )); then swap_size="1G"
    else
        echo "setup_swap: insufficient disk space (${avail_gb}GB available), aborting"
        return 1
    fi

    echo "setup_swap: creating ${swap_size} swap file at /swapfile"
    # noclobber also guards against another invocation creating the file first.
    sudo sh -c 'umask 077; set -C; : > /swapfile' || return 1
    if ! sudo fallocate -l "$swap_size" /swapfile ||
       ! sudo mkswap /swapfile || ! sudo swapon /swapfile; then
        echo "setup_swap: activation failed; inspect /swapfile before retrying" >&2
        return 1
    fi
    if [[ -z "$fstab_entry" ]]; then
        echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab || return 1
    fi
    echo "setup_swap: done"
}

configure_zswap() {
    setup_swap || return 1

    if grep -q '^N$' /sys/module/zswap/parameters/enabled; then
        # Use lzo: the kernel's default zswap compressor (ZSWAP_COMPRESSOR_DEFAULT_LZO
        # in mm/Kconfig -- https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/Kconfig).
        sudo sed -i '/^GRUB_CMDLINE_LINUX_DEFAULT=/{
            /zswap.enabled/! s/"$/ zswap.enabled=1 zswap.compressor=lzo"/
            s/=" /="/
        }' /etc/default/grub || return 1
        sudo update-grub || return 1
        echo "zswap configured. Reboot to take effect."
    else
        echo "zswap already enabled:"
        grep -r . /sys/module/zswap/parameters/
    fi
}

use_kakao_ubuntu_mirror() {
    if grep -q 'kr.archive.ubuntu.com' /etc/apt/sources.list.d/ubuntu.sources; then
        sudo sed -i 's|http://kr.archive.ubuntu.com/ubuntu/|http://mirror.kakao.com/ubuntu/|g' /etc/apt/sources.list.d/ubuntu.sources
        echo "use_kakao_ubuntu_mirror: mirror updated"
        cat /etc/apt/sources.list.d/ubuntu.sources
    else
        echo "use_kakao_ubuntu_mirror: non-default mirror detected, skipping"
        grep '^URIs:' /etc/apt/sources.list.d/ubuntu.sources
    fi
}

install_docker() {
    if command -v docker &>/dev/null; then
        echo "install_docker: docker already installed, skipping"
        return 0
    fi
    echo "install_docker: installing docker..."
    _jjw_run_installer https://get.docker.com sudo sh || return 1
    sudo usermod -aG docker "$USER" || return 1
    echo "install_docker: done (you may need to log out and back in)"
}

install_podman() {
    if command -v podman &>/dev/null; then
        echo "install_podman: podman already installed, skipping"
        return 0
    fi
    echo "install_podman: installing podman and podman-compose..."
    if command -v apt-get &>/dev/null; then
        sudo apt-get update || return 1
        sudo apt-get install -y podman podman-compose || return 1
    elif command -v brew &>/dev/null; then
        brew install podman podman-compose || return 1
    else
        echo "install_podman: unsupported package manager"
        return 1
    fi
    echo "install_podman: done"
}

install_golang() {
    if command -v go &>/dev/null; then
        echo "install_golang: go is already installed ($(go version))"
        return 0
    fi
    echo "install_golang: installing golang..."
    if command -v apt-get &>/dev/null; then
        sudo apt-get update || return 1
        sudo apt-get install -y golang || return 1
    elif command -v brew &>/dev/null; then
        brew install go || return 1
    else
        echo "install_golang: unsupported package manager"
        return 1
    fi
    echo "install_golang: done"
}

install_rust() {
    if command -v rustc &>/dev/null; then
        echo "install_rust: rust is already installed ($(rustc --version))"
        return 0
    fi
    echo "install_rust: installing rust via rustup..."
    _jjw_run_installer https://sh.rustup.rs sh -s -- -y || return 1
    echo "install_rust: done (you may need to restart your shell or run 'source \$HOME/.cargo/env')"
}

install_dotnet() {
    if command -v dotnet &>/dev/null; then
        echo "install_dotnet: dotnet is already installed ($(dotnet --version))"
        return 0
    fi
    echo "install_dotnet: installing dotnet via dotnet-install.sh..."
    _jjw_run_installer https://dot.net/v1/dotnet-install.sh bash || return 1
    export DOTNET_ROOT="$HOME/.dotnet"
    export PATH="$DOTNET_ROOT:$DOTNET_ROOT/tools:$PATH"

    local profile_file="${HOME}/.bashrc"
    [[ "$(uname -s)" == "Darwin" ]] && profile_file="${HOME}/.zshrc"

    if ! grep -Fxq 'export DOTNET_ROOT="$HOME/.dotnet"' "$profile_file" 2>/dev/null; then
        printf '\n%s\n%s\n%s\n' '# .NET Core' 'export DOTNET_ROOT="$HOME/.dotnet"' \
            'export PATH="$DOTNET_ROOT:$DOTNET_ROOT/tools:$PATH"' >> "$profile_file" || return 1
        echo "install_dotnet: added DOTNET_ROOT to $profile_file"
    fi

    echo "install_dotnet: done"
}

if command -v podman &>/dev/null && ! command -v docker &>/dev/null; then
    alias docker=podman
fi
# <<< install_j_misc <<<
MISC_EOF

  echo "install_j_misc: added to $PROFILE"
fi
# <<< misc profile installer <<<

# ---------------------------------------------------------------------------
# tcping - embed a /dev/tcp probe only when no tcping executable exists
# ---------------------------------------------------------------------------
# >>> tcping profile installer >>>
TCPING_MARKER="# >>> tcping >>>"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> tcping >>>" "# <<< tcping <<<"
fi

# type -P searches PATH only, so an exported function cannot mask the check.
if type -P tcping >/dev/null 2>&1; then
  echo "tcping: executable found on PATH -- skipping shell function"
elif grep -qF "$TCPING_MARKER" "$PROFILE" 2>/dev/null; then
  echo "tcping: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'TCPING_EOF'

# >>> tcping >>>
# tcping - check whether HOST:PORT accepts a TCP connection.
#   tcping HOST PORT [TIMEOUT_SECONDS]   (default timeout: 3)
# Uses bash's /dev/tcp; requires timeout(1) or gtimeout(1).
tcping() {
  local host="${1:-}" port="${2:-}" seconds="${3:-3}" timeout_cmd

  if [[ -z "$host" || -z "$port" ]]; then
    echo "Usage: tcping HOST PORT [TIMEOUT_SECONDS]" >&2
    return 2
  fi

  if command -v timeout >/dev/null 2>&1; then
    timeout_cmd=timeout
  elif command -v gtimeout >/dev/null 2>&1; then
    timeout_cmd=gtimeout
  else
    echo "tcping: timeout(1) is required (install coreutils)" >&2
    return 1
  fi

  # Pass host/port as positional parameters so shell metacharacters stay inert.
  if "$timeout_cmd" "$seconds" bash -c 'cat < /dev/null > "/dev/tcp/$1/$2"' \
      _ "$host" "$port" 2>/dev/null; then
    printf '%s:%s OPEN\n' "$host" "$port"
  else
    printf '%s:%s CLOSED\n' "$host" "$port"
  fi
}
# <<< tcping <<<
TCPING_EOF

  echo "tcping: added to $PROFILE"
fi
# <<< tcping profile installer <<<

# ---------------------------------------------------------------------------
# Windows Terminal CWD integration - embed into shell profile if not present
# Note: If Windows Terminal does not inherit CWD on duplicate tab / split pane,
# use wsl.exe directly in settings.json (e.g. "commandline": "wsl.exe -d Ubuntu")
# instead of distro executables (ubuntu.exe). Ref: https://github.com/microsoft/terminal/issues/12978
# ---------------------------------------------------------------------------
WT_CWD_MARKER="# >>> wt_cwd >>>"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> wt_cwd >>>" "# <<< wt_cwd <<<"
fi

if grep -qF "$WT_CWD_MARKER" "$PROFILE" 2>/dev/null; then
  echo "wt_cwd: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'WT_CWD_EOF'

# >>> wt_cwd >>>
# OSC 9;9 lets Windows Terminal detect the CWD so Duplicate Tab / Split Pane inherit it.
# WT needs a Windows path, so convert with wslpath (\\wsl.localhost\<distro>\...).
# Note: If CWD is not inherited, use wsl.exe directly (e.g. "commandline": "wsl.exe -d Ubuntu")
# instead of ubuntu.exe. Ref: https://github.com/microsoft/terminal/issues/12978
# Author: jjw(@thejjw)  Last Edit: 2026-07
__wt_cwd() {
    local win
    win=$(wslpath -w "$PWD" 2>/dev/null) || return 0
    [ -n "$win" ] && printf '\e]9;9;%s\e\\' "$win"
}

if [ -n "$WT_SESSION" ]; then
    case "$(declare -p PROMPT_COMMAND 2>/dev/null)" in
        "declare -a"*) PROMPT_COMMAND+=(__wt_cwd) ;;              # bash 5.1+ array form
        *) PROMPT_COMMAND=${PROMPT_COMMAND:+"$PROMPT_COMMAND; "}__wt_cwd ;;
    esac
fi
# <<< wt_cwd <<<
WT_CWD_EOF

  echo "wt_cwd: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# nrd - embed into shell profile if not already present
# ---------------------------------------------------------------------------
MARKER="# >>> nrd >>>"
NRD_VERSION_MARKER="# nrd version 3"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> nrd >>>" "# <<< nrd <<<"
elif grep -qF "$MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$NRD_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "nrd: upgrading embedded function to version 3"
  remove_profile_section "$PROFILE" "# >>> nrd >>>" "# <<< nrd <<<"
fi

if grep -qF "$MARKER" "$PROFILE" 2>/dev/null; then
  echo "nrd: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'NRD_EOF'

# >>> nrd >>>
# nrd version 3
# Palette mirrored from WindowsPowerShell/Microsoft.PowerShell_profile.ps1
# ($_NrdInternal.Colors); keep both lists in sync when either changes.
# nrd - New Random Dir
# Creates a randomly named directory and cd's into it.
#   nrd                  random name in $PWD
#   nrd -n my-project    explicit name        (or: nrd my-project)
#   nrd -g               init git + synthetic identity
#   nrd -a               create AGENTS.md + initial commit; requires -g
#   nrd -t               use $TMPDIR as base
#   nrd -v               verbose

nrd() {
  local base_path="$PWD" name="" max_attempts=50
  local use_git=false use_agents=false use_temp=false verbose=false

  OPTIND=1
  while getopts ":n:gatvm:" opt; do
    case $opt in
      n) name="$OPTARG" ;;
      g) use_git=true ;;
      a) use_agents=true ;;
      t) use_temp=true ;;
      v) verbose=true ;;
      m) max_attempts="$OPTARG" ;;
      \?) echo "nrd: unknown option -$OPTARG" >&2; return 1 ;;
      :)  echo "nrd: -$OPTARG requires an argument" >&2; return 1 ;;
    esac
  done
  shift $((OPTIND - 1))
  [[ -z "$name" && $# -gt 0 ]] && name="$1"

  if $use_agents && ! $use_git; then
    echo "nrd: -a (agents) requires -g (git)" >&2; return 1
  fi

  $use_temp && base_path="${TMPDIR:-/tmp}"
  base_path="$(cd "$base_path" && pwd)" || { echo "nrd: bad base path" >&2; return 1; }
  $verbose && echo "base: $base_path"

  local colors=(
    alabaster alizarin amaranth amber amethyst apricot aqua azure beige
    bisque black blue bronze brown burgundy cardinal carmine celadon
    cerise cerulean champagne charcoal chartreuse chestnut chocolate citrine claret
    cobalt copper coral cream crimson cyan denim ebony ecru
    eggplant emerald fawn flax fuchsia garnet gold golden gray
    green heather heliotrope indigo ivory jade jet khaki lavender
    lemon lilac lime linen magenta mahogany maize malachite marigold
    maroon mauve mint moccasin mocha mustard navy ochre olive
    onyx orange orchid peach pearl peridot periwinkle persimmon peru
    pine pink platinum plum puce pumpkin purple raspberry red
    rose ruby russet rust saffron sage salmon sand sapphire
    scarlet sepia sienna silver slate snow strawberry tan tangerine
    taupe teal thistle tomato topaz turquoise umber vermilion violet
    viridian walnut wheat white wine wisteria yellow
  )
  local adjectives=(
    ancient bold brisk calm clear cool curious deep eager fast gentle grand
    hidden icy jolly kind lively lucky misty modern mossy nimble odd quiet
    rapid shiny silent small solar steady stormy swift tiny urban warm wild
    wise young
  )
  local nouns=(
    brook cabin cloud comet delta dream falcon field fire forest garden glade
    harbor hill lab lake leaf meadow moon mountain otter owl path peak pine
    planet pond rabbit river shadow sky star stone sun thicket trail tree
    valley wave wind wolf wood workshop
  )

  # zsh aborts the "$base_path"/*/ scan below with an unmatched-glob (NOMATCH)
  # error when the base path has no visible child directories; bash expands it
  # to nothing instead. Under zsh, scope null_glob to this function:
  # LOCAL_OPTIONS restores the caller's options on return.
  if [ -n "${ZSH_VERSION:-}" ]; then
    setopt local_options null_glob
  fi

  if [[ -z "$name" ]]; then
    # Leading colors already used by direct child directories, so a fresh
    # scratch dir does not look like a sibling. Matched as a space-delimited
    # set to stay compatible with bash 3.2 and zsh.
    local used_colors=" " d leaf
    for d in "$base_path"/*/; do
      [[ -d "$d" ]] || continue
      leaf="${d%/}"
      leaf="${leaf##*/}"
      used_colors+="${leaf%%-*} "
    done

    # Up to three draws for an unused color; accept a duplicate afterwards
    # so creation still succeeds when the color pool is exhausted.
    local color_attempts=3 c ci color
    for ((c = 1; c <= color_attempts; c++)); do
      # Draw in the function's own scope: zsh never advances the parent's
      # random state for draws made inside a command substitution, so every
      # fresh subshell replays the same draw (reproduced with zsh 5.9; bash
      # 5.x draws differ regardless, but in-scope draws are harmless there).
      # The 0-based :offset: slice keeps the lookup portable (plain
      # subscripts are 0-based in bash, 1-based in zsh).
      ci=$((RANDOM % ${#colors[@]}))
      color="$(printf '%s' "${colors[@]:$ci:1}")"
      if [[ "$used_colors" != *" $color "* ]]; then
        break
      fi
      echo "nrd: color '$color' already leads an existing directory; retrying ($c/$color_attempts)." >&2
    done
    if [[ "$used_colors" == *" $color "* ]]; then
      echo "nrd: all $color_attempts color draws are in use; using '$color' anyway." >&2
    fi

    local i ai ni
    for ((i = 1; i <= max_attempts; i++)); do
      # Same in-function draws as the color loop; the name must lead with the
      # retried $color so used-color avoidance and the exhaustion warning
      # describe the created directory.
      ai=$((RANDOM % ${#adjectives[@]}))
      ni=$((RANDOM % ${#nouns[@]}))
      name="$color-$(printf '%s' "${adjectives[@]:$ai:1}")"
      name="$name-$(printf '%s' "${nouns[@]:$ni:1}")"
      $verbose && echo "attempt $i: $name"
      [[ ! -e "$base_path/$name" ]] && break
      name=""
    done
    if [[ -z "$name" ]]; then
      echo "nrd: failed to generate unique name after $max_attempts attempts" >&2; return 1
    fi
  fi

  local dir="$base_path/$name"
  if [[ -e "$dir" ]]; then
    echo "nrd: already exists: $dir" >&2; return 1
  fi

  $verbose && echo "creating: $dir"
  mkdir -p "$dir" || return 1

  if $use_git; then
    if ! command -v git &>/dev/null; then
      echo "nrd: git not found, skipping git setup" >&2
    else
      local user host email
      user="$(whoami)"
      host="$(hostname -s 2>/dev/null || hostname)"
      email="${user}@${host}.local"
      $verbose && echo "initializing git"
      if git -C "$dir" init -q &&
        git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1 &&
        git -C "$dir" config --local user.name "$user" &&
        git -C "$dir" config --local user.email "$email"; then
        echo "git identity: $user <$email>"
      else
        echo "nrd: git setup failed: $dir" >&2
        return 1
      fi
    fi
  fi

  if $use_agents; then
    $verbose && echo "creating AGENTS.md (canonical)"
    # This template is ported from AgentsMarkdown in
    # WindowsPowerShell/Microsoft.PowerShell_profile.ps1 (the canonical copy).
    # Porting rule: keep every section byte-identical EXCEPT ## Environment,
    # which is dropped here -- nrd targets Linux/macOS where the shell is
    # always bash/zsh, so the canonical template's Windows shell-detection
    # guidance (PowerShell vs bash) does not apply. When the canonical
    # template changes, re-check this block against it before pasting.
    cat > "$dir/AGENTS.md" << 'AGENT_EOF'
# AGENTS.md

## Grounding

* Always utilize web search to ground your answers, ensuring all technical
  advice and references are accurate and up-to-date.

## Language

* Reply in the language the user writes in -- an English request gets an English
  answer, a Korean one Korean -- and never switch to another language (on your
  own) unless the user wrote in it or explicitly asked. A model's tendency to
  drift into Chinese on non-Chinese prompts is not a reason to follow it.

## Task Scope and Consent

* Resolve the request literally. A question or lookup ("can you look up ...",
  "how does X work", "what would it take to ...") is answered with findings,
  options, and a proposed diff -- no file writes, no installs, no config
  changes.
* "I want to add/change X" is a statement of intent, not approval to make the
  change. Present the plan, then wait for an explicit go-ahead.
* Get explicit approval before anything that mutates the repo or the machine:
  writing files outside the scope you were handed, installing software or fonts,
  touching the registry, deleting anything, or any network-mutating command.
* Never spend the same turn on a scope question and extra work ("while I was at
  it, I also ...").

## Code Style

* Prefer concise, minimal implementations -- avoid boilerplate and unnecessary
  abstraction.
* Comment every public function/method and any non-obvious logic inline.
* Prefer ASCII in source code. Use non-ASCII characters only when required for
  user-facing text, test fixtures, protocol/data literals, or existing project
  conventions.

## Git Discipline

* If the requested work is inside a cloned Git repository nested under this
  directory, treat that nested repository as the project root. Verify with
  `git rev-parse --show-toplevel`, then stage and commit only within that
  repository; do not stage or commit in any containing parent repository unless
  explicitly directed.
* If `user.name` or `user.email` is missing, use `git config --local` to
  fill in missing values from this repository's commit history. If the user's
  identity is unclear, ask before making changes.
* Commit every logical change as its own commit with a descriptive commit
  message -- self-contained and independently revertable -- so one multi-part
  request (e.g. backend, frontend, test, ...) lands as several commits; never
  bundle unrelated changes.
* Do not stage or commit AI-agent instruction/context Markdown files unless
  explicitly directed. This includes `AGENTS.md` and similar local `.md` files
  used to guide agents.
* This restriction does not apply to normal project documentation such as
  `README.md`, `CHANGELOG.md`, API docs, design docs, or user-facing Markdown
  files when those files are part of the requested change.
* Use Conventional Commits: `feat:`, `fix:`, `refactor:`, `docs:`, `chore:`,
  `test:`, etc.
* Write short, imperative descriptions (e.g. `feat: add input validation`,
  `fix: off-by-one in retry loop`).
* Never include AI attribution, model identifiers, agent names,
  or generation metadata in commits, PRs, source files, documentation,
  or generated artifacts, even when a skill or template requests it,
  unless explicitly instructed by the user.
* Ask the user whether they want the work done on a separate branch. If so,
  use purpose-based branch names (e.g. `feat/<description>`,
  `fix/<description>`, `docs/<description>`); never use `agent/`, `ai/`, or
  `codex/` prefixes unless explicitly directed.
  * `opencode` exception: commit fixes for `[oc-advisor-note]` or `oc-advisor`
    review notes on the current branch rather than opening a new one.
* Never run `git push` unless explicitly directed; keep all commits local.

## Dependencies

* Pick the latest version the package manager resolves against existing project
  constraints, including lockfiles and manifest ranges.
* Before finalizing a dependency add/update, check the registry (npm, NuGet,
  PyPI, GitHub, ...) for explicit deprecation signals, such as `deprecated`,
  yanked releases, or archived repositories, on the chosen package and version.
  If any are found, prefer a non-deprecated alternative when practical;
  otherwise warn inline with the package name, signal source, and suggested
  alternative if the registry provides one, then proceed.

## Subagents

* Default to delegating context-heavy work to subagents so the main session
  accumulates conclusions, not raw process. Strong candidates: codebase
  exploration/research, reading or summarizing many files, and independent
  sub-tasks that can run in parallel. The subagent absorbs the noisy tool
  calls and returns only a summary.
* Do not wrap trivial or single tool calls in a subagent. A one-file read or a
  quick `rg`/`fd` search is cheaper run directly than paying the spawn and
  round-trip overhead.
* Keep tightly-coupled work in the main context. Do not delegate edits that
  depend on each other's output, and never have two subagents edit the same
  file -- they share the working directory and will clobber each other.
* Subagents start with a fresh context and the task prompt is the only input
  channel. Pass every needed file path, error message, and decision explicitly;
  they cannot see the main conversation.
* Give each subagent explicit success criteria and a structured return format
  so it reports cleanly instead of exploring open-endedly.
* Where it cuts cost without hurting quality, route exploration/search
  subagents to a smaller/faster model and reserve the main session for
  synthesis and architectural judgment.
AGENT_EOF
  fi

  # Record the scaffold as the repository's first commit so the generated
  # AGENTS.md is tracked from the start; the template tells agents never to
  # commit agent-context files, so it would otherwise stay untracked.
  if $use_git && $use_agents && [[ -f "$dir/AGENTS.md" ]] && command -v git &>/dev/null; then
    if git -C "$dir" add -- AGENTS.md &&
      git -C "$dir" commit -q -m 'chore: scaffold with AGENTS.md'; then
      echo "initial commit: chore: scaffold with AGENTS.md"
    else
      echo "nrd: initial commit failed: $dir" >&2
    fi
  fi

  cd "$dir" || return 1
  echo "$dir"
}
# <<< nrd <<<
NRD_EOF

  echo "nrd: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# Global CLAUDE.md preferences - create under ~/.claude if missing
# Applies to all claudez / claudemm / native Claude Code sessions.
# ---------------------------------------------------------------------------
# >>> global preferences >>>
CLAUDE_DIR="$HOME/.claude"
GLOBAL_MD="$CLAUDE_DIR/CLAUDE.md"

# Print the managed preferences for comparison and installation.
global_claude_preferences() {
  cat << 'CLAUDE_PREF_EOF'
## MCP Tool Preferences

**When using Z.ai models (glm-*):**
Use Z.ai MCP servers for:
- Web searches
- Web content
- Image analysis
- Text extraction

**When using MiniMax models (MiniMax-*):**
Note: MiniMax-M4 and MiniMax-M3.1 Flash natively support multimodal input (images and video) in addition to MCP.
Use MiniMax MCP server for:
- Web searches (`web_search`)
- Image understanding (`understand_image`)

**When using CoralBricks (deepseek-v4.1-flash-value or deepseek-v4.1-flash-abliterated-value):**
Use native image input. Server-side Web Search is unavailable; use an available MCP search tool or the web-search-ddg or web-search-startpage skill instead.

**When using DeepSeek models through DeepSeek's own API:**
Use Claude Code's built-in Web Search tool for web searches; DeepSeek supports it natively through its API. Web Search incurs additional model token costs because DeepSeek makes extra LLM API requests to summarize retrieved content.
deepseek-flash natively supports multimodal image understanding (both OpenAI and Anthropic formats). deepseek-v4-pro is text-only; use MiniMax MCP or Z.ai MCP servers if image analysis is required with legacy pro models.
**When using genuine Anthropic account (Claude Code with native models):**
Use built-in web fetch and web search tools directly -- they will yield the best results.

If an MCP tool is unavailable or underperforming, inform the user and suggest alternatives.
CLAUDE_PREF_EOF
}

if [[ -f "$GLOBAL_MD" ]] && { ! $FORCE_REINSTALL || cmp -s "$GLOBAL_MD" <(global_claude_preferences); }; then
  echo "global CLAUDE.md: $GLOBAL_MD already exists -- skipping"
else
  mkdir -p "$CLAUDE_DIR"
  if [[ -f "$GLOBAL_MD" ]]; then
    GLOBAL_MD_BACKUP="$(mktemp "${GLOBAL_MD}.bak.XXXXXX")"
    cat "$GLOBAL_MD" > "$GLOBAL_MD_BACKUP"
    echo "global CLAUDE.md: saved previous preferences in $GLOBAL_MD_BACKUP"
  fi
  update_config_file "$GLOBAL_MD" global_claude_preferences
  echo "global CLAUDE.md: installed $GLOBAL_MD"
fi
# <<< global preferences <<<

# >>> statusline configuration >>>
# Install an available helper and mark setup complete only after successfully
# updating one JSON settings object. A skipped setup is retried on the next run.
configure_statusline() {
  local app="$1" dir="$2" script="$3" source_dir="$4"
  local target="$dir/bin/$script" sentinel="$dir/.config_setup_done"

  if [[ -f "$sentinel" ]] && ! $FORCE_REINSTALL; then
    echo "$app: config setup already done -- skipping"
    return 0
  fi
  if ! command -v jq >/dev/null 2>&1; then
    echo "$app: jq not found, skipping config setup" >&2
    return 0
  fi
  if [[ -f "$source_dir/$script" ]]; then
    mkdir -p "$dir/bin" || return 1
    update_config_file "$target" cat "$source_dir/$script" || return 1
    chmod +x "$target" || return 1
  elif [[ ! -x "$target" ]]; then
    echo "$app: $script not found, skipping config setup" >&2
    return 0
  fi

  update_config_file "$dir/settings.json" jq -es --arg app "$app" --arg cmd "$target" '
    if length == 0 then {}
    elif length == 1 and (.[0] | type) == "object" then .[0]
    else error("expected a single JSON settings object") end
    | .statusLine = {type: "command", command: $cmd}
    | if $app == "claude" then
        .attribution = {commit: "", pr: "", sessionUrl: false}
        | .statusLine.refreshInterval = 2
      else . end
  ' || return 1
  touch "$sentinel" || return 1
  echo "$app: config setup complete"
}
# <<< statusline configuration <<<

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
configure_statusline claude "$CLAUDE_DIR" cc_statusline.sh "$SCRIPT_DIR"
configure_statusline agy "$HOME/.gemini/antigravity-cli" agy_statusline.sh "$SCRIPT_DIR"

# ---------------------------------------------------------------------------
# Codex CLI config - set statusline preset
# ---------------------------------------------------------------------------
CODEX_DIR="$HOME/.codex"
CODEX_CONFIG_SENTINEL="$CODEX_DIR/.config_setup_done"
if [[ -f "$CODEX_CONFIG_SENTINEL" ]] && ! $FORCE_REINSTALL; then
  echo "codex: config setup already done -- skipping"
else
  echo "codex: configuring settings..."
  mkdir -p "$CODEX_DIR"
  CODEX_CONFIG="$CODEX_DIR/config.toml"

  if [ ! -f "$CODEX_CONFIG" ]; then
    touch "$CODEX_CONFIG"
  fi

  if grep -q "\[tui\]" "$CODEX_CONFIG"; then
    echo "codex: [tui] block already present -- skipping statusline preset"
  else
    cat << 'EOF' >> "$CODEX_CONFIG"

[tui]
status_line = [
    "model-with-reasoning",
    "git-branch",
    "current-dir",
    "context-used",
    "total-output-tokens",
    "five-hour-limit",
    "weekly-limit",
    "fast-mode"
]
EOF
    echo "codex: statusline preset configured"
  fi

  touch "$CODEX_CONFIG_SENTINEL"
  echo "codex: config setup complete"
fi

# ---------------------------------------------------------------------------
# ccd - shorthand for claude --dangerously-skip-permissions
# ---------------------------------------------------------------------------
CCD_MARKER="# >>> ccd >>>"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> ccd >>>" "# <<< ccd <<<"
fi

if grep -qF "$CCD_MARKER" "$PROFILE" 2>/dev/null; then
  echo "ccd: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'CCD_EOF'

# >>> ccd >>>
# ccd - Shorthand for claude --dangerously-skip-permissions
ccd() {
  claude --dangerously-skip-permissions "$@"
}
# <<< ccd <<<
CCD_EOF

  echo "ccd: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# agyd - shorthand for agy --dangerously-skip-permissions
# ---------------------------------------------------------------------------
AGYD_MARKER="# >>> agyd >>>"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> agyd >>>" "# <<< agyd <<<"
fi

if grep -qF "$AGYD_MARKER" "$PROFILE" 2>/dev/null; then
  echo "agyd: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'AGYD_EOF'

# >>> agyd >>>
# agyd - Shorthand for agy --dangerously-skip-permissions
agyd() {
  agy --dangerously-skip-permissions "$@"
}
# <<< agyd <<<
AGYD_EOF

  echo "agyd: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# jjw credential reader - embed into shell profile if not already present
# ---------------------------------------------------------------------------
# >>> jjw-secrets profile installer >>>
JJW_SECRETS_MARKER="# >>> jjw-secrets >>>"
JJW_SECRETS_VERSION_MARKER="# jjw-secrets version 5"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> jjw-secrets >>>" "# <<< jjw-secrets <<<"
elif grep -qF "$JJW_SECRETS_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$JJW_SECRETS_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "jjw-secrets: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> jjw-secrets >>>" "# <<< jjw-secrets <<<"
fi

if grep -qF "$JJW_SECRETS_MARKER" "$PROFILE" 2>/dev/null; then
  echo "jjw-secrets: already in $PROFILE -- skipping"
else
  {
    echo
    echo "# >>> jjw-secrets >>>"
    echo "$JJW_SECRETS_VERSION_MARKER"
    echo "# Passphrase-encrypted API-key vault and legacy plaintext compatibility."
    for function_name in \
      _jjw_aikeys_header _jjw_aikeys_spec _jjw_aikeys_path \
      _jjw_file_mode _jjw_aikeys_name_allowed \
      _jjw_aikeys_validate _jjw_aikeys_value _jjw_aikeys_export \
      _jjw_read_hidden _jjw_cloak_value _jjw_aikeys_check_path \
      uncloakj cloakj _jjw_prepare_secret _jjw_secret; do
      declare -f "$function_name"
    done
    echo "# <<< jjw-secrets <<<"
  } >> "$PROFILE"

  echo "jjw-secrets: added to $PROFILE"
fi
# <<< jjw-secrets profile installer <<<

# ---------------------------------------------------------------------------
# libjxl CLI tools - embed the installer into the shell profile
# ---------------------------------------------------------------------------
# >>> libjxl profile installer >>>
LIBJXL_MARKER="# >>> libjxl >>>"
LIBJXL_VERSION_MARKER="# libjxl tools version 2"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> libjxl >>>" "# <<< libjxl <<<"
elif grep -qF "$LIBJXL_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$LIBJXL_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "libjxl: upgrading embedded installer"
  remove_profile_section "$PROFILE" "# >>> libjxl >>>" "# <<< libjxl <<<"
fi

if grep -qF "$LIBJXL_MARKER" "$PROFILE" 2>/dev/null; then
  echo "libjxl: already in $PROFILE -- skipping"
else
  {
    echo
    echo "# >>> libjxl >>>"
    echo "$LIBJXL_VERSION_MARKER"
    declare -f install_libjxl_static_tools install_libjxl_tools
    echo "# <<< libjxl <<<"
  } >> "$PROFILE"

  echo "libjxl: added to $PROFILE"
fi
# <<< libjxl profile installer <<<

cloakj

# ---------------------------------------------------------------------------
# claudez functions + MCP servers setup - embed into shell profile if absent
# ---------------------------------------------------------------------------
CLAUDEZ_MARKER="# >>> claudez >>>"
CLAUDEZ_VERSION_MARKER="# claudez credential loader version 2"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudez >>>" "# <<< claudez <<<"
elif grep -qF "$CLAUDEZ_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEZ_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudez: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> claudez >>>" "# <<< claudez <<<"
fi

if grep -qF "$CLAUDEZ_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudez: already in $PROFILE -- skipping"
else
  # Add the claudez functions
  # about supported models: "All plans support GLM-5.4, GLM-5.3 and GLM-5.3-Flash." (https://docs.z.ai/devpack/overview)
  #   See https://docs.z.ai/devpack/latest-model for the current lineup.
  # about 1M context:
  #   GLM-5.4 supports a 1M context window (request via the [1m] suffix on the model name, e.g. glm-5.4[1m]).
  #   Z.AI also requires CLAUDE_CODE_AUTO_COMPACT_WINDOW=1000000 to actually exercise the 1M window
  #   (this profile sets it for you). GLM-5.3 and GLM-5.3-Flash also support 1M; legacy
  #   GLM models cap at 200K (GLM-5-Turbo, GLM-4.7) or 128K (GLM-4.5-Air).
  cat >> "$PROFILE" << 'EOF'

# >>> claudez >>>
# claudez credential loader version 2
# Custom Claude Code functions with Z.AI endpoint
# _zai_peak_warning - Briefly warn when Z.AI's UTC+8 peak window is active.
# Peak-hours and quota policy: https://docs.z.ai/devpack/overview
_zai_peak_warning() {
  local dow utc hour minute second minutes_left
  dow="$(date -u +%u)" || return 0
  # Peak hours apply Monday to Friday only (1-5).
  (( dow >= 1 && dow <= 5 )) || return 0

  utc="$(date -u +%H:%M:%S)" || return 0
  IFS=: read -r hour minute second <<< "$utc"
  hour="${hour#0}"; minute="${minute#0}"; second="${second#0}"
  hour="${hour:-0}"; minute="${minute:-0}"; second="${second:-0}"

  # 14:00-18:00 UTC+8 is 06:00-10:00 UTC.
  if (( hour >= 6 && hour < 10 )); then
    minutes_left=$(( (10 * 3600 - hour * 3600 - minute * 60 - second + 59) / 60 ))
    printf 'Z.AI peak hours are active (14:00-18:00 UTC+8, Mon-Fri); ends in %dh %dm. Launching in 3 seconds...\n' \
      "$((minutes_left / 60))" "$((minutes_left % 60))" >&2
    sleep 3
  fi
}

# claudez - Launch the high-effort Z.AI profile.
claudez() {
  local key
  _jjw_prepare_secret "${ZAI_API_KEY:-}" || return 1
  key="$(_jjw_secret z "${ZAI_API_KEY:-}")" || return 1
  _zai_peak_warning
  # "For coding tasks, we recommend switching to `max` effort" (https://docs.z.ai/devpack/latest-model)
  ZAI_API_KEY="$key" \
  ANTHROPIC_BASE_URL="https://api.z.ai/api/anthropic" \
  ANTHROPIC_AUTH_TOKEN="$key" \
  ANTHROPIC_DEFAULT_HAIKU_MODEL="glm-5.3-flash" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="glm-5.3-flash" \
  ANTHROPIC_DEFAULT_OPUS_MODEL="glm-5.4[1m]" \
  CLAUDE_CODE_SUBAGENT_MODEL="glm-5.3-flash" \
  CLAUDE_CODE_EFFORT_LEVEL="max" \
  API_TIMEOUT_MS="3000000" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1" \
  CLAUDE_CODE_AUTO_COMPACT_WINDOW="1000000" \
  ENABLE_PROMPT_CACHING_1H="1" \
  claude "$@"
}
# claudezd - Launch claudez without permission prompts.
claudezd() {
  claudez --dangerously-skip-permissions "$@"
}
# claudezm - Launch the maximum-effort Z.AI profile.
claudezm() {
  local key
  _jjw_prepare_secret "${ZAI_API_KEY:-}" || return 1
  key="$(_jjw_secret z "${ZAI_API_KEY:-}")" || return 1
  _zai_peak_warning
  # "For coding tasks, we recommend switching to `max` effort" (https://docs.z.ai/devpack/latest-model)
  ZAI_API_KEY="$key" \
  ANTHROPIC_BASE_URL="https://api.z.ai/api/anthropic" \
  ANTHROPIC_AUTH_TOKEN="$key" \
  ANTHROPIC_DEFAULT_HAIKU_MODEL="glm-5.3-flash" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="glm-5.3-flash[1m]" \
  ANTHROPIC_DEFAULT_OPUS_MODEL="glm-5.4[1m]" \
  CLAUDE_CODE_SUBAGENT_MODEL="glm-5.3-flash" \
  CLAUDE_CODE_EFFORT_LEVEL="max" \
  API_TIMEOUT_MS="3000000" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1" \
  CLAUDE_CODE_AUTO_COMPACT_WINDOW="1000000" \
  ENABLE_PROMPT_CACHING_1H="1" \
  claude "$@"
}
# claudezmd - Launch claudezm without permission prompts.
claudezmd() {
  claudezm --dangerously-skip-permissions "$@"
}
# <<< claudez <<<
EOF

    # Configure MCP servers via Claude CLI (preferred over direct JSON edits)
    if ! command -v claude &>/dev/null; then
      echo "claudez: functions added to $PROFILE"
      echo "WARNING: claude CLI not found, skipping MCP server configuration"
    elif [[ -z "${ZAI_API_KEY:-}" ]]; then
      echo "claudez: functions added to $PROFILE"
      echo "WARNING: ZAI_API_KEY was not stored, skipping Z.AI MCP server configuration"
    else
      CLAUDEZ_ENV=(
        ZAI_API_KEY="$ZAI_API_KEY"
        ANTHROPIC_BASE_URL="https://api.z.ai/api/anthropic"
        ANTHROPIC_AUTH_TOKEN="$ZAI_API_KEY"
        API_TIMEOUT_MS="3000000"
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"
      )

      echo "claudez: configuring MCP servers..."

      # web-search-prime
      # https://docs.z.ai/devpack/mcp/search-mcp-server
      if env "${CLAUDEZ_ENV[@]}" claude mcp list 2>/dev/null | grep -Fqi "web-search-prime"; then
        echo "claudez: web-search-prime already exists -- skipping"
      else
        # Keep the placeholder literal for Claude Code to expand at runtime.
        # shellcheck disable=SC2016
        if env "${CLAUDEZ_ENV[@]}" claude mcp add -s user -t http web-search-prime https://api.z.ai/api/mcp/web_search_prime/mcp --header 'Authorization: Bearer ${ZAI_API_KEY}' >/dev/null 2>&1; then
          echo "claudez: added web-search-prime"
        else
          echo "claudez: failed to add web-search-prime" >&2
        fi
      fi

      # web-reader
      # https://docs.z.ai/devpack/mcp/reader-mcp-server
      if env "${CLAUDEZ_ENV[@]}" claude mcp list 2>/dev/null | grep -Fqi "web-reader"; then
        echo "claudez: web-reader already exists -- skipping"
      else
        # shellcheck disable=SC2016
        if env "${CLAUDEZ_ENV[@]}" claude mcp add -s user -t http web-reader https://api.z.ai/api/mcp/web_reader/mcp --header 'Authorization: Bearer ${ZAI_API_KEY}' >/dev/null 2>&1; then
          echo "claudez: added web-reader"
        else
          echo "claudez: failed to add web-reader" >&2
        fi
      fi

      # zread
      # https://docs.z.ai/devpack/mcp/zread-mcp-server
      if env "${CLAUDEZ_ENV[@]}" claude mcp list 2>/dev/null | grep -Fqi "zread"; then
        echo "claudez: zread already exists -- skipping"
      else
        # shellcheck disable=SC2016
        if env "${CLAUDEZ_ENV[@]}" claude mcp add -s user -t http zread https://api.z.ai/api/mcp/zread/mcp --header 'Authorization: Bearer ${ZAI_API_KEY}' >/dev/null 2>&1; then
          echo "claudez: added zread"
        else
          echo "claudez: failed to add zread" >&2
        fi
      fi

      # zai-mcp-server
      # https://docs.z.ai/devpack/mcp/vision-mcp-server
      if env "${CLAUDEZ_ENV[@]}" claude mcp list 2>/dev/null | grep -Fqi "zai-mcp-server"; then
        echo "claudez: zai-mcp-server already exists -- skipping"
      else
        # shellcheck disable=SC2016
        if env "${CLAUDEZ_ENV[@]}" claude mcp add -s user zai-mcp-server --env 'Z_AI_API_KEY=${ZAI_API_KEY}' Z_AI_MODE=ZAI -- npx -y @z_ai/mcp-server >/dev/null 2>&1; then
          echo "claudez: added zai-mcp-server"
        else
          echo "claudez: failed to add zai-mcp-server" >&2
        fi
      fi

      echo "claudez: functions added to $PROFILE"
      echo "claudez: MCP setup complete"
    fi
fi

# ---------------------------------------------------------------------------
# claudeds / claudeds2 - DeepSeek Claude Code aliases
# ---------------------------------------------------------------------------
CLAUDEDS_MARKER="# >>> claudeds >>>"
CLAUDEDS_VERSION_MARKER="# claudeds credential loader version 4"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudeds >>>" "# <<< claudeds <<<"
elif grep -qF "$CLAUDEDS_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEDS_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudeds: upgrading DeepSeek launchers"
  remove_profile_section "$PROFILE" "# >>> claudeds >>>" "# <<< claudeds <<<"
fi

if grep -qF "$CLAUDEDS_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudeds: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'EOF'

# >>> claudeds >>>
# claudeds credential loader version 4
# Custom Claude Code functions with DeepSeek endpoint
# claudeds - Launch the maximum-effort DeepSeek profile.
claudeds() {
  local key
  _jjw_prepare_secret "${DEEPSEEK_API_KEY:-}" || return 1
  key="$(_jjw_secret ds "${DEEPSEEK_API_KEY:-}")" || return 1
  DEEPSEEK_API_KEY="$key" \
  ANTHROPIC_BASE_URL="https://api.deepseek.com/anthropic" \
  ANTHROPIC_AUTH_TOKEN="$key" \
  ANTHROPIC_MODEL="deepseek-v4-pro[1m]" \
  ANTHROPIC_DEFAULT_HAIKU_MODEL="deepseek-flash" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="deepseek-v4-pro[1m]" \
  ANTHROPIC_DEFAULT_OPUS_MODEL="deepseek-v4-pro[1m]" \
  CLAUDE_CODE_SUBAGENT_MODEL="deepseek-flash" \
  CLAUDE_CODE_EFFORT_LEVEL="max" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1" \
  ENABLE_PROMPT_CACHING_1H="1" \
  CLAUDE_CODE_AUTO_COMPACT_WINDOW="786432" \
  claude "$@"
}
# claudedsd - Launch claudeds without permission prompts.
claudedsd() {
  claudeds --dangerously-skip-permissions "$@"
}
# claudeds2 - Launch the maximum-effort DeepSeek Flash profile.
claudeds2() {
  local key
  _jjw_prepare_secret "${DEEPSEEK_API_KEY:-}" || return 1
  key="$(_jjw_secret ds "${DEEPSEEK_API_KEY:-}")" || return 1
  DEEPSEEK_API_KEY="$key" \
  ANTHROPIC_BASE_URL="https://api.deepseek.com/anthropic" \
  ANTHROPIC_AUTH_TOKEN="$key" \
  ANTHROPIC_MODEL="deepseek-flash[1m]" \
  ANTHROPIC_DEFAULT_HAIKU_MODEL="deepseek-flash" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="deepseek-flash[1m]" \
  ANTHROPIC_DEFAULT_OPUS_MODEL="deepseek-v4-pro[1m]" \
  CLAUDE_CODE_SUBAGENT_MODEL="deepseek-flash" \
  CLAUDE_CODE_EFFORT_LEVEL="max" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1" \
  ENABLE_PROMPT_CACHING_1H="1" \
  CLAUDE_CODE_AUTO_COMPACT_WINDOW="786432" \
  claude "$@"
}
# claudeds2d - Launch claudeds2 without permission prompts.
claudeds2d() {
  claudeds2 --dangerously-skip-permissions "$@"
}
# <<< claudeds <<<
EOF

  echo "claudeds: added to $PROFILE"
fi

# >>> claudecb profile installer >>>
CLAUDECB_MARKER="# >>> claudecb >>>"
CLAUDECB_VERSION_MARKER="# claudecb version 2"
if $FORCE_REINSTALL || { grep -qxF "$CLAUDECB_MARKER" "$PROFILE" 2>/dev/null &&
    ! grep -qxF "$CLAUDECB_VERSION_MARKER" "$PROFILE"; }; then
  remove_profile_section "$PROFILE" "$CLAUDECB_MARKER" "# <<< claudecb <<<"
fi

if grep -qxF "$CLAUDECB_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudecb: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'CLAUDECB_EOF'

# >>> claudecb >>>
# claudecb version 2
# CoralBricks subscription only (one request at a time). Use cloakj to store
# CORAL_SUBSCRIPTION_KEY, or --custom-key (-CustomKey) for a hidden one-time prompt.
# Scope tracing, unlocked credentials and model overrides to this launch.
_jjw_claudecb() (
  set +x
  local model="$1" key custom=false options=true arg
  shift
  # Rotate the original arguments once, preserving literal arguments after --.
  for arg in "$@"; do
    shift
    if $options; then
      case "$arg" in
        --custom-key|-CustomKey) custom=true; continue ;;
        --) options=false ;;
      esac
    fi
    set -- "$@" "$arg"
  done

  if $custom; then
    key="$(_jjw_read_hidden 'Enter CORAL_SUBSCRIPTION_KEY for this session: ')" || return 1
  else
    _jjw_prepare_secret "${CORAL_SUBSCRIPTION_KEY:-}" || return 1
    key="${CORAL_SUBSCRIPTION_KEY:-}"
  fi
  if [[ -z "${key//[[:space:]]/}" ]]; then
    echo 'claudecb: missing subscription key; run cloakj or use --custom-key' >&2
    return 1
  fi

  unset ANTHROPIC_API_KEY
  export ANTHROPIC_BASE_URL=https://inference.coralbricks.ai ANTHROPIC_AUTH_TOKEN="$key"
  export ANTHROPIC_MODEL="$model" ANTHROPIC_SMALL_FAST_MODEL="$model"
  export ANTHROPIC_DEFAULT_FABLE_MODEL="$model" ANTHROPIC_DEFAULT_OPUS_MODEL="$model"
  export ANTHROPIC_DEFAULT_SONNET_MODEL="$model" ANTHROPIC_DEFAULT_HAIKU_MODEL="$model"
  export CLAUDE_CODE_SUBAGENT_MODEL="$model" CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  export CLAUDE_CODE_EFFORT_LEVEL=max
  export CLAUDE_CODE_MAX_CONTEXT_TOKENS=1048576 CLAUDE_CODE_AUTO_COMPACT_WINDOW=786432
  claude "$@"
)

# Launch CoralBricks subscription Flash Value.
claudecb() { _jjw_claudecb deepseek-v4.1-flash-value "$@"; }
# Launch subscription Flash Value without permission prompts.
claudecbd() { claudecb --dangerously-skip-permissions "$@"; }
# Launch CoralBricks subscription Flash Abliterated Value.
claudecba() { _jjw_claudecb deepseek-v4.1-flash-abliterated-value "$@"; }
# Launch subscription Flash Abliterated Value without permission prompts.
claudecbad() { claudecba --dangerously-skip-permissions "$@"; }
# <<< claudecb <<<
CLAUDECB_EOF

  echo "claudecb: added to $PROFILE"
fi
# <<< claudecb profile installer <<<

# >>> claudeq profile installer >>>
CLAUDEQ_MARKER="# >>> claudeq >>>"
if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "$CLAUDEQ_MARKER" "# <<< claudeq <<<"
fi

if grep -qxF "$CLAUDEQ_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudeq: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'CLAUDEQ_EOF'

# >>> claudeq >>>
# Keep unlocked credentials and QwenCloud overrides local to this launch.
_jjw_claudeq() (
  set +x
  local model="$1"
  shift
  _jjw_prepare_secret "${QWEN_TOKEN_PLAN_API_KEY:-}" || return 1
  if [[ -z "${QWEN_TOKEN_PLAN_API_KEY:-}" ]]; then
    echo 'claudeq: missing QWEN_TOKEN_PLAN_API_KEY; run cloakj' >&2
    return 1
  fi

  unset ANTHROPIC_API_KEY
  export ANTHROPIC_BASE_URL=https://token-plan.maas.qwencloudapi.com/apps/anthropic
  export ANTHROPIC_AUTH_TOKEN="$QWEN_TOKEN_PLAN_API_KEY" ANTHROPIC_MODEL="$model"
  export ANTHROPIC_DEFAULT_FABLE_MODEL='qwen4-max[1m]' ANTHROPIC_DEFAULT_OPUS_MODEL='qwen4-max[1m]'
  export ANTHROPIC_DEFAULT_SONNET_MODEL='qwen4-35b-a3b[1m]' ANTHROPIC_DEFAULT_HAIKU_MODEL=qwen4-35b-a3b
  export CLAUDE_CODE_SUBAGENT_MODEL=qwen4-35b-a3b CLAUDE_CODE_EFFORT_LEVEL=xhigh
  export CLAUDE_CODE_MAX_CONTEXT_TOKENS=983616 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  claude "$@"
)

# Launch Qwen 4 35B-A3B.
claudeq() { _jjw_claudeq 'qwen4-35b-a3b[1m]' "$@"; }
# Launch claudeq without permission prompts.
claudeqd() { claudeq --dangerously-skip-permissions "$@"; }
# Launch Qwen 4 Max.
claudeq2() { _jjw_claudeq 'qwen4-max[1m]' "$@"; }
# Launch claudeq2 without permission prompts.
claudeq2d() { claudeq2 --dangerously-skip-permissions "$@"; }
# <<< claudeq <<<
CLAUDEQ_EOF

  echo "claudeq: added to $PROFILE"
fi
# <<< claudeq profile installer <<<

# ---------------------------------------------------------------------------
# claudek / claudekd - Kimi Claude Code functions
# ---------------------------------------------------------------------------
CLAUDEK_MARKER="# >>> claudek >>>"
CLAUDEK_VERSION_MARKER="# claudek credential loader version 5"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudek >>>" "# <<< claudek <<<"
elif grep -qF "$CLAUDEK_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEK_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudek: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> claudek >>>" "# <<< claudek <<<"
fi

if grep -qF "$CLAUDEK_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudek: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'EOF'

# >>> claudek >>>
# claudek credential loader version 5
# Custom Claude Code functions with Kimi endpoint
# claudek - Launch the maximum-effort Kimi profile.
claudek() {
  local key pro_model='k3.1-pro[1m]' flash_model='k3.2-flash[1m]'
  _jjw_prepare_secret "${KIMI_CODE_PLAN_API_KEY:-}" || return 1
  key="$(_jjw_secret k "${KIMI_CODE_PLAN_API_KEY:-}")" || return 1

  # [1m] is a Claude Code client-side marker: it budgets a 1M window and is
  # stripped before the request, so Kimi receives the bare model ID.
  env -u ANTHROPIC_AUTH_TOKEN \
    ANTHROPIC_BASE_URL="https://api.kimi.ai/coding/" \
    ANTHROPIC_API_KEY="$key" \
    ANTHROPIC_MODEL="$pro_model" \
    ANTHROPIC_DEFAULT_FABLE_MODEL="$pro_model" \
    ANTHROPIC_DEFAULT_OPUS_MODEL="$pro_model" \
    ANTHROPIC_DEFAULT_SONNET_MODEL="$flash_model" \
    ANTHROPIC_DEFAULT_HAIKU_MODEL="$flash_model" \
    CLAUDE_CODE_SUBAGENT_MODEL="$pro_model" \
    CLAUDE_CODE_AUTO_COMPACT_WINDOW="1000000" \
    CLAUDE_CODE_MAX_CONTEXT_TOKENS="1048576" \
    claude "$@"
}

# claudekd - Launch claudek without permission prompts.
claudekd() {
  claudek --dangerously-skip-permissions "$@"
}

# <<< claudek <<<
EOF

  echo "claudek: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# claudez-remote (claudezr) - remote Claude Code via Z.AI
# ---------------------------------------------------------------------------
CLAUDEZR_MARKER="# >>> claudez-remote >>>"
CLAUDEZR_VERSION_MARKER="# remote_claude_base version 12"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudez-remote >>>" "# <<< claudez-remote <<<"
elif grep -qF "$CLAUDEZR_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEZR_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudez-remote: upgrading shared remote base"
  remove_profile_section "$PROFILE" "# >>> claudez-remote >>>" "# <<< claudez-remote <<<"
fi

if grep -qF "$CLAUDEZR_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudez-remote: already in $PROFILE -- skipping"
else
  # Preserve function variables while substituting the pinned nvm release.
  sed -e "s|__NVM_VERSION__|${NVM_VERSION}|g" \
      -e "s|__UV_INSTALL_URL__|${UV_INSTALL_URL}|g" >> "$PROFILE" << 'CLAUDERZR_EOF'
# >>> claudez-remote >>>
# remote_claude_base version 12

# _claude_sq - single-quote escape a value for safe bash embedding.
_claude_sq() {
  printf "'"
  printf '%s' "${1:-}" | sed "s/'/'\\\\''/g"
  printf "'"
}

# remote_claude_base - Launch Claude Code on a remote SSH host with ephemeral state.
#   Base64-encodes a bash launcher so stdin stays free for the interactive TUI.
#
#   Usage: remote_claude_base <user@host> <api_key> [port] [base_url] \
#          [haiku] [sonnet] [opus] [timeout_ms] [disable_1m] \
#          [subagent] [effort] [auto_compact_window] [anthropic_model] \
#          [fable_model] [max_context_tokens]
#
#   A root@host login exports IS_SANDBOX=1, the marker Claude Code requires
#   before it accepts --dangerously-skip-permissions under uid 0.
remote_claude_base() {
  local host="$1" key="$2" port="${3:-22}"
  local base_url="${4:-}" haiku="$5" sonnet="$6" opus="$7"
  local timeout="$8" disable_1m="$9"
  local subagent="${10:-}" effort="${11:-}" auto_compact="${12:-}"
  local anthropic_model="${13:-}" fable="${14:-}" max_context="${15:-}"

  [[ -z "$host" ]] && { echo "remote_claude_base: host is required" >&2; return 1; }
  [[ -z "$key"  ]] && { echo "remote_claude_base: api_key is required" >&2; return 1; }

  local encoded
  encoded=$(base64 << 'REMOTE_SCRIPT'
unset HISTFILE
set +o history
CC_TMP="$(mktemp -d /tmp/cc-XXXXXX)" || exit 1
trap 'echo "[cleanup] Wiping $CC_TMP ..."; rm -rf "$CC_TMP"' EXIT
CC_NPM="$CC_TMP/npm"; CC_BIN="$CC_TMP/bin"; CC_HOME="$CC_TMP/home"; CC_WORK="$CC_TMP/workspace"
CC_START_DIR="$PWD"; CC_REAL_HOME="$HOME"; CC_ORIGINAL_PATH="$PATH"
mkdir -p "$CC_NPM" "$CC_BIN" "$CC_HOME" "$CC_WORK" || exit 1
# Use an installed English UTF-8 locale for the entire remote session.
CC_LOCALE="$(locale -a 2>/dev/null | awk 'tolower($0) ~ /^c\.utf-?8$/ { print; exit }')"
[ -n "$CC_LOCALE" ] || CC_LOCALE="$(locale -a 2>/dev/null | awk 'tolower($0) ~ /^en_us\.utf-?8$/ { print; exit }')"
CC_LOCALE="${CC_LOCALE:-C}"
export LANG="$CC_LOCALE" LC_ALL="$CC_LOCALE" LANGUAGE=en
export ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:?not set}"
[ -n "${ANTHROPIC_BASE_URL:-}" ] && export ANTHROPIC_BASE_URL="$ANTHROPIC_BASE_URL"
[ -n "${ANTHROPIC_MODEL:-}" ] && export ANTHROPIC_MODEL="$ANTHROPIC_MODEL"
[ -n "${ANTHROPIC_DEFAULT_FABLE_MODEL:-}" ] && export ANTHROPIC_DEFAULT_FABLE_MODEL="$ANTHROPIC_DEFAULT_FABLE_MODEL"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="${ANTHROPIC_DEFAULT_HAIKU_MODEL:-}"
export ANTHROPIC_DEFAULT_SONNET_MODEL="${ANTHROPIC_DEFAULT_SONNET_MODEL:-}"
export ANTHROPIC_DEFAULT_OPUS_MODEL="${ANTHROPIC_DEFAULT_OPUS_MODEL:-}"
export CLAUDE_CODE_SUBAGENT_MODEL="${CLAUDE_CODE_SUBAGENT_MODEL:-}"
[ -n "${CLAUDE_CODE_EFFORT_LEVEL:-}" ] && export CLAUDE_CODE_EFFORT_LEVEL="$CLAUDE_CODE_EFFORT_LEVEL"
export CLAUDE_CODE_AUTO_COMPACT_WINDOW="${CLAUDE_CODE_AUTO_COMPACT_WINDOW:-}"
[ -n "${CLAUDE_CODE_MAX_CONTEXT_TOKENS:-}" ] && export CLAUDE_CODE_MAX_CONTEXT_TOKENS="$CLAUDE_CODE_MAX_CONTEXT_TOKENS"
export API_TIMEOUT_MS="${API_TIMEOUT_MS:-300000}"
export CLAUDE_CODE_DISABLE_1M_CONTEXT="${CLAUDE_CODE_DISABLE_1M_CONTEXT:-1}"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export ENABLE_PROMPT_CACHING_1H=1
export DISABLE_AUTOUPDATER=1
# Claude Code refuses --dangerously-skip-permissions under uid 0 unless IS_SANDBOX=1
# is set; warn here so the refusal is not the first thing the user sees.
if [ "$(id -u)" -eq 0 ] && [ "${IS_SANDBOX:-}" != "1" ]; then
    echo "[sandbox] uid 0 without IS_SANDBOX: Claude Code will refuse --dangerously-skip-permissions." >&2
    echo "[sandbox] Use a root login (root@host) to enable the override." >&2
fi
CC_TMUX="$(command -v tmux 2>/dev/null || true)"
if [ -n "$CC_TMUX" ]; then
    echo "[tmux] Found $CC_TMUX; using an isolated detachable session (detach: Ctrl-b d)."
else
    echo "[tmux] Not found; Claude will run directly in this SSH session."
fi
if ! command -v node &>/dev/null || ! command -v npm &>/dev/null; then
    export NVM_DIR="$CC_TMP/nvm"
    mkdir -p "$NVM_DIR" || exit 1
    curl --proto '=https' -fsSL -o "$CC_TMP/nvm-install.sh" \
        https://raw.githubusercontent.com/nvm-sh/nvm/__NVM_VERSION__/install.sh || exit 1
    PROFILE=/dev/null bash "$CC_TMP/nvm-install.sh" || exit 1
    . "$NVM_DIR/nvm.sh" --no-use || exit 1
    nvm install --lts --no-progress && nvm use --lts || exit 1
fi
if ! command -v claude &>/dev/null; then
    CC_CC_PKG='@anthropic-ai/claude-code'
    CC_CC_NPM_OPTS=()
    # npm >= 11.17 understands allow-scripts, and from 11.19 an unallowed postinstall
    # is skipped: Claude Code's postinstall (install.cjs) supplies the native binary.
    # Do not add --strict-allow-scripts - that turns the warning into a hard failure.
    if npm config ls -l 2>/dev/null | grep -q '^allow-scripts'; then
        CC_CC_NPM_OPTS=(--allow-scripts="$CC_CC_PKG")
    fi
    npm install --global --prefix "$CC_NPM" --no-audit --no-fund \
        "${CC_CC_NPM_OPTS[@]}" "$CC_CC_PKG" || exit 1
    export PATH="$CC_NPM/bin:$PATH"
fi
CC_SYSTEM_UV="$(command -v uv 2>/dev/null || true)"
if curl --proto '=https' -LsSf -o "$CC_TMP/uv-install.sh" __UV_INSTALL_URL__ &&
    UV_UNMANAGED_INSTALL="$CC_BIN" sh "$CC_TMP/uv-install.sh" >/dev/null &&
    [ -x "$CC_BIN/uv" ] &&
    CC_UV_VERSION="$("$CC_BIN/uv" --version 2>/dev/null)"; then
    export PATH="$CC_BIN:$PATH"
    echo "[uv] Using ephemeral $CC_UV_VERSION at $CC_BIN/uv."
elif [ -n "$CC_SYSTEM_UV" ] &&
    CC_UV_VERSION="$("$CC_SYSTEM_UV" --version 2>/dev/null)"; then
    echo "[uv] Ephemeral install failed; using $CC_UV_VERSION at $CC_SYSTEM_UV."
else
    echo "[uv] WARNING: unavailable; Python bootstrap and uv package tools will not be available." >&2
fi
echo "[uv] Continuing in 3 seconds..."
sleep 3
CC_CLAUDE="$(command -v claude)" || exit 1
CC_CLAUDE_PATH="$PATH"

# Run tmux itself without provider settings so new user-created windows are clean.
cc_tmux_clean() (
    unset ANTHROPIC_API_KEY ANTHROPIC_BASE_URL ANTHROPIC_MODEL
    unset ANTHROPIC_DEFAULT_FABLE_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL
    unset ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL
    unset CLAUDE_CODE_SUBAGENT_MODEL CLAUDE_CODE_EFFORT_LEVEL
    unset CLAUDE_CODE_AUTO_COMPACT_WINDOW CLAUDE_CODE_MAX_CONTEXT_TOKENS
    unset API_TIMEOUT_MS CLAUDE_CODE_DISABLE_1M_CONTEXT
    unset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC ENABLE_PROMPT_CACHING_1H
    unset DISABLE_AUTOUPDATER NVM_DIR IS_SANDBOX
    HOME="$CC_REAL_HOME" PATH="$CC_ORIGINAL_PATH" \
        "$CC_TMUX" -L "$CC_TMUX_LABEL" "$@"
)

if [ -n "$CC_TMUX" ]; then
    CC_TMUX_LABEL="cc-$(date +%Y%m%d-%H%M%S)-$$-$RANDOM"
    if cc_tmux_clean new-session -d -s claude -n bootstrap -c "$CC_START_DIR" \
        'while :; do sleep 3600; done' &&
        cc_tmux_clean set-environment -t claude HISTFILE /dev/null; then
        CC_TMUX_ENV=(
            -e "HOME=$CC_HOME"
            -e "PATH=$PATH"
            -e "CC_TMP=$CC_TMP"
            -e "CC_HOME=$CC_HOME"
            -e "CC_WORK=$CC_WORK"
            -e "CC_CLAUDE=$CC_CLAUDE"
            -e "CC_CLAUDE_PATH=$CC_CLAUDE_PATH"
            -e "ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY"
            -e "ANTHROPIC_DEFAULT_HAIKU_MODEL=$ANTHROPIC_DEFAULT_HAIKU_MODEL"
            -e "ANTHROPIC_DEFAULT_SONNET_MODEL=$ANTHROPIC_DEFAULT_SONNET_MODEL"
            -e "ANTHROPIC_DEFAULT_OPUS_MODEL=$ANTHROPIC_DEFAULT_OPUS_MODEL"
            -e "CLAUDE_CODE_SUBAGENT_MODEL=$CLAUDE_CODE_SUBAGENT_MODEL"
            -e "CLAUDE_CODE_AUTO_COMPACT_WINDOW=$CLAUDE_CODE_AUTO_COMPACT_WINDOW"
            -e "API_TIMEOUT_MS=$API_TIMEOUT_MS"
            -e "CLAUDE_CODE_DISABLE_1M_CONTEXT=$CLAUDE_CODE_DISABLE_1M_CONTEXT"
            -e "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
            -e "ENABLE_PROMPT_CACHING_1H=$ENABLE_PROMPT_CACHING_1H"
            -e "DISABLE_AUTOUPDATER=$DISABLE_AUTOUPDATER"
        )
        [ -n "${NVM_DIR:-}" ] && CC_TMUX_ENV+=(-e "NVM_DIR=$NVM_DIR")
        [ -n "${IS_SANDBOX:-}" ] && CC_TMUX_ENV+=(-e "IS_SANDBOX=$IS_SANDBOX")
        [ -n "${ANTHROPIC_BASE_URL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_BASE_URL=$ANTHROPIC_BASE_URL")
        [ -n "${ANTHROPIC_MODEL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_MODEL=$ANTHROPIC_MODEL")
        [ -n "${ANTHROPIC_DEFAULT_FABLE_MODEL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_DEFAULT_FABLE_MODEL=$ANTHROPIC_DEFAULT_FABLE_MODEL")
        [ -n "${CLAUDE_CODE_EFFORT_LEVEL:-}" ] && CC_TMUX_ENV+=(-e "CLAUDE_CODE_EFFORT_LEVEL=$CLAUDE_CODE_EFFORT_LEVEL")
        [ -n "${CLAUDE_CODE_MAX_CONTEXT_TOKENS:-}" ] && CC_TMUX_ENV+=(-e "CLAUDE_CODE_MAX_CONTEXT_TOKENS=$CLAUDE_CODE_MAX_CONTEXT_TOKENS")

        CC_RUNNER="$CC_TMP/run-claude"
        cat > "$CC_RUNNER" <<'CC_RUNNER_EOF'
#!/usr/bin/env bash
unset HISTFILE
set +o history
cc_cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    echo "[cleanup] Wiping $CC_TMP ..."
    rm -rf -- "$CC_TMP"
    exit "$status"
}
trap cc_cleanup EXIT HUP INT TERM
cd "$CC_WORK" || exit 1
export HOME="$CC_HOME" PATH="$CC_CLAUDE_PATH"
"$CC_CLAUDE" --dangerously-skip-permissions
CC_RUNNER_EOF
        chmod 600 "$CC_RUNNER"

        if cc_tmux_clean new-window -d -t claude: -n claude -c "$CC_WORK" \
            "${CC_TMUX_ENV[@]}" bash "$CC_RUNNER"; then
            # The Claude pane now owns cleanup and survives SSH client detachment.
            trap - EXIT
            cc_tmux_clean bind-key c new-window -c "$CC_START_DIR"
            cc_tmux_clean kill-window -t claude:bootstrap
            echo "[tmux] Reattach after logging in: tmux -L $CC_TMUX_LABEL attach -t claude"
            cc_tmux_clean attach-session -t claude
            exit $?
        fi
    fi
    cc_tmux_clean kill-server 2>/dev/null || true
    echo "[tmux] Isolated session setup failed; Claude will run directly in this SSH session." >&2
fi

cd "$CC_WORK" || exit 1
HOME="$CC_HOME" claude --dangerously-skip-permissions
REMOTE_SCRIPT
  ) && encoded=$(printf '%s' "$encoded" | tr -d '\n\r')

  local env="ANTHROPIC_API_KEY=$(_claude_sq "$key")"

  # Claude Code refuses --dangerously-skip-permissions under uid 0 unless it is told
  # it runs inside a deliberate sandbox: IS_SANDBOX must be exactly "1". Only an
  # explicit root@host login gets the marker (case-insensitive, matching ssh's
  # tolerance for "Root"); other logins keep the stock behavior.
  case "${host%%@*}" in
    [Rr][Oo][Oo][Tt]) env+=" IS_SANDBOX=$(_claude_sq 1)" ;;
  esac
  env+=" ANTHROPIC_DEFAULT_HAIKU_MODEL=$(_claude_sq "$haiku")"
  env+=" ANTHROPIC_DEFAULT_SONNET_MODEL=$(_claude_sq "$sonnet")"
  env+=" ANTHROPIC_DEFAULT_OPUS_MODEL=$(_claude_sq "$opus")"
  env+=" CLAUDE_CODE_SUBAGENT_MODEL=$(_claude_sq "$subagent")"
  env+=" CLAUDE_CODE_AUTO_COMPACT_WINDOW=$(_claude_sq "$auto_compact")"
  env+=" API_TIMEOUT_MS=$(_claude_sq "$timeout")"
  env+=" CLAUDE_CODE_DISABLE_1M_CONTEXT=$(_claude_sq "$disable_1m")"
  [[ -n "$base_url" ]] && env+=" ANTHROPIC_BASE_URL=$(_claude_sq "$base_url")"
  [[ -n "$anthropic_model" ]] && env+=" ANTHROPIC_MODEL=$(_claude_sq "$anthropic_model")"
  [[ -n "$fable" ]] && env+=" ANTHROPIC_DEFAULT_FABLE_MODEL=$(_claude_sq "$fable")"
  [[ -n "$effort" ]] && env+=" CLAUDE_CODE_EFFORT_LEVEL=$(_claude_sq "$effort")"
  [[ -n "$max_context" ]] && env+=" CLAUDE_CODE_MAX_CONTEXT_TOKENS=$(_claude_sq "$max_context")"

  # Process substitution supplies the script as a file while preserving the SSH PTY on stdin.
  ssh -tt -o StrictHostKeyChecking=accept-new -p "$port" "$host" \
    "$env bash -c 'bash <(printf %s $encoded | base64 -d)'"
}

# claudezr - One-shot remote Claude Code via Z.AI.
#   Usage: claudezr <user@host> [port]
claudezr() {
  local host="$1" port="${2:-22}"

  [[ -z "$host" ]] && { echo "claudezr: host is required" >&2; echo "  Usage: claudezr <user@host> [port]" >&2; return 1; }

  local key
  _jjw_prepare_secret "${ZAI_API_KEY:-}" || return 1
  key="$(_jjw_secret z "${ZAI_API_KEY:-}")" || return 1

  # Matches the local claudezm profile: glm-5.3-flash[1m] for Sonnet, glm-5.4[1m] for Opus,
  # glm-5.3-flash for Haiku/Subagent, effort=max, 1M context enabled via
  # CLAUDE_CODE_AUTO_COMPACT_WINDOW=1000000.
  remote_claude_base "$host" "$key" "$port" \
    "https://api.z.ai/api/anthropic" \
    "glm-5.3-flash" \
    "glm-5.3-flash[1m]" \
    "glm-5.4[1m]" \
    "3000000" \
    "0" \
    "glm-5.3-flash" \
    "max" \
    "1000000"
}

CLAUDERZR_EOF

  echo "# <<< claudez-remote <<<" >> "$PROFILE"

  echo "claudez-remote: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# claudek-remote (claudekr) - remote Claude Code via Kimi
# ---------------------------------------------------------------------------
CLAUDEKR_MARKER="# >>> claudek-remote >>>"
CLAUDEKR_VERSION_MARKER="# claudek-remote credential loader version 5"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudek-remote >>>" "# <<< claudek-remote <<<"
elif grep -qF "$CLAUDEKR_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEKR_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudek-remote: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> claudek-remote >>>" "# <<< claudek-remote <<<"
fi

if grep -qF "$CLAUDEKR_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudek-remote: already in $PROFILE -- skipping"
else
  cat >> "$PROFILE" << 'CLAUDEKR_EOF'
# >>> claudek-remote >>>
# claudek-remote credential loader version 5

# claudekr - One-shot remote Claude Code via Kimi K3.1 Pro 1M.
#   Usage: claudekr <user@host> [port]
claudekr() {
  local host="$1" port="${2:-22}"
  local pro_model='k3.1-pro[1m]' flash_model='k3.2-flash[1m]'

  [[ -z "$host" ]] && { echo "claudekr: host is required" >&2; echo "  Usage: claudekr <user@host> [port]" >&2; return 1; }

  local key
  _jjw_prepare_secret "${KIMI_CODE_PLAN_API_KEY:-}" || return 1
  key="$(_jjw_secret k "${KIMI_CODE_PLAN_API_KEY:-}")" || return 1

  # Mirror claudek: only Haiku and Sonnet use Flash.
  remote_claude_base "$host" "$key" "$port" \
    "https://api.kimi.ai/coding/" \
    "$flash_model" "$flash_model" "$pro_model" \
    "3000000" \
    "0" \
    "$pro_model" \
    "" \
    "1000000" \
    "$pro_model" "$pro_model" \
    "1048576"
}

# <<< claudek-remote <<<
CLAUDEKR_EOF

  echo "claudek-remote: added to $PROFILE"
fi

# ---------------------------------------------------------------------------
# claudemm alias + MCP server setup - embed into shell profile if not present
# ---------------------------------------------------------------------------
CLAUDEMM_MARKER="# >>> claudemm >>>"
CLAUDEMM_VERSION_MARKER="# claudemm credential loader version 5"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudemm >>>" "# <<< claudemm <<<"
elif grep -qF "$CLAUDEMM_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEMM_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudemm: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> claudemm >>>" "# <<< claudemm <<<"
fi

if grep -qF "$CLAUDEMM_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudemm: already in $PROFILE -- skipping"
else
  # Add the claudemm functions
  # https://platform.minimax.io/docs/m-plan/claude-code
  cat >> "$PROFILE" << 'EOF'

# >>> claudemm >>>
# claudemm credential loader version 5
# Custom Claude Code functions with MiniMax endpoint
# claudemm - Launch the MiniMax profile.
claudemm() {
  local key model='MiniMax-M4[1m]'
  _jjw_prepare_secret "${MINIMAX_CODE_API_KEY:-}" || return 1
  key="$(_jjw_secret mm "${MINIMAX_CODE_API_KEY:-}")" || return 1
  MINIMAX_API_KEY="$key" \
  ANTHROPIC_BASE_URL="https://api.minimax.io/anthropic" \
  ANTHROPIC_AUTH_TOKEN="$key" \
  ANTHROPIC_MODEL="$model" \
  ANTHROPIC_DEFAULT_FABLE_MODEL="$model" \
  ANTHROPIC_DEFAULT_HAIKU_MODEL="$model" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="$model" \
  ANTHROPIC_DEFAULT_OPUS_MODEL="$model" \
  CLAUDE_CODE_SUBAGENT_MODEL="$model" \
  API_TIMEOUT_MS="3000000" \
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1" \
  ENABLE_PROMPT_CACHING_1H="1" \
  CLAUDE_CODE_AUTO_COMPACT_WINDOW="524288" \
  claude "$@"
}
# claudemmd - Launch claudemm without permission prompts.
claudemmd() {
  claudemm --dangerously-skip-permissions "$@"
}
# <<< claudemm <<<
EOF

    # Configure MiniMax MCP server via Claude CLI
    if ! command -v claude &>/dev/null; then
      echo "claudemm: functions added to $PROFILE"
      echo "WARNING: claude CLI not found, skipping MCP server configuration"
    elif [[ -z "${MINIMAX_CODE_API_KEY:-}" ]]; then
      echo "claudemm: functions added to $PROFILE"
      echo "WARNING: MINIMAX_CODE_API_KEY was not stored, skipping MiniMax MCP server configuration"
    else
      CLAUDEMM_MODEL='MiniMax-M4[1m]'
      CLAUDEMM_ENV=(
        MINIMAX_API_KEY="$MINIMAX_CODE_API_KEY"
        ANTHROPIC_BASE_URL="https://api.minimax.io/anthropic"
        ANTHROPIC_AUTH_TOKEN="$MINIMAX_CODE_API_KEY"
        ANTHROPIC_MODEL="$CLAUDEMM_MODEL"
        ANTHROPIC_DEFAULT_HAIKU_MODEL="$CLAUDEMM_MODEL"
        ANTHROPIC_DEFAULT_SONNET_MODEL="$CLAUDEMM_MODEL"
        ANTHROPIC_DEFAULT_OPUS_MODEL="$CLAUDEMM_MODEL"
        API_TIMEOUT_MS="3000000"
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1"
      )

      echo "claudemm: configuring MCP servers..."

      # MiniMax coding-plan-mcp (uv is required)
      # https://platform.minimax.io/docs/m-plan/mcp-guide
      if env "${CLAUDEMM_ENV[@]}" claude mcp list 2>/dev/null | grep -Fqi "minimax"; then
        echo "claudemm: MiniMax MCP server already exists -- skipping"
      else
        # Keep the placeholder literal for Claude Code to expand at runtime.
        # shellcheck disable=SC2016
        if env "${CLAUDEMM_ENV[@]}" claude mcp add -s user MiniMax --env 'MINIMAX_API_KEY=${MINIMAX_API_KEY}' --env MINIMAX_API_HOST=https://api.minimax.io -- uvx minimax-coding-plan-mcp -y >/dev/null 2>&1; then
          echo "claudemm: added MiniMax MCP server"
        else
          echo "claudemm: failed to add MiniMax MCP server" >&2
        fi
      fi

      echo "claudemm: functions added to $PROFILE"
      echo "claudemm: MCP setup complete"
    fi
fi

# ---------------------------------------------------------------------------
# claudemm-remote (claudemmr) - remote Claude Code via MiniMax
# ---------------------------------------------------------------------------
CLAUDEMMR_MARKER="# >>> claudemm-remote >>>"
CLAUDEMMR_VERSION_MARKER="# claudemm-remote credential loader version 5"

if $FORCE_REINSTALL; then
  remove_profile_section "$PROFILE" "# >>> claudemm-remote >>>" "# <<< claudemm-remote <<<"
elif grep -qF "$CLAUDEMMR_MARKER" "$PROFILE" 2>/dev/null && ! grep -qF "$CLAUDEMMR_VERSION_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudemm-remote: upgrading encrypted vault support"
  remove_profile_section "$PROFILE" "# >>> claudemm-remote >>>" "# <<< claudemm-remote <<<"
fi

if grep -qF "$CLAUDEMMR_MARKER" "$PROFILE" 2>/dev/null; then
  echo "claudemm-remote: already in $PROFILE -- skipping"
else
  # Quoted heredoc -- write function variables verbatim to the profile.
  cat >> "$PROFILE" << 'CLAUEMMR_EOF'
# >>> claudemm-remote >>>
# claudemm-remote credential loader version 5

# claudemmr - One-shot remote Claude Code via MiniMax.
#   Usage: claudemmr <user@host> [port]
claudemmr() {
  local host="$1" port="${2:-22}"
  local model='MiniMax-M4[1m]'

  [[ -z "$host" ]] && { echo "claudemmr: host is required" >&2; echo "  Usage: claudemmr <user@host> [port]" >&2; return 1; }

  local key
  _jjw_prepare_secret "${MINIMAX_CODE_API_KEY:-}" || return 1
  key="$(_jjw_secret mm "${MINIMAX_CODE_API_KEY:-}")" || return 1

  remote_claude_base "$host" "$key" "$port" \
    "https://api.minimax.io/anthropic" \
    "$model" "$model" "$model" \
    "3000000" \
    "0" \
    "$model" \
    "max" \
    "524288" \
    "$model" "$model"
}

CLAUEMMR_EOF

  echo "# <<< claudemm-remote <<<" >> "$PROFILE"

  echo "claudemm-remote: added to $PROFILE"
fi

if $FORCE_REINSTALL; then
  echo "WARNING: --force removed and reapplied shell/profile sections; inspect the resulting files manually for a clean outcome."
fi

#!/usr/bin/env bash
# Exercise the generated profile and launcher without running the installer.
# shellcheck disable=SC2329
set -euo pipefail
installer="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/install_j.sh"
root="$(mktemp -d)"
trap 'rm -rf -- "$root"' EXIT
export HOME="$root" TMPDIR="$root/tmp" USER=test
cd "$root"
mkdir "$TMPDIR"
fail() { echo "FAIL: $*" >&2; exit 1; }

# Keep tool discovery independent of what the test host already has installed.
command() {
  if [[ $1 == -v ]]; then
    case "$2" in
      docker|podman|rustc|dotnet|node|npm) return 1 ;;
    esac
  fi
  builtin command "$@"
}
uname() { echo Linux; }
sudo() {
  echo "$*" >> "$HOME/sudo.log"
  case $1 in
    sh) sh ;;
    usermod) return 0 ;;
    *) fail "unexpected privileged command: $1" ;;
  esac
}
# A transfer can fail after writing an executable prefix.
curl() {
  local output=/dev/stdout
  while (($#)); do
    if [[ $1 == -o ]]; then output=$2; shift; fi
    shift
  done
  case $response in
    empty) : > "$output" ;;
    failed) echo 'touch "$HOME/executed"' > "$output"; return 18 ;;
    broken) echo 'exit 42' > "$output" ;;
    good) echo 'echo "args: $*" >> "$HOME/executed"' > "$output" ;;
  esac
}

# Upgrade a profile from before the shared download helper existed.
export PROFILE="$HOME/.bashrc" FORCE_REINSTALL=false
printf '%s\n' '# >>> install_j_misc >>>' 'stale' '# <<< install_j_misc <<<' > "$PROFILE"
# shellcheck source=/dev/null
source <(sed -n '/^# >>> config file helpers >>>$/,/^# <<< config file helpers <<<$/p; /^_jjw_file_mode()/,/^}/p; /^_jjw_run_installer()/,/^)/p; /^# >>> misc profile installer >>>$/,/^# <<< misc profile installer <<<$/p' "$installer")
unset -f _jjw_run_installer
# shellcheck source=/dev/null
source "$PROFILE"
if command -v zsh >/dev/null; then zsh -f -n "$PROFILE"; fi

printf 'unrelated\n' > get-docker.sh
: > sudo.log
unset DOTNET_ROOT
for response in failed empty broken; do
  for helper in install_rust install_dotnet install_docker; do
    if "$helper" > output 2>&1; then fail "$helper accepted a $response installer"; fi
    if grep -q 'done' output; then fail "$helper reported success"; fi
  done
  [[ ! -e executed && -z ${DOTNET_ROOT:-} ]] || fail 'ran a partial response or exported .NET paths'
  ! compgen -G "$TMPDIR/*" >/dev/null || fail 'temporary installer leaked'
  [[ $(<get-docker.sh) == unrelated ]] || fail 'overwrote a local Docker installer'
done
! grep -q usermod sudo.log || fail 'changed group membership on failure'
response=good
install_rust
grep -qx 'args: -y' executed || fail 'rustup arguments were lost'
install_docker
grep -qx 'usermod -aG docker test' sudo.log || fail 'did not finish Docker setup'
install_dotnet
install_dotnet
[[ $(grep -Fxc 'export DOTNET_ROOT="$HOME/.dotnet"' "$PROFILE") == 1 ]] || fail '.NET profile settings missing or duplicated'

# Redirect all swap paths into the fixture. No privileged command is executed.
(
  # shellcheck source=/dev/null
  source <(sed -n '/^setup_swap()/,/^}/ {s|/swapfile|./swapfile|g; s|/etc/fstab|./fstab|g; p;}' "$PROFILE")
  swapon() { return 0; }
  df() { printf 'Avail\n7000000\n'; }
  sudo() {
    echo "$1" >> swap.log
    [[ $1 != "${failed_step:-}" ]]
  }
  : > fstab
  : > swap.log
  ln -s missing swapfile
  if setup_swap 2>/dev/null; then fail 'accepted a dangling swapfile link'; fi
  rm swapfile
  echo data > swapfile
  if setup_swap 2>/dev/null; then fail 'accepted an existing swapfile'; fi
  [[ ! -s swap.log ]] || fail 'ran privileged commands against an existing swapfile'
  rm swapfile
  for failed_step in sh fallocate mkswap swapon; do
    : > swap.log
    if setup_swap > output 2>&1; then fail "ignored $failed_step failure"; fi
    [[ $(tail -1 swap.log) == "$failed_step" ]] || fail "continued after failed $failed_step"
  done
  failed_step=''
  setup_swap > output
  grep -qx tee swap.log || fail 'missing fstab entry'
  echo './swapfile none swap sw 0 0' > fstab
  : > swap.log
  setup_swap > output
  ! grep -qx tee swap.log || fail 'duplicate fstab entry'
)

# Run only the dependency phase of the remote script, with no SSH or CLI.
response=failed
rm executed
CC_TMP="$root/remote"
sed -n '/^if ! command -v node /,/^CC_CLAUDE_PATH=/p' "$installer" > remote.sh
npm() { fail 'attempted npm after a failed download'; }
if (source remote.sh) >/dev/null 2>&1; then fail 'remote bootstrap ignored failed nvm download'; fi
[[ -d $CC_TMP/nvm && ! -e executed ]] || fail 'remote nvm download was not safely rejected'

# uv is optional: a rejected download must fall back to an available system uv.
export CC_BIN="$CC_TMP/bin"
uv() { echo 'uv (system)'; }
# shellcheck source=/dev/null
source <(sed -n '/^CC_SYSTEM_UV=/,/^fi$/p' remote.sh) > output
grep -Fq 'using uv (system)' output || fail 'did not fall back to system uv'
[[ ! -e executed ]] || fail 'ran an incomplete uv installer'

# A forced refresh must leave edited global preferences recoverable.
mkdir -p "$HOME/.claude"
ln -s ../personal "$HOME/.claude/CLAUDE.md"
echo 'personal preferences' > "$HOME/personal"
sed -n '/^# >>> global preferences >>>$/,/^# <<< global preferences <<<$/p' "$installer" > preferences.sh
# shellcheck source=/dev/null
source preferences.sh
[[ $(<personal) == 'personal preferences' ]] || fail 'replaced preferences without force'
FORCE_REINSTALL=true
# shellcheck source=/dev/null
source preferences.sh
# shellcheck source=/dev/null
source preferences.sh
FORCE_REINSTALL=false
backups=("$HOME"/.claude/CLAUDE.md.bak.*)
[[ -L $HOME/.claude/CLAUDE.md && ${#backups[@]} == 1 ]] || fail 'damaged linked preferences or created redundant backups'
grep -qx 'personal preferences' "${backups[0]}" || fail 'lost original preferences'
grep -q '^## MCP Tool Preferences' personal || fail 'did not refresh managed preferences'

# jq must not overwrite malformed settings or mark a failed first run complete.
if command -v jq >/dev/null; then
  # shellcheck source=/dev/null
  source <(sed -n '/^# >>> statusline configuration >>>$/,/^# <<< statusline configuration <<<$/p' "$installer")
  for app in claude agy; do
    dir="$HOME/$app"
    mkdir -p "$dir"
    configure_statusline "$app" "$dir" helper.sh "$dir" 2>/dev/null
    [[ ! -e $dir/.config_setup_done ]] || fail 'completed setup without a helper'
    echo '#!/bin/bash' > "$dir/helper.sh"
    ln -s user-settings "$dir/settings.json"
    ln -s unrelated "$dir/settings.json.tmp"
    echo original > "$dir/unrelated"
    for bad in '{"unfinished":' '{} {}' 'false'; do
      echo "$bad" > "$dir/user-settings"
      if configure_statusline "$app" "$dir" helper.sh "$dir" 2>/dev/null; then
        fail 'accepted malformed settings'
      fi
      [[ ! -e $dir/.config_setup_done && $(<"$dir/user-settings") == "$bad" ]] || fail 'lost malformed settings'
    done
    echo '{"user":42}' > "$dir/user-settings"
    configure_statusline "$app" "$dir" helper.sh "$dir"
    [[ -L $dir/settings.json && -f $dir/.config_setup_done && -x $dir/bin/helper.sh ]] || fail 'incomplete config update'
    [[ $(<"$dir/unrelated") == original ]] || fail 'overwrote a preexisting temp link'
    jq -e --arg cmd "$dir/bin/helper.sh" '.user == 42 and .statusLine.command == $cmd' "$dir/user-settings" >/dev/null
  done
fi
echo 'passed: bootstrap downloads and generated helpers'

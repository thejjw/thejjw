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
echo 'passed: bootstrap downloads and generated helpers'

#!/usr/bin/env bash
# Exercise the optional installer in isolation, without changing packages or profiles.
# shellcheck disable=SC2329
set -euo pipefail

installer="$(dirname "${BASH_SOURCE[0]}")/../install_j.sh"
runtime=$(awk '
  /^# >>> AVIF runtime >>>$/ { emit = 1; next }
  /^# <<< AVIF runtime <<<$/ { exit }
  emit
' "$installer")
[[ "$runtime" == *"install_avif_tools ||"* ]] || exit 1

# Limit command discovery to the simulated environment.
command() {
  [[ $1 == -v && " $available " == *" $2 "* ]]
}

# Simulate the selected operating system.
uname() { echo "$platform"; }

# Report the flags supported by the active encoder.
avifenc() {
  command -v avifenc || return 127
  [[ $1 == --help ]] || return 1
  echo "$flags"
}

# Model the installed commands, including packages that lack anim_dump.
install_package() {
  echo "$*"
  [[ $failure == false ]] || return 1
  case "${!#}" in
    libavif-bin|libavif) available+=" avifenc avifdec" ;;
    ffmpeg) available+=" ffmpeg" ;;
    webp) available+=" webpmux" ;;
    *) return 1 ;;
  esac
}

# Record apt calls without invoking sudo.
sudo() { install_package "$@"; }

# Model Homebrew's formula lookup and installation.
brew() {
  if [[ $1 == list ]]; then command -v avifenc; else install_package brew "$@"; fi
}

# Check the entire install trace, including warnings and nonfatal failures.
expect_trace() {
  local trace
  # shellcheck source=/dev/null
  trace=$(source /dev/stdin <<< "$runtime" 2>&1)
  if [[ "$trace" != "$1" ]]; then
    printf 'Expected:\n%s\nActual:\n%s\n' "$1" "$trace" >&2
    exit 1
  fi
}

platform=Linux
export FORCE_REINSTALL=false
failure=false
all_flags='--qcolor --qalpha --repetition-count --duration --timescale'
flags=$all_flags
warning='AVIF: archive tools unavailable; continuing'
available='apt-get webpmux anim_dump'
expect_trace $'apt-get install -y ffmpeg\napt-get install -y libavif-bin'
available+=' ffmpeg'
expect_trace 'apt-get install -y libavif-bin'
failure=true
expect_trace $'apt-get install -y libavif-bin\n'"$warning"
failure=false
available+=' avifenc avifdec'
expect_trace ''
FORCE_REINSTALL=true
expect_trace 'apt-get install -y --reinstall libavif-bin'
FORCE_REINSTALL=false
for missing in $all_flags; do
  flags=${all_flags/"$missing"/}
  expect_trace "apt-get install -y libavif-bin
AVIF: avifenc lacks $missing; install a newer libavif CLI
$warning"
done

flags=$all_flags
platform=Darwin
available='brew webpmux anim_dump ffmpeg'
expect_trace 'brew install libavif'
available+=' avifenc avifdec'
FORCE_REINSTALL=true
expect_trace 'brew reinstall libavif'
FORCE_REINSTALL=false
available='brew'
expect_trace $'brew install webp\nbrew install ffmpeg\nbrew install libavif\nAVIF: missing anim_dump on PATH\n'"$warning"
available=''
expect_trace $'AVIF: missing webpmux on PATH\n'"$warning"
echo "AVIF installer tests passed"

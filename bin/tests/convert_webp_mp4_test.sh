#!/bin/bash
# Check MP4 routing and deletion without requiring a particular FFmpeg build.
set -euo pipefail
script=$(realpath "$(dirname "$0")/../convert_webp.sh")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
mkdir frames
input='frames/test clip.webp'

# Report an animation and let frame extraction succeed.
webpmux() {
    if [[ $1 == -info ]]; then echo 'Number of frames: 2'; fi
}

# Record codec arguments and simulate one optional encoder failure.
ffmpeg() {
    if [[ $1 == -version ]]; then echo 'ffmpeg version 6.0'; return; fi
    [[ $1 == -y && $2 == -framerate && $3 == 30 && $4 == -i && $5 == */frame_%04d.webp ]] || return 1
    echo "${*:6}" >>calls
    [[ $7 != "$fail_codec" ]] || return 1
    printf video >"${!#}"
}
export -f webpmux ffmpeg

# Start each conversion with one source and a fresh command trace.
convert() {
    printf webp >"$input"
    : >calls
    fail_codec=$1 bash "$script" frames --delete "${@:2}" >report
}

filter='-vf pad=ceil(iw/2)*2:ceil(ih/2)*2'
convert none
[[ ! -e $input && $(<calls) == "-c:v libx264 -crf 23 -preset medium -pix_fmt yuv420p $filter frames/test clip.mp4" ]]
convert none --av1
[[ ! -e $input && $(<calls) == "-c:v libsvtav1 -crf 30 -preset 6 -g 240 -pix_fmt yuv420p10le $filter frames/test clip.av1.mp4" ]]
convert none --both --high-quality
[[ ! -e $input ]]
grep -Fxq 'Successfully converted: 1 of 1 identified files.' report
grep -Fq -- '-c:v libx264 -crf 18 ' calls
grep -Fq -- '-c:v libsvtav1 -crf 22 ' calls
for codec in libx264 libsvtav1; do
    convert "$codec" --both
    [[ -s $input && $(wc -l <calls) -eq 2 ]]
    grep -Fxq 'Successfully converted: 0 of 1 identified files.' report
done
echo 'WebP MP4 tests passed.'

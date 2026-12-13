#!/bin/bash
# Exercise the installed media tools and the converter's public CLI.
set -euo pipefail
script=$(realpath "$(dirname "$0")/../convert_webp.sh")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
mkdir empty frames 'frames/sub dir' scratch
export TMPDIR="$root/scratch"

# An empty PATH should list all missing tools at once and explain installation.
if PATH="$root/empty" "$BASH" "$script" frames --avif >missing 2>&1; then exit 1; fi
for tool in webpmux ffmpeg anim_dump avifenc avifdec; do
    grep -Fxq "  - $tool" missing
done
grep -Fq 'sudo apt install webp libavif-bin ffmpeg' missing
grep -Fq 'install_j.sh' missing
if PATH="$root/empty" "$BASH" "$script" frames >missing 2>&1; then exit 1; fi
if grep -Eq ' - (anim_dump|avifenc|avifdec)$' missing; then exit 1; fi

# A partial second frame exercises composition, alpha and unequal durations.
ffmpeg -v error -f lavfi -i 'color=blue:s=64x64' -frames:v 1 -c:v libwebp -lossless 1 frames/blue.webp
ffmpeg -v error -f lavfi -i 'color=red@0.5:s=32x32,format=rgba' -frames:v 1 -c:v libwebp -lossless 1 red.webp
input='frames/sub dir/clip.WEBP'
output=${input%.*}.avif
webpmux -frame frames/blue.webp +35 -frame red.webp +120+4+4+1-b -loop 3 -o "$input"
bash "$script" frames --avif --lossless -r
[[ -s $output && ! -e frames/blue.avif ]]
avifdec --info "$output" >info
grep -Eq 'Repeat Count +: 2' info
grep -Fq '(35 timescales)' info
grep -Fq '(120 timescales)' info
cp "$output" saved
bash "$script" frames -r --avif --high-quality -d
cmp saved "$output"
[[ -s $input ]]

# A tiny WebP produces a larger AVIF. Only the WebP should survive --delete.
rm "$output"
bash "$script" frames -r --avif --avif-quality 55 -d
[[ -s $input && ! -e $output ]]

# Replacing all decoded frames with the first must fail pixel verification.
mkdir mock
export REAL_DECODER
REAL_DECODER=$(command -v avifdec)
cat >mock/avifdec <<'EOF'
#!/bin/bash
case $1 in
    --help) echo '--index I' ;;
    --index) shift 2; exec "$REAL_DECODER" --index 0 "$@" ;;
    *) exec "$REAL_DECODER" "$@" ;;
esac
EOF
chmod +x mock/avifdec
if PATH="$root/mock:$PATH" bash "$script" frames -r --avif -d >failed; then exit 1; fi
grep -Fq 'pixel verification failed' failed
[[ -s $input && ! -e $output && -z $(ls -A scratch) ]]

# Repeated full frames compress well enough to exercise successful deletion.
mkdir compact
ffmpeg -v error -f lavfi -i testsrc2=s=128x128 -frames:v 1 -c:v libwebp -lossless 1 pattern.webp
frames=()
for ((i=0; i<15; i++)); do frames+=(-frame pattern.webp +50); done
webpmux "${frames[@]}" -loop 1 -o repeated.webp
echo '<x:xmpmeta xmlns:x="adobe:ns:meta/"/>' >metadata
webpmux -set xmp metadata repeated.webp -o compact/repeated.webp
bash "$script" compact --avif -d
[[ -s compact/repeated.avif && ! -e compact/repeated.webp ]]
avifdec --info compact/repeated.avif >info
grep -Eq 'XMP Metadata +: Present' info

# Normal PNG and MP4 conversions stay available independently of AVIF.
bash "$script" frames -r
[[ -s frames/blue.png && -s ${input%.*}.mp4 ]]
echo "WebP conversion tests passed."

#!/bin/bash
# 2025.8 @thejjw
# --- Script to intelligently convert WebP files ---
# Uses webpmux for detection, FFmpeg for PNG/MP4, and anim_dump + avifenc for AVIF.

# --- Configuration ---
REQUIRED_FFMPEG_VERSION_AV1="5.0"
LOG_DIR="."
DEFAULT_FRAMERATE="30"

# Codec quality defaults
DEFAULT_CRF_H264=23
DEFAULT_CRF_AV1=30

# High-quality profile (lower CRF = higher quality)
HQ_CRF_H264=18
HQ_CRF_AV1=22
AVIF_QUALITY=50
HQ_AVIF_QUALITY=70

# Presets (you can tweak if desired)
X264_PRESET="medium"
SVTAV1_PRESET=6
SVTAV1_GOP=240

# Print the same installation guidance for help and failed preflight checks.
dependency_help() {
    echo "Install dependencies on Ubuntu/Debian:"
    echo "  sudo apt install webp libavif-bin ffmpeg"
    echo "Alternatively, run install_j.sh to bootstrap your environment."
}

usage() {
    echo "Usage: $0 <directory> [options]"
    echo "  <directory>     : The directory to scan for .webp files."
    echo
    echo "Options:"
    echo "  -r, --recursive   : Process subdirectories recursively."
    echo "  -d, --delete      : Delete original on success (AVIF must also be smaller)."
    echo "      --av1         : Convert animated WebP to MP4 using AV1 (outputs .av1.mp4)."
    echo "      --both        : Convert animated WebP to BOTH H.264 (.mp4) and AV1 (.av1.mp4)."
    echo "      --avif        : Archive animated WebP as lossy AVIF (quality $AVIF_QUALITY, skip stills and existing outputs)."
    echo "                      Requires webpmux, anim_dump, avifenc, avifdec and ffmpeg."
    echo "                      With --delete, keep only the smaller file after verification."
    echo "      --lossless    : Require pixel-exact animated AVIF (use with --avif)."
    echo "      --avif-quality N : Set lossy AVIF quality (1-99, higher retains more detail)."
    echo "      --high-quality: Use higher quality (lower CRF: H.264=${HQ_CRF_H264}, AV1=${HQ_CRF_AV1})."
    echo "                      With --avif, use quality $HQ_AVIF_QUALITY."
    echo "  -h, --help        : Show this help."
    echo
    dependency_help
    exit 1
}

# --- Argument Parsing ---
if [ "$#" -lt 1 ] || [[ "$1" == -* && "$1" != "--help" && "$1" != "-h" ]]; then
    usage
fi

if [[ "$1" == "-h" || "$1" == "--help" ]]; then
    usage
fi

TARGET_DIR="$1"
shift

RECURSIVE=false
DELETE_ORIGINAL=false
USE_AV1=false
USE_BOTH=false
USE_HIGH_QUALITY=false
USE_AVIF=false
LOSSLESS=false
CUSTOM_QUALITY=

while [[ "$#" -gt 0 ]]; do
    case $1 in
        -r|--recursive) RECURSIVE=true ;;
        -d|--delete) DELETE_ORIGINAL=true ;;
        --av1) USE_AV1=true ;;
        --both) USE_BOTH=true ;;
        --avif) USE_AVIF=true ;;
        --lossless) LOSSLESS=true ;;
        --avif-quality)
            [[ $2 =~ ^[1-9][0-9]?$ ]] || usage
            CUSTOM_QUALITY=$2
            shift ;;
        --high-quality) USE_HIGH_QUALITY=true ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
    shift
done

# --- Pre-flight Checks ---
if [ ! -d "$TARGET_DIR" ]; then
    echo "Error: Directory '$TARGET_DIR' not found."
    exit 1
fi

if [[ $USE_AVIF == true ]]; then
    if [[ $USE_AV1 == true || $USE_BOTH == true ]]; then
        echo "Choose either --avif or an MP4 mode."
        exit 1
    fi
    if [[ $LOSSLESS == true && $USE_HIGH_QUALITY == true ]] ||
       [[ -n $CUSTOM_QUALITY && ( $LOSSLESS == true || $USE_HIGH_QUALITY == true ) ]]; then
        echo "Choose one AVIF quality option."
        exit 1
    fi
    if [[ $LOSSLESS == true ]]; then
        AVIF_QUALITY=100
    elif [[ $USE_HIGH_QUALITY == true ]]; then
        AVIF_QUALITY=$HQ_AVIF_QUALITY
    elif [[ -n $CUSTOM_QUALITY ]]; then
        AVIF_QUALITY=$CUSTOM_QUALITY
    fi
elif [[ $LOSSLESS == true || -n $CUSTOM_QUALITY ]]; then
    echo "--lossless and --avif-quality require --avif."
    exit 1
fi

required=(webpmux ffmpeg)
[[ $USE_AVIF == true ]] && required+=(anim_dump avifenc avifdec)
missing=()
for tool in "${required[@]}"; do
    command -v "$tool" >/dev/null || missing+=("$tool")
done
if (( ${#missing[@]} )); then
    echo "[ERROR] Missing required dependencies:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    dependency_help >&2
    exit 1
fi
if [[ $USE_AVIF == true ]]; then
    encoder_help=$(avifenc --help 2>&1)
    for option in --qcolor --qalpha --duration --timescale --repetition-count; do
        if [[ $encoder_help != *"$option"* ]]; then
            echo "[ERROR] Upgrade libavif-bin. avifenc lacks $option." >&2
            dependency_help >&2
            exit 1
        fi
    done
    decoder_help=$(avifdec --help 2>&1)
fi

# Choose CRF based on profile
if [ "$USE_HIGH_QUALITY" = true ]; then
    CRF_H264="$HQ_CRF_H264"
    CRF_AV1="$HQ_CRF_AV1"
    QUALITY_PROFILE="High"
else
    CRF_H264="$DEFAULT_CRF_H264"
    CRF_AV1="$DEFAULT_CRF_AV1"
    QUALITY_PROFILE="Default"
fi

if [ "$USE_AV1" = true ] || [ "$USE_BOTH" = true ]; then
    INSTALLED_FFMPEG_VERSION=$(ffmpeg -version 2>/dev/null | head -n 1 | grep -oP 'ffmpeg version \K[0-9.]+')
    if [[ -n "$INSTALLED_FFMPEG_VERSION" ]]; then
        if [[ "$(printf '%s\n' "$REQUIRED_FFMPEG_VERSION_AV1" "$INSTALLED_FFMPEG_VERSION" | sort -V | head -n 1)" != "$REQUIRED_FFMPEG_VERSION_AV1" ]]; then
            echo "Warning: Your FFmpeg version is $INSTALLED_FFMPEG_VERSION. Version $REQUIRED_FFMPEG_VERSION_AV1+ is recommended for reliable AV1 encoding."
        fi
    fi
fi

# --- Helper: log success ---
log_success_details() {
    local output_file="$1"
    local original_size="$2"

    NEW_SIZE=$(stat -c%s "$output_file" 2>/dev/null)
    if [[ -z "$NEW_SIZE" ]]; then
        # macOS fallback (BSD stat)
        NEW_SIZE=$(stat -f%z "$output_file" 2>/dev/null)
    fi

    if [[ -n "$NEW_SIZE" && -n "$original_size" && "$original_size" -gt 0 ]]; then
        SIZE_CHANGE_PERCENT=$(awk "BEGIN { printf \"%.2f\", (($NEW_SIZE - $original_size) / $original_size) * 100 }")
    else
        SIZE_CHANGE_PERCENT="N/A"
    fi

    echo "   [SUCCESS] Converted to: $output_file"
    echo "   - Timestamp: $(date +'%Y-%m-%d %H:%M:%S')"
    echo "   - Original Size: $original_size bytes"
    echo "   - New Size:      ${NEW_SIZE:-unknown} bytes"
    echo "   - Size Change:   $SIZE_CHANGE_PERCENT%"
}

# anim_dump composites partial frames using WebP blending and disposal rules.
encode_avif() {
    local input=$1 work=$2 output=$3 i frame tag
    local -a args=(--jobs 4 --speed 6 --timescale 1000 --repetition-count "$repeats")
    if [[ $LOSSLESS == true ]]; then
        args+=(--lossless)
    else
        args+=(--yuv 444 --qcolor "$AVIF_QUALITY" --qalpha 100)
    fi
    for tag in icc exif xmp; do
        if [[ $features == *"$tag"* ]]; then
            webpmux -get "$tag" "$input" -o "$work/$tag" || return 1
            args+=("--$tag" "$work/$tag")
        fi
    done
    anim_dump -folder "$work" -prefix frame_ "$input" || return 1
    for ((i=0; i<FRAME_COUNT; i++)); do
        printf -v frame '%s/frame_%04d.png' "$work" "$i"
        [[ -s $frame && ${durations[i]} =~ ^[1-9][0-9]*$ ]] || return 1
        args+=(--duration "${durations[i]}" "$frame")
    done
    avifenc "${args[@]}" "$output" >/dev/null
}

# Older avifdec versions only support numeric indexes. Stream one PNG at a time.
decoded_pngs() {
    local input=$1 work=$2 i frame
    if [[ $decoder_help == *"all' to decode all frames"* ]]; then
        avifdec --index all --png-compress 0 "$input" "$work/check.png" >/dev/null || return 1
        for ((i=0; i<FRAME_COUNT; i++)); do
            printf -v frame '%s/check-%010d.png' "$work" "$i"
            cat "$frame" || return 1
        done
    else
        for ((i=0; i<FRAME_COUNT; i++)); do
            avifdec --index "$i" --png-compress 0 "$input" "$work/check.png" >/dev/null || return 1
            cat "$work/check.png" || return 1
        done
    fi
}

# Compare raw pixels, independent of PNG compression and metadata.
pixel_hash() {
    local filter=format=rgba
    [[ $LOSSLESS == true ]] || filter+=,alphaextract
    ffmpeg -nostdin -v error -xerror "$@" -vf "$filter" -f hash -hash sha256 -
}

# Check integer millisecond durations rather than rounded decimal seconds.
verify_avif() {
    local input=$1 work=$2 info actual expected
    info=$(avifdec --info "$input") || return 1
    actual=$(awk '
        /Resolution *:/ {print $NF}
        /Repeat Count *:/ {print tolower($NF)}
        /timescales per second/ {print $2}
        /Decoded frame/ {sub(/^.*\[duration [^ ]+ \(/, ""); print $1}
    ' <<< "$info")
    expected=$(printf '%s\n' "$canvas" "$repeats" 1000 "${durations[@]}")
    if [[ $actual != "$expected" ]]; then
        echo "   [FAILED] AVIF dimensions, loop count or frame timing changed."
        return 1
    fi
    expected=$(pixel_hash -i "$work/frame_%04d.png") || return 1
    actual=$(decoded_pngs "$input" "$work" | pixel_hash -f image2pipe -c:v png -i -) || return 1
    if [[ -z $expected || $actual != "$expected" ]]; then
        echo "   [FAILED] AVIF pixel verification failed."
        return 1
    fi
}

# Publish only verified files. A hard link avoids overwriting a concurrent conversion.
archive_avif() (
    set -o pipefail
    local input=$1 output=${1%.*}.avif temp source_state new_size work
    local canvas features loops repeats
    local -a durations
    source_state=$(stat -c '%d:%i:%s:%y:%z' -- "$input") || exit 1
    canvas=$(awk '/^Canvas size:/ {print $3 "x" $5}' <<< "$WEBP_INFO")
    features=$(awk '/^Features present:/ {print tolower($0)}' <<< "$WEBP_INFO")
    loops=$(awk '/Loop Count/ {print $NF}' <<< "$WEBP_INFO")
    mapfile -t durations < <(awk '$1 ~ /^[0-9]+:$/ {print $7}' <<< "$WEBP_INFO")
    [[ $loops =~ ^[0-9]+$ && ${#durations[@]} == "$FRAME_COUNT" ]] || exit 1
    # WebP counts plays, AVIF counts repetitions after the first play.
    repeats=infinite
    (( loops > 0 )) && repeats=$((loops - 1))
    temp=$(mktemp -- "$output.XXXXXXXX") || exit 1
    trap 'rm -f -- "$temp"; if [[ -n $work ]]; then rm -rf -- "$work"; fi' EXIT
    trap 'exit 1' HUP INT TERM
    work=$(mktemp -d) || exit 1
    encode_avif "$input" "$work" "$temp" || exit 1
    verify_avif "$temp" "$work" || exit 1
    if [[ $(stat -c '%d:%i:%s:%y:%z' -- "$input") != "$source_state" ]]; then
        echo "   [FAILED] Source changed during encoding."
        exit 1
    fi
    new_size=$(stat -c%s -- "$temp") || exit 1
    if [[ $DELETE_ORIGINAL == true ]] && (( new_size >= ORIGINAL_SIZE )); then
        echo "   [SKIPPED] AVIF is not smaller ($new_size vs $ORIGINAL_SIZE bytes). Keeping WebP."
        exit 2
    fi
    ln -T -- "$temp" "$output" || exit 1
    log_success_details "$output" "$ORIGINAL_SIZE"
    if [[ $DELETE_ORIGINAL == true ]]; then
        rm -- "$input" || exit 1
        echo "   - Original file deleted."
    fi
)

# --- Logging and Main Execution Block ---
TIMESTAMP=$(date +'%Y-%m-%d_%H-%M-%S')
LOG_FILE="${LOG_DIR}/convert_webp_${TIMESTAMP}.log"
START_TIME=$(date +%s)

{
    echo "--- WebP Conversion Script Started at $(date) ---"
    echo "Target Directory: ${TARGET_DIR}"
    echo "Recursive Mode: ${RECURSIVE}"
    echo "Delete Original on Success: ${DELETE_ORIGINAL}"
    if [[ $USE_AVIF == true ]]; then
        echo "Conversion Mode: Animated AVIF (quality $AVIF_QUALITY, lossless: $LOSSLESS)"
    else
        echo "Quality Profile: ${QUALITY_PROFILE} (H.264 CRF=${CRF_H264}, AV1 CRF=${CRF_AV1})"
        if [ "$USE_BOTH" = true ]; then
            echo "Conversion Mode: Dual (H.264 & AV1)"
        elif [ "$USE_AV1" = true ]; then
            echo "Video Codec: AV1 (libsvtav1)"
        else
            echo "Video Codec: H.264 (libx264) - Default"
        fi
    fi
    echo "----------------------------------------------------"

    FIND_ARGS=("$TARGET_DIR")
    [ "$RECURSIVE" = false ] && FIND_ARGS+=("-maxdepth" "1")
    readarray -d '' files < <(find "${FIND_ARGS[@]}" -type f -iname "*.webp" -print0)
    TOTAL_FILES=${#files[@]}

    if [ "$TOTAL_FILES" -eq 0 ]; then
        echo "No .webp files found to process. Exiting."
        exit 0
    fi

    echo "Found $TOTAL_FILES .webp file(s) to process."
    echo "----------------------------------------------------"

    PROCESSED_COUNT=0
    CONVERTED_COUNT=0
    FAILED_COUNT=0

    for webp_file in "${files[@]}"; do
        PROCESSED_COUNT=$((PROCESSED_COUNT + 1))
        echo -e "\n($PROCESSED_COUNT/$TOTAL_FILES) Processing: $webp_file"

        ORIGINAL_SIZE=$(stat -c%s "$webp_file" 2>/dev/null)
        if [[ -z "$ORIGINAL_SIZE" ]]; then
            ORIGINAL_SIZE=$(stat -f%z "$webp_file" 2>/dev/null)
        fi

        WEBP_INFO=$(webpmux -info "$webp_file" 2>&1)
        if [ $? -ne 0 ]; then
             echo "   [FAILED] Could not get info using webpmux. Tool output:"
             echo "   > ${WEBP_INFO}"
             ((FAILED_COUNT++))
             continue
        fi

        FRAME_COUNT=$(echo "$WEBP_INFO" | grep "Number of frames:" | awk '{print $4}')
        [[ -z "$FRAME_COUNT" ]] && FRAME_COUNT=1

        CONVERSION_SUCCESS=false

        if [[ $USE_AVIF == true ]]; then
            if (( FRAME_COUNT <= 1 )); then
                echo "   [SKIPPED] Static WebP."
            elif [[ -e ${webp_file%.*}.avif || -L ${webp_file%.*}.avif ]]; then
                echo "   [SKIPPED] AVIF destination already exists."
            else
                archive_avif "$webp_file"
                case $? in
                    0) ((CONVERTED_COUNT++)) ;;
                    2) continue ;;
                    *) echo "   [FAILED] AVIF conversion failed."; ((FAILED_COUNT++)) ;;
                esac
            fi
            continue
        fi

        # --- Animated WebP Conversion ---
        if [[ "$FRAME_COUNT" -gt 1 ]]; then
            TEMP_DIR=$(mktemp -d)
            if [ ! -d "$TEMP_DIR" ]; then
                echo "   [FAILED] Could not create temporary directory."
                continue
            fi

            echo "   - Step 1: Extracting $FRAME_COUNT frames with webpmux..."
            extraction_failed=false
            for i in $(seq 1 $FRAME_COUNT); do
                webpmux -get frame "$i" "$webp_file" -o "${TEMP_DIR}/frame_$(printf "%04d" $i).webp" >/dev/null 2>&1
                if [ $? -ne 0 ]; then
                    echo "   [FAILED] Failed to extract frame $i."
                    extraction_failed=true; break
                fi
            done

            if [ "$extraction_failed" = false ]; then
                echo "   - Step 2: Reassembling frames into video(s)..."

                if [ "$USE_BOTH" = true ]; then
                    h264_output_file="${webp_file%.*}.mp4"
                    av1_output_file="${webp_file%.*}.av1.mp4"

                    ffmpeg -y -framerate "$DEFAULT_FRAMERATE" -i "${TEMP_DIR}/frame_%04d.webp" \
                        -c:v libx264 -crf "$CRF_H264" -preset "$X264_PRESET" -pix_fmt yuv420p \
                        -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" "$h264_output_file" >/dev/null 2>&1
                    h264_success=$?

                    ffmpeg -y -framerate "$DEFAULT_FRAMERATE" -i "${TEMP_DIR}/frame_%04d.webp" \
                        -c:v libsvtav1 -crf "$CRF_AV1" -preset "$SVTAV1_PRESET" -g "$SVTAV1_GOP" \
                        -pix_fmt yuv420p10le -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" "$av1_output_file" >/dev/null 2>&1
                    av1_success=$?

                    [ $h264_success -eq 0 ] && log_success_details "$h264_output_file" "$ORIGINAL_SIZE" || echo "   [FAILED] H.264 conversion failed."
                    [ $av1_success -eq 0 ] && log_success_details "$av1_output_file" "$ORIGINAL_SIZE" || echo "   [FAILED] AV1 conversion failed."

                    if [ $h264_success -eq 0 ] && [ $av1_success -eq 0 ]; then
                        CONVERSION_SUCCESS=true; CONVERTED_COUNT=$((CONVERTED_COUNT + 1))
                    fi
                else
                    if [ "$USE_AV1" = true ]; then
                        output_file="${webp_file%.*}.av1.mp4"
                        ffmpeg -y -framerate "$DEFAULT_FRAMERATE" -i "${TEMP_DIR}/frame_%04d.webp" \
                            -c:v libsvtav1 -crf "$CRF_AV1" -preset "$SVTAV1_PRESET" -g "$SVTAV1_GOP" \
                            -pix_fmt yuv420p10le -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" "$output_file" >/dev/null 2>&1
                    else
                        output_file="${webp_file%.*}.mp4"
                        ffmpeg -y -framerate "$DEFAULT_FRAMERATE" -i "${TEMP_DIR}/frame_%04d.webp" \
                            -c:v libx264 -crf "$CRF_H264" -preset "$X264_PRESET" -pix_fmt yuv420p \
                            -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" "$output_file" >/dev/null 2>&1
                    fi

                    if [ $? -eq 0 ]; then
                        log_success_details "$output_file" "$ORIGINAL_SIZE"
                        CONVERSION_SUCCESS=true; CONVERTED_COUNT=$((CONVERTED_COUNT + 1))
                    fi
                fi
            fi
            rm -rf "$TEMP_DIR"

        # --- Static WebP: Direct Conversion ---
        else
            output_file="${webp_file%.*}.png"
            echo "-> Static WebP detected. Converting to PNG..."
            ffmpeg -y -i "$webp_file" "$output_file" >/dev/null 2>&1
            if [ $? -eq 0 ]; then
                log_success_details "$output_file" "$ORIGINAL_SIZE"
                CONVERSION_SUCCESS=true; CONVERTED_COUNT=$((CONVERTED_COUNT + 1))
            fi
        fi

        # --- Post-Conversion Deletion ---
        if [ "$CONVERSION_SUCCESS" = true ]; then
            if [ "$DELETE_ORIGINAL" = true ]; then
                rm "$webp_file" && echo "   - Original file deleted."
            fi
        else
            echo "   [FAILED] Conversion process failed for: $webp_file"
        fi
    done

    END_TIME=$(date +%s)
    TOTAL_DURATION=$((END_TIME - START_TIME))

    echo "----------------------------------------------------"
    echo "Batch processing complete."
    echo "Total time taken: ${TOTAL_DURATION} seconds."
    echo "Successfully converted: ${CONVERTED_COUNT} of ${PROCESSED_COUNT} identified files."
    if [[ $USE_AVIF == true ]]; then
        echo "Failed: $FAILED_COUNT"
    fi
    echo "--- Log file saved to: ${LOG_FILE} ---"
    [[ $USE_AVIF == false || $FAILED_COUNT == 0 ]]

} | tee "$LOG_FILE"
statuses=("${PIPESTATUS[@]}")
exit "$(( statuses[0] || statuses[1] ))"

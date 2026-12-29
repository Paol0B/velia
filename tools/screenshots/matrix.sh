#!/usr/bin/env bash
# The screenshot matrix: themes light and dark, scales 1,
# 1.25, 1.5 and 2, every screen at 566x609, 1016x659 and 1920x1080 (plus the
# compact window at 360x520), each with a layout check. English only.
# The gallery is saved as one PNG per screen of scrolling (gallery-<w>x<h>-<nn>.png),
# so the number of files is 72 per run plus the gallery's.
# Headless: a private Xvfb and a private bus, as the QML tests run.
# Usage: tools/build-env.sh tools/screenshots/matrix.sh [folder]
#   folder             where the PNGs go (target/screenshots/matrix); one
#                      subfolder <theme>-<scale> per run
#   MATRIX_SCALES      the scales to run, default "1 1.25 1.5 2"
# Last line: MATRIX PASS (<n> screenshots, 0 violations), or MATRIX FAIL.
set -uo pipefail

cd "$(dirname "$0")/../.."
folder="${1:-target/screenshots/matrix}"
scales="${MATRIX_SCALES:-1 1.25 1.5 2}"
per_run=$((24 * 3 + 2 + 3))   # at least: every screen once (24 screens), the gallery at least once per size
mkdir -p "$folder"
folder="$(realpath "$folder")"
failed=0
runs=0
for theme in light dark; do
    for scale in $scales; do
        dir="$folder/$theme-$scale"
        rm -rf "$dir"
        mkdir -p "$dir"
        runs=$((runs + 1))
        log="$dir/run.log"
        env VELIA_TEST_THEME="$theme" VELIA_TEST_SCALE="$scale" VELIA_SHOTS_DIR="$dir" \
            cargo test -p velia --features qml-tests --test qml --quiet -- tst_shots >"$log" 2>&1
        code=$?
        made="$(find "$dir" -name '*.png' | wc -l)"
        echo "$theme $scale: $made screenshots, exit $code"
        if [ "$code" -ne 0 ] || [ "$made" -lt "$per_run" ]; then
            failed=1
            grep -E '^(FAIL|XFAIL)|Actual|Expected|Loc:' "$log" | head -40
        fi
    done
done
total="$(find "$folder" -name '*.png' | wc -l)"
if [ "$failed" -eq 0 ]; then
    echo "MATRIX PASS ($total screenshots, 0 violations)"
else
    echo "MATRIX FAIL ($total screenshots; the logs are run.log in each folder)"
    exit 1
fi

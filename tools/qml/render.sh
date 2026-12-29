#!/usr/bin/env bash
# Renders a QML page of the app to a PNG, headless, as the QML tests render:
# a private Xvfb, xcb, OpenGL on Mesa's llvmpipe, the fake daemon on a
# private bus, a Breeze color scheme.
#
# Usage:
#   tools/build-env.sh tools/qml/render.sh <page> <out.png> [options]
#     <page>             a .qml file, or a qrc: URL such as
#                        qrc:/qt/qml/Velia/qml/pages/GalleryPage.qml
#     --theme light|dark the color scheme (light)
#     --scale N          QT_SCALE_FACTOR: 1, 1.25, 1.5, 2 (1); the PNG has
#                        N times the logical size in pixels
#     --size WxH         logical size (1016x659)
#     --scenario NAME    a fake daemon scenario (logged-out)
#     --delay MS         wait once loaded (300)
set -euo pipefail

if [ "$#" -lt 2 ]; then
    sed -n '2,17p' "$0" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
page="$1"
out="$2"
shift 2
theme=light scale=1 size=1016x659 scenario= delay=300
while [ "$#" -gt 0 ]; do
    case "$1" in
        --theme) theme="$2" ;;
        --scale) scale="$2" ;;
        --size) size="$2" ;;
        --scenario) scenario="$2" ;;
        --delay) delay="$2" ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done
case "$page" in
    qrc:* | file:*) url="$page" ;;
    *) url="file://$(realpath "$page")" ;;
esac
mkdir -p "$(dirname "$out")"
VELIA_RENDER_SOURCE="$url" \
VELIA_RENDER_OUT="$(realpath -m "$out")" \
VELIA_RENDER_WIDTH="${size%x*}" \
VELIA_RENDER_HEIGHT="${size#*x}" \
VELIA_RENDER_SCENARIO="$scenario" \
VELIA_RENDER_DELAY="$delay" \
VELIA_TEST_THEME="$theme" \
VELIA_TEST_SCALE="$scale" \
    cargo test -p velia --features qml-tests --test qml --quiet -- \
    -input "$PWD/crates/velia/tests/qml/render/Render.qml"
test -s "$out"
echo "$out"

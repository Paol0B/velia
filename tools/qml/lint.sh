#!/usr/bin/env bash
# qmllint on every QML file of the app and of its tests: exit 0 only without
# warnings. Builds the app crate with the qml-tests feature first, and takes
# the type information of the module Velia (FakeControl included) from that
# build's own OUT_DIR: the shared target/cxxqt/qml_modules is rewritten by
# whichever build of the crate ran last, with or without the feature.
# Usage: tools/build-env.sh tools/qml/lint.sh
set -euo pipefail

cd "$(dirname "$0")/../.."
out_dir="$(cargo build -p velia --features qml-tests --message-format=json 2>/dev/null \
    | jq -r 'select(.reason == "build-script-executed"
                    and (.package_id | test("/crates/velia#"))) | .out_dir' | tail -1)"
if [ -z "$out_dir" ] || [ ! -f "$out_dir/qt-build-utils/qml_modules/Velia/qmldir" ]; then
    cargo build -p velia --features qml-tests
    echo "lint.sh: no module Velia in the build output" >&2
    exit 2
fi

target="${CARGO_TARGET_DIR:-target}"
modules="$target/qmllint"
rm -rf "$modules"
mkdir -p "$modules/Velia"
cp "$out_dir/qt-build-utils/qml_modules/Velia/qmldir" \
    "$out_dir/qt-build-utils/qml_modules/Velia/plugin.qmltypes" "$modules/Velia/"
cp -r crates/velia/qml "$modules/Velia/qml"

# Two gaps of cxx-qt-build 0.10 in the type information of the module, which
# only tooling reads (the C++ types are right):
# - property and parameter types keep the cxx-qt-lib alias names
#   (QMap_QString_QVariant is QVariantMap, QList_QVariant is QVariantList,
#   QList_QPointF is a list of QPointF);
# - qmltyperegistrar runs without --foreign-types, so the base class
#   QAbstractListModel of the list models is missing.
python3 - "$modules/Velia/plugin.qmltypes" <<'PY'
import sys

path = sys.argv[1]
text = open(path, encoding="utf-8").read()
text = text.replace('"QMap_QString_QVariant"', '"QVariantMap"')
text = text.replace('"QList_QVariant"', '"QVariantList"')
text = text.replace('type: "QList_QPointF"', 'type: "QPointF"; isList: true')
base = """    Component {
        file: "qabstractitemmodel.h"
        name: "QAbstractListModel"
        accessSemantics: "reference"
        prototype: "QAbstractItemModel"
    }
"""
end = text.rindex("}")
text = text[:end] + base + text[end:]
open(path, "w", encoding="utf-8").write(text)
PY
printf 'depends QtQml.Models\n' >> "$modules/Velia/qmldir"

mapfile -t files < <(find crates/velia/qml crates/velia/tests/qml -name '*.qml' | sort)
qmllint-qt6 -I "$modules" --max-warnings 0 "${files[@]}"

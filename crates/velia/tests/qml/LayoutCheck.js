// Layout checks for the QML tests.
//
// check(root[, options]) walks the visible objects under root and returns a
// list of violations, as text:
//   truncated: <path>    a Text whose `truncated` is true, unless it has an
//                        `elide` other than Text.ElideNone and a property
//                        `elideAllowed: true`
//   overlap: <a> <b>     two visible interactive controls overlapping by more
//                        than 1 px, unless one contains the other or one has
//                        `layoutCheckIgnore: true`; a control under a disabled
//                        container (the page under a modal sheet) is not compared:
//                        nothing can activate it
//   outside: <path>      an interactive control more than 1 px outside the
//                        window (measured on the part that a clipping
//                        ancestor leaves: a row cut away whole is not checked)
//   unnamed: <path>      an interactive control without Accessible.name
// and, with options.timers:
//   timer: <path>        a running Timer anywhere under root
//   animation: <path>    a running animation with `loops` Animation.Infinite
//                        anywhere under root, or a visible running
//                        BusyIndicator
//
// Interactive controls: AbstractButton, TextField, TextArea, ComboBox,
// Slider, SpinBox, and every item with `activeFocusOnTab` true. A path is the
// chain of objectName (or type name) from the window down to the object.
//
// Limits: Accessible.name must be set explicitly (Qt Quick Controls leave it
// empty and fall back to `text` only inside the accessibility bridge, which
// the project rule does not count).
//
// Timers and animations come from FakeControl.runningAtRest (a test-only
// C++ helper of the qml-tests feature), which walks the whole QObject tree
// under root: value sources (`NumberAnimation on x {}`), Behaviors,
// Transitions, popups, hidden items and plain QtObjects included. The
// paths of those entries use C++ class names where no objectName is set.

.import QtQuick as QQ
.import QtQuick.Templates as T
.import Velia as V

const TOLERANCE = 1;

function typeName(object) {
    const text = String(object);
    const cut = text.search(/[_(]/);
    return cut > 0 ? text.substring(0, cut) : text;
}

function label(object) {
    return object.objectName ? object.objectName : typeName(object);
}

function pathOf(object) {
    const parts = [];
    for (let o = object; o; o = o.parent)
        parts.unshift(label(o));
    return parts.join("/");
}

function isInteractive(item) {
    return item instanceof T.AbstractButton || item instanceof T.TextField
        || item instanceof T.TextArea || item instanceof T.ComboBox
        || item instanceof T.Slider || item instanceof T.SpinBox
        || item.activeFocusOnTab === true;
}

function isText(item) {
    return item.truncated !== undefined && item.elide !== undefined;
}

// The rectangle of item in window coordinates.
function rectOf(item) {
    const p = item.mapToItem(null, 0, 0);
    return {x: p.x, y: p.y, width: item.width, height: item.height};
}

// Attached properties need the import qualifier here: item.QQ.Window.
function windowRect(root) {
    const window = root.QQ.Window.window;
    if (window)
        return {x: 0, y: 0, width: window.width, height: window.height};
    let top = root;
    while (top.parent)
        top = top.parent;
    return {x: 0, y: 0, width: top.width, height: top.height};
}

function overlapOf(a, b) {
    const w = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
    const h = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
    return {width: w, height: h};
}

function isAncestor(a, b) {
    for (let o = b.parent; o; o = o.parent) {
        if (o === a)
            return true;
    }
    return false;
}

function disabledByAncestor(item) {
    for (let o = item.parent; o; o = o.parent) {
        if (o.enabled === false)
            return true;
    }
    return false;
}

// The part of item that a clipping ancestor leaves on screen (a row of a list
// is cut at the list's edge, and one scrolled out or kept in the cache below
// it is cut away whole), in window coordinates; null when nothing is left.
function visibleRectOf(item) {
    let r = rectOf(item);
    for (let o = item.parent; o; o = o.parent) {
        if (o.clip !== true)
            continue;
        const p = o.mapToItem(null, 0, 0);
        const x = Math.max(r.x, p.x);
        const y = Math.max(r.y, p.y);
        const right = Math.min(r.x + r.width, p.x + o.width);
        const bottom = Math.min(r.y + r.height, p.y + o.height);
        if (right <= x || bottom <= y)
            return null;
        r = {x: x, y: y, width: right - x, height: bottom - y};
    }
    return r;
}

function ignored(item) {
    return item.layoutCheckIgnore === true;
}

// Every visible item under root.
function walk(root, items) {
    if (!root.visible)
        return;
    items.push(root);
    const children = root.children || [];
    for (let i = 0; i < children.length; ++i)
        walk(children[i], items);
}

function check(root, options) {
    const timers = options && options.timers === true;
    const items = [];
    walk(root, items);
    const found = [];
    const window = windowRect(root);
    const controls = [];
    const rects = [];

    for (const item of items) {
        if (isText(item) && item.truncated) {
            const elided = item.elide !== QQ.Text.ElideNone;
            if (!(elided && item.elideAllowed === true))
                found.push("truncated: " + pathOf(item));
        }
        if (timers && item instanceof T.BusyIndicator && item.running)
            found.push("animation: " + pathOf(item));
        if (!isInteractive(item))
            continue;
        const r = visibleRectOf(item);
        if (r === null)
            continue;
        controls.push(item);
        rects.push(r);
        if (r.x < window.x - TOLERANCE || r.y < window.y - TOLERANCE
                || r.x + r.width > window.x + window.width + TOLERANCE
                || r.y + r.height > window.y + window.height + TOLERANCE)
            found.push("outside: " + pathOf(item));
        if (!item.QQ.Accessible.name)
            found.push("unnamed: " + pathOf(item));
    }

    for (let i = 0; i < controls.length; ++i) {
        for (let j = i + 1; j < controls.length; ++j) {
            const a = controls[i];
            const b = controls[j];
            if (ignored(a) || ignored(b) || isAncestor(a, b) || isAncestor(b, a))
                continue;
            if (disabledByAncestor(a) || disabledByAncestor(b))
                continue;
            const o = overlapOf(rects[i], rects[j]);
            if (o.width > TOLERANCE && o.height > TOLERANCE)
                found.push("overlap: " + pathOf(a) + " " + pathOf(b));
        }
    }

    if (timers)
        found.push(...V.FakeControl.runningAtRest(root));
    return found;
}

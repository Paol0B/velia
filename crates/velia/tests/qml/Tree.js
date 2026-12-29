.pragma library

// The first item named `name` under `item`, or null.
function find(item, name) {
    if (!item)
        return null;
    if (item.objectName === name)
        return item;
    for (const list of [item.children, item.data, item.contentData]) {
        for (let i = 0; list && i < list.length; ++i) {
            const found = find(list[i], name);
            if (found)
                return found;
        }
    }
    return null;
}

// Every item named `name` under `item`.
function findAll(item, name, found) {
    const list = found || [];
    if (!item)
        return list;
    if (item.objectName === name)
        list.push(item);
    const children = item.children || [];
    for (let i = 0; i < children.length; ++i)
        findAll(children[i], name, list);
    return list;
}

// The item, when it exists and shows.
function shown(item, name) {
    const found = find(item, name);
    return found !== null && found.visible === true;
}

// The text of every visible item under `item` that has one.
function texts(item, found) {
    const list = found || [];
    if (!item || item.visible === false)
        return list;
    if (typeof item.text === "string" && item.text !== "")
        list.push(item.text);
    const children = item.children || [];
    for (let i = 0; i < children.length; ++i)
        texts(children[i], list);
    return list;
}

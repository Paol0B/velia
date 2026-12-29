use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const APP_ICON: &str = "data/icons/hicolor/scalable/apps/io.github.paol0b.Velia.svg";
const TRAY_DIR: &str = "data/icons/hicolor/scalable/status";
const TRAY_STATES: [&str; 5] = [
    "connected",
    "disconnected",
    "error",
    "warning",
    "logged-out",
];
const DESKTOP_FILE: &str = "data/io.github.paol0b.Velia.desktop";
const PROTON_PURPLES: [&str; 2] = ["#6d4aff", "#8a6eff"];
const MAX_ICON_BYTES: u64 = 8 * 1024;

const DESKTOP_KEYS: [(&str, &str); 10] = [
    ("Type", "Application"),
    ("Name", "Velia"),
    ("GenericName", "VPN Client"),
    ("Comment", "Unofficial client for Proton VPN"),
    ("Exec", "velia"),
    ("Icon", "io.github.paol0b.Velia"),
    ("Categories", "Network;"),
    ("StartupNotify", "true"),
    ("StartupWMClass", "velia"),
    ("SingleMainWindow", "true"),
];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn tray_path(state: &str) -> PathBuf {
    crate_dir()
        .join(TRAY_DIR)
        .join(format!("io.github.paol0b.Velia-tray-{state}.svg"))
}

fn all_icons() -> Vec<PathBuf> {
    let mut paths = vec![crate_dir().join(APP_ICON)];
    paths.extend(TRAY_STATES.iter().map(|s| tray_path(s)));
    paths
}

fn read(path: &PathBuf) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// One element of a parsed XML document, with the text directly inside it.
struct Element {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
}

impl Element {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '.')
}

fn check_entities(s: &str) -> Result<(), String> {
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        let after = &rest[i + 1..];
        let end = after.find(';').ok_or("unterminated entity")?;
        let entity = &after[..end];
        let known = matches!(entity, "amp" | "lt" | "gt" | "quot" | "apos");
        let numeric = entity
            .strip_prefix("#x")
            .map(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
            .or_else(|| {
                entity
                    .strip_prefix('#')
                    .map(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            })
            .unwrap_or(false);
        if !known && !numeric {
            return Err(format!("unknown entity &{entity};"));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

/// A strict, small well-formedness check: one root element, matched tags, quoted and
/// unique attributes, known entities, nothing but comments and a declaration outside.
fn parse_xml(src: &str) -> Result<Vec<Element>, String> {
    let mut elements: Vec<Element> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut roots = 0;
    let mut rest = src;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("<?") {
            if !elements.is_empty() {
                return Err("declaration after the root element".into());
            }
            let end = after.find("?>").ok_or("unterminated declaration")?;
            rest = &after[end + 2..];
        } else if let Some(after) = rest.strip_prefix("<!--") {
            let end = after.find("-->").ok_or("unterminated comment")?;
            rest = &after[end + 3..];
        } else if rest.starts_with("<!") {
            return Err("DOCTYPE and CDATA are not allowed".into());
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').ok_or("unterminated end tag")?;
            let name = after[..end].trim_end();
            let top = open.pop().ok_or(format!("unexpected </{name}>"))?;
            if elements[top].name != name {
                return Err(format!("</{name}> closes <{}>", elements[top].name));
            }
            rest = &after[end + 1..];
        } else if let Some(after) = rest.strip_prefix('<') {
            let name_len = after
                .find(|c: char| !is_name_char(c))
                .ok_or("unterminated tag")?;
            let name = &after[..name_len];
            if name.is_empty() {
                return Err("empty tag name".into());
            }
            if open.is_empty() {
                roots += 1;
                if roots > 1 {
                    return Err("more than one root element".into());
                }
            }
            let mut tag = &after[name_len..];
            let mut attrs: Vec<(String, String)> = Vec::new();
            let self_closing;
            loop {
                let trimmed = tag.trim_start();
                let had_space = trimmed.len() != tag.len();
                if let Some(t) = trimmed.strip_prefix("/>") {
                    self_closing = true;
                    tag = t;
                    break;
                }
                if let Some(t) = trimmed.strip_prefix('>') {
                    self_closing = false;
                    tag = t;
                    break;
                }
                if !had_space {
                    return Err(format!("<{name}>: attributes need a space before them"));
                }
                let eq = trimmed
                    .find('=')
                    .ok_or(format!("<{name}>: bad attribute"))?;
                let attr = trimmed[..eq].trim_end();
                if attr.is_empty() || !attr.chars().all(is_name_char) {
                    return Err(format!("<{name}>: bad attribute name {attr:?}"));
                }
                let value_part = trimmed[eq + 1..].trim_start();
                let quote = value_part
                    .chars()
                    .next()
                    .filter(|q| *q == '"' || *q == '\'')
                    .ok_or(format!("<{name}>: unquoted value of {attr}"))?;
                let body = &value_part[1..];
                let close = body
                    .find(quote)
                    .ok_or(format!("<{name}>: unterminated {attr}"))?;
                let value = &body[..close];
                if value.contains('<') {
                    return Err(format!("<{name}>: '<' in {attr}"));
                }
                check_entities(value)?;
                if attrs.iter().any(|(n, _)| n == attr) {
                    return Err(format!("<{name}>: duplicate attribute {attr}"));
                }
                attrs.push((attr.to_string(), value.to_string()));
                tag = &body[close + 1..];
            }
            elements.push(Element {
                name: name.to_string(),
                attrs,
                text: String::new(),
            });
            if !self_closing {
                open.push(elements.len() - 1);
            }
            rest = tag;
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let text = &rest[..end];
            check_entities(text)?;
            match open.last() {
                Some(&top) => elements[top].text.push_str(text),
                None if text.trim().is_empty() => {}
                None => return Err("text outside the root element".into()),
            }
            rest = &rest[end..];
        }
    }
    if let Some(&top) = open.last() {
        return Err(format!("<{}> is never closed", elements[top].name));
    }
    if roots != 1 {
        return Err("no root element".into());
    }
    Ok(elements)
}

fn parse(path: &PathBuf) -> Vec<Element> {
    parse_xml(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn xml_check_rejects_broken_documents() {
    assert!(parse_xml(r#"<svg a="1"><g/></svg>"#).is_ok());
    for bad in [
        "<svg>",
        "<svg></g>",
        "<svg a=1/>",
        r#"<svg a="1" a="2"/>"#,
        r#"<svg a="1"b="2"/>"#,
        "<svg/><svg/>",
        "<svg>&nbsp;</svg>",
        "text<svg/>",
        "<!DOCTYPE svg><svg/>",
    ] {
        assert!(parse_xml(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn icons_are_safe_svg() {
    for path in all_icons() {
        let src = read(&path);
        assert!(
            src.starts_with("<svg"),
            "{}: must start with <svg",
            path.display()
        );
        let elements = parse(&path);
        assert_eq!(elements[0].name, "svg", "{}", path.display());
        for el in &elements {
            assert!(
                !matches!(el.name.as_str(), "script" | "image" | "foreignObject"),
                "{}: <{}> is not allowed",
                path.display(),
                el.name
            );
            for (name, value) in &el.attrs {
                if name == "href" || name.ends_with(":href") {
                    assert!(
                        value.starts_with('#'),
                        "{}: external {name}={value:?}",
                        path.display()
                    );
                }
                if name == "style" {
                    assert!(!value.contains("url("), "{}: url( in style", path.display());
                }
                assert!(
                    !name.starts_with("on"),
                    "{}: event handler {name}",
                    path.display()
                );
            }
            if el.name == "style" {
                assert!(
                    !el.text.contains("url("),
                    "{}: url( in <style>",
                    path.display()
                );
                assert!(!el.text.contains("@import"), "{}: @import", path.display());
            }
        }
    }
}

#[test]
fn app_icon_canvas() {
    let path = crate_dir().join(APP_ICON);
    let elements = parse(&path);
    assert_eq!(elements[0].attr("viewBox"), Some("0 0 48 48"));
    let fills: BTreeSet<&str> = elements.iter().filter_map(|e| e.attr("fill")).collect();
    assert!(fills.len() <= 4, "too many fills: {fills:?}");
    let gradients = elements
        .iter()
        .filter(|e| e.name.ends_with("Gradient"))
        .count();
    assert!(gradients <= 1, "at most one gradient, found {gradients}");
    let lower = read(&path).to_lowercase();
    for purple in PROTON_PURPLES {
        assert!(
            !lower.contains(purple),
            "Proton purple {purple} in the logo"
        );
    }
}

#[test]
fn tray_icons_follow_the_color_scheme() {
    let emblems = [
        ("connected", Some("ColorScheme-PositiveText")),
        ("disconnected", None),
        ("error", Some("ColorScheme-NegativeText")),
        ("warning", Some("ColorScheme-NeutralText")),
        ("logged-out", None),
    ];
    for (state, emblem) in emblems {
        let path = tray_path(state);
        let elements = parse(&path);
        assert_eq!(elements[0].attr("viewBox"), Some("0 0 22 22"), "{state}");
        let style = elements
            .iter()
            .find(|e| e.name == "style" && e.attr("id") == Some("current-color-scheme"))
            .unwrap_or_else(|| panic!("{state}: no current-color-scheme style"));
        assert!(style.text.contains(".ColorScheme-Text"), "{state}");
        let shapes: Vec<&Element> = elements
            .iter()
            .filter(|e| matches!(e.name.as_str(), "path" | "circle" | "rect" | "ellipse"))
            .collect();
        assert!(!shapes.is_empty(), "{state}: no shapes");
        for shape in &shapes {
            let class = shape
                .attr("class")
                .unwrap_or_else(|| panic!("{state}: <{}> without a class", shape.name));
            assert!(class.starts_with("ColorScheme-"), "{state}: class {class}");
            assert_eq!(shape.attr("fill"), Some("currentColor"), "{state}");
            assert!(
                style.text.contains(&format!(".{class}")),
                "{state}: {class} not in the style"
            );
        }
        assert!(
            shapes
                .iter()
                .any(|s| s.attr("class") == Some("ColorScheme-Text"))
        );
        let classes: BTreeSet<&str> = shapes.iter().filter_map(|s| s.attr("class")).collect();
        let expected: BTreeSet<&str> = ["ColorScheme-Text"].into_iter().chain(emblem).collect();
        assert_eq!(classes, expected, "{state}");
    }
    let logged_out = parse(&tray_path("logged-out"));
    assert!(
        logged_out.iter().any(
            |e| e.attr("class") == Some("ColorScheme-Text") && e.attr("opacity") == Some("0.5")
        ),
        "logged-out is the mark at half opacity"
    );
}

#[test]
fn icons_are_small() {
    for path in all_icons() {
        let size = fs::metadata(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .len();
        assert!(size < MAX_ICON_BYTES, "{}: {size} bytes", path.display());
    }
}

#[test]
fn desktop_file_keys() {
    let src = read(&crate_dir().join(DESKTOP_FILE));
    let mut lines = src
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    assert_eq!(lines.next(), Some("[Desktop Entry]"));
    let mut keys: BTreeMap<&str, &str> = BTreeMap::new();
    for line in lines {
        assert!(
            !line.starts_with('['),
            "only the [Desktop Entry] group: {line}"
        );
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a key: {line}"));
        assert!(
            keys.insert(key.trim(), value.trim()).is_none(),
            "duplicate key {key}"
        );
    }
    for (key, value) in DESKTOP_KEYS {
        assert_eq!(keys.get(key), Some(&value), "{key}");
    }
}

const PROFILE_DIR: &str = "assets/profiles";
const PROFILE_CATEGORIES: [&str; 11] = [
    "speed",
    "streaming",
    "protection",
    "privacy",
    "anonymous",
    "gaming",
    "download",
    "business",
    "shopping",
    "security",
    "browsing",
];
const PROFILE_COLORS: [&str; 6] = ["blue", "purple", "green", "red", "orange", "yellow"];
const MAX_PROFILE_BYTES: u64 = 8 * 1024;
// The win-app profile icons use up to six linear gradients each (Browsing).
const MAX_PROFILE_GRADIENTS: usize = 6;
const PROFILE_ELEMENTS: [&str; 8] = [
    "svg",
    "defs",
    "linearGradient",
    "stop",
    "path",
    "rect",
    "circle",
    "g",
];

fn profile_files() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(crate_dir().join(PROFILE_DIR))
        .unwrap_or_else(|e| panic!("{PROFILE_DIR}: {e}"))
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn profile_icons_complete() {
    let mut expected: Vec<String> = PROFILE_CATEGORIES
        .iter()
        .flat_map(|c| PROFILE_COLORS.iter().map(move |k| format!("{c}-{k}.svg")))
        .collect();
    expected.sort();
    assert_eq!(profile_files(), expected, "one SVG per category and color");
    assert_eq!(expected.len(), 66, "terminal has no file in win-app");
    let sources = read(&crate_dir().join("assets/SOURCES.md"));
    assert!(
        sources
            .lines()
            .any(|l| l.contains("terminal") && l.contains("Breeze")),
        "SOURCES.md says that terminal keeps the Breeze icon"
    );
}

#[test]
fn profile_icons_are_safe_svg() {
    for name in profile_files() {
        let path = crate_dir().join(PROFILE_DIR).join(&name);
        let src = read(&path);
        assert!(src.contains("viewBox=\"0 0 36 24\""), "{name}: viewBox");
        let elements = parse(&path);
        assert_eq!(elements[0].name, "svg", "{name}");
        let mut gradients = 0;
        for el in &elements {
            assert!(
                PROFILE_ELEMENTS.contains(&el.name.as_str()),
                "{name}: <{}> is not allowed",
                el.name
            );
            if el.name == "linearGradient" {
                gradients += 1;
            }
            for (attr, value) in &el.attrs {
                if attr == "href" || attr.ends_with(":href") {
                    assert!(value.starts_with('#'), "{name}: external {attr}={value:?}");
                }
                assert!(!attr.starts_with("on"), "{name}: event handler {attr}");
                if attr == "style" {
                    assert!(!value.contains("url("), "{name}: url( in style");
                }
            }
        }
        assert!(
            gradients <= MAX_PROFILE_GRADIENTS,
            "{name}: {gradients} gradients"
        );
    }
}

#[test]
fn profile_icons_are_small() {
    for name in profile_files() {
        let path = crate_dir().join(PROFILE_DIR).join(&name);
        let size = fs::metadata(&path).unwrap().len();
        assert!(size < MAX_PROFILE_BYTES, "{name}: {size} bytes");
    }
}

#[test]
fn profile_colors_differ() {
    let fills_of = |color: &str| -> BTreeSet<String> {
        let path = crate_dir()
            .join(PROFILE_DIR)
            .join(format!("speed-{color}.svg"));
        parse(&path)
            .iter()
            .filter_map(|el| el.attr("fill").map(str::to_string))
            .collect()
    };
    let sets: Vec<BTreeSet<String>> = PROFILE_COLORS.iter().map(|c| fills_of(c)).collect();
    for i in 0..sets.len() {
        for j in i + 1..sets.len() {
            assert_ne!(
                sets[i], sets[j],
                "{} and {}",
                PROFILE_COLORS[i], PROFILE_COLORS[j]
            );
        }
    }
}

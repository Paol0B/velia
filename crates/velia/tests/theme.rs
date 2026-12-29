use std::fs;
use std::path::{Path, PathBuf};

const WIN_CUI: &str = "../../third_party/win-app/src/Client/Common/ProtonVPN.Client.Common.UI";
const WIN_FILES: [&str; 2] = ["Styles/Colors.xaml", "Styles/Converters.xaml"];

const COLOR_KEYS: [&str; 71] = [
    "PrimaryColor",
    "LinkNormColor",
    "LinkHoverColor",
    "LinkActiveColor",
    "InteractionNormColor",
    "InteractionNormHoverColor",
    "InteractionNormActiveColor",
    "InteractionWeakColor",
    "InteractionWeakHoverColor",
    "InteractionWeakActiveColor",
    "InteractionDefaultEmptyColor",
    "InteractionDefaultColor",
    "InteractionDefaultHoverColor",
    "InteractionDefaultActiveColor",
    "InteractionExceptionColor",
    "InteractionExceptionHoverColor",
    "InteractionExceptionActiveColor",
    "TextNormColor",
    "TextWeakColor",
    "TextHintColor",
    "TextDisabledColor",
    "TextInvertColor",
    "TextOnPrimaryColor",
    "BackgroundNormColor",
    "BackgroundWeakColor",
    "BackgroundStrongColor",
    "BackgroundInvertColor",
    "BorderNormColor",
    "BorderWeakColor",
    "BorderFocusColor",
    "BorderFocusRingColor",
    "MapNormColor",
    "MapHighlightColor",
    "SignalDangerColor",
    "SignalWarningColor",
    "SignalSuccessColor",
    "BackdropNormColor",
    "VpnGreenColor",
    "GradientFadingStartColor",
    "GradientFadingMiddleColor",
    "GradientFadingEndColor",
    "GradientUnprotectedStartColor",
    "GradientUnprotectedEndColor",
    "GradientConnectingStartColor",
    "GradientConnectingEndColor",
    "GradientProtectedStartColor",
    "GradientProtectedEndColor",
    "GradientWarningStartColor",
    "GradientWarningEndColor",
    "GradientConnectionLineStartColor",
    "GradientConnectionLineEndColor",
    "GradientDisconnectedPinStop1Color",
    "GradientDisconnectedPinStop2Color",
    "GradientDisconnectedPinStop3Color",
    "GradientConnectedPinStop1Color",
    "GradientConnectedPinStop2Color",
    "GradientConnectedPinStop3Color",
    "GradientUpsellBackgroundStartColor",
    "GradientUpsellBackgroundEndColor",
    "GradientDownloadSpeedChartStartColor",
    "GradientDownloadSpeedChartEndColor",
    "GradientUploadSpeedChartStartColor",
    "GradientUploadSpeedChartEndColor",
    "BackgroundNormHoverColor",
    "BackgroundNormActiveColor",
    "BackgroundWeakHoverColor",
    "BackgroundWeakActiveColor",
    "BackgroundStrongHoverColor",
    "BackgroundStrongActiveColor",
    "InteractionWeakDangerHoverColor",
    "InteractionWeakDangerActiveColor",
];

const ACCENT_KEYS: [&str; 10] = [
    "PrimaryColor",
    "LinkNormColor",
    "LinkHoverColor",
    "LinkActiveColor",
    "InteractionNormColor",
    "InteractionNormHoverColor",
    "InteractionNormActiveColor",
    "BorderFocusColor",
    "BorderFocusRingColor",
    "GradientConnectionLineStartColor",
];

const FIXED: [&str; 4] = ["danger", "warning", "success", "protectedColor"];
const VARIANTS: [&str; 4] = ["dangerText", "warningText", "successText", "protectedText"];
const GLASS: [&str; 17] = [
    "glassFill",
    "glassBorder",
    "glassHighlight",
    "mainBackground",
    "mapLand",
    "mapBorder",
    "mapPin",
    "glassText",
    "glassTextWeak",
    "glassDanger",
    "glassWarning",
    "glassTor",
    "stateProtected",
    "stateOnProtected",
    "stateUnprotected",
    "stateSelected",
    "loadHigh",
];
const PROFILES: [(&str, &str); 6] = [
    ("BlueColor", "profileBlue"),
    ("PurpleColor", "profilePurple"),
    ("GreenColor", "profileGreen"),
    ("RedColor", "profileRed"),
    ("OrangeColor", "profileOrange"),
    ("YellowColor", "profileYellow"),
];

const ICON_NAMES: [&str; 30] = [
    "arrow-down",
    "arrow-up",
    "bolt",
    "chevron-down",
    "chevron-left",
    "chevron-right",
    "chevrons-left",
    "chevrons-right",
    "clock",
    "cross",
    "error",
    "globe",
    "info",
    "lock",
    "magnifier",
    "p2p",
    "pin",
    "pin-filled",
    "pin-slash",
    "port",
    "secure-core",
    "servers",
    "shield",
    "smart-routing",
    "split",
    "streaming",
    "tor",
    "user",
    "warning",
    "wrench",
];

const FLAG_COUNT: usize = 251;

// Breeze colour schemes (BreezeLight.colors, BreezeDark.colors), BackgroundNormal of [Colors:Window] and [Colors:View].
const BREEZE_LIGHT_BG: [(u8, u8, u8); 2] = [(0xEF, 0xF0, 0xF1), (0xFF, 0xFF, 0xFF)];
const BREEZE_DARK_BG: [(u8, u8, u8); 2] = [(0x20, 0x23, 0x26), (0x14, 0x16, 0x18)];

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn theme_src() -> String {
    fs::read_to_string(crate_dir().join("qml/Theme.qml")).expect("qml/Theme.qml")
}

fn win_cui() -> Option<PathBuf> {
    let dir = crate_dir().join(WIN_CUI);
    if dir.is_dir() {
        Some(dir)
    } else {
        eprintln!("note: win-app source not present, source comparison skipped");
        None
    }
}

fn qml_name(key: &str) -> String {
    let base = key.strip_suffix("Color").unwrap_or(key);
    let mut chars = base.chars();
    let first = chars.next().expect("non-empty key").to_ascii_lowercase();
    format!("{first}{}", chars.as_str())
}

fn color_lines(src: &str) -> Vec<(String, String)> {
    src.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| line.split("readonly property color ").skip(1))
        .filter_map(|decl| {
            let (name, rhs) = decl.split_once(':')?;
            let rhs = rhs
                .split("//")
                .next()?
                .split(';')
                .next()?
                .trim()
                .to_string();
            Some((name.trim().to_string(), rhs))
        })
        .collect()
}

fn find<'a>(lines: &'a [(String, String)], name: &str) -> &'a str {
    lines
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, rhs)| rhs.as_str())
        .unwrap_or_else(|| panic!("no color line for {name}"))
}

fn quoted(rhs: &str) -> Vec<String> {
    rhs.split('"')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_string())
        .collect()
}

// (dark, light) literal values; a fixed literal gives the same value for both themes.
fn literal_pair(rhs: &str) -> (String, String) {
    let q = quoted(rhs);
    if rhs.contains('?') {
        (q[0].clone(), q[1].clone())
    } else {
        (q[0].clone(), q[0].clone())
    }
}

fn parse_argb(s: &str) -> (u8, u8, u8, u8) {
    let h = s.trim_start_matches('#');
    let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).expect("hex byte");
    if h.len() == 8 {
        (byte(0), byte(2), byte(4), byte(6))
    } else {
        (255, byte(0), byte(2), byte(4))
    }
}

fn luminance(c: (u8, u8, u8)) -> f64 {
    let lin = |v: u8| {
        let s = f64::from(v) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c.0) + 0.7152 * lin(c.1) + 0.0722 * lin(c.2)
}

fn contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn over(fg: (u8, u8, u8, u8), bg: (u8, u8, u8)) -> (u8, u8, u8) {
    let a = f64::from(fg.0) / 255.0;
    let mix = |f: u8, b: u8| (f64::from(f) * a + f64::from(b) * (1.0 - a)).round() as u8;
    (mix(fg.1, bg.0), mix(fg.2, bg.1), mix(fg.3, bg.2))
}

fn rgb(argb: &str) -> (u8, u8, u8) {
    let (_, r, g, b) = parse_argb(argb);
    (r, g, b)
}

fn xaml_entries(section: &str) -> Vec<(String, String)> {
    section
        .split("<Color x:Key=\"")
        .skip(1)
        .map(|seg| {
            let key = seg.split('"').next().expect("key").to_string();
            let value = seg
                .split('>')
                .nth(1)
                .expect("value")
                .split('<')
                .next()
                .expect("v")
                .trim();
            (key, value.to_string())
        })
        .collect()
}

type Entries = Vec<(String, String)>;

fn colors_xaml(cui: &Path) -> (Entries, Entries) {
    let xaml = fs::read_to_string(cui.join(WIN_FILES[0])).expect("Colors.xaml");
    let (light, dark) = xaml
        .split_once("<ResourceDictionary x:Key=\"Dark\">")
        .expect("Dark section");
    (xaml_entries(light), xaml_entries(dark))
}

fn is_svg(text: &str) -> bool {
    let t = text.trim_start();
    if t.starts_with("<svg") {
        return true;
    }
    t.strip_prefix("<!--")
        .and_then(|rest| rest.find("-->").map(|end| &rest[end + 3..]))
        .is_some_and(|after| after.trim_start().starts_with("<svg"))
}

fn has_hex_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    (0..bytes.len()).any(|i| {
        if bytes[i] != b'#' {
            return false;
        }
        let run = bytes[i + 1..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        run == 6 || run == 8
    })
}

fn qml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read qml dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            qml_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "qml") {
            out.push(path);
        }
    }
}

#[test]
fn theme_has_every_colors_xaml_key() {
    let src = theme_src();
    let lines = color_lines(&src);
    let keys: Vec<String> = match win_cui() {
        Some(cui) => colors_xaml(&cui).0.into_iter().map(|(k, _)| k).collect(),
        None => COLOR_KEYS.iter().map(|k| k.to_string()).collect(),
    };
    assert_eq!(keys.len(), 71, "Colors.xaml light keys");
    for key in &keys {
        let name = qml_name(key);
        assert!(
            lines.iter().any(|(n, _)| *n == name),
            "missing {name} for {key}"
        );
    }
    let mut allowed: Vec<String> = keys.iter().map(|k| qml_name(k)).collect();
    allowed.extend(FIXED.iter().chain(VARIANTS.iter()).map(|s| s.to_string()));
    allowed.extend(GLASS.iter().map(|s| s.to_string()));
    allowed.extend(PROFILES.iter().map(|(_, n)| n.to_string()));
    allowed.push("accent".to_string());
    for (name, _) in &lines {
        assert!(allowed.contains(name), "unexpected color {name}");
    }
    let mut names: Vec<&String> = lines.iter().map(|(n, _)| n).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), lines.len(), "duplicate color names");
}

#[test]
fn literal_tokens_match_win_app() {
    let Some(cui) = win_cui() else { return };
    let src = theme_src();
    let lines = color_lines(&src);
    let (light, dark) = colors_xaml(&cui);
    for ((key, l), (_, d)) in light.iter().zip(dark.iter()) {
        let rhs = find(&lines, &qml_name(key));
        if ACCENT_KEYS.contains(&key.as_str()) {
            assert!(quoted(rhs).is_empty(), "{key} must be an accent expression");
            continue;
        }
        let (qd, ql) = literal_pair(rhs);
        assert_eq!(
            qd.to_uppercase(),
            format!("#{}", d.trim_start_matches('#')).to_uppercase(),
            "dark {key}"
        );
        assert_eq!(
            ql.to_uppercase(),
            format!("#{}", l.trim_start_matches('#')).to_uppercase(),
            "light {key}"
        );
    }
    let converters = fs::read_to_string(cui.join(WIN_FILES[1])).expect("Converters.xaml");
    let start = converters
        .find("<converters:ProfileColorToBrushConverter")
        .expect("profile converter");
    let block = &converters[start..start + converters[start..].find("/>").expect("end")];
    for (attr, name) in PROFILES {
        let value = block
            .split(&format!("{attr}=\""))
            .nth(1)
            .expect("profile attr")
            .split('"')
            .next()
            .expect("value");
        assert_eq!(
            literal_pair(find(&lines, name)).0.to_uppercase(),
            value.to_uppercase(),
            "{name}"
        );
    }
}

#[test]
fn text_variants_reach_4_5() {
    let lines = color_lines(&theme_src());
    for name in VARIANTS {
        let (dark, light) = literal_pair(find(&lines, name));
        for bg in BREEZE_LIGHT_BG {
            let c = contrast(rgb(&light), bg);
            assert!(c >= 4.5, "{name} light {c:.2} < 4.5");
        }
        for bg in BREEZE_DARK_BG {
            let c = contrast(rgb(&dark), bg);
            assert!(c >= 4.5, "{name} dark {c:.2} < 4.5");
        }
    }
}

#[test]
fn fixed_colors_reach_3_in_dark() {
    let lines = color_lines(&theme_src());
    for name in FIXED {
        let (dark, _) = literal_pair(find(&lines, name));
        for bg in BREEZE_DARK_BG {
            let c = contrast(rgb(&dark), bg);
            assert!(c >= 3.0, "{name} dark {c:.2} < 3");
        }
    }
}

#[test]
fn text_norm_reaches_4_5() {
    let lines = color_lines(&theme_src());
    let (bg_dark, bg_light) = literal_pair(find(&lines, "backgroundNorm"));
    for (name, bg) in [("light", rgb(&bg_light)), ("dark", rgb(&bg_dark))] {
        for text in ["textNorm", "textWeak"] {
            let (dark, light) = literal_pair(find(&lines, text));
            let fg = parse_argb(if name == "dark" { &dark } else { &light });
            let c = contrast(over(fg, bg), bg);
            assert!(c >= 4.5, "{text} {name} {c:.2} < 4.5");
        }
    }
}

#[test]
fn no_color_literal_outside_theme() {
    let mut files = Vec::new();
    qml_files(&crate_dir().join("qml"), &mut files);
    let others: Vec<&PathBuf> = files.iter().filter(|p| !p.ends_with("Theme.qml")).collect();
    assert!(!others.is_empty(), "no qml files found");
    for path in others {
        let text = fs::read_to_string(path).expect("qml file");
        assert!(
            !has_hex_literal(&text),
            "color literal in {}",
            path.display()
        );
    }
}

#[test]
fn assets_are_listed() {
    let assets = crate_dir().join("assets");
    let mut flags: Vec<PathBuf> = fs::read_dir(assets.join("flags"))
        .expect("flags dir")
        .map(|e| e.expect("entry").path())
        .collect();
    flags.sort();
    assert_eq!(flags.len(), FLAG_COUNT, "flag count");
    for path in &flags {
        let text = fs::read_to_string(path).expect("flag");
        assert!(is_svg(&text), "not svg: {}", path.display());
    }
    let mut icons: Vec<String> = fs::read_dir(assets.join("icons"))
        .expect("icons dir")
        .map(|e| e.expect("entry").path())
        .map(|p| {
            let text = fs::read_to_string(&p).expect("icon");
            assert!(is_svg(&text), "not svg: {}", p.display());
            p.file_stem().expect("stem").to_string_lossy().into_owned()
        })
        .collect();
    icons.sort();
    let mut expected: Vec<String> = ICON_NAMES.iter().map(|s| s.to_string()).collect();
    expected.sort();
    assert_eq!(icons, expected, "icon names");
    let sources = fs::read_to_string(assets.join("SOURCES.md")).expect("SOURCES.md");
    for name in ICON_NAMES {
        assert!(
            sources.contains(&format!("`{name}`")),
            "SOURCES.md does not name {name}"
        );
    }
}

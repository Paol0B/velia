//! Compiles the Italian catalogue (`po/it/velia-gtk.po`) into
//! `$OUT_DIR/it.mo`, and the style sheet, the app's icons and the flags into
//! `$OUT_DIR/velia-gtk.gresource`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A `.mo` file with no message: magic number, revision, 0 messages, and
/// the two tables and the hash table at the end of the header.
const EMPTY_MO: [u32; 7] = [0x9504_12de, 0, 0, 28, 28, 0, 28];
/// The app's resource folder: where libadwaita looks for the style sheet
/// and GTK for the icons.
const PREFIX: &str = "/io/github/paol0b/Velia/Gtk";

fn catalog(manifest: &Path, out: &Path) {
    let po = manifest.join("../../po/it/velia-gtk.po");
    println!("cargo::rerun-if-changed={}", po.display());
    let mo = out.join("it.mo");
    if !po.is_file() {
        let bytes: Vec<u8> = EMPTY_MO.iter().flat_map(|w| w.to_le_bytes()).collect();
        std::fs::write(&mo, bytes).expect("write the empty catalogue");
        return;
    }
    let status = Command::new("msgfmt")
        .args(["--check", "-o"])
        .arg(&mo)
        .arg(&po)
        .status()
        .expect("msgfmt (the gettext tools) is needed to build the Italian texts");
    assert!(status.success(), "msgfmt failed on {}", po.display());
}

/// The `.svg` files of `dir`, sorted.
fn svgs(dir: &Path) -> Vec<PathBuf> {
    println!("cargo::rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "svg"))
        .collect();
    files.sort();
    files
}

fn resources(manifest: &Path, out: &Path) {
    let mut xml = format!("<gresources><gresource prefix=\"{PREFIX}\">\n");
    let mut add = |alias: String, path: &Path| {
        writeln!(
            xml,
            "<file compressed=\"true\" alias=\"{alias}\">{}</file>",
            path.display()
        )
        .expect("a string");
    };
    let style = manifest.join("data/style.css");
    println!("cargo::rerun-if-changed={}", style.display());
    add("style.css".into(), &style);
    let icons = manifest.join("data/icons/hicolor");
    for folder in ["scalable/apps", "symbolic/apps", "symbolic/actions"] {
        for icon in svgs(&icons.join(folder)) {
            let name = icon.file_name().expect("a name").to_string_lossy();
            add(format!("icons/{folder}/{name}"), &icon);
        }
    }
    // The flags are those of the Qt app.
    for flag in svgs(&manifest.join("../velia/assets/flags")) {
        let name = flag.file_name().expect("a name").to_string_lossy();
        add(format!("icons/scalable/status/velia-flag-{name}"), &flag);
    }
    xml.push_str("</gresource></gresources>\n");
    let list = out.join("velia-gtk.gresource.xml");
    std::fs::write(&list, xml).expect("write the list of resources");
    glib_build_tools::compile_resources(
        &[manifest],
        list.to_str().expect("a UTF-8 path"),
        "velia-gtk.gresource",
    );
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let var = |name| PathBuf::from(std::env::var_os(name).expect("a variable of cargo"));
    let (manifest, out) = (var("CARGO_MANIFEST_DIR"), var("OUT_DIR"));
    catalog(&manifest, &out);
    resources(&manifest, &out);
}

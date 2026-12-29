//! `assets/assets.qrc` lists every flag and icon, and only files that exist.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn assets() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets")
}

fn listed() -> BTreeSet<String> {
    let qrc = fs::read_to_string(assets().join("assets.qrc")).unwrap();
    qrc.lines()
        .filter_map(|line| {
            let start = line.find("<file")?;
            let path = &line[line[start..].find('>')? + start + 1..line.find("</file>")?];
            Some(path.to_string())
        })
        .collect()
}

#[test]
fn qrc_lists_every_asset() {
    let listed = listed();
    for folder in ["flags", "icons", "profiles"] {
        for entry in fs::read_dir(assets().join(folder)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".svg") {
                let path = format!("{folder}/{name}");
                assert!(listed.contains(&path), "{path} is not in assets.qrc");
            }
        }
    }
    for path in &listed {
        assert!(
            assets().join(path).is_file(),
            "{path} is listed but missing"
        );
    }
    assert!(listed.contains("../data/icons/hicolor/scalable/apps/io.github.paol0b.Velia.svg"));
}

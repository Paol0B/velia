//! `qml/logic/Flags.js` lists exactly the flags of `assets/flags`.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

#[test]
fn flags_js_matches_the_flag_files() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let js = fs::read_to_string(root.join("qml/logic/Flags.js")).unwrap();
    let start = js.find("const codes = [").unwrap() + "const codes = [".len();
    let end = js[start..].find(']').unwrap() + start;
    let listed: BTreeSet<String> = js[start..end]
        .split(',')
        .map(|code| code.trim().trim_matches('"').to_string())
        .collect();
    let files: BTreeSet<String> = fs::read_dir(root.join("assets/flags"))
        .unwrap()
        .map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            name.trim_end_matches(".svg").to_string()
        })
        .collect();
    assert_eq!(listed, files);
}

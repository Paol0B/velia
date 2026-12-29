//! Compiles `po/it/velia-daemon.po` into `$OUT_DIR/it.mo` with `msgfmt`, for
//! `src/i18n.rs` to embed. Without the file the catalogue is empty (a valid
//! `.mo` with no message); a `msgfmt` that is missing or fails stops the
//! build: a translation is never silently dropped.

use std::path::PathBuf;
use std::process::Command;

/// A `.mo` file with no message: magic number, revision, 0 messages, and
/// the two tables and the hash table at the end of the header.
const EMPTY_MO: [u32; 7] = [0x9504_12de, 0, 0, 28, 28, 0, 28];

fn main() {
    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("it.mo");
    let po = manifest.join("../../po/it/velia-daemon.po");
    println!("cargo:rerun-if-changed={}", po.display());
    println!("cargo:rerun-if-changed=build.rs");
    if !po.is_file() {
        let bytes: Vec<u8> = EMPTY_MO
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        std::fs::write(&out, bytes).expect("write the empty catalogue");
        return;
    }
    let status = Command::new("msgfmt")
        .arg("--check-format")
        .arg("-o")
        .arg(&out)
        .arg(&po)
        .status()
        .expect("msgfmt (the gettext tools) is needed to build the Italian texts of the daemon");
    assert!(status.success(), "msgfmt failed on {}", po.display());
}

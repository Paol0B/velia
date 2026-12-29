//! Compiles the eBPF program `bpf/split.bpf.c` with `clang`. No
//! network: only `clang` and the kernel's user API headers. The source goes
//! in by a relative path and the build directory is mapped to `.`, so the
//! object does not depend on where the checkout lives.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let source = "bpf/split.bpf.c";
    println!("cargo:rerun-if-changed={source}");
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"))
        .join("split.bpf.o");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo");
    let status = Command::new("clang")
        .current_dir(&manifest)
        .args(["-O2", "-g", "-Wall", "-Werror", "-target", "bpf"])
        .arg(format!("-ffile-prefix-map={manifest}=."))
        .arg(format!("-fdebug-prefix-map={manifest}=."))
        .args(["-c", source, "-o"])
        .arg(&out)
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("clang failed to compile {source} ({s})"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            panic!("clang not found: velia-helper needs clang to compile {source}")
        }
        Err(e) => panic!("cannot run clang for {source}: {e}"),
    }
}

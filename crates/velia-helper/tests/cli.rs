//! The binary's command line: `--version`, usage errors, and the user each
//! mode needs. Without arguments the binary serves the system bus, and
//! `--boot` writes the kernel: tests outside the VM never run them
//! (`tests/bus_vm.rs` and `tests/modes_vm.rs` cover them).

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_velia-helper"))
        .args(args)
        .output()
        .expect("run velia-helper")
}

#[test]
fn version_prints_and_exits_zero() {
    let out = run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("velia-helper {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn anything_else_exits_two() {
    for args in [
        &["--boot", "x"][..],
        &["--recover", "--boot"],
        &["--version", "x"],
        &["-V"],
        &[""],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn non_utf8_argument_exits_two_without_panic() {
    use std::os::unix::ffi::OsStrExt;

    let out = Command::new(env!("CARGO_BIN_EXE_velia-helper"))
        .arg(std::ffi::OsStr::from_bytes(b"--version\xff"))
        .output()
        .expect("run velia-helper");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn recover_refuses_without_root() {
    // As root this would clean the kernel of the machine that runs it.
    assert!(
        !rustix::process::geteuid().is_root(),
        "the pure tests never run as root"
    );
    let out = run(&["--recover"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("must run as root"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn each_mode_has_its_user() {
    use velia_helper::modes::{Mode, check_user};
    assert!(check_user(Mode::Serve, false).is_ok());
    assert!(check_user(Mode::Boot, false).is_ok());
    assert!(check_user(Mode::Recover, true).is_ok());
    let root = check_user(Mode::Serve, true).unwrap_err();
    assert!(root.contains("must not run as root"), "{root}");
    assert!(check_user(Mode::Boot, true).is_err());
    let user = check_user(Mode::Recover, false).unwrap_err();
    assert!(user.contains("must run as root"), "{user}");
}

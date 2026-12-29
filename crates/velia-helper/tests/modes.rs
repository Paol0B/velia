//! `--boot`, `--recover` and the lock between the modes, on
//! `RecordingKernel` and temporary directories: nothing here touches the
//! kernel. `tests/modes_vm.rs` runs the binary in the VM.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::standard_engaged;
use velia_helper::kernel::{KernelCall, RecordingKernel, SplitInput, apply_policy_with_split};
use velia_helper::modes::{
    Booted, boot, make_lock_dir, mark_service_started, recover, service_uid_in, take_lock,
    uid_in_passwd,
};
use velia_helper::nft::RuleInput;
use velia_helper::policy::{AppId, KillSwitch, Policy, Split};
use velia_helper::store::{BAD_FILE, Loaded, Persisted, STATE_FILE, load, store};

fn persisted(policy: Policy) -> Persisted {
    Persisted {
        version: 1,
        owner: 1000,
        policy,
        daemon_cgroup: None,
    }
}

fn advanced() -> Policy {
    Policy {
        kill_switch: KillSwitch::Advanced,
        allow_lan: false,
        ..standard_engaged()
    }
}

fn documents(kernel: &RecordingKernel) -> usize {
    kernel
        .calls()
        .iter()
        .filter(|c| matches!(c, KernelCall::ApplyRules(_)))
        .count()
}

#[tokio::test]
async fn boot_applies_only_the_advanced_kill_switch() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(RecordingKernel::new());

    // Nothing saved: nothing written.
    assert_eq!(
        boot(&kernel, dir.path(), &no_flag()).await,
        Ok(Booted::Nothing)
    );
    store(dir.path(), &persisted(standard_engaged())).unwrap();
    assert_eq!(
        boot(&kernel, dir.path(), &no_flag()).await,
        Ok(Booted::Nothing)
    );
    assert!(kernel.calls().is_empty());

    // Advanced: the table, and the owner and policy in the file unchanged.
    let saved = persisted(advanced());
    store(dir.path(), &saved).unwrap();
    assert_eq!(
        boot(&kernel, dir.path(), &no_flag()).await,
        Ok(Booted::Advanced)
    );
    assert_eq!(kernel.tables(), vec!["inet velia_ks".to_owned()]);
    assert_eq!(documents(&kernel), 1);
    assert!(!kernel.calls().iter().any(|c| matches!(
        c,
        KernelCall::AttachSplit(_) | KernelCall::ApplyApiException(_)
    )));
    assert_eq!(load(dir.path()), Loaded::Valid(saved));

    // Corrupt: advanced with LAN, the file aside.
    std::fs::write(dir.path().join(STATE_FILE), b"{").unwrap();
    assert_eq!(
        boot(&kernel, dir.path(), &no_flag()).await,
        Ok(Booted::Corrupt)
    );
    assert!(dir.path().join(BAD_FILE).exists());
    assert_eq!(documents(&kernel), 2);
}

#[tokio::test]
async fn a_failed_boot_is_one_line_with_the_kind() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(advanced())).unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    kernel.fail_apply(Some("Error: 192.0.2.1 something"));
    let line = boot(&kernel, dir.path(), &no_flag()).await.unwrap_err();
    assert!(line.contains("(Command)"), "{line}");
    assert!(!line.contains("192.0.2"), "{line}");
    assert!(!line.contains('\n'));
}

async fn everything(kernel: &Arc<RecordingKernel>) {
    let policy = Policy {
        split_mode: Split::Exclude,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        split_ips: vec!["192.0.2.0/24".parse().unwrap()],
        tunnel_ipv6: false,
        ..standard_engaged()
    };
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: None,
    };
    apply_policy_with_split(
        kernel,
        &input,
        &SplitInput {
            uid: 1000,
            tree: &[],
        },
    )
    .await
    .unwrap();
}

// The service writes a marker in /run at its first
// start. `--boot` with that marker does nothing: a manual or package
// restart of the boot unit never overwrites a live or idle owner's table.
#[tokio::test]
async fn boot_does_nothing_once_the_service_ran_in_this_boot() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(advanced())).unwrap();
    let run = tempfile::tempdir().unwrap();
    let started = run.path().join("service-started");
    mark_service_started(&started).unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    assert_eq!(
        boot(&kernel, dir.path(), &started).await,
        Ok(Booted::ServiceRan)
    );
    assert!(kernel.calls().is_empty(), "the kernel was written");
    assert!(Booted::ServiceRan.line().contains("does nothing"));
    // Without it, the real boot path: the advanced kill switch goes in.
    std::fs::remove_file(&started).unwrap();
    assert_eq!(
        boot(&kernel, dir.path(), &started).await,
        Ok(Booted::Advanced)
    );
}

/// A boot fallback flag that does not exist.
fn no_flag() -> std::path::PathBuf {
    std::path::PathBuf::from("/nonexistent/velia-boot-failed")
}

// When `velia-helper --boot` failed with an
// advanced kill switch saved, the boot unit put a static block in place
// (as `inet velia_ks`, which `--recover` removes with the rest) and left a
// flag that `State` reports. `--recover` removes the flag too.
#[tokio::test]
async fn recover_removes_the_boot_fallback_flag() {
    let dir = tempfile::tempdir().unwrap();
    let run = tempfile::tempdir().unwrap();
    let flag = run.path().join("boot-failed");
    std::fs::write(&flag, b"").unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    let done = recover(&kernel, dir.path(), &flag).await;
    assert!(!done.failed, "{:?}", done.lines);
    assert!(!flag.exists());
    assert_eq!(
        done.lines,
        vec![format!("removed: boot fallback flag {}", flag.display())]
    );
}

#[tokio::test]
async fn recover_removes_everything_and_says_what() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(standard_engaged())).unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    everything(&kernel).await;
    assert_eq!(kernel.guards(), vec![1000]);
    assert_eq!(kernel.ip_rules(), 1);

    let done = recover(&kernel, dir.path(), &no_flag()).await;
    assert!(!done.failed, "{:?}", done.lines);
    assert_eq!(
        done.lines,
        vec![
            "removed: ip rule protocol 86 (1)".to_owned(),
            "removed: split tunneling guard pins in /run/velia/bpf (1)".to_owned(),
            "removed: nftables table inet velia_ks".to_owned(),
            format!(
                "removed: state file {}",
                dir.path().join(STATE_FILE).display()
            ),
        ]
    );
    assert!(kernel.tables().is_empty());
    assert!(kernel.guards().is_empty());
    assert_eq!(kernel.ip_rules(), 0);
    assert_eq!(kernel.attached(), None);
    assert!(kernel.marked().is_empty());
    assert_eq!(load(dir.path()), Loaded::Missing);
    // The saved owner's marked sockets were destroyed.
    assert!(
        kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::DropMarkedSockets { uid: 1000, .. }))
    );

    // Nothing left: nothing to say, and no failure.
    let again = recover(&kernel, dir.path(), &no_flag()).await;
    assert_eq!(again.lines, Vec::<String>::new());
    assert!(!again.failed);
}

#[tokio::test]
async fn recover_works_with_a_corrupt_state_and_keeps_the_bad_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(STATE_FILE), b"not json").unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    everything(&kernel).await;
    let done = recover(&kernel, dir.path(), &no_flag()).await;
    assert!(!done.failed, "{:?}", done.lines);
    assert!(kernel.tables().is_empty());
    assert!(dir.path().join(BAD_FILE).exists());
    assert_eq!(
        done.lines.last().unwrap(),
        &format!(
            "kept: {} (a corrupt state file, for the administrator)",
            dir.path().join(BAD_FILE).display()
        )
    );
}

#[tokio::test]
async fn recover_cleans_the_kernel_even_when_the_state_cannot_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(standard_engaged())).unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    everything(&kernel).await;
    // A read-only directory: the file cannot go (as a full or read-only
    // disk). The tests run as a normal user, so this holds.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let done = recover(&kernel, dir.path(), &no_flag()).await;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(done.failed, "{:?}", done.lines);
    assert!(
        kernel.tables().is_empty(),
        "the kernel is clean all the same"
    );
    assert!(kernel.guards().is_empty());
    assert_eq!(kernel.ip_rules(), 0);
    let line = done.lines.last().unwrap();
    assert!(
        line.contains("the state file")
            && line.contains(&dir.path().join(STATE_FILE).display().to_string())
            && line.contains("could not be removed"),
        "{line}"
    );
}

#[tokio::test]
async fn recover_goes_on_after_a_kernel_failure() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    everything(&kernel).await;
    kernel.fail_ip_rules(Some("Error: 192.0.2.0/24"));
    let done = recover(&kernel, dir.path(), &no_flag()).await;
    assert!(done.failed);
    assert!(
        done.lines
            .contains(&"velia-helper: split tunneling could not be removed (Command)".to_owned()),
        "{:?}",
        done.lines
    );
    assert!(done.lines.iter().all(|l| !l.contains("192.0.2")));
    // The guards and the tables went anyway.
    assert!(kernel.guards().is_empty());
    assert!(kernel.tables().is_empty());
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// A private directory, as the units' `RuntimeDirectoryMode=0700` makes it.
fn lock_dir(parent: &std::path::Path) -> std::path::PathBuf {
    let dir = parent.join("velia-helper");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn the_lock_lets_one_mode_at_a_time() {
    let parent = tempfile::tempdir().unwrap();
    let dir = lock_dir(parent.path());
    let first = take_lock(&dir, &[me()], Duration::ZERO).unwrap();
    let started = Instant::now();
    let err = take_lock(&dir, &[me()], Duration::from_millis(300)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    assert!(started.elapsed() >= Duration::from_millis(300), "it waited");
    // Released with its descriptor: a waiter gets it as soon as it is free.
    let waiter = std::thread::spawn({
        let dir = dir.clone();
        move || take_lock(&dir, &[me()], Duration::from_secs(5)).map(drop)
    });
    std::thread::sleep(Duration::from_millis(200));
    drop(first);
    waiter.join().unwrap().unwrap();
    // The lock is the directory: nothing was made in it.
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn the_lock_directory_must_be_private_and_real() {
    let parent = tempfile::tempdir().unwrap();
    let dir = lock_dir(parent.path());
    let refused = |path: &std::path::Path, owners: &[u32]| {
        let e = take_lock(path, owners, Duration::ZERO).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        e.to_string()
    };
    // A symlink in place of the directory is never followed.
    let link = parent.path().join("link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let text = refused(&link, &[me()]);
    assert!(text.contains("symlink"), "{text}");
    // A regular file is not a directory.
    let file = parent.path().join("file");
    std::fs::write(&file, b"").unwrap();
    refused(&file, &[me()]);
    // Another owner.
    let text = refused(&dir, &[me() + 1]);
    assert!(text.contains("owned by another user"), "{text}");
    // Open to group or others: another user could hold the lock.
    for mode in [0o750, 0o705, 0o755] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        let text = refused(&dir, &[me()]);
        assert!(text.contains("group or others"), "{text}");
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(take_lock(&dir, &[me()], Duration::ZERO).is_ok());
}

#[test]
fn recover_makes_a_missing_lock_directory_private_and_never_replaces_one() {
    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("velia-helper");
    make_lock_dir(&dir).unwrap();
    let meta = std::fs::symlink_metadata(&dir).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert!(take_lock(&dir, &[me()], Duration::ZERO).is_ok());
    // Something already there stays as it is, a symlink included.
    let link = parent.path().join("other");
    std::os::unix::fs::symlink("/nonexistent-velia-target", &link).unwrap();
    make_lock_dir(&link).unwrap();
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!std::path::Path::new("/nonexistent-velia-target").exists());
}

#[test]
fn the_service_user_is_read_from_passwd() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  velia-helper:x:969:969:Velia privileged helper:/:/usr/sbin/nologin\n\
                  velia:x:1000:1000::/home/velia:/bin/bash\n";
    assert_eq!(uid_in_passwd(passwd, "velia-helper"), Some(969));
    assert_eq!(uid_in_passwd(passwd, "velia"), Some(1000));
    assert_eq!(uid_in_passwd(passwd, "velia-help"), None);
    assert_eq!(
        uid_in_passwd("velia-helper:x:notanumber:1::/:/bin/false", "velia-helper"),
        None
    );
}

#[tokio::test]
async fn recover_with_no_state_directory_is_nothing_to_do() {
    // Installed, never run: no /var/lib/velia at all.
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("velia");
    let kernel = Arc::new(RecordingKernel::new());
    let done = recover(&kernel, &missing, &no_flag()).await;
    assert!(!done.failed, "{:?}", done.lines);
    assert!(done.lines.is_empty(), "{:?}", done.lines);
}

#[tokio::test]
async fn recover_neither_follows_nor_hangs_on_the_state_file() {
    // A FIFO in place of state.json cannot hang root's recovery, and a
    // symlink is never followed.
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join(STATE_FILE);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    let done = tokio::time::timeout(
        Duration::from_secs(5),
        recover(&kernel, dir.path(), &no_flag()),
    )
    .await
    .expect("a FIFO does not hang the recovery");
    assert!(!done.failed, "{:?}", done.lines);
    assert!(std::fs::symlink_metadata(dir.path().join(BAD_FILE)).is_ok());

    let target_dir = tempfile::tempdir().unwrap();
    let target = target_dir.path().join("elsewhere.json");
    std::fs::write(
        &target,
        serde_json::to_vec(&persisted(standard_engaged())).unwrap(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(STATE_FILE)).unwrap();
    // Not read through the link: corrupt, set aside as a link, the target
    // untouched.
    assert_eq!(load(dir.path()), Loaded::Corrupt);
    assert!(
        std::fs::symlink_metadata(dir.path().join(BAD_FILE))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(target.exists());
}

#[test]
fn the_service_user_is_found_in_usr_lib_passwd_too() {
    // Image-based Fedora keeps system users in /usr/lib/passwd
    // (nss-altfiles); /etc/passwd has only the local ones.
    let dir = tempfile::tempdir().unwrap();
    let etc = dir.path().join("etc-passwd");
    let lib = dir.path().join("usr-lib-passwd");
    std::fs::write(
        &etc,
        "root:x:0:0:root:/root:/bin/bash\nvelia:x:1000:1000::/home/velia:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        &lib,
        "bin:x:1:1:bin:/bin:/sbin/nologin\nvelia-helper:x:968:968::/:/usr/sbin/nologin\n",
    )
    .unwrap();
    let missing = dir.path().join("none");
    assert_eq!(service_uid_in(&[&etc, &lib]), Some(968));
    assert_eq!(service_uid_in(&[&missing, &lib]), Some(968));
    // /etc/passwd first when both name it.
    std::fs::write(&etc, "velia-helper:x:969:969::/:/usr/sbin/nologin\n").unwrap();
    assert_eq!(service_uid_in(&[&etc, &lib]), Some(969));
    assert_eq!(service_uid_in(&[&missing]), None);
}

//! The apps for split tunneling and "Connect and go", from the desktop
//! entries of `tests/data/applications/`.

use std::path::PathBuf;

use velia_client::apps::{AppEntry, installed_apps};

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/applications")
        .join(name)
}

fn ids(apps: &[AppEntry]) -> Vec<&str> {
    apps.iter().map(|a| a.id.as_str()).collect()
}

fn names(apps: &[AppEntry]) -> Vec<&str> {
    apps.iter().map(|a| a.name.as_str()).collect()
}

#[test]
fn reads_desktop_files() {
    let apps = installed_apps(&[data("first")], &[]);
    assert_eq!(
        ids(&apps),
        ["calc", "org.example.Flat", "kde-foo", "org.kde.konsole"]
    );
    let konsole = apps.iter().find(|a| a.id == "org.kde.konsole").unwrap();
    assert_eq!(konsole.name, "Konsole");
    assert_eq!(konsole.icon, "utilities-terminal");
    // The name of an action group is not the app's name.
    assert!(!names(&apps).contains(&"Zzz action name"));
    let localized = installed_apps(&[data("first")], &["it_IT".into(), "it".into()]);
    assert!(names(&localized).contains(&"Konsole IT"));
    assert!(names(&localized).contains(&"Calcolatrice"));
}

#[test]
fn invalid_ids_left_out() {
    let apps = installed_apps(&[data("first")], &[]);
    for id in ["bad..id", "_underscore", "hidden", "nodisplay", "website"] {
        assert!(!ids(&apps).contains(&id), "{id}");
    }
}

#[test]
fn sorted_by_localized_name() {
    let apps = installed_apps(&[data("first"), data("second")], &["it".into()]);
    assert_eq!(
        names(&apps),
        ["beta", "Calcolatrice", "Flat app", "foo tool", "Konsole IT"]
    );
}

#[test]
fn first_dir_wins() {
    let apps = installed_apps(&[data("second"), data("first")], &[]);
    let calc = apps.iter().find(|a| a.id == "calc").unwrap();
    assert_eq!(calc.name, "Second calculator");
    let apps = installed_apps(&[data("first"), data("second")], &[]);
    let calc = apps.iter().find(|a| a.id == "calc").unwrap();
    assert_eq!(calc.name, "Calculator");
}

#[test]
fn limits_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let applications = dir.path().join("applications");
    std::fs::create_dir_all(&applications).unwrap();
    let mut big = String::from("[Desktop Entry]\nType=Application\nName=Big\n");
    while big.len() < 100 * 1024 {
        big.push_str("X-Padding=0123456789012345678901234567890123456789\n");
    }
    std::fs::write(applications.join("big.desktop"), big).unwrap();
    std::fs::write(
        applications.join("small.desktop"),
        "[Desktop Entry]\nType=Application\nName=Small\n",
    )
    .unwrap();
    let apps = installed_apps(&[dir.path().to_owned()], &[]);
    assert_eq!(ids(&apps), ["small"]);
    // No more than 4000 files are read.
    for i in 0..4005 {
        std::fs::write(
            applications.join(format!("app{i:04}.desktop")),
            format!("[Desktop Entry]\nType=Application\nName=App {i:04}\n"),
        )
        .unwrap();
    }
    let apps = installed_apps(&[dir.path().to_owned()], &[]);
    assert!(apps.len() <= 4000, "{}", apps.len());
    assert!(apps.len() >= 3990, "{}", apps.len());
}

/// `installed_apps` of `dir`, or `None` when it did not end within 10 s.
fn apps_within(dir: &std::path::Path) -> Option<Vec<AppEntry>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let dirs = vec![dir.to_owned()];
    std::thread::spawn(move || {
        let _ = tx.send(installed_apps(&dirs, &[]));
    });
    rx.recv_timeout(std::time::Duration::from_secs(10)).ok()
}

#[test]
fn only_regular_files_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let applications = dir.path().join("applications");
    std::fs::create_dir_all(&applications).unwrap();
    let fifo = applications.join("fifo.desktop");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    std::os::unix::fs::symlink(&fifo, applications.join("link.desktop")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", applications.join("zero.desktop")).unwrap();
    std::fs::write(
        applications.join("real.desktop"),
        "[Desktop Entry]\nType=Application\nName=Real\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        applications.join("real.desktop"),
        applications.join("alias.desktop"),
    )
    .unwrap();
    let apps = apps_within(dir.path()).expect("a FIFO or a device must not block the scan");
    assert_eq!(ids(&apps), ["alias", "real"]);
}

#[test]
fn folder_depth_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let applications = dir.path().join("applications");
    let entry = "[Desktop Entry]\nType=Application\nName=App\n";
    let shallow = applications.join("a/b");
    std::fs::create_dir_all(&shallow).unwrap();
    std::fs::write(shallow.join("near.desktop"), entry).unwrap();
    let mut deep = applications.clone();
    for i in 0..20 {
        deep.push(format!("d{i}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("far.desktop"), entry).unwrap();
    let apps = apps_within(dir.path()).unwrap();
    assert_eq!(ids(&apps), ["a-b-near"]);
}

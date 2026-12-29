use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use cxx_qt_build::{CxxQtBuilder, QmlFile, QmlModule};

/// Where the KDE Frameworks 6 headers are.
const KF6_INCLUDE: &str = "/usr/include/KF6";
/// The header-only Qt module that `KLocalizedQmlContext` needs.
const QML_INTEGRATION_INCLUDE: &str = "/usr/include/qt6/QtQmlIntegration";

/// Every `.qml` file under `dir`, sorted.
fn qml_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files.extend(qml_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "qml") {
            files.push(path);
        }
    }
    files
}

/// Compiles `po/<lang>/velia.po` of the workspace with `msgfmt --check`
/// into `<target>/locale/<lang>/LC_MESSAGES/velia.mo`, and returns that
/// `locale` folder.
fn catalogs() -> PathBuf {
    let po = Path::new("../../po");
    println!("cargo::rerun-if-changed=../../po");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    // <target>/<profile>/build/<package>/out
    let locale = out
        .ancestors()
        .nth(4)
        .expect("the target folder")
        .join("locale");
    let mut languages: Vec<PathBuf> = fs::read_dir(po)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    languages.sort();
    for dir in languages {
        let catalog = dir.join("velia.po");
        if !catalog.is_file() {
            continue;
        }
        let lang = dir.file_name().expect("a language").to_string_lossy();
        let target = locale.join(&*lang).join("LC_MESSAGES");
        fs::create_dir_all(&target).unwrap_or_else(|e| panic!("{}: {e}", target.display()));
        let status = Command::new("msgfmt")
            .arg("--check")
            .arg("-o")
            .arg(target.join("velia.mo"))
            .arg(&catalog)
            .status()
            .unwrap_or_else(|e| panic!("msgfmt (gettext) is needed: {e}"));
        assert!(status.success(), "msgfmt --check {}", catalog.display());
    }
    locale
}

fn main() {
    let tests = std::env::var_os("CARGO_FEATURE_QML_TESTS").is_some();
    println!("cargo::rerun-if-changed=qml");
    println!("cargo::rerun-if-changed=cpp");
    println!(
        "cargo::rustc-env=VELIA_BUILD_LOCALE_DIR={}",
        catalogs().display()
    );

    // Every file of qml/ is in the module; a file with `pragma Singleton` is
    // a singleton (Theme.qml).
    let qml: Vec<QmlFile> = qml_files(Path::new("qml"))
        .into_iter()
        .map(|path| {
            let singleton = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
                .lines()
                .any(|line| line.trim() == "pragma Singleton");
            QmlFile::from(path).singleton(singleton)
        })
        .collect();

    // cxx-qt-build takes the bridges of a QML module from one folder only.
    let mut rust = vec![
        "src/bridge/app.rs",
        "src/bridge/app_info.rs",
        "src/bridge/app_state.rs",
        "src/bridge/daemon.rs",
        "src/bridge/logs.rs",
        "src/bridge/map.rs",
        "src/bridge/models.rs",
        "src/bridge/platform.rs",
        "src/bridge/settings.rs",
        "src/bridge/traffic.rs",
        "src/bridge/validate.rs",
    ];
    // A header goes through moc, a .cpp is compiled.
    let mut cpp = vec!["cpp/platform.cpp"];
    if tests {
        rust.extend(["src/bridge/fake_control.rs", "src/bridge/quicktest.rs"]);
        cpp.extend(["cpp/quicktest.h", "cpp/quicktest.cpp"]);
    }

    let mut builder =
        CxxQtBuilder::new_qml_module(QmlModule::new("Velia").version(1, 0).qml_files(qml))
            .files(rust)
            .cpp_files(cpp)
            .qrc("assets/assets.qrc")
            .qrc("qml/logic/logic.qrc")
            .qt_module("Quick")
            // QApplication: the org.kde.desktop style draws with QStyle.
            .qt_module("Widgets");
    if tests {
        builder = builder.qt_module("QuickTest");
    }
    let version = format!(
        "\"{}\"",
        std::env::var("CARGO_PKG_VERSION").expect("a version")
    );
    // SAFETY: only adds a define and include folders to the C++ build.
    builder = unsafe {
        builder.cc_builder(|cc| {
            cc.define("VELIA_VERSION", Some(version.as_str()));
            cc.define("TRANSLATION_DOMAIN", Some("\"velia\""));
            for module in ["KI18n", "KI18nQml", "KI18nLocaleData", "KCoreAddons"] {
                cc.include(Path::new(KF6_INCLUDE).join(module));
            }
            cc.include(QML_INTEGRATION_INCLUDE);
        })
    };
    for library in [
        "KF6I18n",
        "KF6I18nQml",
        "KF6I18nLocaleData",
        "KF6CoreAddons",
    ] {
        println!("cargo::rustc-link-lib={library}");
    }
    builder.build();
}

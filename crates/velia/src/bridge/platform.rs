//! The C++ of `cpp/platform.cpp`: what has no Rust bridge; and `Platform`,
//! the QML singleton for what QML has no way to do.

#[cxx_qt::bridge]
pub(crate) mod ffi {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qqmlapplicationengine.h");
        type QQmlApplicationEngine = cxx_qt_lib::QQmlApplicationEngine;

        include!("velia/cpp/platform.h");
        /// Makes the `QApplication` of the app from `args` (the program
        /// first); call once, before any other Qt object.
        fn velia_create_application(args: &Vec<String>);
        /// Runs the event loop of that application.
        fn velia_exec_application() -> i32;
        /// The CAPTCHA window: `args` are `velia --captcha-window <qml file>
        /// -- <url file>`; returns the exit code.
        fn velia_run_captcha_window(args: &Vec<String>) -> i32;
        /// i18n() with the domain `velia` (its catalogs in `locale_dir` when
        /// not empty), the about data, the window icon.
        fn velia_platform_init(engine: Pin<&mut QQmlApplicationEngine>, locale_dir: &QString);
        /// `VELIA_TRACE_STARTUP`: prints `velia: first frame after <n> ms` on stderr
        /// at the first frame of the first window; `start_ns` is the start of the
        /// process in nanoseconds of `CLOCK_BOOTTIME`.
        fn velia_trace_first_frame(engine: Pin<&mut QQmlApplicationEngine>, start_ns: u64);
        /// A field of the app's KAboutData: `displayName`, `version`,
        /// `shortDescription`, `license` or `otherText`.
        fn velia_about_field(name: &QString) -> QString;
        /// The localized name of a country code; the code when unknown.
        fn velia_country_name(alpha2: &QString) -> QString;
        /// Puts `text` on the clipboard.
        fn velia_copy_text(text: &QString);
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        type Platform = super::PlatformRust;

        /// Puts `text` on the clipboard.
        #[qinvokable]
        #[cxx_name = "copyText"]
        fn copy_text(self: &Platform, text: &QString);

        /// The family of the running distribution: `fedora-atomic`,
        /// `fedora`, `debian`, `arch` or `other`.
        #[qinvokable]
        #[cxx_name = "distroFamily"]
        fn distro_family(self: &Platform) -> QString;

        /// The command that installs Proton's protun plugin; empty for
        /// `other`.
        #[qinvokable]
        #[cxx_name = "stealthInstallCommand"]
        fn stealth_install_command(self: &Platform) -> QString;

        /// Proton's installation guide for the running distribution.
        #[qinvokable]
        #[cxx_name = "protonGuideUrl"]
        fn proton_guide_url(self: &Platform) -> QString;
    }
}

use cxx_qt_lib::QString;
use velia_core::distro::Family;

#[derive(Default)]
pub struct PlatformRust;

impl ffi::Platform {
    pub fn copy_text(&self, text: &QString) {
        ffi::velia_copy_text(text);
    }

    pub fn distro_family(&self) -> QString {
        QString::from(family().name())
    }

    pub fn stealth_install_command(&self) -> QString {
        QString::from(family().stealth_install_command())
    }

    pub fn proton_guide_url(&self) -> QString {
        QString::from(family().proton_guide_url())
    }
}

fn family() -> Family {
    let os_release = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    Family::detect(
        &os_release,
        std::path::Path::new("/run/ostree-booted").exists(),
    )
}

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QString, version)]
        #[qproperty(QString, report_issue_url, cxx_name = "reportIssueUrl")]
        type AppInfo = super::AppInfoRust;

        /// A field of the app's KAboutData: `displayName`, `version`,
        /// `shortDescription`, `license`, `otherText`, `homepage`, `bugAddress` or `authors`.
        #[qinvokable]
        fn about(self: &AppInfo, field: &QString) -> QString;

        /// The localized name of a country code; the code when unknown.
        #[qinvokable]
        #[cxx_name = "countryName"]
        fn country_name(self: &AppInfo, code: &QString) -> QString;
    }
}

use cxx_qt_lib::QString;

use super::core;

pub struct AppInfoRust {
    version: QString,
    report_issue_url: QString,
}

impl Default for AppInfoRust {
    fn default() -> Self {
        Self {
            version: QString::from(env!("CARGO_PKG_VERSION")),
            report_issue_url: QString::from(velia_core::REPORT_ISSUE_URL),
        }
    }
}

impl qobject::AppInfo {
    pub fn about(&self, field: &QString) -> QString {
        super::platform::ffi::velia_about_field(field)
    }

    pub fn country_name(&self, code: &QString) -> QString {
        QString::from(core().country_name(&code.to_string()).as_str())
    }
}

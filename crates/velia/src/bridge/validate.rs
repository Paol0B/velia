//! `Validate`: the daemon's rules for the values a page lets people type,
//! so that "Add" is on only for a value the daemon takes.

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
        type Validate = super::ValidateRust;

        /// A split tunneling network: a CIDR in canonical form.
        #[qinvokable]
        fn cidr(self: &Validate, value: &QString) -> bool;

        /// An IP address (a DNS server).
        #[qinvokable]
        fn ip(self: &Validate, value: &QString) -> bool;

        /// A trusted Wi-Fi network name.
        #[qinvokable]
        fn ssid(self: &Validate, value: &QString) -> bool;

        /// A desktop id (`.desktop` may follow).
        #[qinvokable]
        #[cxx_name = "appId"]
        fn app_id(self: &Validate, value: &QString) -> bool;

        /// A "Connect and go" website: `http` or `https`, at most 2048
        /// characters.
        #[qinvokable]
        fn website(self: &Validate, value: &QString) -> bool;
    }
}

use cxx_qt_lib::QString;
use velia_core::settings::{AppId, parse_split_ip, parse_trusted_network};

#[derive(Default)]
pub struct ValidateRust;

impl qobject::Validate {
    pub fn cidr(&self, value: &QString) -> bool {
        parse_split_ip(&value.to_string()).is_some()
    }

    pub fn ip(&self, value: &QString) -> bool {
        value.to_string().parse::<std::net::IpAddr>().is_ok()
    }

    pub fn ssid(&self, value: &QString) -> bool {
        parse_trusted_network(&value.to_string()).is_some()
    }

    pub fn app_id(&self, value: &QString) -> bool {
        value.to_string().parse::<AppId>().is_ok()
    }

    pub fn website(&self, value: &QString) -> bool {
        velia_core::profiles::valid_url(&value.to_string())
    }
}

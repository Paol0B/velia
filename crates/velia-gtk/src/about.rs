//! "About Velia".

use crate::{APP_ID, t};

const WEBSITE: &str = "https://github.com/Paol0B/velia";

pub fn dialog() -> adw::AboutDialog {
    adw::AboutDialog::builder()
        .application_icon(APP_ID)
        .application_name("Velia")
        .version(env!("CARGO_PKG_VERSION"))
        .developer_name(t!("The Velia authors"))
        .comments(t!(
            "An unofficial client for Proton VPN. Velia is not made or endorsed by Proton."
        ))
        .license_type(gtk::License::Gpl30)
        .copyright("© 2026 The Velia authors")
        .website(WEBSITE)
        .issue_url(velia_core::REPORT_ISSUE_URL)
        .build()
}

//! The human verification (CAPTCHA) window, a program of its own so that only
//! it loads WebKitGTK: `velia-gtk-captcha "" -- <url file>`, started by
//! `velia_captcha`, with the same protocol as its `captcha.qml`.
//!
//! The URL file is 0600, so the token stays out of argv: line 1 is a per-run
//! nonce, line 2 the page URL. The answers go to stderr:
//!   VELIA_READY                    the URL file was read and can be deleted
//!   VELIA_HV <nonce> {"token":"...","type":"captcha"}   the page gave a token
//!   VELIA_HV_ERROR <reason>        the window cannot work
//!   VELIA_HV_LOAD_FAILED <code>    the page never loaded
//!
//! The nonce stays in this process: the page's scripts, and the web process
//! that runs them, never have it.

#[allow(dead_code)]
#[path = "desktop.rs"]
mod desktop;
#[allow(dead_code)]
#[path = "i18n.rs"]
mod i18n;

use std::cell::Cell;
use std::ffi::OsString;
use std::io::Write;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, glib};
use secrecy::zeroize::Zeroizing;
use webkit::prelude::*;
use webkit::{
    AuthenticationScheme, LoadEvent, NavigationPolicyDecision, NetworkError, NetworkSession,
    PolicyDecision, PolicyDecisionType, ResponsePolicyDecision, Settings, TLSErrorsPolicy,
    UserContentInjectedFrames, UserContentManager, UserScript, UserScriptInjectionTime, WebContext,
    WebView,
};

/// The CAPTCHA page's origin (`velia_captcha::CAPTCHA_PAGE`): the only one the
/// window's page may have and the only one the bridge listens to.
const CAPTCHA_ORIGIN: &str = "https://vpn-api.proton.me";
/// The script world of the bridge, which the page's scripts cannot reach, and
/// the name of its way out of the page.
const BRIDGE_WORLD: &str = "velia-hv-bridge";
const BRIDGE_HANDLER: &str = "veliaToken";

/// WebKit's debugging switches: no sandbox, an inspector that shows the page
/// to any local user, code loaded into the web process, logs with addresses.
/// `SNAP`, left by a terminal that is a snap, turns the sandbox off too.
const REFUSED_ENV: [&str; 8] = [
    "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
    "SNAP",
    "WEBKIT_INSPECTOR_SERVER",
    "WEBKIT_INSPECTOR_HTTP_SERVER",
    "WEBKIT_INJECTED_BUNDLE_PATH",
    "WEBKIT_DEBUG",
    "WEBKIT_DEBUG_OUTPUT",
    "G_MESSAGES_DEBUG",
];

/// Runs in the isolated world. It takes two messages, only from `ORIGIN`:
/// - {type: "pm_captcha", token}, which Proton's CAPTCHA page sends with
///   window.chrome.webview.postMessage (see `SHIM`);
/// - the JSON string {type: "HUMAN_VERIFICATION_SUCCESS", payload: {token,
///   type}} of verify.proton.me, only when payload.type is "captcha".
///
/// WebKit's origin of a file: page (tests) is "null", as that of a sandboxed
/// frame: there the message must come from the page itself.
const BRIDGE: &str = r#"(function () {
  var handler = window.webkit.messageHandlers.HANDLER;
  function tokenOf(m) {
    if (typeof m === 'string') { try { m = JSON.parse(m); } catch (e) { return null; } }
    if (!m || typeof m !== 'object') return null;
    if (m.type === 'pm_captcha') return m.token;
    if (m.type === 'HUMAN_VERIFICATION_SUCCESS' && m.payload && m.payload.type === 'captcha')
      return m.payload.token;
    return null;
  }
  window.addEventListener('message', function (e) {
    if (e.origin !== 'ORIGIN' || (e.origin === 'null' && e.source !== window)) return;
    var token = tokenOf(e.data);
    if (typeof token === 'string' && token !== '') handler.postMessage(token);
  });
})();"#;

/// Runs in the page's world, as WebView2 in Proton's Windows app: the message
/// reaches the bridge as JSON. verify.proton.me sends nothing when
/// window.chrome.webview exists, so the shim stays out of it and of its test
/// fixture (file: pages named hv_verify*).
const SHIM: &str = r"(function () {
  if (location.hostname === 'verify.proton.me') return;
  if (location.protocol === 'file:' && /\/hv_verify[^\/]*$/.test(location.pathname)) return;
  window.chrome = window.chrome || {};
  window.chrome.webview = {
    postMessage: function (m) { window.postMessage(JSON.stringify(m), '*'); },
    addEventListener: function () {}, removeEventListener: function () {}
  };
})();";

/// Writes one line of the protocol, in one piece: WebKit's processes write to
/// the same stderr.
fn say(line: &str) {
    let line = Zeroizing::new(format!("{line}\n"));
    let _ = std::io::stderr().write_all(line.as_bytes());
}

fn fail(reason: &str) -> ! {
    say(&format!("VELIA_HV_ERROR {reason}"));
    std::process::exit(1)
}

/// The page never loaded (no network, a blocked host, the kill switch), so the
/// app tells "could not load" from "not completed".
fn load_failed(code: i64) -> ! {
    say(&format!("VELIA_HV_LOAD_FAILED {code}"));
    std::process::exit(1)
}

struct Request {
    nonce: Zeroizing<String>,
    url: Zeroizing<String>,
}

fn read_request(path: Option<OsString>) -> Result<Request, &'static str> {
    let path = path
        .filter(|path| !path.is_empty() && path != "--")
        .ok_or("missing url file")?;
    let text = std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|_| "cannot read url file")?;
    let (nonce, url) = text.split_once('\n').unwrap_or((&text, ""));
    let (nonce, url) = (nonce.trim(), url.trim());
    if nonce.is_empty() {
        return Err("missing nonce");
    }
    if url.is_empty() {
        return Err("empty url");
    }
    Ok(Request {
        nonce: Zeroizing::new(nonce.into()),
        url: Zeroizing::new(url.into()),
    })
}

/// The top-level page: only the CAPTCHA page's origin, or a file when the
/// window was opened on a file (tests). WebKit gives addresses in their normal
/// form, so the origin and a slash leave no room for a port or a user name.
fn page_allowed(uri: &str, allow_file: bool) -> bool {
    uri.strip_prefix(CAPTCHA_ORIGIN)
        .is_some_and(|rest| rest.starts_with('/'))
        || (allow_file && uri.starts_with("file://"))
}

/// Frames in the page (the CAPTCHA provider) only need HTTPS; a blank frame
/// and one with its text in `srcdoc` hold what the page around them put there.
fn frame_allowed(uri: &str) -> bool {
    uri.starts_with("https://") || uri == "about:blank" || uri == "about:srcdoc"
}

/// Whether the web process runs in its sandbox. In a container where bubblewrap
/// cannot start, WebKit goes on without it and tells nobody. The sandbox's own
/// process is then missing between this one and the web process.
fn sandboxed() -> bool {
    let own = std::process::id().to_string();
    let bare = |stat: &str| {
        // "<pid> (<name>) <state> <parent> ...", the name at most 15 bytes.
        stat.rsplit_once(") ").is_some_and(|(start, rest)| {
            start.ends_with("(WebKitWebProces") && rest.split(' ').nth(1) == Some(&own)
        })
    };
    std::fs::read_dir("/proc").is_ok_and(|processes| {
        !processes
            .flatten()
            .any(|p| std::fs::read_to_string(p.path().join("stat")).is_ok_and(|stat| bare(&stat)))
    })
}

/// The address a navigation asks for; `None` for the other decisions.
fn navigation_uri(decision: &PolicyDecision) -> Option<glib::GString> {
    let decision = decision.downcast_ref::<NavigationPolicyDecision>()?;
    decision.navigation_action()?.request()?.uri()
}

/// Whether a navigation may go on. WebKitGTK says if it is of the top-level
/// page only with the response, so the rule for the page is applied there,
/// before anything of the new page is shown; `load-changed` checks it again.
fn navigation_allowed(
    decision: &PolicyDecision,
    kind: PolicyDecisionType,
    allow_file: bool,
) -> bool {
    if kind == PolicyDecisionType::NavigationAction {
        return navigation_uri(decision)
            .is_some_and(|uri| page_allowed(&uri, allow_file) || frame_allowed(&uri));
    }
    if kind == PolicyDecisionType::Response {
        let Some(decision) = decision.downcast_ref::<ResponsePolicyDecision>() else {
            return false;
        };
        let Some(response) = decision.response() else {
            return false;
        };
        let Some(uri) = response.uri() else {
            return false;
        };
        let allowed = if decision.is_main_frame_main_resource() {
            page_allowed(&uri, allow_file)
        } else {
            frame_allowed(&uri)
        };
        // A download is refused here already: cancelled later, it leaves the
        // page without its timers.
        let attachment = response
            .http_headers()
            .and_then(|headers| headers.one("Content-Disposition"))
            .is_some_and(|value| {
                value
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("attachment")
            });
        return allowed && !attachment && decision.is_mime_type_supported();
    }
    // A new window.
    false
}

/// Nothing of the page stays on disk: no cookies, cache, storage or logins.
/// The proxy is the desktop's, WebKit's default as Qt's.
fn network_session() -> NetworkSession {
    let session = NetworkSession::new_ephemeral();
    session.set_persistent_credential_storage_enabled(false);
    session.set_tls_errors_policy(TLSErrorsPolicy::Fail);
    session.connect_download_started(|_, download| download.cancel());
    session
}

fn settings() -> Settings {
    Settings::builder()
        .enable_developer_extras(false)
        .enable_write_console_messages_to_stdout(false)
        .javascript_can_access_clipboard(false)
        .javascript_can_open_windows_automatically(false)
        .allow_modal_dialogs(false)
        .enable_fullscreen(false)
        .build()
}

/// The two scripts, at the start of the top-level page only, and the token
/// that ends the window.
fn content_manager(nonce: Zeroizing<String>, origin: &str) -> UserContentManager {
    let content = UserContentManager::new();
    content.connect_script_message_received(Some(BRIDGE_HANDLER), move |_, value| {
        if !value.is_string() {
            return;
        }
        let token = Zeroizing::new(value.to_str().to_string());
        if token.is_empty() {
            return;
        }
        let Ok(token) = serde_json::to_string(token.as_str()).map(Zeroizing::new) else {
            return;
        };
        say(&Zeroizing::new(format!(
            "VELIA_HV {} {{\"token\":{},\"type\":\"captcha\"}}",
            *nonce, *token
        )));
        std::process::exit(0);
    });
    if !content.register_script_message_handler(BRIDGE_HANDLER, Some(BRIDGE_WORLD)) {
        fail("no bridge to the page");
    }
    let bridge = BRIDGE
        .replace("HANDLER", BRIDGE_HANDLER)
        .replace("ORIGIN", origin);
    content.add_script(&UserScript::for_world(
        &bridge,
        UserContentInjectedFrames::TopFrame,
        UserScriptInjectionTime::Start,
        BRIDGE_WORLD,
        &[],
        &[],
    ));
    content.add_script(&UserScript::new(
        SHIM,
        UserContentInjectedFrames::TopFrame,
        UserScriptInjectionTime::Start,
        &[],
        &[],
    ));
    content
}

/// Everything the page may ask of the desktop is refused: new windows,
/// permissions, file and color pickers, JavaScript dialogs, printing, the
/// context menu, logins and certificates.
fn refuse_requests(view: &WebView) {
    view.connect_create(|_, _| None);
    view.connect_permission_request(|_, request| {
        request.deny();
        true
    });
    view.connect_run_file_chooser(|_, request| {
        request.cancel();
        true
    });
    view.connect_run_color_chooser(|_, request| {
        request.cancel();
        true
    });
    // Handled without an answer: `confirm` is false, `prompt` is null.
    view.connect_script_dialog(|_, _| true);
    view.connect_print(|_, _| true);
    view.connect_context_menu(|_, _, _| true);
    view.connect_authenticate(|_, request| {
        if request.scheme() == AuthenticationScheme::ClientCertificateRequested {
            // A server may ask for a certificate and do without it.
            request.authenticate(None);
        } else {
            request.cancel();
        }
        true
    });
}

/// Follows the loads: hides `spinner` at the first page and ends the window
/// when that page cannot load. A later failure (a link) leaves it open.
fn follow_loads(view: &WebView, spinner: &adw::Spinner, allow_file: bool) {
    let shown = Rc::new(Cell::new(false));
    let loaded = Rc::new(Cell::new(false));

    view.connect_decide_policy({
        let shown = shown.clone();
        move |_, decision, kind| {
            // The web process asks, so it runs, and has nothing of the page yet.
            if !shown.get() && !sandboxed() {
                fail("no sandbox for the page");
            }
            // As Qt, an error page of the server is a page that did not load.
            if !shown.get()
                && let Some(response) = decision
                    .downcast_ref::<ResponsePolicyDecision>()
                    .and_then(|decision| decision.response())
                && response.status_code() >= 400
            {
                load_failed(response.status_code().into());
            }
            // Before the first page there is no frame: every address is its own.
            let first =
                || navigation_uri(decision).is_none_or(|uri| page_allowed(&uri, allow_file));
            if navigation_allowed(decision, kind, allow_file) && (shown.get() || first()) {
                decision.use_();
            } else {
                decision.ignore();
            }
            true
        }
    });

    view.connect_load_changed({
        let (shown, loaded, spinner) = (shown.clone(), loaded.clone(), spinner.clone());
        move |view, event| match event {
            LoadEvent::Started | LoadEvent::Redirected => {
                if !view.uri().is_some_and(|uri| page_allowed(&uri, allow_file)) {
                    view.stop_loading();
                }
            }
            LoadEvent::Committed => {
                // No response, and no decision, for a blank page.
                if !view.uri().is_some_and(|uri| page_allowed(&uri, allow_file)) {
                    fail("the page left its origin");
                }
                shown.set(true);
                spinner.set_visible(false);
                view.set_background_color(&gdk::RGBA::WHITE);
            }
            LoadEvent::Finished => loaded.set(true),
            _ => {}
        }
    });

    view.connect_load_failed(move |_, event, _, error| {
        let broke_off = event == LoadEvent::Committed
            && !loaded.get()
            && !error.matches(NetworkError::Cancelled);
        if !shown.get() || broke_off {
            load_failed(error.code().into());
        }
        true
    });

    view.connect_web_process_terminated(|_, _| fail("the web process ended"));
}

fn open(request: Request) {
    let allow_file = request.url.starts_with("file://");
    if !page_allowed(&request.url, allow_file) {
        fail("url origin not allowed");
    }
    let session = network_session();
    if !session.is_ephemeral() {
        fail("the web session is not ephemeral");
    }
    let origin = if allow_file { "null" } else { CAPTCHA_ORIGIN };
    let view = WebView::builder()
        .web_context(&WebContext::new())
        .network_session(&session)
        .settings(&settings())
        .user_content_manager(&content_manager(request.nonce, origin))
        .build();
    // The window's own color until there is a page, for the spinner.
    view.set_background_color(&gdk::RGBA::TRANSPARENT);
    let spinner = adw::Spinner::builder()
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .width_request(48)
        .height_request(48)
        .build();
    refuse_requests(&view);
    follow_loads(&view, &spinner, allow_file);

    let content = gtk::Overlay::builder().child(&view).build();
    content.add_overlay(&spinner);
    let toolbar = adw::ToolbarView::builder().content(&content).build();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    let window = adw::Window::builder()
        .title(t!("Verification"))
        .default_width(480)
        .default_height(640)
        .width_request(360)
        .height_request(294)
        .content(&toolbar)
        .build();
    window.connect_close_request(|_| std::process::exit(0));
    window.present();
    view.load_uri(&request.url);
}

fn main() {
    for name in REFUSED_ENV {
        // SAFETY: the program has no other thread yet.
        unsafe { std::env::remove_var(name) };
    }
    // The id the desktop finds the app's name and icon with.
    glib::set_prgname(Some(concat!(velia_core::app_id!(), ".Gtk")));
    if adw::init().is_err() {
        // Not a line of the protocol: the app shows it as the reason.
        say("cannot open a window on this display");
        std::process::exit(1);
    }
    desktop::adapt();
    match read_request(std::env::args_os().skip(1).last()) {
        Ok(request) => open(request),
        Err(reason) => fail(reason),
    }
    say("VELIA_READY");
    glib::MainLoop::new(None, false).run();
}

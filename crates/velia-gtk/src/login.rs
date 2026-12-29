//! Signing in: the account, the code of the second factor, and the wait for
//! the human verification.

use std::cell::Cell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use secrecy::SecretString;
use velia_client::client::{CallError, LoginOutcome, Reply, Request};
use velia_dbus::{connection_state, session_state};

use crate::core::{Change, core};
use crate::{APP_ID, actions, t, window};

const SIGN_UP: &str = "https://account.proton.me/signup";
const RESET_PASSWORD: &str = "https://account.proton.me/reset-password";
/// Proton asks for a verification once: a third one ends the login.
const MAX_VERIFICATIONS: u32 = 2;

struct Login {
    steps: gtk::Stack,
    username: adw::EntryRow,
    password: adw::PasswordEntryRow,
    sign_in: gtk::Button,
    account_error: gtk::Label,
    code: adw::EntryRow,
    verify: gtk::Button,
    code_error: gtk::Label,
    waiting: gtk::Label,
    /// Changes with every login and cancel: the answer of an older one is
    /// not shown.
    attempt: Cell<u32>,
}

pub fn page() -> adw::ToolbarView {
    let login = Rc::new(Login {
        steps: gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .vhomogeneous(false)
            .build(),
        username: adw::EntryRow::builder()
            .title(t!("Email or Username"))
            .input_purpose(gtk::InputPurpose::Email)
            .activates_default(true)
            .build(),
        password: adw::PasswordEntryRow::builder()
            .title(t!("Password"))
            .activates_default(true)
            .build(),
        sign_in: pill(&t!("_Sign In")),
        account_error: error_label(),
        code: adw::EntryRow::builder()
            .title(t!("Authentication Code"))
            .input_purpose(gtk::InputPurpose::Digits)
            .activates_default(true)
            .build(),
        verify: pill(&t!("_Verify")),
        code_error: error_label(),
        waiting: gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["dimmed"])
            .build(),
        attempt: Cell::new(0),
    });
    login
        .steps
        .add_named(&account_step(&login), Some("account"));
    login.steps.add_named(&code_step(&login), Some("code"));
    login.steps.add_named(&wait_step(&login), Some("wait"));

    // The daemon says which step it is at: an app that starts between the
    // password and the code goes to the code.
    core().watch(
        &login.steps,
        glib::clone!(
            #[strong]
            login,
            move |_, change| {
                if change != Change::State || login.busy() {
                    return;
                }
                login.show_step();
            }
        ),
    );

    let clamp = adw::Clamp::builder()
        .maximum_size(400)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .valign(gtk::Align::Center)
        .child(&login.steps)
        .build();
    let scrolled = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .build();
    let header = adw::HeaderBar::builder().show_title(false).build();
    header.pack_end(&window::menu_button(false));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.add_top_bar(&window::kill_switch_banner());
    view.set_content(Some(&scrolled));
    // Return signs in or verifies, as the button of the step does.
    login.steps.connect_visible_child_name_notify(glib::clone!(
        #[strong]
        login,
        move |_| login.set_default()
    ));
    // Once the page is shown: the change of page moves the focus itself.
    view.connect_map(glib::clone!(
        #[strong]
        login,
        move |_| {
            let login = login.clone();
            glib::idle_add_local_once(move || login.set_default());
        }
    ));
    view
}

fn pill(label: &str) -> gtk::Button {
    gtk::Button::builder()
        .label(label)
        .use_underline(true)
        .halign(gtk::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build()
}

fn error_label() -> gtk::Label {
    gtk::Label::builder()
        .wrap(true)
        .justify(gtk::Justification::Center)
        .visible(false)
        .css_classes(["error"])
        .accessible_role(gtk::AccessibleRole::Alert)
        .build()
}

fn say(label: &gtk::Label, text: Option<&str>) {
    label.set_label(text.unwrap_or_default());
    label.set_visible(text.is_some());
}

fn heading(title: &str, description: &str) -> gtk::Box {
    let heading = gtk::Box::new(gtk::Orientation::Vertical, 12);
    heading.append(
        &gtk::Image::builder()
            .icon_name(APP_ID)
            .pixel_size(96)
            .accessible_role(gtk::AccessibleRole::Presentation)
            .build(),
    );
    heading.append(
        &gtk::Label::builder()
            .label(title)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["title-1"])
            .accessible_role(gtk::AccessibleRole::Heading)
            .build(),
    );
    heading.append(
        &gtk::Label::builder()
            .label(description)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build(),
    );
    heading
}

fn account_step(login: &Rc<Login>) -> gtk::Box {
    let form = adw::PreferencesGroup::new();
    form.add(&login.username);
    form.add(&login.password);
    let links = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .halign(gtk::Align::Center)
        .build();
    for (label, uri) in [
        (t!("Create an Account"), SIGN_UP),
        (t!("Reset Password"), RESET_PASSWORD),
    ] {
        links.append(&gtk::LinkButton::with_label(uri, &label));
    }
    let step = gtk::Box::new(gtk::Orientation::Vertical, 24);
    step.append(&heading(&t!("Sign In"), &t!("Use your Proton account")));
    step.append(&form);
    step.append(&login.account_error);
    step.append(&login.sign_in);
    step.append(&links);

    let ready = glib::clone!(
        #[weak]
        login,
        move || {
            login.sign_in.set_sensitive(
                !login.username.text().trim().is_empty() && !login.password.text().is_empty(),
            );
        }
    );
    ready();
    login.username.connect_changed(glib::clone!(
        #[strong]
        ready,
        move |_| ready()
    ));
    login.password.connect_changed(move |_| ready());
    login.sign_in.connect_clicked(glib::clone!(
        #[weak]
        login,
        move |_| login.sign_in()
    ));
    step
}

fn code_step(login: &Rc<Login>) -> gtk::Box {
    let form = adw::PreferencesGroup::new();
    form.add(&login.code);
    let back = gtk::Button::builder()
        .label(t!("_Use Another Account"))
        .use_underline(true)
        .halign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    let step = gtk::Box::new(gtk::Orientation::Vertical, 24);
    step.append(&heading(
        &t!("Two-Factor Authentication"),
        &t!("Enter the 6-digit code from your authenticator app"),
    ));
    step.append(&form);
    step.append(&login.code_error);
    step.append(&login.verify);
    step.append(&back);

    login.verify.set_sensitive(false);
    login.code.connect_changed(glib::clone!(
        #[weak]
        login,
        move |code| login.verify.set_sensitive(valid_code(&code.text()))
    ));
    login.verify.connect_clicked(glib::clone!(
        #[weak]
        login,
        move |_| login.verify()
    ));
    back.connect_clicked(glib::clone!(
        #[weak]
        login,
        move |_| login.cancel()
    ));
    step
}

fn wait_step(login: &Rc<Login>) -> gtk::Box {
    let cancel = gtk::Button::builder()
        .label(t!("_Cancel"))
        .use_underline(true)
        .halign(gtk::Align::Center)
        .css_classes(["pill"])
        .build();
    let step = gtk::Box::new(gtk::Orientation::Vertical, 24);
    step.append(
        &adw::Spinner::builder()
            .width_request(48)
            .height_request(48)
            .halign(gtk::Align::Center)
            .build(),
    );
    step.append(&login.waiting);
    step.append(&cancel);
    cancel.connect_clicked(glib::clone!(
        #[weak]
        login,
        move |_| login.cancel()
    ));
    step
}

/// Six digits, with the spaces some apps copy.
fn valid_code(text: &str) -> bool {
    let code: String = text.split_whitespace().collect();
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

fn failure(error: &CallError, code: bool) -> String {
    match error.name.as_str() {
        "WrongCredentials" => t!("The email or password is wrong"),
        "WrongTwoFactorCode" => t!("The code is wrong. Sign in again."),
        "ClientRejected" => t!("Proton refused this app"),
        "Network" => t!("Cannot reach the VPN service"),
        "Timeout" => t!("Signing in is taking too long. Try again."),
        "InvalidArguments" if code => t!("Enter the 6-digit code"),
        "CaptchaNotCompleted" | "Expired" => t!("The verification was not completed"),
        "CaptchaNotLoaded" => t!("The verification page could not load"),
        "CaptchaFailed" => t!("The verification window could not open: %1", error.message),
        _ if error.message.is_empty() => t!("Could not sign in"),
        _ => t!("Could not sign in: %1", error.message),
    }
}

impl Login {
    fn busy(&self) -> bool {
        self.steps.visible_child_name().as_deref() == Some("wait")
    }

    /// The step the daemon is at.
    fn show_step(&self) {
        let code = core().snapshot().session_state == session_state::TWO_FACTOR_REQUIRED;
        self.steps
            .set_visible_child_name(if code { "code" } else { "account" });
        if core().logged_in() {
            // Nothing of the login stays behind.
            self.username.set_text("");
            self.password.set_text("");
            self.code.set_text("");
            say(&self.account_error, None);
            say(&self.code_error, None);
        }
    }

    fn set_default(&self) {
        let Some(window) = self.steps.root().and_downcast::<gtk::Window>() else {
            return;
        };
        match self.steps.visible_child_name().as_deref() {
            Some("account") => {
                window.set_default_widget(Some(&self.sign_in));
                if self.username.text().is_empty() {
                    self.username.grab_focus();
                } else {
                    self.password.grab_focus();
                }
            }
            Some("code") => {
                window.set_default_widget(Some(&self.verify));
                self.code.grab_focus();
            }
            _ => window.set_default_widget(gtk::Widget::NONE),
        }
    }

    fn wait(&self, text: &str) -> u32 {
        self.attempt.set(self.attempt.get() + 1);
        self.waiting.set_label(text);
        self.steps.set_visible_child_name("wait");
        self.attempt.get()
    }

    fn sign_in(self: &Rc<Self>) {
        let username = self.username.text().trim().to_string();
        let password = SecretString::from(self.password.text().as_str());
        self.password.set_text("");
        say(&self.account_error, None);
        let attempt = self.wait(&t!("Signing in…"));
        self.follow(attempt, Request::Login { username, password });
    }

    fn verify(self: &Rc<Self>) {
        let code: String = self.code.text().split_whitespace().collect();
        self.code.set_text("");
        say(&self.code_error, None);
        let attempt = self.wait(&t!("Signing in…"));
        self.follow(attempt, Request::SubmitTotp(code));
    }

    /// Sends `request` and goes on to what its answer asks for.
    fn follow(self: &Rc<Self>, attempt: u32, request: Request) {
        let login = self.clone();
        glib::spawn_future_local(async move {
            let code = matches!(request, Request::SubmitTotp(_));
            let mut answer = core().call(request).await;
            for _ in 0..MAX_VERIFICATIONS {
                if attempt != login.attempt.get()
                    || !matches!(
                        answer,
                        Some(Ok(Reply::Login(LoginOutcome::HumanVerification)))
                    )
                {
                    break;
                }
                login
                    .waiting
                    .set_label(&t!("Complete the verification in the window that opened"));
                answer = core().call(Request::SolveCaptcha).await;
            }
            if attempt == login.attempt.get() {
                login.answered(answer, code);
            }
        });
    }

    fn answered(&self, answer: Option<Result<Reply, CallError>>, code: bool) {
        self.show_step();
        match answer {
            Some(Ok(Reply::Login(LoginOutcome::TwoFactor { methods })))
                if !methods.iter().any(|m| m == "totp") =>
            {
                // Only a security key: the daemon cannot use one yet.
                actions::send(Request::Logout);
                say(
                    &self.account_error,
                    Some(&t!(
                        "Security keys are not supported yet. Add an authenticator app to your Proton account, then sign in with its code."
                    )),
                );
            }
            Some(Ok(Reply::Login(LoginOutcome::HumanVerification))) => {
                actions::send(Request::Logout);
                say(
                    &self.account_error,
                    Some(&t!("The verification was not completed")),
                );
            }
            Some(Ok(_)) | None => {}
            Some(Err(error)) => {
                let snapshot = core().snapshot();
                let pending = snapshot.session_state == session_state::TWO_FACTOR_REQUIRED;
                if error.name == "WrongTwoFactorCode" && pending {
                    actions::send(Request::Logout);
                }
                // Only the daemon reaches Proton while the kill switch blocks.
                let blocked = error.name.starts_with("Captcha")
                    && error.name != "CaptchaFailed"
                    && snapshot.kill_switch_active
                    && snapshot.connection_state != connection_state::CONNECTED;
                let text = if blocked {
                    t!(
                        "The kill switch blocked the verification page. Turn it off, then sign in again."
                    )
                } else {
                    failure(&error, code)
                };
                let shown = pending && error.name != "WrongTwoFactorCode";
                let label = if shown {
                    &self.code_error
                } else {
                    &self.account_error
                };
                say(label, Some(&text));
            }
        }
        self.set_default();
    }

    /// Leaves the login: the daemon forgets it, and its answer is not shown.
    fn cancel(&self) {
        self.attempt.set(self.attempt.get() + 1);
        self.steps.set_visible_child_name("account");
        glib::spawn_future_local(async {
            core().call(Request::CancelCaptcha).await;
            core().call(Request::Logout).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_six_digits() {
        assert!(valid_code("123456"));
        assert!(valid_code("123 456"));
        assert!(!valid_code("12345"));
        assert!(!valid_code("12345a"));
        assert!(!valid_code(""));
    }
}

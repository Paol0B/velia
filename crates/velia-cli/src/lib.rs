//! `velia-cli`: the terminal client of `velia-daemon` over the session bus.

pub mod args;
pub mod daemon;
pub mod flow;
pub mod output;
pub mod prompt;
pub mod run;

pub use args::{parse_setting, parse_setting_pairs};
pub use daemon::{
    BoxFuture, CallLimits, CliError, ConnectOptions, CountryRow, DaemonClient, DbusDaemon,
    LoginReply, ProfileDraft, ProfileRow, ProfileTarget, ProfileView, ServerRow, SettingValue,
    SettingsView, SplitKind, SplitSide, Status, password_pipe, split_key,
};
pub use flow::{
    CaptchaSolver, change_server_flow, change_server_flow_to, connect_flow, connect_flow_to,
    login_flow, logout_flow, logout_flow_to, reconnect_flow, reconnect_flow_to,
};
pub use output::{
    countries_text, failure_text, profile_detail_text, profiles_text, servers_text, settings_text,
    split_list_text, status_text, target_text,
};
pub use prompt::{Prompter, TerminalPrompter};

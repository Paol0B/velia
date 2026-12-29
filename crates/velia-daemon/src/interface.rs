//! The `Daemon1` object.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use velia_dbus::DaemonError;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, Variant};

use crate::servers;
use crate::session::{self, Details};
use crate::state::{
    connection_dict, location_dict, max_tier_value, protection_applied_dict, recents_value,
    settings_dict, wifi_dict,
};
use crate::{Daemon, agent, change_server, connection, profiles, recents, settings};

/// How long the list methods wait for the first server list.
const CATALOG_WAIT: Duration = Duration::from_secs(10);

pub(crate) struct DaemonInterface {
    daemon: Arc<Daemon>,
}

impl DaemonInterface {
    pub(crate) fn new(daemon: Arc<Daemon>) -> Self {
        Self { daemon }
    }
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl DaemonInterface {
    // The reply is written as a tuple, not as `session::Reply`: zbus names
    // the out-args only of a tuple it can see.
    #[zbus(out_args("result", "details"))]
    async fn login(
        &self,
        username: String,
        password: zbus::OwnedFd,
        options: HashMap<String, OwnedVariant>,
    ) -> Result<(&'static str, Details), DaemonError> {
        session::login(Arc::clone(&self.daemon), username, password.into(), options).await
    }

    #[zbus(out_args("result", "details"))]
    async fn submit_totp(&self, code: String) -> Result<(&'static str, Details), DaemonError> {
        session::submit_totp(Arc::clone(&self.daemon), code).await
    }

    async fn logout(&self) -> Result<(), DaemonError> {
        session::logout(Arc::clone(&self.daemon)).await
    }

    #[zbus(out_args("countries"))]
    async fn list_countries(&self) -> Result<Vec<servers::Dict>, DaemonError> {
        let view = self.daemon.catalog(CATALOG_WAIT).await?;
        Ok(servers::country_dicts(&view))
    }

    #[zbus(out_args("servers"))]
    async fn list_servers(
        &self,
        filter: HashMap<String, OwnedVariant>,
    ) -> Result<Vec<servers::Dict>, DaemonError> {
        let filter = servers::list_filter(&filter)?;
        let view = self.daemon.catalog(CATALOG_WAIT).await?;
        Ok(servers::server_dicts(&view, &filter))
    }

    #[zbus(out_args("server"))]
    async fn connect(&self, target: HashMap<String, OwnedVariant>) -> Result<String, DaemonError> {
        connection::connect(Arc::clone(&self.daemon), target).await
    }

    async fn disconnect(&self) -> Result<(), DaemonError> {
        connection::disconnect_command(Arc::clone(&self.daemon)).await
    }

    #[zbus(out_args("pending"))]
    async fn set_settings(
        &self,
        changes: HashMap<String, OwnedVariant>,
    ) -> Result<Vec<String>, DaemonError> {
        settings::set_settings(Arc::clone(&self.daemon), changes).await
    }

    #[zbus(out_args("profiles"))]
    fn list_profiles(&self) -> Vec<profiles::Dict> {
        profiles::list(&self.daemon)
    }

    #[zbus(out_args("id"))]
    async fn save_profile(
        &self,
        profile: HashMap<String, OwnedVariant>,
    ) -> Result<String, DaemonError> {
        profiles::save(Arc::clone(&self.daemon), profile).await
    }

    async fn delete_profile(&self, id: String) -> Result<(), DaemonError> {
        profiles::delete(Arc::clone(&self.daemon), id).await
    }

    async fn reconnect(&self) -> Result<(), DaemonError> {
        connection::reconnect_command(Arc::clone(&self.daemon)).await
    }

    #[zbus(out_args("server"))]
    async fn change_server(&self) -> Result<String, DaemonError> {
        change_server::change_server(Arc::clone(&self.daemon)).await
    }

    #[zbus(out_args("stats"))]
    async fn net_shield_stats(&self) -> Result<HashMap<String, u32>, DaemonError> {
        agent::net_shield_stats(&self.daemon).await
    }

    async fn disable_kill_switch(&self) -> Result<(), DaemonError> {
        let daemon = Arc::clone(&self.daemon);
        session::run_to_end(crate::protection::disable_kill_switch(daemon)).await
    }

    async fn pin_recent(
        &self,
        target: HashMap<String, OwnedVariant>,
        pinned: bool,
    ) -> Result<(), DaemonError> {
        let daemon = Arc::clone(&self.daemon);
        session::run_to_end(async move { recents::pin(&daemon, target, pinned).await }).await
    }

    async fn remove_recent(
        &self,
        target: HashMap<String, OwnedVariant>,
    ) -> Result<(), DaemonError> {
        let daemon = Arc::clone(&self.daemon);
        session::run_to_end(async move { recents::remove(&daemon, target).await }).await
    }

    #[zbus(out_args("pending"))]
    async fn reset_settings(&self) -> Result<Vec<String>, DaemonError> {
        settings::reset_settings(Arc::clone(&self.daemon)).await
    }

    /// Emitted through `StateHandle::profiles_changed`.
    #[zbus(signal)]
    pub(crate) async fn profiles_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    /// Emitted through `StateHandle`: `servers_changed`, and `update` when
    /// `SessionState` goes from or to `logged-in`.
    #[zbus(signal)]
    pub(crate) async fn servers_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> &str {
        crate::VERSION
    }

    #[zbus(property)]
    fn session_state(&self) -> &'static str {
        self.daemon.state.snapshot().session_state
    }

    #[zbus(property)]
    fn account_name(&self) -> String {
        self.daemon.state.snapshot().account_name
    }

    #[zbus(property)]
    fn session_persistent(&self) -> bool {
        self.daemon.state.snapshot().session_persistent
    }

    #[zbus(property)]
    fn connection_state(&self) -> &'static str {
        self.daemon.state.snapshot().connection_state
    }

    #[zbus(property)]
    fn connection(&self) -> HashMap<&'static str, Variant<'static>> {
        connection_dict(self.daemon.state.snapshot().connection.as_ref())
    }

    #[zbus(property)]
    fn last_error(&self) -> (String, String) {
        self.daemon.state.snapshot().last_error
    }

    #[zbus(property)]
    fn settings(&self) -> HashMap<&'static str, Variant<'static>> {
        settings_dict(&self.daemon.state.snapshot().settings)
    }

    #[zbus(property)]
    fn stealth_available(&self) -> bool {
        self.daemon.state.snapshot().stealth_available
    }

    #[zbus(property)]
    fn max_tier(&self) -> i32 {
        max_tier_value(self.daemon.state.snapshot().max_tier)
    }

    #[zbus(property)]
    fn change_server_at(&self) -> u64 {
        self.daemon.state.snapshot().change_server_at
    }

    #[zbus(property)]
    fn kill_switch_active(&self) -> bool {
        self.daemon.state.snapshot().kill_switch_active
    }

    #[zbus(property)]
    fn helper_state(&self) -> &'static str {
        self.daemon.state.snapshot().helper_state
    }

    #[zbus(property)]
    fn location(&self) -> HashMap<&'static str, Variant<'static>> {
        location_dict(self.daemon.state.snapshot().location.as_ref())
    }

    #[zbus(property)]
    fn recents(&self) -> Vec<HashMap<&'static str, Variant<'static>>> {
        recents_value(&self.daemon.state.snapshot().recents)
    }

    #[zbus(property)]
    fn protection_applied(&self) -> HashMap<&'static str, Variant<'static>> {
        protection_applied_dict(&self.daemon.state.snapshot().protection_applied)
    }

    #[zbus(property)]
    fn pending_settings(&self) -> Vec<&'static str> {
        self.daemon.state.snapshot().pending_settings
    }

    #[zbus(property)]
    fn wifi(&self) -> HashMap<&'static str, Variant<'static>> {
        let state = self.daemon.state.snapshot();
        wifi_dict(state.wifi.as_ref(), &state.settings)
    }
}

#[cfg(test)]
mod tests {
    use zbus::object_server::Interface;

    use super::*;

    #[test]
    fn interface_name_follows_app_id() {
        assert_eq!(
            DaemonInterface::name().as_str(),
            velia_core::DAEMON_INTERFACE
        );
    }
}

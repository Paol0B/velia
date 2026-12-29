//! Test kit for Velia: a fake Proton API with the real SRP server side
//! ([`FakeProton`], also the `velia-fake-proton` binary), a fake
//! DNS-over-HTTPS provider for the alternative route ([`FakeDoh`]), a fake
//! local agent with its NAT-PMP gateway ([`FakeAgent`]), a `velia-helper` in
//! memory ([`FakeHelper`]) with an [`EventLog`] a fake tunnel shares, and a
//! private D-Bus bus with an optional Secret Service ([`PrivateBus`]), and a
//! scriptable fake of `velia-daemon` ([`FakeDaemon`], also the
//! `velia-fake-daemon` binary), and a desktop portal with `OpenURI`
//! ([`FakePortal`]). Tests never touch the user's own buses.

mod fake_agent;
mod fake_daemon;
mod fake_doh;
mod fake_helper;
mod fake_nm_wifi;
mod fake_portal;
mod fake_proton;
pub mod introspection;
pub mod parity;
mod private_bus;
pub mod srp;

pub use fake_agent::{AgentSession, FakeAgent, FakeAgentConfig, FakeCa, Jail};
pub use fake_daemon::{
    FakeDaemon, FakeDaemonCall, FakeHelperMode, FakeState, Row, Scenario, fake_servers,
    scenario_country_servers, world_servers,
};
pub use fake_doh::{FakeDoh, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT};
pub use fake_helper::{Event, EventLog, FakeApplied, FakeHelper, FakeHelperCall};
pub use fake_nm_wifi::FakeNmWifi;
pub use fake_portal::{FakePortal, Opened};
pub use fake_proton::{FakeConfig, FakeProton, FakeServer, located_logical};
pub use private_bus::{PrivateBus, SecretServiceGuard};

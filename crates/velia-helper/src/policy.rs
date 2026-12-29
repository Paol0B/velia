//! The argument of `Apply`, with every rule of the security table. The types
//! and their validation live in `velia_dbus::helper`, shared with
//! `velia-daemon`, which builds the dictionary; `velia-helper` takes nothing
//! from the bus without [`Policy::from_dict`].

pub use velia_dbus::helper::{
    AppId, Cidr, InvalidAppId, InvalidCidr, KillSwitch, Policy, PolicyError, ServerEndpoint, Split,
};

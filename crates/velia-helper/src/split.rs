//! Split tunneling, computed without the kernel: which
//! cgroups the eBPF program marks, and the `ip rule` lines of the split by
//! IP. A mark means "outside the tunnel" in both modes: a cgroup that is not
//! in the map is never marked, so its traffic stays in the tunnel or is
//! blocked.

pub mod cgroups;
pub mod units;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::str::FromStr;

use ipnet::IpNet;

use crate::kernel::KernelError;
use crate::policy::{AppId, Cidr, Split};
use units::desktop_id_of_unit;

/// Priority of Velia's `ip rule` entries, meant to sort before
/// NetworkManager's two rules of the tunnel (`suppress_prefixlen 0` on main,
/// then `not fwmark ... lookup <table>`). NetworkManager picks their
/// priorities per profile and does not document the range: observed 30964
/// and 30965, 31756 and 31757, 30914 and 30915. The VM test
/// `excluded_app_leaves_outside_tunnel` finds them by shape and checks the
/// order on every run.
pub const SPLIT_RULE_PRIORITY: u32 = 30500;
/// `protocol` of Velia's `ip rule` entries. Velia touches no other rule.
pub const SPLIT_RULE_PROTOCOL: u8 = 86;
/// The tunnel's routing table. NetworkManager names it after the profile's
/// fwmark, `0x56454C41`; `tests/constants.rs` keeps it equal to
/// `velia_net::VELIA_FWMARK`.
pub const TUNNEL_TABLE: u32 = 0x5645_4C41;
/// The app id of `velia-cli run`: listed in both modes.
pub const VELIA_SPLIT_ID: &str = "velia-split";
/// Entries of the eBPF map `SPLIT` (`max_entries` in `bpf/split.bpf.c`).
pub const MAX_MARKED: usize = 4096;

/// One cgroup of the owner's tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupNode {
    /// Counted from the root: `user.slice` is 1, `user-<uid>.slice` 2.
    pub level: u8,
    /// Relative to `/sys/fs/cgroup`, without a leading `/`.
    pub path: String,
    /// The cgroup id: the inode number of its directory, as
    /// `bpf_get_current_ancestor_cgroup_id` returns it.
    pub id: u64,
}

/// The three slices of a user manager whose units are apps and services:
/// level 4 below `user@<uid>.service`.
pub(crate) const SLICES: [&str; 3] = ["app.slice", "session.slice", "background.slice"];

/// Whether `apps` (or `velia-split`) lists the app of the unit `name`.
fn listed(name: &str, apps: &[AppId]) -> bool {
    desktop_id_of_unit(name).is_some_and(|id| {
        id.as_str() == VELIA_SPLIT_ID || apps.iter().any(|a| a.as_str() == id.as_str())
    })
}

/// The components of `path` under `user.slice/user-<uid>.slice/`, when the
/// path is exactly `level` components deep, with no empty, `.` or `..` one.
fn owned_components(path: &str, level: u8, uid: u32) -> Option<Vec<&str>> {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() != usize::from(level)
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return None;
    }
    let slice = format!("user-{uid}.slice");
    (parts.len() >= 2 && parts[0] == "user.slice" && parts[1] == slice).then(|| parts[2..].to_vec())
}

/// The cgroup ids the eBPF program must mark for the owner `uid`.
/// Only nodes under `user.slice/user-<uid>.slice` count; the program looks
/// at the ancestors of levels 3, 4 and 5, so deeper nodes are never needed.
///
/// - `Exclude`: the level 5 units in `app.slice` whose app is listed, and
///   `velia-split`.
/// - `Include`: every level 3 node but `user@<uid>.service`; every level 4
///   node in it but `app.slice`, `session.slice` and `background.slice`;
///   every level 5 node in those three slices but the listed apps,
///   `velia-split` and the daemon (`daemon_cgroup`, and
///   `velia-daemon.service` in `app.slice` in any case).
/// - `Off`: nothing.
pub fn marked_cgroups(
    nodes: &[CgroupNode],
    uid: u32,
    mode: Split,
    apps: &[AppId],
    daemon_cgroup: Option<&str>,
) -> BTreeSet<u64> {
    let manager = format!("user@{uid}.service");
    let marks = |node: &CgroupNode| -> bool {
        let Some(parts) = owned_components(&node.path, node.level, uid) else {
            return false;
        };
        match (mode, parts.as_slice()) {
            (Split::Off, _) => false,
            (Split::Exclude, [m, "app.slice", unit]) => *m == manager && listed(unit, apps),
            (Split::Exclude, _) => false,
            (Split::Include, [unit]) => *unit != manager,
            (Split::Include, [m, unit]) => *m == manager && !SLICES.contains(unit),
            (Split::Include, [m, slice, unit]) => {
                *m == manager
                    && SLICES.contains(slice)
                    && !listed(unit, apps)
                    && Some(node.path.as_str()) != daemon_cgroup
                    && !(*slice == "app.slice" && *unit == "velia-daemon.service")
            }
            (Split::Include, _) => false,
        }
    };
    nodes
        .iter()
        .filter(|n| n.id != 0 && marks(n))
        .map(|n| n.id)
        .collect()
}

/// The checks every kernel runs before it writes the map: never more than
/// it holds (a partial set is never written), never the id 0, which
/// `bpf_get_current_ancestor_cgroup_id` returns for a missing ancestor.
pub fn check_marked(ids: &BTreeSet<u64>) -> Result<(), KernelError> {
    if ids.len() > MAX_MARKED {
        return Err(KernelError::Bpf(format!(
            "{} cgroups to mark, the map holds {MAX_MARKED}",
            ids.len()
        )));
    }
    if ids.contains(&0) {
        return Err(KernelError::Bpf("cgroup id 0 cannot be marked".to_owned()));
    }
    Ok(())
}

/// One change to the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapOp {
    Remove(u64),
    Insert(u64),
}

/// The changes that turn `current` into `wanted`: every removal first. A
/// mark sends a cgroup outside the tunnel in both modes, so a stale mark is
/// a leak and a missing one is not.
pub fn map_changes(current: &BTreeSet<u64>, wanted: &BTreeSet<u64>) -> Vec<MapOp> {
    current
        .difference(wanted)
        .map(|&id| MapOp::Remove(id))
        .chain(wanted.difference(current).map(|&id| MapOp::Insert(id)))
        .collect()
}

/// The table of one of Velia's rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleTable {
    /// `lookup main`: outside the tunnel (exclude).
    Main,
    /// `lookup TUNNEL_TABLE`: into the tunnel (include).
    Tunnel,
}

impl RuleTable {
    fn of(mode: Split) -> Option<Self> {
        match mode {
            Split::Off => None,
            Split::Exclude => Some(Self::Main),
            Split::Include => Some(Self::Tunnel),
        }
    }

    fn word(self) -> String {
        match self {
            Self::Main => "main".to_owned(),
            Self::Tunnel => TUNNEL_TABLE.to_string(),
        }
    }
}

/// One of Velia's rules: `to <cidr> lookup <table> priority 30500 protocol 86`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRule {
    pub table: RuleTable,
    pub to: Cidr,
}

impl IpRule {
    fn key(&self) -> (RuleTable, IpNet) {
        (self.table, self.to.net())
    }
}

/// `ip -batch` input, one per family: `ip` takes no `-6` inside a batch
/// (iproute2 7.0: `Object "-6" is unknown`), and does not infer the family
/// from the address, so each goes to its own `ip -4|-6 -batch -`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpRuleBatch {
    /// For `/usr/sbin/ip -4 -batch -`.
    pub v4: String,
    /// For `/usr/sbin/ip -6 -batch -`.
    pub v6: String,
}

impl IpRuleBatch {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Appends one line. The only text from outside is the network, printed
    /// by `Cidr`'s canonical `Display`.
    fn push(&mut self, verb: &str, rule: &IpRule) {
        let out = match rule.to.net() {
            IpNet::V4(_) => &mut self.v4,
            IpNet::V6(_) => &mut self.v6,
        };
        let _ = writeln!(
            out,
            "rule {verb} to {} lookup {} priority {SPLIT_RULE_PRIORITY} protocol {SPLIT_RULE_PROTOCOL}",
            rule.to,
            rule.table.word()
        );
    }
}

/// The rules of `mode` for `ips`, each network once, in a stable order.
fn rules_of(mode: Split, ips: &[Cidr]) -> Vec<IpRule> {
    let Some(table) = RuleTable::of(mode) else {
        return Vec::new();
    };
    let nets: BTreeSet<IpNet> = ips.iter().map(|c| c.net()).collect();
    nets.into_iter()
        .filter_map(|n| Cidr::from_str(&n.to_string()).ok())
        .map(|to| IpRule { table, to })
        .collect()
}

/// Adds (`add`) or deletes the rules of `mode` for `ips`: `exclude` gives
/// `rule add to <cidr> lookup main priority 30500 protocol 86`, `include`
/// `lookup 1447382081`, `off` nothing.
pub fn ip_rule_batch(mode: Split, ips: &[Cidr], add: bool) -> IpRuleBatch {
    let verb = if add { "add" } else { "del" };
    let mut batch = IpRuleBatch::default();
    for rule in rules_of(mode, ips) {
        batch.push(verb, &rule);
    }
    batch
}

/// The lines that turn Velia's `current` rules into those of `mode` for
/// `ips`, touching none that stays. Closing steps come first: (1) stale
/// exclusions go, (2) new inclusions come, (3) new exclusions come, (4)
/// stale inclusions go. An exclusion sends traffic outside the tunnel and an
/// inclusion keeps it in; with both for one network the older rule wins.
pub fn ip_rule_update(current: &[IpRule], mode: Split, ips: &[Cidr]) -> IpRuleBatch {
    let wanted = rules_of(mode, ips);
    let have: BTreeSet<_> = current.iter().map(IpRule::key).collect();
    let want: BTreeSet<_> = wanted.iter().map(IpRule::key).collect();
    let mut seen = BTreeSet::new();
    let stale: Vec<&IpRule> = current
        .iter()
        .filter(|r| !want.contains(&r.key()) && seen.insert(r.key()))
        .collect();
    let new: Vec<&IpRule> = wanted.iter().filter(|r| !have.contains(&r.key())).collect();
    let mut batch = IpRuleBatch::default();
    for (verb, rules, table) in [
        ("del", &stale, RuleTable::Main),
        ("add", &new, RuleTable::Tunnel),
        ("add", &new, RuleTable::Main),
        ("del", &stale, RuleTable::Tunnel),
    ] {
        for rule in rules.iter().filter(|r| r.table == table) {
            batch.push(verb, rule);
        }
    }
    batch
}

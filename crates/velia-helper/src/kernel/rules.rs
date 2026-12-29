//! Split tunneling by IP through `/usr/sbin/ip`: Velia's rules are
//! those with `priority 30500` and `protocol 86`; no other rule is ever
//! changed. The lines come from [`crate::split`], which prints networks only
//! through `Cidr`.

use std::str::FromStr;

use ipnet::IpNet;
use serde_json::Value;

use super::KernelError;
use super::live::run;
use crate::policy::{Cidr, Split};
use crate::split::{
    IpRule, IpRuleBatch, RuleTable, SPLIT_RULE_PRIORITY, SPLIT_RULE_PROTOCOL, TUNNEL_TABLE,
    ip_rule_batch, ip_rule_update,
};

/// Fixed path, never `PATH`.
pub const IP: &str = "/usr/sbin/ip";

/// A rule of Velia's priority and protocol in a listing.
#[derive(Debug, PartialEq)]
enum Listed {
    /// The shape Velia writes, with its network and table.
    Ours(IpRule),
    /// Velia's priority and protocol in another shape.
    Odd,
}

fn protocol_is_ours(rule: &Value) -> bool {
    match &rule["protocol"] {
        Value::String(s) => s == &SPLIT_RULE_PROTOCOL.to_string(),
        Value::Number(n) => n.as_u64() == Some(SPLIT_RULE_PROTOCOL.into()),
        _ => false,
    }
}

/// The shape of a rule `to <cidr> lookup <main|tunnel>`, if it has it.
fn shape(rule: &Value) -> Option<IpRule> {
    let object = rule.as_object()?;
    let known = ["priority", "src", "dst", "dstlen", "table", "protocol"];
    if object.keys().any(|k| !known.contains(&k.as_str())) || rule["src"] != "all" {
        return None;
    }
    let addr = rule["dst"].as_str()?.parse().ok()?;
    let len = u8::try_from(rule["dstlen"].as_u64()?).ok()?;
    let net = IpNet::new(addr, len).ok()?;
    let to = Cidr::from_str(&net.to_string()).ok()?;
    let table = match rule["table"].as_str()? {
        "main" | "254" => RuleTable::Main,
        t if t == TUNNEL_TABLE.to_string() => RuleTable::Tunnel,
        _ => return None,
    };
    Some(IpRule { table, to })
}

/// Velia's rules in the output of `ip -j rule show`; every other rule is
/// left out.
fn parse(listing: &[u8]) -> Result<Vec<Listed>, KernelError> {
    if listing.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let rules: Vec<Value> = serde_json::from_slice(listing)
        .map_err(|e| KernelError::Command(format!("cannot read ip's rule listing: {e}")))?;
    Ok(rules
        .iter()
        .filter(|r| {
            r["priority"].as_u64() == Some(SPLIT_RULE_PRIORITY.into()) && protocol_is_ours(r)
        })
        .map(|r| shape(r).map_or(Listed::Odd, Listed::Ours))
        .collect())
}

/// `rule del priority 30500 protocol 86`, `count` times: the kernel matches
/// priority and protocol, so each line removes one of Velia's rules.
fn delete_all(count: usize) -> String {
    format!("rule del priority {SPLIT_RULE_PRIORITY} protocol {SPLIT_RULE_PROTOCOL}\n")
        .repeat(count)
}

/// The batch for one family's listing. When a rule of Velia's priority and
/// protocol has another shape, the family is cleared whole and written
/// again; otherwise only what changes is touched ([`ip_rule_update`]).
fn plan(v4: &[Listed], v6: &[Listed], mode: Split, ips: &[Cidr]) -> IpRuleBatch {
    let ours = |l: &[Listed]| -> Vec<IpRule> {
        l.iter()
            .filter_map(|r| match r {
                Listed::Ours(rule) => Some(*rule),
                Listed::Odd => None,
            })
            .collect()
    };
    let mut current = ours(v4);
    current.extend(ours(v6));
    let mut batch = ip_rule_update(&current, mode, ips);
    let fresh = ip_rule_batch(mode, ips, true);
    if v4.contains(&Listed::Odd) {
        batch.v4 = delete_all(v4.len()) + &fresh.v4;
    }
    if v6.contains(&Listed::Odd) {
        batch.v6 = delete_all(v6.len()) + &fresh.v6;
    }
    batch
}

async fn listing(family: &str) -> Result<Vec<Listed>, KernelError> {
    let out = run(IP, &[family, "-N", "-j", "rule", "show"], None).await?;
    parse(&out)
}

async fn batch(family: &str, lines: &str) -> Result<(), KernelError> {
    if lines.is_empty() {
        return Ok(());
    }
    run(
        IP,
        &[family, "-batch", "-"],
        Some(lines.as_bytes().to_vec()),
    )
    .await
    .map(drop)
    .map_err(KernelError::from)
}

/// How many of Velia's rules (priority 30500, protocol 86) there are, in
/// both families.
pub(super) async fn count() -> Result<usize, KernelError> {
    Ok(listing("-4").await?.len() + listing("-6").await?.len())
}

/// Makes Velia's rules those of `mode` for `ips`. IPv4, then IPv6; `ip`
/// stops at the first failing line and the error says which.
pub(super) async fn replace(mode: Split, ips: &[Cidr]) -> Result<(), KernelError> {
    let max = velia_dbus::helper::MAX_SPLIT_IPS;
    if ips.len() > max {
        return Err(KernelError::Invalid(format!(
            "{} split networks, at most {max}",
            ips.len()
        )));
    }
    let v4 = listing("-4").await?;
    let v6 = listing("-6").await?;
    let lines = plan(&v4, &v6, mode, ips);
    batch("-4", &lines.v4).await?;
    batch("-6", &lines.v6).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    // As `ip -N -j rule show` prints them (iproute2 7.0).
    const V4: &str = r#"[
        {"priority":0,"src":"all","table":"local"},
        {"priority":12345,"src":"all","dst":"192.0.2.0","dstlen":24,"table":"main"},
        {"priority":30500,"src":"all","dst":"192.0.2.0","dstlen":24,"table":"main"},
        {"priority":30500,"src":"all","dst":"10.0.0.0","dstlen":8,"table":"main","protocol":"86"},
        {"priority":30500,"src":"all","dst":"198.51.100.0","dstlen":24,"table":"1447382081","protocol":"86"},
        {"priority":30964,"src":"all","table":"main","suppress_prefixlen":0},
        {"priority":30965,"not":null,"src":"all","fwmark":"0x56454c41","table":"1447382081"},
        {"priority":32766,"src":"all","table":"254"}
    ]"#;

    #[test]
    fn listing_keeps_only_ours() {
        let listed = parse(V4.as_bytes()).unwrap();
        assert_eq!(
            listed,
            vec![
                Listed::Ours(IpRule {
                    table: RuleTable::Main,
                    to: cidr("10.0.0.0/8")
                }),
                Listed::Ours(IpRule {
                    table: RuleTable::Tunnel,
                    to: cidr("198.51.100.0/24")
                }),
            ]
        );
        assert!(parse(b"").unwrap().is_empty());
        assert!(parse(b"[]\n").unwrap().is_empty());
        assert!(parse(b"not json").is_err());
    }

    #[test]
    fn odd_rules_of_ours_are_odd() {
        let odd = [
            r#"{"priority":30500,"src":"all","table":"main","protocol":"86"}"#,
            r#"{"priority":30500,"src":"all","dst":"10.0.0.0","dstlen":8,"table":"main","protocol":86,"fwmark":"0x1"}"#,
            r#"{"priority":30500,"src":"10.0.0.0","srclen":8,"dst":"10.0.0.0","dstlen":8,"table":"main","protocol":"86"}"#,
            r#"{"priority":30500,"src":"all","dst":"10.0.0.1","dstlen":8,"table":"main","protocol":"86"}"#,
            r#"{"priority":30500,"src":"all","dst":"0.0.0.0","dstlen":0,"table":"main","protocol":"86"}"#,
            r#"{"priority":30500,"src":"all","dst":"10.0.0.0","dstlen":8,"table":"100","protocol":"86"}"#,
            r#"{"priority":30500,"src":"all","dst":"10.0.0.0","dstlen":8,"table":"main","protocol":"86","not":null}"#,
        ];
        for rule in odd {
            let listing = format!("[{rule}]");
            assert_eq!(
                parse(listing.as_bytes()).unwrap(),
                vec![Listed::Odd],
                "{rule}"
            );
        }
    }

    #[test]
    fn an_odd_rule_clears_its_family() {
        let v4 = vec![
            Listed::Ours(IpRule {
                table: RuleTable::Main,
                to: cidr("10.0.0.0/8"),
            }),
            Listed::Odd,
        ];
        let plan = plan(
            &v4,
            &[],
            Split::Exclude,
            &[cidr("10.0.0.0/8"), cidr("2001:db8::/32")],
        );
        assert_eq!(
            plan.v4,
            "rule del priority 30500 protocol 86\n\
             rule del priority 30500 protocol 86\n\
             rule add to 10.0.0.0/8 lookup main priority 30500 protocol 86\n"
        );
        assert_eq!(
            plan.v6,
            "rule add to 2001:db8::/32 lookup main priority 30500 protocol 86\n"
        );
    }
}

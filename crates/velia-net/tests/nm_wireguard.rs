//! NetworkManager tests. They change the network configuration, so they only run in the
//! test VM, with the peer up: `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/peer.sh up`, then
//! `vm/cargo-test.sh -p velia-net --test nm_wireguard`.

use std::path::Path;
use std::time::Duration;

mod common;

use common::*;
use velia_net::{NetworkManagerTunnel, Tunnel, TunnelHandle, TunnelProfile, WireGuardProfile};
use zbus::OwnedObjectPath;
use zeroize::Zeroizing;

/// The certificate expiry of the test profile, Unix time.
const CERTIFICATE_EXPIRES: u64 = 1_800_000_000;

fn profile() -> (WireGuardProfile, String) {
    let (private_key, public) = client_keys();
    let peer_public_key = peer_public_key();
    let profile = WireGuardProfile {
        server_name: "CH#1".into(),
        private_key,
        peer_public_key,
        endpoint: "198.18.77.2:51820".parse().unwrap(),
        ipv6: false,
        dns: vec![],
        owner: "velia".into(),
        certificate_expires: CERTIFICATE_EXPIRES,
    };
    (profile, public)
}

/// Remove a tunnel left over from an earlier run.
async fn clean(nm: &NetworkManagerTunnel) {
    if let Some(handle) = nm.find_existing().await.unwrap() {
        nm.down(&handle).await.unwrap();
    }
}

async fn up_with_peer(nm: &NetworkManagerTunnel) -> TunnelHandle {
    let (profile, client_public) = profile();
    let handle = nm.up(&TunnelProfile::WireGuard(profile)).await.expect("up");
    sh_ok(&format!(
        "sudo ip netns exec velia-peer wg set wg-peer peer {client_public} allowed-ips 10.2.0.2/32"
    ));
    handle
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn wireguard_tunnel_carries_traffic() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    let handle = up_with_peer(&nm).await;
    assert_eq!(handle.conn_type, "wireguard");
    assert_eq!(handle.interface.as_deref(), Some("velia0"));
    assert_eq!(handle.certificate_expires, Some(CERTIFICATE_EXPIRES));
    let addrs: serde_json::Value = serde_json::from_str(&sh_ok("ip -j addr show velia0")).unwrap();
    let has_addr = addrs[0]["addr_info"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["local"] == "10.2.0.2" && a["prefixlen"] == 32);
    assert!(has_addr, "10.2.0.2/32 not on velia0: {addrs}");

    wait_until("ping through the tunnel", 20, || {
        sh("ping -c 3 -W 2 10.2.0.1").status.success()
    });
    assert!(sh_ok("ip route get 1.1.1.1").contains("dev velia0"));
    assert!(sh_ok("resolvectl dns velia0").contains("10.2.0.1"));
    assert!(sh_ok("resolvectl domain velia0").contains("~."));

    // The private key must not reach disk. An empty pattern file would match nothing,
    // so check that the key is readable first. grep exits 1 when nothing matches.
    // The key goes to grep through stdin, never through argv.
    let key = Zeroizing::new(sh_ok("sudo wg show velia0 private-key"));
    assert!(!key.trim().is_empty());
    let leak = grep_key(&key, "/etc/NetworkManager /var/lib/NetworkManager");
    assert_eq!(
        leak.status.code(),
        Some(1),
        "private key found on disk: {}",
        String::from_utf8_lossy(&leak.stdout)
    );

    nm.down(&handle).await.expect("down");
    wait_until("velia0 gone", 10, || {
        !sh("ip link show velia0").status.success()
    });
    assert!(!sh_ok("nmcli -t -f NAME connection show").contains("Velia CH#1"));
    // NetworkManager keeps in-memory profiles as root-only keyfiles on tmpfs while up;
    // nothing may be left there after down.
    let leak = grep_key(&key, "/run/NetworkManager");
    assert_eq!(
        leak.status.code(),
        Some(1),
        "private key left in /run/NetworkManager: {}",
        String::from_utf8_lossy(&leak.stdout)
    );
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn existing_tunnel_is_found_again() {
    vm_only();
    let first = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&first).await;
    up_with_peer(&first).await;
    drop(first);

    let second = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    let handle = second
        .find_existing()
        .await
        .unwrap()
        .expect("tunnel found again");
    assert_eq!(handle.server_name(), "CH#1");
    assert_eq!(handle.conn_type, "wireguard");
    assert_eq!(handle.interface.as_deref(), Some("velia0"));
    // The expiry comes back from NetworkManager, as after a daemon restart.
    assert_eq!(handle.certificate_expires, Some(CERTIFICATE_EXPIRES));

    let (waited, downed) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(20), second.wait_down(&handle)),
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            second.down(&handle).await
        }
    );
    downed.expect("down");
    waited.expect("wait_down resolves").expect("wait_down ok");
    assert!(second.find_existing().await.unwrap().is_none());
    // Its path is gone now: down and wait_down count it as down.
    second.down(&handle).await.expect("down of a gone tunnel");
    second
        .wait_down(&handle)
        .await
        .expect("wait_down of a gone tunnel");
}

fn connection_uuids() -> Vec<String> {
    let mut lines: Vec<String> = sh_ok("nmcli -t -f NAME,UUID connection show")
        .lines()
        .map(str::to_owned)
        .collect();
    lines.sort();
    lines
}

fn uuid_of(name: &str) -> String {
    connection_uuids()
        .into_iter()
        .find_map(|l| l.strip_prefix(&format!("{name}:")).map(str::to_owned))
        .unwrap_or_else(|| panic!("connection {name} not created"))
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn foreign_wireguard_profiles_are_ignored() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    // Throwaway key, no peers, no addresses: the profiles only need to become active.
    // The guard deletes them however the test ends, a panic included.
    let (throwaway, _) = client_keys();
    let mut created = DeleteConnections(Vec::new());
    for (name, ifname) in [("ProtonVPN", "proton0"), ("Velia home", "wg-home")] {
        sh_ok(&format!(
            "nmcli connection add type wireguard con-name '{name}' ifname {ifname} connection.autoconnect no save no wireguard.private-key {} ipv4.method disabled ipv6.method disabled",
            throwaway.as_str()
        ));
        created.0.push(uuid_of(name));
    }
    let proton = created.0[0].clone();
    let activated = (|| {
        for uuid in &created.0 {
            let out = sh(&format!("nmcli connection up uuid {uuid}"));
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).into_owned());
            }
        }
        let active = sh_ok("nmcli -t -f NAME connection show --active");
        if active.lines().any(|l| l == "ProtonVPN") && active.lines().any(|l| l == "Velia home") {
            Ok(())
        } else {
            Err(format!("not active: {active}"))
        }
    })();
    let before = connection_uuids();

    let found = nm.find_existing().await;
    // A handle whose path now holds another connection, as after a restart
    // of NetworkManager, takes nothing down.
    let stale_down = match &activated {
        Ok(()) => Some(stale_down(&nm, &proton).await),
        Err(_) => None,
    };
    let after = connection_uuids();
    let active = sh_ok("nmcli -t -f NAME connection show --active");

    // Clean up first, then assert: a failed delete is reported here, not hidden in the guard.
    created.delete_all();

    activated.expect("foreign profiles must be active for the scan to mean anything");

    assert!(found.unwrap().is_none());
    assert_eq!(before, after);
    stale_down
        .expect("tried")
        .expect("down of a stale handle counts as done");
    assert!(
        active.lines().any(|l| l == "ProtonVPN"),
        "ProtonVPN was taken down: {active}"
    );
}

/// Deletes the NetworkManager connections with these UUIDs when dropped.
struct DeleteConnections(Vec<String>);

impl DeleteConnections {
    /// Delete every connection now, then panic if any delete failed.
    fn delete_all(&mut self) {
        let mut failed = Vec::new();
        for uuid in std::mem::take(&mut self.0) {
            let out = sh(&format!("nmcli connection delete uuid {uuid}"));
            if !out.status.success() {
                failed.push(format!("{uuid}: {}", String::from_utf8_lossy(&out.stderr)));
            }
        }
        assert!(failed.is_empty(), "could not delete: {failed:?}");
    }
}

impl Drop for DeleteConnections {
    fn drop(&mut self) {
        for uuid in std::mem::take(&mut self.0) {
            let out = sh(&format!("nmcli connection delete uuid {uuid}"));
            if !out.status.success() {
                eprintln!(
                    "could not delete connection {uuid}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

/// `down` of a handle named `Velia CH#1` whose paths are those of the active
/// connection `uuid`.
async fn stale_down(nm: &NetworkManagerTunnel, uuid: &str) -> Result<(), String> {
    let path = |field: &str| -> Result<OwnedObjectPath, String> {
        let out = sh(&format!("nmcli -g {field} connection show uuid {uuid}"));
        OwnedObjectPath::try_from(String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .map_err(|e| format!("{field}: {e}"))
    };
    let stale = TunnelHandle {
        connection_id: "Velia CH#1".into(),
        active_connection: path("GENERAL.DBUS-PATH")?,
        settings: path("GENERAL.CON-PATH")?,
        conn_type: "wireguard".into(),
        interface: Some("velia0".into()),
        certificate_expires: None,
        vpn_service: None,
        endpoint: None,
    };
    nm.down(&stale).await.map_err(|e| e.to_string())
}

fn ifindex() -> u64 {
    let link: serde_json::Value = serde_json::from_str(&sh_ok("ip -j link show velia0")).unwrap();
    link[0]["ifindex"].as_u64().expect("ifindex")
}

/// The kernel's private key of `velia0`, saved in a 0600 file on tmpfs.
fn save_kernel_key(path: &Path) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let key = Zeroizing::new(sh_ok("sudo wg show velia0 private-key"));
    assert!(!key.trim().is_empty());
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(key.trim().as_bytes()).unwrap();
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn certificate_expiry_update_keeps_the_tunnel() {
    vm_only();
    const NEW_EXPIRES: u64 = 4_102_444_800;
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    let handle = up_with_peer(&nm).await;
    let key_file = std::path::PathBuf::from(format!(
        "/dev/shm/velia-test-kernel-key-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&key_file);
    let down = std::cell::RefCell::new(None);
    cleanup_after(
        async {
            assert!(
                becomes(20, || sh("ping -c 3 -W 2 10.2.0.1").status.success()),
                "no ping through the tunnel"
            );
            save_kernel_key(&key_file);
            let index = ifindex();
            let path = handle.settings.as_str();
            let (count, secret) = secrets_digest(path, "wireguard");
            assert_eq!(count, 1, "the private key is not among the secrets");

            nm.set_certificate_expires(&handle, NEW_EXPIRES)
                .await
                .expect("set_certificate_expires");

            let found = nm.find_existing().await.unwrap().expect("tunnel found");
            assert_eq!(found.certificate_expires, Some(NEW_EXPIRES));
            let flags = connection_flags(path);
            assert!(flags & 0x1 != 0, "profile not unsaved: flags {flags:#x}");
            assert!(flags & 0x4 != 0, "profile not volatile: flags {flags:#x}");
            assert_eq!(ifindex(), index, "velia0 was recreated");
            let before = std::fs::read_to_string(&key_file).unwrap();
            let after = Zeroizing::new(sh_ok("sudo wg show velia0 private-key"));
            assert!(before.trim() == after.trim(), "the kernel key changed");
            // NetworkManager kept the secret it had.
            assert_eq!(secrets_digest(path, "wireguard"), (count, secret));
            let ping = sh("ping -c 5 -i 0.5 10.2.0.1");
            let ping_out = String::from_utf8_lossy(&ping.stdout).into_owned();
            assert!(
                ping.status.success() && ping_out.contains(" 0% packet loss"),
                "packets lost: {ping_out}"
            );
            let leak = grep_key(&before, "/etc/NetworkManager /var/lib/NetworkManager");
            assert_eq!(
                leak.status.code(),
                Some(1),
                "private key found on disk: {}",
                String::from_utf8_lossy(&leak.stdout)
            );
        },
        async {
            *down.borrow_mut() = Some(nm.down(&handle).await);
            let _ = std::fs::remove_file(&key_file);
        },
    )
    .await;
    down.into_inner().expect("cleanup ran").expect("down");
    assert!(!has_connection("Velia CH#1"));
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn sweep_keeps_an_active_tunnel() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    let handle = up_with_peer(&nm).await;
    cleanup_after(
        async {
            assert_eq!(nm.sweep().await.expect("sweep"), 0);
            assert!(has_connection("Velia CH#1"), "the active profile was swept");
            let found = nm.find_existing().await.unwrap().expect("tunnel found");
            assert_eq!(found.active_connection, handle.active_connection);
        },
        async {
            let _ = nm.down(&handle).await;
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn endpoint_is_read_back() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    let handle = up_with_peer(&nm).await;
    let found = nm.find_existing().await.unwrap();
    nm.down(&handle).await.expect("down");

    let expected = Some("198.18.77.2".parse().unwrap());
    assert_eq!(handle.endpoint, expected);
    assert_eq!(found.expect("tunnel found").endpoint, expected);
}

// The kill switch accepts the tunnel by
// its interface index, which this reports. NetworkManager 1.58 has no
// `Ifindex` property on its devices: reading one gave nothing, and every
// connect with the kill switch on carried no traffic.
#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn interface_index_is_the_tunnels() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    let handle = up_with_peer(&nm).await;
    let index = nm.interface_index(&handle).await;
    let kernel = ifindex();
    nm.down(&handle).await.expect("down");
    assert_eq!(index.expect("read").map(u64::from), Some(kernel));
    // Gone with the tunnel.
    assert_eq!(nm.interface_index(&handle).await.expect("read"), None);
}

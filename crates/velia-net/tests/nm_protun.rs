//! Stealth tests, through Proton's `protun` plugin. They change the network configuration, so
//! they only run in the test VM, with the peer up and the plugin installed
//! (`vm/guest/protun-plugin.sh`): `vm/cargo-test.sh -p velia-net --test nm_protun`.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use velia_net::{
    NetError, NetworkManagerTunnel, PROTUN_SERVICE, ProtunPorts, StealthProfile, Tunnel,
    TunnelProfile, VPN_PLUGIN_DIRS, protun_plugin_installed, stealth_settings,
};
use zbus::Variant;
use zeroize::Zeroizing;

const CERTIFICATE_EXPIRES: u64 = 1_800_000_000;

fn stealth(name: &str, ports: ProtunPorts) -> (StealthProfile, Zeroizing<String>, String) {
    let (private_key, public) = client_keys();
    let profile = StealthProfile {
        server_name: name.into(),
        private_key: private_key.clone(),
        peer_public_key: peer_public_key(),
        endpoint: "198.18.77.2".parse().unwrap(),
        ports,
        ipv6: false,
        dns: vec![],
        owner: "velia".into(),
        certificate_expires: CERTIFICATE_EXPIRES,
    };
    (profile, private_key, public)
}

/// Remove a tunnel and every `Velia ` profile left over from an earlier run.
async fn clean(nm: &NetworkManagerTunnel) {
    if let Some(handle) = nm.find_existing().await.unwrap() {
        nm.down(&handle).await.unwrap();
    }
    delete_velia_profiles();
}

/// Only names that start with `Velia `, never `ProtonVPN`.
fn delete_velia_profiles() {
    for (name, uuid) in connections() {
        if name.starts_with("Velia ") {
            sh_ok(&format!("nmcli connection delete uuid {uuid}"));
        }
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh"]
fn protun_plugin_is_installed_in_the_vm() {
    vm_only();
    let dirs = VPN_PLUGIN_DIRS.map(PathBuf::from);
    assert!(
        protun_plugin_installed(&dirs),
        "run vm/guest/protun-plugin.sh in the VM"
    );
}

/// A TCP listener in the peer namespace that saves the first 5 bytes it receives.
fn listen_for_hello(file: &Path) -> Child {
    let script = "import socket, sys\n\
        s = socket.socket()\n\
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
        s.bind(('198.18.77.2', 443))\n\
        s.listen(1)\n\
        s.settimeout(60)\n\
        c, _ = s.accept()\n\
        c.settimeout(10)\n\
        data = c.recv(5, socket.MSG_WAITALL)\n\
        open(sys.argv[1], 'wb').write(data)\n";
    Command::new("sudo")
        .args(["ip", "netns", "exec", "velia-peer", "python3", "-c", script])
        .arg(file)
        .stdin(Stdio::null())
        .spawn()
        .expect("listener")
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn stealth_profile_reaches_the_tls_port() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;
    let file = std::env::temp_dir().join(format!("velia-tls-hello-{}", std::process::id()));
    let _ = sh(&format!("sudo rm -f {}", file.display()));
    let mut listener = listen_for_hello(&file);
    std::thread::sleep(Duration::from_secs(1));

    let (profile, _, _) = stealth(
        "CH#1",
        ProtunPorts {
            udp: vec![],
            tcp: vec![],
            tls: vec![443],
        },
    );
    let result = nm.up(&TunnelProfile::Stealth(profile)).await;

    // Give the listener a moment to write, then stop it.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline && listener.try_wait().ok().flatten().is_none() {
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = listener.kill();
    let _ = listener.wait();
    let hello_bytes = sh(&format!("sudo xxd -p {}", file.display()));
    let _ = sh(&format!("sudo rm -f {}", file.display()));
    let left_after_up = has_connection("Velia CH#1");
    // The plugin reports the interface up while it still looks for a server
    // that speaks TLS, so `up` may well succeed: `down` must then clean up.
    let after_down = match &result {
        Ok(handle) => {
            let down = nm.down(handle).await;
            Some((down, has_connection("Velia CH#1")))
        }
        Err(_) => None,
    };
    delete_velia_profiles();
    match (&result, after_down) {
        (Ok(_), Some((down, left))) => {
            down.expect("down");
            assert!(!left, "the profile is still there after down");
        }
        (Err(_), None) => assert!(!left_after_up, "the failed profile was not deleted"),
        _ => unreachable!(),
    }
    let hex = String::from_utf8_lossy(&hello_bytes.stdout);
    assert_eq!(hex.trim().len(), 10, "first bytes received: {hex}");
    assert!(
        hex.trim().starts_with("16"),
        "not a TLS handshake record: {hex}"
    );
}

/// The object paths of the `NewConnection` and `ConnectionRemoved` signals of
/// the settings service seen while `up` ran, and what `up` returned.
async fn up_watched(
    nm: &NetworkManagerTunnel,
    profile: StealthProfile,
) -> (
    Result<velia_net::TunnelHandle, velia_net::NetError>,
    Vec<String>,
    Vec<String>,
) {
    use futures_util::StreamExt;
    let bus = zbus::Connection::system().await.unwrap();
    let proxy = zbus::Proxy::new(
        &bus,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
    )
    .await
    .unwrap();
    let mut new = proxy.receive_signal("NewConnection").await.unwrap();
    let mut removed = proxy.receive_signal("ConnectionRemoved").await.unwrap();
    let result = nm.up(&TunnelProfile::Stealth(profile)).await;
    let path = |m: zbus::Message| {
        m.body()
            .deserialize::<zbus::OwnedObjectPath>()
            .unwrap()
            .to_string()
    };
    let (mut added, mut gone) = (vec![], vec![]);
    loop {
        tokio::select! {
            Some(m) = new.next() => added.push(path(m)),
            Some(m) = removed.next() => gone.push(path(m)),
            () = tokio::time::sleep(Duration::from_secs(2)) => break,
        }
    }
    (result, added, gone)
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn failed_stealth_up_deletes_the_profile_it_added() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;
    // A link of that name that is not the plugin's: the activation cannot
    // create the tunnel device. The profile exists by then, with the right owner.
    let _ = sh("sudo ip link del velia0");
    sh_ok("sudo ip link add velia0 type dummy");
    let (profile, _, _) = stealth(
        "CH#2",
        ProtunPorts {
            udp: vec![51820],
            tcp: vec![],
            tls: vec![],
        },
    );
    let (result, added, gone) = up_watched(&nm, profile).await;
    let left = has_connection("Velia CH#2");
    if let Ok(handle) = &result {
        let _ = nm.down(handle).await;
    }
    let _ = sh("sudo ip link del velia0");
    delete_velia_profiles();

    assert!(
        matches!(
            result,
            Err(NetError::ActivationFailed { .. } | NetError::Timeout)
        ),
        "up must fail on a taken interface name: {result:?}"
    );
    assert_eq!(added.len(), 1, "added: {added:?}");
    assert_eq!(gone, added, "the profile that was added was not removed");
    assert!(!left, "the profile is still there");
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn protun_udp_profile_carries_traffic() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;
    let (profile, private_key, public) = stealth(
        "CH#1",
        ProtunPorts {
            udp: vec![51820],
            tcp: vec![],
            tls: vec![],
        },
    );
    // The peer must know the client before the plugin shakes hands.
    sh_ok(&format!(
        "sudo ip netns exec velia-peer wg set wg-peer peer {public} allowed-ips 10.2.0.2/32"
    ));
    let handle = nm.up(&TunnelProfile::Stealth(profile)).await.expect("up");
    let after_down = std::cell::RefCell::new(None);
    cleanup_after(
        async {
            assert!(sh("ip link show velia0").status.success(), "no velia0");
            assert!(
                becomes(20, || sh("ping -c 3 -W 2 10.2.0.1").status.success()),
                "no ping through the tunnel"
            );
            assert_eq!(handle.conn_type, "vpn");
            assert_eq!(handle.vpn_service.as_deref(), Some(PROTUN_SERVICE));
            assert_eq!(handle.protocol(), "stealth");
            let path = handle.settings.as_str();
            let (count, secret) = secrets_digest(path, "vpn");
            assert_eq!(count, 1, "the private key is not among the secrets");

            // The expiry of a live Stealth profile changes with `Update2` in memory.
            nm.set_certificate_expires(&handle, 4_102_444_800)
                .await
                .expect("set_certificate_expires");
            let renewed = nm
                .find_existing()
                .await
                .unwrap()
                .map(|h| h.certificate_expires);
            assert_eq!(renewed, Some(Some(4_102_444_800)));
            let flags = connection_flags(path);
            assert!(flags & 0x1 != 0, "profile not unsaved: flags {flags:#x}");
            // NetworkManager kept the secret it had.
            assert_eq!(secrets_digest(path, "vpn"), (count, secret));
            assert!(
                sh("ping -c 3 -W 2 10.2.0.1").status.success(),
                "the tunnel broke after the expiry update"
            );
            let dns = sh_ok("resolvectl dns velia0");
            assert!(dns.contains("10.2.0.1"), "dns: {dns}");
            let leak = grep_key(&private_key, "/etc/NetworkManager /var/lib/NetworkManager");
            assert_eq!(
                leak.status.code(),
                Some(1),
                "private key found on disk: {}",
                String::from_utf8_lossy(&leak.stdout)
            );
        },
        async {
            // Recorded before the fallback delete, so `down` is what is judged.
            let down = nm.down(&handle).await;
            let left = has_connection("Velia CH#1");
            let found = nm.find_existing().await;
            let leak = grep_key(&private_key, "/run/NetworkManager");
            delete_velia_profiles();
            *after_down.borrow_mut() = Some((down, left, found, leak.status.code()));
        },
    )
    .await;

    let (down, left, found, leak_run) = after_down.into_inner().expect("cleanup ran");
    down.expect("down");
    assert!(!left, "the profile is still there after down");
    assert!(found.unwrap().is_none());
    assert_eq!(leak_run, Some(1), "private key left in /run/NetworkManager");
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn sweep_keeps_an_active_stealth_tunnel() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;
    let (profile, _, public) = stealth(
        "CH#1",
        ProtunPorts {
            udp: vec![51820],
            tcp: vec![],
            tls: vec![],
        },
    );
    sh_ok(&format!(
        "sudo ip netns exec velia-peer wg set wg-peer peer {public} allowed-ips 10.2.0.2/32"
    ));
    let handle = nm.up(&TunnelProfile::Stealth(profile)).await.expect("up");
    cleanup_after(
        async {
            assert_eq!(nm.sweep().await.expect("sweep"), 0);
            assert!(has_connection("Velia CH#1"), "the active profile was swept");
            let found = nm.find_existing().await.unwrap().expect("tunnel found");
            assert_eq!(found.active_connection, handle.active_connection);
        },
        async {
            let _ = nm.down(&handle).await;
            delete_velia_profiles();
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn leftover_profiles_are_swept() {
    vm_only();
    let nm = NetworkManagerTunnel::system("velia".into()).await.unwrap();
    clean(&nm).await;

    // An inactive in-memory Stealth profile, as a crashed daemon leaves it.
    let (profile, _, _) = stealth(
        "CH#9",
        ProtunPorts {
            udp: vec![],
            tcp: vec![],
            tls: vec![443],
        },
    );
    let settings = stealth_settings(&profile);
    let bus = zbus::Connection::system().await.unwrap();
    bus.call_method(
        Some("org.freedesktop.NetworkManager"),
        "/org/freedesktop/NetworkManager/Settings",
        Some("org.freedesktop.NetworkManager.Settings"),
        "AddConnection2",
        &(
            settings.as_dict(),
            0x2u32 | 0x20,
            HashMap::<&str, Variant<'_>>::new(),
        ),
    )
    .await
    .expect("AddConnection2");

    // Profiles that are not Velia's: another VPN plugin, and the decoy ProtonVPN.
    let added = sh_ok(
        "nmcli connection add type vpn vpn-type openvpn con-name 'Velia work' ifname velia0 save no",
    );
    let decoy = sh_ok(
        "nmcli connection add type wireguard con-name ProtonVPN ifname proton0 connection.autoconnect no save no ipv4.method disabled ipv6.method disabled",
    );
    let uuid_in = |text: &str| -> String {
        let start = text.find('(').expect("uuid in nmcli output") + 1;
        text[start..text[start..].find(')').unwrap() + start].to_owned()
    };
    let (work, proton) = (uuid_in(&added), uuid_in(&decoy));

    let swept = nm.sweep().await;
    let after = connections();
    sh_ok(&format!("nmcli connection delete uuid {work}"));
    sh_ok(&format!("nmcli connection delete uuid {proton}"));
    delete_velia_profiles();

    assert_eq!(swept.expect("sweep"), 1);
    assert!(!after.iter().any(|(name, _)| name == "Velia CH#9"));
    assert!(after.contains(&("Velia work".to_owned(), work)));
    assert!(after.contains(&("ProtonVPN".to_owned(), proton)));
}

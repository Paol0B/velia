//! The Wi-Fi network of the primary connection, read from a fake
//! NetworkManager on a private bus: never the host's.

use std::time::Duration;

use futures_util::StreamExt;
use velia_net::wifi::{WifiInfo, changes, primary_wifi};
use velia_testkit::{FakeNmWifi, PrivateBus};

#[tokio::test]
async fn primary_wifi_from_a_fake_nm() {
    let bus = PrivateBus::start().expect("private bus");
    let nm_conn = bus.connect().await.expect("fake NetworkManager connection");
    let nm = FakeNmWifi::serve(&nm_conn)
        .await
        .expect("fake NetworkManager");
    let system = bus.connect().await.expect("client connection");

    assert_eq!(primary_wifi(&system).await.unwrap(), None);
    let mut changed = Box::pin(changes(&system));
    // The first item: the subscription is in place.
    tokio::time::timeout(Duration::from_secs(5), changed.next())
        .await
        .expect("subscribed within 5 s");

    nm.set_wifi(b"Casa", true).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), changed.next())
        .await
        .expect("a change within 5 s");
    assert_eq!(
        primary_wifi(&system).await.unwrap(),
        Some(WifiInfo {
            ssid: b"Casa".to_vec(),
            secure: true
        })
    );

    nm.set_access_point(b"Cafe", false).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), changed.next())
        .await
        .expect("a change within 5 s");
    assert_eq!(
        primary_wifi(&system).await.unwrap(),
        Some(WifiInfo {
            ssid: b"Cafe".to_vec(),
            secure: false
        })
    );

    nm.set_wired().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), changed.next())
        .await
        .expect("a change within 5 s");
    assert_eq!(primary_wifi(&system).await.unwrap(), None);
}

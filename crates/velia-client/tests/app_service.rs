//! The app's `App1` service on a private bus.

use std::sync::{Arc, Mutex};

use velia_client::app_service::{Claim, claim};
use velia_dbus::app::App1Proxy;
use velia_testkit::PrivateBus;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_claim_serves_and_second_is_already_running() {
    let bus = PrivateBus::start().unwrap();
    let modes = Arc::new(Mutex::new(Vec::<String>::new()));
    let quits = Arc::new(Mutex::new(0));
    let first = bus.connect().await.unwrap();
    let (seen, quit) = (modes.clone(), quits.clone());
    let claimed = claim(
        &first,
        Arc::new(move |mode| seen.lock().unwrap().push(mode.to_string())),
        Arc::new(move || *quit.lock().unwrap() += 1),
    )
    .await
    .unwrap();
    assert!(matches!(claimed, Claim::Owner(_)));

    let second = bus.connect().await.unwrap();
    let again = claim(&second, Arc::new(|_| {}), Arc::new(|| {}))
        .await
        .unwrap();
    assert!(matches!(again, Claim::AlreadyRunning));

    let app = App1Proxy::new(&second).await.unwrap();
    app.activate("compact").await.unwrap();
    app.activate("main").await.unwrap();
    let refused = app.activate("sideways").await.unwrap_err();
    // org.freedesktop.DBus.Error.InvalidArgs, which zbus knows.
    assert!(
        matches!(&refused, zbus::Error::FDO(e) if matches!(**e, zbus::fdo::Error::InvalidArgs(_))),
        "{refused:?}"
    );
    app.quit().await.unwrap();
    assert_eq!(*modes.lock().unwrap(), ["compact", "main"]);
    assert_eq!(*quits.lock().unwrap(), 1);
}

use std::fmt::Write;
use std::time::{Duration, Instant};

use velia_core::ServerList;

#[test]
fn parse_speed() {
    if cfg!(debug_assertions) {
        println!("skipped: run with --release");
        return;
    }
    let mut body = String::from(r#"{"Code":1000,"LogicalServers":["#);
    for i in 0..15_000 {
        if i > 0 {
            body.push(',');
        }
        write!(
            body,
            r#"{{"ID":"id-{i}","Name":"CH#{i}","EntryCountry":"CH","ExitCountry":"CH","City":"Zurich","Tier":2,"Features":4,"Load":{},"Score":{}.5,"Status":1,"Servers":[{{"ID":"p{i}","EntryIP":"203.0.{}.{}","Domain":"node-{i}.example.net","Label":"","X25519PublicKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","Status":1}}]}}"#,
            i % 100,
            i % 7,
            (i / 256) % 256,
            i % 256
        )
        .unwrap();
    }
    body.push_str("]}");

    let start = Instant::now();
    let list = ServerList::from_api_json(body.as_bytes()).unwrap();
    let elapsed = start.elapsed();
    println!("parsed {} servers in {elapsed:?}", list.servers.len());
    assert_eq!(list.servers.len(), 15_000);
    assert!(elapsed < Duration::from_millis(100), "{elapsed:?}");
}

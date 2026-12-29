//! The headless QML tests (Qt Quick Test) of `tests/qml/tst_*.qml`, against
//! the fake daemon on a private bus. Arguments after `--` go to Qt Quick
//! Test, for example `cargo test -p velia --features qml-tests --test qml --
//! tst_bridge`.

fn main() {
    std::process::exit(velia::testing::run_qml_tests(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/qml"),
        std::env::args().skip(1).collect(),
    ));
}

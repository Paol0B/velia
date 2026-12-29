//! `velia_testkit::FakeHelper` as the daemon's `Helper`.

use std::sync::Arc;

use velia_daemon::{Applied, BoxFuture, Helper, HelperPolicy};
use velia_dbus::helper::HelperError;
use velia_testkit::{FakeApplied, FakeHelper};

pub struct TestHelper(pub Arc<FakeHelper>);

fn applied(fake: FakeApplied) -> Applied {
    Applied {
        blocking: fake.blocking,
        ipv6_blocked: fake.ipv6_blocked,
        split: fake.split,
        api_exception: fake.api_exception,
        boot_failed: fake.boot_failed,
        boot_blocked: fake.boot_blocked,
    }
}

impl Helper for TestHelper {
    fn apply(&self, policy: HelperPolicy) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move { self.0.apply(policy.into_policy()).await.map(applied) })
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), HelperError>> {
        Box::pin(async move { self.0.disable_kill_switch().await })
    }

    fn state(&self) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move { self.0.state().await.map(applied) })
    }

    fn appeared(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.0.appeared().await })
    }

    fn recovered(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.0.recovered().await })
    }
}

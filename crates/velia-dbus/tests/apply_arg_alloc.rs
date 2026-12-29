//! Reading `Apply`'s argument allocates within a
//! fixed bound whatever the message holds, before any rule refuses it. A
//! counting allocator measures the peak of the heap during the read only:
//! a read that copied the value, or the key, before refusing it would show
//! the size of the message here.
//!
//! One test in this binary, so that no other thread allocates meanwhile.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::ser::{Serialize, SerializeMap, Serializer};
use velia_dbus::helper::{ApplyArg, Policy, keys};
use zbus::Variant;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
        PEAK.fetch_max(live, Ordering::SeqCst);
        // SAFETY: the layout is passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most the read may allocate above what was live before it: a policy
/// at its limits is about 35 KiB of strings.
const BOUND: usize = 64 * 1024;

/// An `a{sv}` written entry by entry.
struct RawDict(Vec<(String, Variant<'static>)>);

impl Serialize for RawDict {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl zbus::Type for RawDict {
    const SIGNATURE: &'static zbus::Signature =
        <std::collections::HashMap<String, zbus::OwnedVariant> as zbus::Type>::SIGNATURE;
}

/// The extra heap the read of `entries` took at its peak.
fn peak_of_read(entries: Vec<(String, Variant<'static>)>) -> usize {
    use zbus::wire::{LE, serialized::Context, to_bytes};
    let bytes = to_bytes(Context::new(LE, 0), &RawDict(entries)).expect("serialize");
    let before = LIVE.load(Ordering::SeqCst);
    PEAK.store(before, Ordering::SeqCst);
    let read = bytes.deserialize::<ApplyArg>();
    let peak = PEAK.load(Ordering::SeqCst) - before;
    drop(read);
    peak
}

fn off_with(key: &str, value: Variant<'static>) -> Vec<(String, Variant<'static>)> {
    let mut entries: Vec<(String, Variant<'static>)> = Policy::off()
        .to_dict()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .filter(|(k, _)| k != key)
        .collect();
    entries.push((key.to_string(), value));
    entries
}

#[test]
fn reading_allocates_within_a_bound_whatever_the_message() {
    let mib = 1 << 20;
    let cases = [
        (
            "a known key's value of another type",
            off_with(keys::SPLIT_APPS, Variant::from(vec![0u8; mib])),
        ),
        (
            "a list far past its limit",
            off_with(
                keys::SPLIT_APPS,
                Variant::from(vec!["a".to_string(); 1 << 16]),
            ),
        ),
        (
            "a string far past its limit",
            off_with(keys::SPLIT_MODE, Variant::from("a".repeat(mib))),
        ),
        (
            "an unknown key of 1 MiB",
            off_with(&"k".repeat(mib), Variant::from(true)),
        ),
    ];
    for (what, entries) in cases {
        let peak = peak_of_read(entries);
        assert!(peak < BOUND, "{what}: the read took {peak} bytes");
    }
}

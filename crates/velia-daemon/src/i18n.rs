//! The daemon's translatable texts: gettext catalogues read by the
//! `.mo` reader of `velia-core`, without Qt. English is the source
//! language, so `t!("Connect")` is `Connect` until a catalogue says
//! otherwise. [`init`] installs the catalogue once, at start; the language
//! is `Config::language`.
//!
//! `t!` and `tn!` are the keywords `xgettext` extracts the texts with
//! (`--keyword=t --keyword=tn:1,2`). Placeholders are `%1`..`%9`; in `tn!`
//! `%1` is the number.

use std::sync::RwLock;

use velia_core::i18n::{Catalog, fill};

use crate::Config;

/// The catalogue built from `po/it/velia-daemon.po`.
const ITALIAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/it.mo"));

static CATALOG: RwLock<Option<Catalog>> = RwLock::new(None);

/// Installs the catalogue the texts are translated with; `None` for
/// English. Called once at start; a later call replaces it.
pub fn init(catalog: Option<Catalog>) {
    *CATALOG
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = catalog;
}

/// The built-in catalogue for the language of `config`, `None` for English
/// and for a language without one.
pub fn catalog_for(config: &Config) -> Option<Catalog> {
    let bytes = match config.base_language().as_str() {
        "it" => ITALIAN,
        _ => return None,
    };
    match Catalog::parse(bytes) {
        Ok(catalog) => Some(catalog),
        Err(e) => {
            tracing::warn!("the built-in translation is not used: {e}");
            None
        }
    }
}

fn catalog<T>(use_it: impl FnOnce(Option<&Catalog>) -> T) -> T {
    use_it(
        CATALOG
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref(),
    )
}

#[doc(hidden)]
pub fn translate(msgid: &'static str, args: &[&str]) -> String {
    let text = catalog(|catalog| catalog.map_or(msgid, |c| c.get(msgid)).to_string());
    fill(&text, args)
}

#[doc(hidden)]
pub fn translate_plural(
    singular: &'static str,
    plural: &'static str,
    n: u64,
    args: &[&str],
) -> String {
    let text = catalog(|catalog| match catalog {
        Some(c) => c.get_plural(singular, plural, n).to_string(),
        None if n == 1 => singular.to_string(),
        None => plural.to_string(),
    });
    let n = n.to_string();
    let mut all = vec![n.as_str()];
    all.extend_from_slice(args);
    fill(&text, &all)
}

/// A translated text, as a `String`: `t!("Connect")`, or with `%1`..`%9`
/// filled from the arguments, `t!("Connected to %1.", server)`.
#[doc(hidden)]
#[macro_export]
macro_rules! t {
    ($text:literal) => {
        $crate::i18n::translate($text, &[])
    };
    ($text:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::translate($text, &[$(&*$crate::i18n::to_text(&$arg)),+])
    };
}

/// A translated text with a plural: `tn!("%1 server", "%1 servers", n)`,
/// where `%1` is `n`, and `%2`.. the arguments after it.
#[doc(hidden)]
#[macro_export]
macro_rules! tn {
    ($singular:literal, $plural:literal, $n:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::translate_plural(
            $singular,
            $plural,
            $n,
            &[$(&*$crate::i18n::to_text(&$arg)),*],
        )
    };
}

#[doc(hidden)]
pub fn to_text(value: &impl ToString) -> String {
    value.to_string()
}

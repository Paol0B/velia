//! The translatable texts: gettext catalogues embedded in the program and
//! read by `velia-core`, as in the daemon. English is the source language.
//!
//! `t!` and `tn!` are the keywords `xgettext` extracts the texts with
//! (`--keyword=t --keyword=tn:1,2`). Placeholders are `%1`..`%9`; in `tn!`
//! `%1` is the number.

use std::sync::OnceLock;

use velia_core::i18n::{Catalog, fill, pick_language};

/// The catalogue built from `po/it/velia-gtk.po`.
const ITALIAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/it.mo"));

/// The language of the user among those Velia has; `None` for English.
pub fn language() -> Option<String> {
    pick_language(&|name| std::env::var(name).ok(), &["it"])
}

fn catalog() -> Option<&'static Catalog> {
    static CATALOG: OnceLock<Option<Catalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| match language()?.as_str() {
            "it" => Catalog::parse(ITALIAN).ok(),
            _ => None,
        })
        .as_ref()
}

#[doc(hidden)]
pub fn translate(msgid: &'static str, args: &[&str]) -> String {
    fill(catalog().map_or(msgid, |c| c.get(msgid)), args)
}

#[doc(hidden)]
pub fn translate_plural(
    singular: &'static str,
    plural: &'static str,
    n: u64,
    args: &[&str],
) -> String {
    let text = match catalog() {
        Some(c) => c.get_plural(singular, plural, n),
        None if n == 1 => singular,
        None => plural,
    };
    let n = n.to_string();
    let mut all = vec![n.as_str()];
    all.extend_from_slice(args);
    fill(text, &all)
}

/// A translated text: `t!("Connect")`, or with `%1`..`%9` filled from the
/// arguments, `t!("Connect to %1", country)`.
#[macro_export]
macro_rules! t {
    ($text:literal) => {
        $crate::i18n::translate($text, &[])
    };
    ($text:literal, $($arg:expr),+ $(,)?) => {
        $crate::i18n::translate($text, &[$(&*$arg.to_string()),+])
    };
}

/// A translated text with a plural: `tn!("%1 server", "%1 servers", n)`.
#[macro_export]
macro_rules! tn {
    ($singular:literal, $plural:literal, $n:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::translate_plural($singular, $plural, u64::from($n), &[$(&*$arg.to_string()),*])
    };
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// The first argument of every `t!` and `tn!` in the sources under `dir`.
    fn texts(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                texts(&path, found);
                continue;
            }
            // This file only talks about the macros.
            if path.ends_with("i18n.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            for (at, call) in source
                .match_indices("t!(")
                .chain(source.match_indices("tn!("))
            {
                // Not the end of `format!(`.
                if source[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let after = &source[at + call.len()..];
                if let Some(literal) = after.trim_start().strip_prefix('"') {
                    let end = literal.find('"').unwrap();
                    found.push(literal[..end].to_string());
                }
            }
        }
    }

    #[test]
    fn every_text_is_in_italian() {
        let italian = Catalog::parse(ITALIAN).unwrap();
        let known: std::collections::HashSet<&str> = italian
            .entries()
            .map(|(msgid, _)| msgid.split('\0').next().unwrap_or(msgid))
            .collect();
        let mut found = Vec::new();
        texts(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        assert!(found.len() > 300, "{} texts", found.len());
        let missing: Vec<&String> = found
            .iter()
            .filter(|text| !known.contains(text.as_str()))
            .collect();
        assert!(missing.is_empty(), "{missing:#?}");
    }
}

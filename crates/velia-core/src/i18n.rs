//! Gettext catalogues without Qt: a reader of the binary `.mo` files
//! `msgfmt` writes, the choice of the language from the environment, and the
//! `%1`..`%9` placeholders of KDE. The daemon uses it for the texts it shows
//! (notifications, the tray); the app has KI18n.
//!
//! English is the source language: a message without a translation is its
//! `msgid`. Only the two plural forms of English and Italian are read
//! (`n != 1`); a catalogue with fewer forms falls back to the source text.

use std::collections::HashMap;

/// Separates a context from its message in a `.mo` key.
const CONTEXT_SEPARATOR: char = '\u{4}';
/// Separates the singular from the plural in a `.mo` key, and the forms of
/// a translation.
const PLURAL_SEPARATOR: char = '\0';

const MAGIC: u32 = 0x9504_12de;
/// The only format revision `msgfmt` writes: major 0 (minor is ignored).
const MAX_MAJOR_REVISION: u32 = 0;

/// Why a `.mo` file was refused.
#[derive(Debug)]
pub struct MoError(pub &'static str);

impl std::fmt::Display for MoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not a valid .mo file: {}", self.0)
    }
}

impl std::error::Error for MoError {}

/// The messages of one `.mo` file, by their original text: a context is in
/// front of it after U+0004, a plural form after it behind U+0000.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    messages: HashMap<String, String>,
}

impl Catalog {
    /// Reads a `.mo` file, little or big endian. Every offset and length is
    /// checked against the file: a bad file is an error, never a panic.
    pub fn parse(mo: &[u8]) -> Result<Catalog, MoError> {
        let magic = mo.get(..4).ok_or(MoError("shorter than the header"))?;
        let big_endian = if magic == MAGIC.to_le_bytes() {
            false
        } else if magic == MAGIC.to_be_bytes() {
            true
        } else {
            return Err(MoError("wrong magic number"));
        };
        let word = |at: usize| -> Result<u32, MoError> {
            let bytes: [u8; 4] = mo
                .get(at..at.checked_add(4).ok_or(MoError("offset overflow"))?)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(MoError("shorter than the header"))?;
            Ok(if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            })
        };
        if word(4)? >> 16 > MAX_MAJOR_REVISION {
            return Err(MoError("unknown revision"));
        }
        let count = usize::try_from(word(8)?).map_err(|_| MoError("too many messages"))?;
        let originals = usize::try_from(word(12)?).map_err(|_| MoError("offset out of range"))?;
        let translations =
            usize::try_from(word(16)?).map_err(|_| MoError("offset out of range"))?;
        // Two tables of `count` (length, offset) pairs must fit in the file.
        let table_size = count.checked_mul(8).ok_or(MoError("too many messages"))?;
        for table in [originals, translations] {
            let end = table
                .checked_add(table_size)
                .ok_or(MoError("offset overflow"))?;
            if end > mo.len() {
                return Err(MoError("a table is outside the file"));
            }
        }
        let string = |table: usize, index: usize| -> Result<&str, MoError> {
            let entry = table + index * 8;
            let length = usize::try_from(word(entry)?).map_err(|_| MoError("bad length"))?;
            let offset = usize::try_from(word(entry + 4)?).map_err(|_| MoError("bad offset"))?;
            let end = offset
                .checked_add(length)
                .ok_or(MoError("offset overflow"))?;
            let bytes = mo
                .get(offset..end)
                .ok_or(MoError("a string is outside the file"))?;
            std::str::from_utf8(bytes).map_err(|_| MoError("a string is not UTF-8"))
        };
        let mut messages = HashMap::with_capacity(count);
        for index in 0..count {
            let original = string(originals, index)?;
            let translation = string(translations, index)?;
            messages.insert(original.to_string(), translation.to_string());
        }
        Ok(Catalog { messages })
    }

    /// The translation of `msgid`, or `msgid` when there is none or it is
    /// empty.
    pub fn get<'a>(&'a self, msgid: &'a str) -> &'a str {
        self.messages
            .get(msgid)
            .map(String::as_str)
            .filter(|text| !text.is_empty())
            .unwrap_or(msgid)
    }

    /// As [`Catalog::get`] for a message with a context (`msgctxt`).
    pub fn get_context<'a>(&'a self, context: &str, msgid: &'a str) -> &'a str {
        let key = format!("{context}{CONTEXT_SEPARATOR}{msgid}");
        self.messages
            .get(&key)
            .map(String::as_str)
            .filter(|text| !text.is_empty())
            .unwrap_or(msgid)
    }

    /// The form for `n` of a message with a plural: the first for 1, the
    /// second for any other number. The source text of the same form when
    /// there is no translation.
    pub fn get_plural<'a>(&'a self, singular: &'a str, plural: &'a str, n: u64) -> &'a str {
        let form = usize::from(n != 1);
        let source = if form == 0 { singular } else { plural };
        let key = format!("{singular}{PLURAL_SEPARATOR}{plural}");
        self.messages
            .get(&key)
            .and_then(|forms| forms.split(PLURAL_SEPARATOR).nth(form))
            .filter(|text| !text.is_empty())
            .unwrap_or(source)
    }

    /// Every message as `(original, translation)`, the catalogue's header
    /// (the empty original) left out. The original of a message with a
    /// context or a plural holds U+0004 or U+0000.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.messages
            .iter()
            .filter(|(original, _)| !original.is_empty())
            .map(|(original, translation)| (original.as_str(), translation.as_str()))
    }
}

/// The language to translate into, among `available` (such as `["it"]`), or
/// `None` for English. The first of `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` and
/// `LANG` that is set and not empty gives the preferences, `LANGUAGE`
/// holding a colon list: the first of them that is available wins, and
/// English (`en`, `C`, `POSIX`) before it ends the search. A value such as
/// `it_IT.UTF-8@euro` is `it`.
pub fn pick_language(var: &dyn Fn(&str) -> Option<String>, available: &[&str]) -> Option<String> {
    let value = ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(var)
        .find(|value| !value.is_empty())?;
    for entry in value.split(':') {
        let base = entry
            .split(['.', '@', '_', '-'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if base.is_empty() {
            continue;
        }
        if base == "c" || base == "posix" || base == "en" {
            return None;
        }
        if let Some(found) = available
            .iter()
            .find(|name| name.eq_ignore_ascii_case(&base))
        {
            return Some((*found).to_string());
        }
    }
    None
}

/// `text` with `%1`..`%9` replaced by `args[0]`..`args[8]`, as KDE's
/// `i18n` does; `%%` is a `%`. A placeholder without an argument, and any
/// other `%`, stays as it is.
pub fn fill(text: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('%') => {
                chars.next();
                out.push('%');
            }
            Some(digit @ '1'..='9') => {
                let index = digit as usize - '1' as usize;
                match args.get(index) {
                    Some(arg) => {
                        chars.next();
                        out.push_str(arg);
                    }
                    None => out.push('%'),
                }
            }
            _ => out.push('%'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    const SAMPLE: &[u8] = include_bytes!("../tests/data/sample-it.mo");

    fn sample() -> Catalog {
        Catalog::parse(SAMPLE).expect("the sample parses")
    }

    #[test]
    fn parses_msgfmt_output() {
        let catalog = sample();
        assert_eq!(catalog.get("Connect"), "Connetti");
        assert_eq!(catalog.get_context("menu", "Open"), "Apri (menu)");
        assert_eq!(catalog.get("Open"), "Apri");
        assert_eq!(
            catalog.get_plural("%1 server", "%1 servers", 1),
            "%1 server uno"
        );
        assert_eq!(
            catalog.get_plural("%1 server", "%1 servers", 2),
            "%1 server molti"
        );
        assert_eq!(
            catalog.get_plural("%1 server", "%1 servers", 0),
            "%1 server molti"
        );
    }

    #[test]
    fn big_endian_files_parse_too() {
        // The same file with every 32-bit word of the header and the tables
        // swapped.
        let mut swapped = SAMPLE.to_vec();
        let count = u32::from_le_bytes(SAMPLE[8..12].try_into().unwrap()) as usize;
        let originals = u32::from_le_bytes(SAMPLE[12..16].try_into().unwrap()) as usize;
        let translations = u32::from_le_bytes(SAMPLE[16..20].try_into().unwrap()) as usize;
        let mut words: Vec<usize> = (0..7).map(|i| i * 4).collect();
        for table in [originals, translations] {
            words.extend((0..count * 2).map(|i| table + i * 4));
        }
        for at in words {
            swapped[at..at + 4].reverse();
        }
        assert_eq!(Catalog::parse(&swapped).unwrap(), sample());
    }

    #[test]
    fn missing_is_msgid() {
        let catalog = sample();
        assert_eq!(catalog.get("Never translated"), "Never translated");
        assert_eq!(catalog.get_context("menu", "Never"), "Never");
        assert_eq!(catalog.get_context("other", "Open"), "Open");
        // In the .po with an empty msgstr.
        assert_eq!(catalog.get("Disconnect"), "Disconnect");
        assert_eq!(catalog.get_plural("%1 cat", "%1 cats", 1), "%1 cat");
        assert_eq!(catalog.get_plural("%1 cat", "%1 cats", 3), "%1 cats");
        assert_eq!(Catalog::default().get("x"), "x");
    }

    #[test]
    fn bad_files_are_errors() {
        assert!(Catalog::parse(&[]).is_err());
        assert!(Catalog::parse(&SAMPLE[..10]).is_err());
        assert!(Catalog::parse(&SAMPLE[..SAMPLE.len() - 20]).is_err());
        let mut wrong_magic = SAMPLE.to_vec();
        wrong_magic[0] ^= 0xff;
        assert!(Catalog::parse(&wrong_magic).is_err());
        // An offset of a table outside the file.
        let mut outside = SAMPLE.to_vec();
        outside[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Catalog::parse(&outside).is_err());
        // A count that no file of this size can hold.
        let mut many = SAMPLE.to_vec();
        many[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Catalog::parse(&many).is_err());
        // The first string pointing outside the file.
        let originals = u32::from_le_bytes(SAMPLE[12..16].try_into().unwrap()) as usize;
        let mut far = SAMPLE.to_vec();
        far[originals + 4..originals + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Catalog::parse(&far).is_err());
        // A string that is not UTF-8.
        let mut not_utf8 = SAMPLE.to_vec();
        let translations = u32::from_le_bytes(SAMPLE[16..20].try_into().unwrap()) as usize;
        let at = u32::from_le_bytes(
            SAMPLE[translations + 4..translations + 8]
                .try_into()
                .unwrap(),
        ) as usize;
        not_utf8[at] = 0xff;
        assert!(Catalog::parse(&not_utf8).is_err());
    }

    #[test]
    fn random_files_never_panic() {
        let mut rng = StdRng::seed_from_u64(5);
        for round in 0..1000 {
            let file: Vec<u8> = if round % 2 == 0 {
                // Noise behind a valid magic number.
                let length = rng.random_range(0..200usize);
                let mut file = MAGIC.to_le_bytes().to_vec();
                file.extend((0..length).map(|_| rng.random::<u8>()));
                file
            } else {
                // The sample with a few bytes changed or the end cut off.
                let mut file = SAMPLE.to_vec();
                for _ in 0..rng.random_range(1..6usize) {
                    let at = rng.random_range(0..file.len());
                    file[at] = rng.random::<u8>();
                }
                file.truncate(rng.random_range(0..=file.len()));
                file
            };
            let _ = Catalog::parse(&file);
        }
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        }
    }

    #[test]
    fn language_order() {
        let available = ["it"];
        let pick = |pairs: &[(&str, &str)]| pick_language(&env(pairs), &available);
        assert_eq!(
            pick(&[("LANGUAGE", "it:en"), ("LANG", "en_US.UTF-8")]),
            Some("it".to_string())
        );
        assert_eq!(pick(&[("LANG", "it_IT.UTF-8")]), Some("it".to_string()));
        assert_eq!(
            pick(&[("LC_ALL", "it_IT@euro"), ("LANG", "de")]),
            Some("it".to_string())
        );
        assert_eq!(pick(&[("LANGUAGE", "de:it")]), Some("it".to_string()));
        // The first variable that is set decides.
        assert_eq!(pick(&[("LC_MESSAGES", "de_DE"), ("LANG", "it_IT")]), None);
        assert_eq!(
            pick(&[("LANGUAGE", ""), ("LANG", "it_IT")]),
            Some("it".to_string())
        );
        // English first ends the search.
        assert_eq!(pick(&[("LANGUAGE", "en:it")]), None);
        assert_eq!(pick(&[("LANG", "C")]), None);
        assert_eq!(pick(&[("LANG", "C.UTF-8")]), None);
        assert_eq!(pick(&[("LANG", "POSIX")]), None);
        assert_eq!(pick(&[]), None);
        // Not among the available languages.
        assert_eq!(pick(&[("LANG", "fr_FR.UTF-8")]), None);
    }

    #[test]
    fn fill_args() {
        assert_eq!(fill("%1 of %2", &["3", "7"]), "3 of 7");
        assert_eq!(fill("%2 %1 %2", &["a", "b"]), "b a b");
        assert_eq!(fill("%%1", &["x"]), "%1");
        assert_eq!(fill("100%%", &[]), "100%");
        // Without the argument, or not a placeholder: as written.
        assert_eq!(fill("%1 and %3", &["a"]), "a and %3");
        assert_eq!(fill("50% off, %", &[]), "50% off, %");
        assert_eq!(fill("%0 %a", &["x"]), "%0 %a");
        // An argument is never read as a placeholder.
        assert_eq!(fill("%1 %2", &["%2", "b"]), "%2 b");
    }

    #[test]
    fn entries_list_every_message() {
        let catalog = sample();
        let mut entries: Vec<(&str, &str)> = catalog.entries().collect();
        entries.sort_unstable();
        assert_eq!(
            entries,
            [
                ("%1 server\0%1 servers", "%1 server uno\0%1 server molti"),
                ("Connect", "Connetti"),
                ("Open", "Apri"),
                ("menu\u{4}Open", "Apri (menu)"),
            ]
        );
    }
}

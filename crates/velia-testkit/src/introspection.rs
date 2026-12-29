//! Reads the members of one interface from introspection XML, for the
//! tests that compare a served object with its contract
//! (`introspection_matches_contract`).

use std::collections::{BTreeMap, HashMap};

/// The members of one interface in introspection data.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Members {
    /// Method name to its arguments, in order: name, type, direction.
    pub methods: BTreeMap<String, Vec<(String, String, String)>>,
    /// Property name to its type and access.
    pub properties: BTreeMap<String, (String, String)>,
    /// Signal name to its arguments, in order: name and type.
    pub signals: BTreeMap<String, Vec<(String, String)>>,
}

/// Reads the members of `interface` from introspection XML. Enough XML for
/// introspection data: tags, quoted attributes, comments and a doctype.
/// The same reader as `velia-daemon`'s `introspection_matches_contract`.
pub fn members(xml: &str, interface: &str) -> Members {
    let mut members = Members::default();
    let mut inside = false;
    let mut method: Option<String> = None;
    let mut signal: Option<String> = None;
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        if let Some(comment) = rest.strip_prefix("!--") {
            let end = comment.find("-->").expect("end of a comment");
            rest = &comment[end + 3..];
            continue;
        }
        let end = rest.find('>').expect("end of a tag");
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if tag.starts_with('!') || tag.starts_with('?') {
            continue;
        }
        let closing = tag.starts_with('/');
        let self_closing = tag.ends_with('/');
        let body = tag.trim_start_matches('/').trim_end_matches('/').trim();
        let (name, attributes) = body.split_once(char::is_whitespace).unwrap_or((body, ""));
        let attributes = attributes_of(attributes);
        // A missing attribute reads as empty, and shows in the comparison.
        let attribute = |key: &str| attributes.get(key).cloned().unwrap_or_default();
        match (name, closing) {
            ("interface", false) => {
                inside = attributes.get("name").map(String::as_str) == Some(interface);
            }
            ("interface", true) => inside = false,
            ("method", false) if inside => {
                let method_name = attribute("name");
                members.methods.insert(method_name.clone(), Vec::new());
                method = (!self_closing).then_some(method_name);
            }
            ("method", true) => method = None,
            ("signal", false) if inside => {
                let signal_name = attribute("name");
                members.signals.insert(signal_name.clone(), Vec::new());
                signal = (!self_closing).then_some(signal_name);
            }
            ("signal", true) => signal = None,
            ("arg", false) if inside => {
                if let Some(signal) = &signal {
                    members
                        .signals
                        .get_mut(signal)
                        .expect("the signal was read")
                        .push((attribute("name"), attribute("type")));
                } else if let Some(method) = &method {
                    // A method argument without a direction is an input.
                    let direction = attributes
                        .get("direction")
                        .cloned()
                        .unwrap_or_else(|| "in".to_string());
                    members
                        .methods
                        .get_mut(method)
                        .expect("the method was read")
                        .push((attribute("name"), attribute("type"), direction));
                }
            }
            ("property", false) if inside => {
                members
                    .properties
                    .insert(attribute("name"), (attribute("type"), attribute("access")));
            }
            _ => {}
        }
    }
    members
}

fn attributes_of(text: &str) -> HashMap<String, String> {
    let mut attributes = HashMap::new();
    let mut rest = text.trim();
    while let Some(equals) = rest.find('=') {
        let key = rest[..equals].trim().to_string();
        let value = rest[equals + 1..].trim_start();
        let quote = value.chars().next().expect("a quoted value");
        let end = value[1..].find(quote).expect("the closing quote") + 1;
        attributes.insert(key, value[1..end].to_string());
        rest = value[end + 1..].trim_start();
    }
    attributes
}

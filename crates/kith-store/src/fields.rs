//! The fields that came with a store format. A member that was not updated refuses a field it does not
//! know when it applies the entry, whatever the value and whoever wrote it, and so would keep another
//! store than the members that take it. So such a field is taken only from its format's mark on, which
//! says that every member knows it ([`known`]): [`crate::run`] refuses it until then, as the older
//! member does, and kithd asks before the log, for its answer says what to wait for.
//!
//! A field added to a kind after a release gets a row in [`NEW`]. It stands last in its struct and has
//! `#[serde(default)]`, for the reader takes a mapping written as a list too, by position, and passes
//! over what is too much: so a list an older build took reads as before. (Tests tell of a field without
//! a row, and of one that stands elsewhere.) Such a list is no longer put in the log ([`by_name`]). One hole stays: a list so long that it fills
//! the new field, logged by a leader that is not updated. That one passes over it and an updated member
//! reads it, and their stores differ. Only who may write the resource can do it, and only on purpose.
//!
//! This is about names. A new value of an old field, a looser limit or a new kind asks for its format
//! where it is checked.

use kith_api::{Resource, store::Store};
use serde_json::Value;

/// A field of a kind's `spec`, and the format it came with.
pub struct Field {
    /// The kinds that have it there.
    pub kinds: &'static [&'static str],
    /// Where it is under `spec`: names with dots between, `[]` after one for every item of a list (or of
    /// a map): `template.containers[].image`.
    pub at: &'static str,
    pub format: u32,
}

const fn field(format: u32, kinds: &'static [&'static str], at: &'static str) -> Field {
    Field { kinds, at, format }
}

pub const NEW: &[Field] = &[
    field(11, &["Source"], "credentials"),
    field(11, &["Source"], "git.signers"),
    field(11, &["KindDefinition"], "statusSchema"),
    field(11, &["KindDefinition"], "versions"),
    field(11, &["Workload", "NodeWorkload", "Job"], "template.vms[].ports"),
    field(11, &["CronJob"], "job.template.vms[].ports"),
    field(11, &["Backup"], "incremental"),
    field(11, &["Backup"], "encryptedWith"),
    field(11, &["Image"], "from"),
    field(11, &["Service"], "expose.link"),
];

/// Is every field of `resources` one that every member knows in the store's format? Asked before an
/// entry is put in the log, and again when it is applied.
pub fn known(store: &Store, resources: &[Resource]) -> Result<(), String> {
    held(NEW, crate::format_of(store), resources)
}

/// The newest format that a field of `resources` came with; 0 where none has one of [`NEW`].
pub(crate) fn newest(resources: &[Resource]) -> u32 {
    let has = |field: &&Field| {
        let is = |resource: &Resource| field.kinds.contains(&resource.kind.as_str()) && there(&resource.spec, field.at);
        resources.iter().any(is)
    };
    NEW.iter().filter(has).map(|field| field.format).max().unwrap_or(0)
}

/// Is no mapping of `resources` written as a list, where nobody sees which fields it has? Asked before
/// the log alone, and without the store: this reads the resource whole.
pub fn by_name(resources: &[Resource]) -> Result<(), String> {
    for resource in resources.iter().filter(|resource| lists(&resource.spec)) {
        // (Not left to the store, which would say the same: an older member may read what this build
        // cannot, where a list goes on past the fields that one has.)
        let read = resource.clone().validated()?;
        if let Some(at) = listed(&resource.spec, &read.spec) {
            let key = resource.key();
            return Err(format!(
                "{key}: spec{at} is a mapping: write its fields by name, not as a list"
            ));
        }
    }
    Ok(())
}

/// Is there a list anywhere in `value`? (There is none in a Package, the largest there is.)
fn lists(value: &Value) -> bool {
    match value {
        Value::Array(_) => true,
        Value::Object(fields) => fields.values().any(lists),
        _ => false,
    }
}

/// Where `said` has a list that was `read` as a mapping.
fn listed(said: &Value, read: &Value) -> Option<String> {
    match (said, read) {
        (Value::Array(_), Value::Object(_)) => Some(String::new()),
        (Value::Object(said), Value::Object(read)) => said
            .iter()
            .find_map(|(name, said)| Some(format!(".{name}{}", listed(said, read.get(name)?)?))),
        (Value::Array(said), Value::Array(read)) => {
            let mut items = said.iter().zip(read).enumerate();
            items.find_map(|(n, (said, read))| Some(format!("[{n}]{}", listed(said, read)?)))
        }
        _ => None,
    }
}

fn held(new: &[Field], now: u32, resources: &[Resource]) -> Result<(), String> {
    for resource in resources {
        let is = |field: &&Field| {
            field.format > now && field.kinds.contains(&resource.kind.as_str()) && there(&resource.spec, field.at)
        };
        if let Some(Field { at, format, .. }) = new.iter().find(is) {
            return Err(format!(
                "{}: spec.{at} can be used only after every node is updated: one that is not would refuse it (the \
                 store is in format {now}, and the field comes with format {format})",
                resource.key()
            ));
        }
    }
    Ok(())
}

/// Is there anything at `at`? A null too: an older member refuses the name, not the value.
fn there(value: &Value, at: &str) -> bool {
    let (step, rest) = at.split_once('.').map_or((at, None), |(step, rest)| (step, Some(rest)));
    let name = step.strip_suffix("[]").unwrap_or(step);
    let Some(found) = value.get(name) else {
        return false;
    };
    let below = |value: &Value| rest.is_none_or(|rest| there(value, rest));
    match (name == step, found) {
        (true, found) => below(found),
        (false, Value::Array(items)) => items.iter().any(below),
        (false, Value::Object(items)) => items.values().any(below),
        _ => false,
    }
}

impl Field {
    /// A `spec` with `value` at this field, in the second item of each list on the way, and nothing else:
    /// what the tests of every way in write.
    #[doc(hidden)]
    pub fn around(&self, value: Value) -> Value {
        self.at
            .rsplit('.')
            .fold(value, |value, step| match step.strip_suffix("[]") {
                Some(name) => serde_json::json!({ name: [{}, value] }),
                None => serde_json::json!({ step: value }),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, run};
    use serde_json::json;

    fn one(kind: &str, spec: Value) -> Resource {
        let resource = json!({
            "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": "n" }, "spec": spec,
        });
        serde_json::from_value(resource).unwrap()
    }

    /// Each row of the table, with a value and with null: refused in an apply, in an install and in what
    /// somebody signed, with nothing changed, in the format before its own, and taken from its mark on.
    #[test]
    fn every_new_field_waits_for_its_format() {
        let mut store = Store::default();
        run(&mut store, Command::MarkDrain).unwrap();
        let release = json!({ "package": { "name": "web" } });
        let resources = vec![one("Release", release)];
        run(&mut store, Command::Apply { resources, at: 1 }).unwrap();
        let before = serde_json::to_value(&store).unwrap();
        for field in NEW {
            for (kind, value) in field
                .kinds
                .iter()
                .flat_map(|kind| [(kind, json!(null)), (kind, json!([]))])
            {
                let resources = vec![one("ConfigMap", json!({})), one(kind, field.around(value))];
                let apply = Command::Apply {
                    resources: resources.clone(),
                    at: 2,
                };
                let install = Command::Install {
                    resources: resources.clone(),
                    at: 2,
                    release: "Release/default/n".into(),
                    record: Default::default(),
                };
                for command in [apply, install] {
                    let said = run(&mut store, command).unwrap_err().to_string();
                    assert!(
                        said.contains(&format!("spec.{} can be used only after", field.at)),
                        "{said}"
                    );
                    assert!(said.contains(&format!("comes with format {}", field.format)), "{said}");
                }
                assert_eq!(serde_json::to_value(&store).unwrap(), before, "{kind} {}", field.at);
                assert!(held(NEW, field.format - 1, &resources).is_err());
                held(NEW, field.format, &resources).unwrap();
            }
        }
        run(&mut store, Command::MarkFields).unwrap();
        let source = json!({ "git": { "url": "https://git.example/r", "signers": ["k"] } });
        let resources = vec![one("Source", source)];
        run(&mut store, Command::Apply { resources, at: 3 }).unwrap();

        // A revision that has one (from an import: no other way) is not gone back to before the mark.
        let resources = vec![one("Source", json!({ "git": { "url": "https://git.example/r" } }))];
        run(&mut store, Command::Apply { resources, at: 4 }).unwrap();
        let mut json = serde_json::to_value(&store).unwrap();
        assert_eq!(json.as_object_mut().unwrap().remove("fields"), Some(json!(true)));
        let mut older: Store = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(crate::format_of(&older), 10);
        let back = |to| Command::Rollback {
            key: "Source/default/n".into(),
            to,
            at: 5,
        };
        let said = run(&mut older, back(1)).unwrap_err().to_string();
        assert!(said.contains("spec.git.signers can be used only after"), "{said}");
        assert_eq!(serde_json::to_value(&older).unwrap(), json);
        run(&mut store, back(1)).unwrap();
    }

    /// A mapping written as a list has no names to look for: it is refused before the log in every format,
    /// and the lists a kind has are not. What an older build logged reads as that build read it.
    #[test]
    fn a_mapping_written_as_a_list_is_refused_before_the_log() {
        let mut store = Store::default();
        run(&mut store, Command::MarkDrain).unwrap();
        let game = |last: Value| {
            let mut spec = json!(["g.example.com", "v1", "G", null, { "type": "object" }]);
            spec.as_array_mut()
                .unwrap()
                .extend(last.as_array().unwrap().iter().cloned());
            one("KindDefinition", spec)
        };
        let url = "https://git.example/r";
        let columns = json!([{ "name": "A", "path": "spec.a" }]);
        let nested = json!({
            "group": "g.example.com", "version": "v1", "kind": "G", "schema": { "type": "object" },
            "columns": [["A", "spec.a"]],
        });
        for _ in 0..2 {
            for (resource, at) in [
                (one("Source", json!({ "git": [url, null, null] })), "spec.git is"),
                (one("Source", json!({ "git": [url, null, null, ["k"]] })), "spec.git is"),
                (
                    one("Source", json!([{ "url": url }, null, null, null, null, null, null])),
                    "spec is",
                ),
                (game(json!([columns, null, null])), "spec is"),
                (one("KindDefinition", nested.clone()), "spec.columns[0] is"),
            ] {
                let said = by_name(&[resource]).unwrap_err();
                assert!(said.contains(at) && said.contains("by name, not as a list"), "{said}");
            }
            // (An older member passes over the text, where this one wants a list: not left to the store.)
            let text = one("Source", json!({ "git": [url, null, null, "k"] }));
            assert!(by_name(&[text]).is_err());
            run(&mut store, Command::MarkFields).unwrap();
        }
        let git = json!({ "url": url, "verifySignedCommits": true, "signers": ["k"] });
        by_name(&[one("Source", json!({ "git": git }))]).unwrap();

        // (Applied, as from a log: the shorter list has no signers, and columns are columns.)
        let resources = vec![
            one("Source", json!({ "git": [url, null, null] })),
            game(json!([columns, null, null])),
        ];
        run(&mut store, Command::Apply { resources, at: 2 }).unwrap();
        assert_eq!(
            store.get("Source/default/n").unwrap().spec,
            json!({ "git": { "url": url } })
        );
        let game = &store.get("KindDefinition/n").unwrap().spec;
        assert_eq!(
            (&game["columns"], game.get("statusSchema"), game.get("versions")),
            (&columns, None, None)
        );
    }

    /// Every field under a kind's `spec` is one the last released format had (`fixtures/fields-10.txt`:
    /// written from its schema and not changed since) or has a row here for that kind. So a field that is
    /// added without one, or for a kind its row leaves out, is noticed.
    #[test]
    fn a_field_the_released_build_does_not_know_has_a_row() {
        let released = include_str!("../fixtures/fields-10.txt");
        let released: std::collections::BTreeSet<&str> = released.lines().collect();
        let mut without = Vec::new();
        for kind in kith_api::KINDS {
            let schema = kind.schema();
            let mut all = std::collections::BTreeSet::new();
            walk(&schema["properties"]["spec"], &schema, "", &mut Vec::new(), &mut all);
            assert!(!all.is_empty() || !released.iter().any(|line| line.starts_with(&format!("{} ", kind.kind))));
            for at in all {
                let row = NEW
                    .iter()
                    .filter(|field| field.kinds.contains(&kind.kind))
                    .any(|field| {
                        let below = at.strip_prefix(field.at);
                        below.is_some_and(|below| below.is_empty() || below.starts_with(['.', '[']))
                    });
                let line = format!("{} {at}", kind.kind);
                match (released.contains(line.as_str()), row) {
                    (false, false) => without.push(line),
                    (true, true) => panic!("{line} was there before: a row would refuse what older members take"),
                    _ => {}
                }
            }
        }
        assert!(
            without.is_empty(),
            "new, and without a row in fields::NEW: {without:#?}"
        );
    }

    /// A new field stands after every field its struct had in the last released format, and has a
    /// default: a mapping an older build logged as a list, by position, reads here as it read there.
    #[test]
    fn a_new_field_stands_last_and_has_a_default() {
        let released = include_str!("../fixtures/fields-10.txt");
        let released: std::collections::BTreeSet<&str> = released.lines().collect();
        let structs = structs(include_str!("../../kith-api/src/kinds.rs"));
        let mut seen = 0;
        for kind in kith_api::KINDS {
            let schema = kind.schema();
            let mut all = std::collections::BTreeSet::new();
            walk(&schema["properties"]["spec"], &schema, "", &mut Vec::new(), &mut all);
            let old = |at: &str| released.contains(format!("{} {at}", kind.kind).as_str());
            // (In a struct that was there: one that is new as a whole has no list from before.)
            let above = |at: &str| {
                at.rsplit_once('.')
                    .map_or(String::new(), |(above, _)| above.to_string())
            };
            let there = |above: &str| above.is_empty() || old(above.trim_end_matches("[]"));
            for at in all.iter().filter(|at| !old(at) && there(&above(at))) {
                let beside: std::collections::BTreeSet<&str> = all
                    .iter()
                    .filter(|other| above(other) == above(at))
                    .map(|other| other.rsplit('.').next().unwrap())
                    .collect();
                let of = structs.iter().filter(|(_, fields)| {
                    fields
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<std::collections::BTreeSet<_>>()
                        == beside
                });
                let mut found = false;
                for (name, fields) in of {
                    found = true;
                    let leaf = at.rsplit('.').next().unwrap();
                    let place = fields.iter().position(|(name, _)| name == leaf).unwrap();
                    let beside = |name: &str| at[..at.len() - leaf.len()].to_string() + name;
                    let after: Vec<&str> = fields[place..]
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .filter(|name| old(&beside(name)))
                        .collect();
                    assert!(after.is_empty(), "{name}: `{leaf}` is new and stands before {after:?}");
                    assert!(fields[place].1, "{name}: `{leaf}` is new and has no #[serde(default)]");
                    seen += 1;
                }
                assert!(found, "{} {at}: no struct of kinds.rs has {beside:?}", kind.kind);
            }
        }
        assert!(seen >= 4, "{seen}");
    }

    /// The structs of `source`, each with its fields in order: the name in a document, and whether it
    /// has a default.
    fn structs(source: &str) -> Vec<(String, Vec<(String, bool)>)> {
        let camel = |name: &str| {
            let mut words = name.trim_start_matches("r#").split('_');
            let first = words.next().unwrap().to_string();
            words.fold(first, |all, word| all + &word[..1].to_uppercase() + &word[1..])
        };
        let mut all: Vec<(String, Vec<(String, bool)>)> = Vec::new();
        let (mut open, mut default, mut renamed) = (false, false, None);
        for line in source.lines().map(str::trim) {
            if let Some(name) = line
                .strip_prefix("pub struct ")
                .and_then(|rest| rest.strip_suffix(" {"))
            {
                all.push((name.to_string(), Vec::new()));
                (open, default, renamed) = (true, false, None);
            } else if !open || line == "}" {
                open = false;
            } else if line.starts_with("#[serde(") {
                default |= line.contains("default");
                renamed = line
                    .split_once("rename = \"")
                    .and_then(|(_, rest)| rest.split('"').next())
                    .or(renamed);
            } else if let Some((name, _)) = line.strip_prefix("pub ").and_then(|rest| rest.split_once(": ")) {
                if let Some((_, fields)) = all.last_mut() {
                    fields.push((renamed.map_or_else(|| camel(name), str::to_string), default));
                }
                (default, renamed) = (false, None);
            }
        }
        all
    }

    /// Every field under `here`, `at` being where that is, as a row says it.
    fn walk<'a>(
        here: &'a Value,
        whole: &'a Value,
        at: &str,
        within: &mut Vec<&'a str>,
        all: &mut std::collections::BTreeSet<String>,
    ) {
        if let Some(to) = here["$ref"].as_str()
            && !within.contains(&to)
        {
            within.push(to);
            walk(
                whole.pointer(to.trim_start_matches('#')).unwrap(),
                whole,
                at,
                within,
                all,
            );
            within.pop();
        }
        for among in ["anyOf", "oneOf", "allOf"] {
            for other in here[among].as_array().into_iter().flatten() {
                walk(other, whole, at, within, all);
            }
        }
        for (name, below) in here["properties"].as_object().into_iter().flatten() {
            let at = [at, name]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(".");
            all.insert(at.clone());
            walk(below, whole, &at, within, all);
        }
        for items in ["items", "additionalProperties"] {
            if here[items].is_object() {
                walk(&here[items], whole, &format!("{at}[]"), within, all);
            }
        }
    }

    /// A row that names no field of its kind would hold nothing back.
    #[test]
    fn every_new_field_is_one_of_its_kind() {
        for field in NEW {
            assert!((2..=crate::FORMAT).contains(&field.format), "{}", field.at);
            for name in field.kinds {
                let schema = kith_api::kind(name).unwrap().schema();
                let mut at = vec![&schema["properties"]["spec"]];
                for step in field.at.split('.') {
                    let step_name = step.strip_suffix("[]").unwrap_or(step);
                    at = at.into_iter().flat_map(|here| shapes(here, &schema)).collect();
                    at = at.iter().filter_map(|here| here["properties"].get(step_name)).collect();
                    if step_name != step {
                        at = at.into_iter().flat_map(|here| shapes(here, &schema)).collect();
                        let items = |here: &&'_ Value| {
                            ["items", "additionalProperties"]
                                .into_iter()
                                .any(|at| here.get(at).is_some())
                        };
                        assert!(at.iter().any(items), "{name}: {step} of {} is no list", field.at);
                        at = at
                            .iter()
                            .flat_map(|here| [here.get("items"), here.get("additionalProperties")])
                            .flatten()
                            .collect();
                    }
                    assert!(!at.is_empty(), "{name} has no spec.{}", field.at);
                }
            }
        }
    }

    /// What `here` may be: itself, what it refers to, and each of its alternatives.
    fn shapes<'a>(here: &'a Value, whole: &'a Value) -> Vec<&'a Value> {
        let mut all = vec![here];
        if let Some(to) = here["$ref"].as_str() {
            all.extend(shapes(whole.pointer(to.trim_start_matches('#')).unwrap(), whole));
        }
        for among in ["anyOf", "oneOf", "allOf"] {
            all.extend(
                here[among]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|other| shapes(other, whole)),
            );
        }
        all
    }

    #[test]
    fn a_field_is_found_in_any_item_of_a_list() {
        let ports = field(11, &["Workload"], "template.vms[].ports");
        for (spec, is) in [
            (
                json!({ "template": { "vms": [{ "name": "a" }, { "name": "b", "ports": [] }] } }),
                true,
            ),
            (json!({ "template": { "vms": { "a": { "ports": null } } } }), true),
            (json!({ "template": { "vms": [{ "name": "a" }] } }), false),
            (json!({ "template": { "vms": [] } }), false),
            (json!({ "template": { "vms": null } }), false),
            (
                json!({ "template": { "ports": [], "containers": [{ "ports": [] }] } }),
                false,
            ),
            (json!({ "vms": [{ "ports": [] }] }), false),
        ] {
            assert_eq!(
                held(
                    &[field(11, ports.kinds, ports.at)],
                    10,
                    &[one("Workload", spec.clone())]
                )
                .is_err(),
                is,
                "{spec}"
            );
        }
        assert_eq!(
            ports.around(json!(1)),
            json!({ "template": { "vms": [{}, { "ports": 1 }] } })
        );
        held(
            &[ports],
            10,
            &[one("Job", json!({ "template": { "vms": [{ "ports": [] }] } }))],
        )
        .unwrap();
    }
}

//! The fields that came with a store format. A member that was not updated refuses a field it does not
//! know when it applies the entry, whatever the value and whoever wrote it, and so would keep another
//! store than the members that take it. So such a field is taken only from its format's mark on, which
//! says that every member knows it: [`crate::run`] refuses it until then, as the older member does, and
//! kithd asks before the log ([`understood`]), for its answer says what to wait for.
//!
//! A field added to a kind after a release gets a row in [`NEW`], and nothing else.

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
    field(11, &["Backup"], "incremental"),
    field(11, &["Backup"], "encryptedWith"),
    field(11, &["Image"], "from"),
    field(11, &["Service"], "expose.link"),
];

/// May `resources` be written while the store is in the format it is in? Not with a field that came
/// with a later one.
pub fn understood(store: &Store, resources: &[Resource]) -> Result<(), String> {
    let now = crate::format_of(store);
    held(NEW, now, resources)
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

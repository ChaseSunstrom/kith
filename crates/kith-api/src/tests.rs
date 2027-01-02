use crate::store::{Action, FileStore, HISTORY_LIMIT, Store, rfc3339};
use crate::*;
use serde_json::json;

const JELLYFIN: &str = include_str!("../../../examples/jellyfin.yaml");
const WORKSTATION: &str = include_str!("../../../examples/workstation.yaml");

fn load(src: &str) -> Vec<Resource> {
    Resource::from_source(src)
        .unwrap()
        .into_iter()
        .map(|r| r.unwrap())
        .collect()
}

fn one(src: &str) -> Resource {
    load(src).pop().unwrap()
}

/// The store is ordered by key, so one kind's resources are a run of it: a list of Nodes walks that
/// run, not each of 10 000 ConfigMaps. (`store::VISITS` counts what `list` walks.)
#[test]
fn a_list_of_one_kind_walks_only_that_kind() {
    let mut store = Store::default();
    for i in 0..10_000 {
        let map = format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata:\n  name: c{i:05}\n  namespace: default\nspec: {{}}\n"
        );
        store.apply(one(&map)).unwrap();
    }
    store
        .apply(one(
            "apiVersion: kith.dev/v1\nkind: Node\nmetadata:\n  name: n1\nspec: {}\n",
        ))
        .unwrap();
    // A kind whose name starts with another's is not that kind: `NodeKey/` is not `Node/`.
    store
        .apply(one(
            "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata:\n  name: k1\nspec: {id: k1}\n",
        ))
        .unwrap();
    crate::store::VISITS.with(|n| n.set(0));
    let names: Vec<_> = store.list(Some("Node")).map(|r| r.metadata.name.clone()).collect();
    let walked = crate::store::VISITS.with(|n| n.get());
    assert_eq!(names, ["n1"]);
    // (The one Node, and nothing after it: the run ends at the NodeKey, which is not one of them.)
    assert_eq!(walked, 1, "a list of Node walked {walked} of 10 002 resources");
    assert_eq!(store.list(None).count(), 10_002);
}

/// The directory a file is in is the one synced by its path: a bare name is the current directory,
/// and a parent that is not there is an error (a rename into it is not on disk).
#[test]
fn sync_parent_syncs_the_directory_a_file_is_in() {
    let dir = std::env::temp_dir().join(format!("kith-sync-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    sync_parent(std::path::Path::new("kith-no-such-file-here")).unwrap();
    sync_parent(&dir.join("nested/file")).unwrap();
    assert!(sync_parent(&dir.join("missing/file")).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn key_enrol_timeouts_leave_room_for_a_reply_at_each_hop() {
    let seconds = [KEY_ENROL_WAIT, KEY_ENROL_TOTAL, KEY_ENROL_FORWARD, KEY_ENROL_CLIENT].map(|v| v.as_secs());
    assert_eq!(seconds, [120, 360, 390, 420]);
}

/// Each route that takes the admin's signature over TLS, a row; and some that never do.
#[test]
fn signed_over_tls_is_one_list_for_kithd_and_the_cli() {
    for (method, path) in [
        ("POST", "/v1/apply"),
        ("DELETE", "/v1/resources/Release/shop/web?now=true"),
        ("POST", "/v1/rollback/Node/n1?to=1"),
        ("POST", "/v1/drain/n1?do=drain&revision=4&born=22"),
        ("POST", "/v1/drain/n1?do=undrain&revision=4&born=22"),
        ("POST", "/v1/backups/team/nightly/restore?replace=true"),
        ("POST", "/v1/backups/team/nightly/restore-to/spare"),
    ] {
        assert!(signed_over_tls(method, path), "{method} {path}");
        // (A node that does not lead, or has not the volume, passes each on with its signature.)
        assert!(passed_on(method, path), "{method} {path}");
    }
    for (method, path) in [
        ("POST", "/v1/run"),
        ("POST", "/v1/tokens"),
        ("POST", "/v1/lock/n1/passphrase"),
        ("POST", "/v1/backups/team/nightly/now"),
        ("GET", "/v1/resources/Node/n1"),
        ("GET", "/v1/drain/n1"),
        ("POST", "/v1/drain/n1"),
        ("POST", "/v1/drain/n1?do=plan"),
        ("POST", "/v1/drain/n1?do=drain"),
        ("POST", "/v1/drain/n1?do=drain&revision=1"),
        ("POST", "/v1/drain/n1?do=drain&revision=0&born=22"),
        ("POST", "/v1/drain/n1?do=undrain&revision=2&born=22&born=23"),
        ("POST", "/v1/drain/n1?do=drain&revision=2&born=22&dryRun=true"),
        ("POST", "/v1/drain/n1?do=drain&do=undrain"),
        ("POST", "/v1/drain/n1/more?do=drain"),
        ("GET", "/v1/backups/team/nightly/restore"),
        ("PUT", "/v1/apply"),
        ("POST", "/v1/apply/more"),
        ("DELETE", "/v1/resources"),
        ("POST", "/apply"),
    ] {
        assert!(!signed_over_tls(method, path), "{method} {path}");
    }
}

#[test]
fn passed_on_is_one_list_for_the_nodes_and_the_cli() {
    assert!(passed_on(
        "POST",
        "/v1/backups/team/nightly/restore-to/spare?at=54&replace=true"
    ));
    assert!(!passed_on("POST", "/v1/backups/team/nightly/restore-to/spare/extra"));
    // Reads a node passes on to the node that has the thing.
    assert!(passed_on("GET", "/v1/logs/Workload/default/web?replica=0"));
    assert!(passed_on("GET", "/v1/volumes/default/data/files"));
    // Changes a control node that is not the leader passes on as they came.
    assert!(passed_on("POST", "/v1/apply"));
    assert!(passed_on("DELETE", "/v1/resources/ConfigMap/default/gone"));
    assert!(passed_on("POST", "/v1/rollback/ConfigMap/default/gone?to=1"));
    // A node's lock record, written for whoever asked it (T-1138: its encryption).
    assert!(passed_on("POST", "/v1/lock/n1/encrypt"));
    // A scan of an image, asked of the node that has it (T-1256).
    assert!(passed_on("GET", "/v1/scan/n1?image=docker.io%2Flibrary%2Fdebian%3A12"));
    // A node's keys are asked of that node, as its passphrase and recovery key are.
    assert!(passed_on("POST", "/v1/lock/n2/fido2"));
    assert!(passed_on("POST", "/v1/lock/n2/passphrase"));
    assert!(!passed_on("POST", "/v1/lock/n2/fido2/extra"));
    // Not these: a node's own reads, and the same routes by another method.
    assert!(!passed_on("GET", "/v1/scan"));
    assert!(!passed_on("GET", "/v1/cluster"));
    assert!(!passed_on("GET", "/v1/resources?namespace=default"));
    assert!(!passed_on("GET", "/v1/apply"));
    assert!(!passed_on("GET", "/v1/resources/ConfigMap/default/gone"));
    assert!(!passed_on("DELETE", "/v1/rollback/ConfigMap/default/gone?to=1"));
}

/// The (line, column, message) of the first error in `src`.
fn err(src: &str) -> (usize, usize, String) {
    let e = match Resource::from_source(src) {
        Err(e) => e,
        Ok(docs) => docs.into_iter().find_map(Result::err).expect("an error"),
    };
    let p = e.pos.expect("a position");
    (p.line, p.col, e.msg)
}

fn workload(extra: &str) -> String {
    format!(
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata:\n  name: web\nspec:\n  template:\n    containers:\n      - name: web\n        image: nginx:1.27\n{extra}"
    )
}

#[test]
fn absent_spec_matches_empty_map_for_every_kind() {
    for info in KINDS {
        let name = info.kind;
        let mut doc = json!({"apiVersion": API_VERSION, "kind": name, "metadata": {"name": "web"}});
        let absent = info.read_json(&doc);
        doc["spec"] = Value::Null;
        assert_eq!(info.read_json(&doc), absent, "{name} with null spec");
        doc["spec"] = json!({});
        // A missing spec is read after the envelope, so a missing field in that
        // implicit map is reported against the root with the 'spec: ' prefix.
        let empty = info.read_json(&doc).map_err(|msg| {
            if msg.starts_with("missing field") {
                format!("spec: {msg}")
            } else {
                msg
            }
        });
        assert_eq!(absent, empty, "{name} with an omitted spec");

        let yaml = format!("apiVersion: {API_VERSION}\nkind: {name}\nmetadata: {{name: web}}\n");
        match absent {
            Ok(resource) => assert_eq!(one(&yaml), resource, "{name}"),
            Err(msg) => assert_eq!(err(&yaml), (1, 1, msg), "{name}"),
        }
    }
}

#[test]
fn metadata_validation_precedes_spec_defaults() {
    // Workload requires a template. With no spec, report a bad envelope first.
    let doc = "apiVersion: apps/v1\nkind: Workload\nmetadata:\n  name: BAD\n  namespace: BAD\n";
    let (line, col, msg) = err(doc);
    assert_eq!((line, col), (1, 13), "{msg}");
    assert!(msg.contains("unsupported apiVersion"), "{msg}");
    let doc = doc.replace("apps/v1", API_VERSION);
    let (line, col, msg) = err(&doc);
    assert_eq!((line, col), (4, 9), "{msg}");
    let (line, col, msg) = err(&doc.replace("name: BAD", "name: web"));
    assert_eq!((line, col), (5, 14), "{msg}");
    assert!(msg.contains("invalid name"), "{msg}");

    let web = one(&workload(""));
    assert_eq!(web.metadata.namespace.as_deref(), Some(DEFAULT_NAMESPACE));
    let ns = one("apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {name: web}\n");
    assert_eq!(ns.metadata.namespace, None);
}

#[test]
fn plan_examples_validate_and_normalise() {
    let docs = load(JELLYFIN);
    assert_eq!(
        docs.iter().map(Resource::key).collect::<Vec<_>>(),
        ["Namespace/media", "Workload/media/jellyfin", "Service/media/jellyfin"]
    );
    assert_eq!(docs[0].spec, json!({}));
    assert_eq!(
        docs[1].spec,
        json!({
            "replicas": 1,
            "template": {"containers": [{
                "name": "jellyfin",
                "image": "docker.io/jellyfin/jellyfin:10",
                "resources": {"cpu": "2", "memory": "2Gi"},
                "ports": [{"name": "http", "port": 8096}],
                "volumeMounts": [{"volume": "media", "path": "/media"}],
            }]},
            "placement": {"require": {"node.labels.disks": "hdd"}, "prefer": [{"weight": 50, "node.labels.room": "closet"}]},
        })
    );
    assert_eq!(docs[2].spec["ports"][0]["targetPort"], json!("http"));
    let release = one(WORKSTATION);
    assert_eq!(release.spec["values"]["apps"], json!(["firefox", "code", "steam"]));
    assert_eq!(release.spec["package"]["version"], json!("^1.2"));
}

/// examples/session/ is the example of docs/guide/hardware.md's Flatpak how-to: the Flatpak client runs
/// as the session's user, with the settings that let it show its window in the session.
#[test]
fn session_example_carries_the_client_settings() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/session/");
    let read =
        |file: &str| std::fs::read_to_string(format!("{dir}{file}")).unwrap_or_else(|e| panic!("{dir}{file}: {e}"));
    let docs = load(&read("session.yaml"));
    let keys: Vec<String> = docs.iter().map(Resource::key).collect();
    assert_eq!(
        keys,
        [
            "Namespace/desktop",
            "Volume/desktop/app-home",
            "DeviceClaim/desktop/desk-seat",
            "DeviceClaim/desktop/desk-apps",
            "Workload/desktop/session",
            "Workload/desktop/flatpak-app",
        ]
    );
    let find = |key: &str| -> serde_json::Value {
        docs.iter()
            .find(|r| r.key() == key)
            .unwrap_or_else(|| panic!("no {key}"))
            .spec
            .clone()
    };
    let (session, client) = (find("Workload/desktop/session"), find("Workload/desktop/flatpak-app"));
    let (session_c, client_c) = (
        &session["template"]["containers"][0],
        &client["template"]["containers"][0],
    );
    let var = |c: &serde_json::Value, name: &str| -> String {
        c["env"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| v["name"] == json!(name))
            .and_then(|v| v["value"].as_str())
            .unwrap_or_else(|| panic!("no {name} in the container's env"))
            .to_string()
    };
    // The client runs as the session's user, whose alone the seat's directory is.
    let uid = session_c["runAsUser"]
        .as_u64()
        .expect("the session runs as a user number");
    assert_eq!(client_c["runAsUser"], json!(uid));
    let recipe = read("Containerfile");
    assert!(
        recipe.contains(&format!("-u {uid} ")),
        "the image's user is not uid {uid}"
    );
    // The rest of the T-0369 settings: a sandbox inside it, a root file system it may write, its home on a Volume.
    assert_eq!(client_c["userNamespaces"], json!(true));
    assert_eq!(client_c["readOnlyRoot"], json!(false));
    let home = var(client_c, "HOME");
    assert!(
        client_c["volumeMounts"].as_array().is_some_and(|m| m
            .iter()
            .any(|m| m["volume"] == json!("app-home") && m["path"] == json!(home))),
        "HOME ({home}) is not a Volume the client mounts"
    );
    // Its own XDG_RUNTIME_DIR (the seat's directory is read only to it); the sockets by their whole paths.
    let seat_dir = var(session_c, "XDG_RUNTIME_DIR");
    assert_eq!(seat_dir, "/run/seat");
    assert_ne!(var(client_c, "XDG_RUNTIME_DIR"), seat_dir);
    assert_eq!(var(client_c, "WAYLAND_DISPLAY"), format!("{seat_dir}/wayland-0"));
    assert_eq!(var(client_c, "DBUS_SESSION_BUS_ADDRESS"), "unix:path=/run/seat/bus");
    assert_eq!(
        var(session_c, "DBUS_SESSION_BUS_ADDRESS"),
        var(client_c, "DBUS_SESSION_BUS_ADDRESS")
    );
    assert!(
        read("session-start.sh").contains("/run/seat/bus"),
        "the session starts no bus at the address the client is given"
    );
    // The claims: the session holds the seat, the client is a client of it.
    assert_eq!(session["template"]["deviceClaims"], json!(["desk-seat"]));
    assert_eq!(client["template"]["deviceClaims"], json!(["desk-apps"]));
    assert_eq!(find("DeviceClaim/desktop/desk-seat")["seat"], json!("desk-seat0"));
    assert_eq!(find("DeviceClaim/desktop/desk-apps")["seat"], json!("desk-seat0"));
    assert_eq!(find("DeviceClaim/desktop/desk-apps")["access"], json!("client"));
}

/// A liveness probe's `startSeconds` is on the wire as that name, a whole number, and is kept
/// through the typed read: it is not `start_seconds` or Kubernetes' `initialDelaySeconds`.
#[test]
fn a_probe_has_start_seconds_on_the_wire() {
    let probe = |field: &str| {
        workload(&format!(
            "        liveness:\n          tcp: {{ port: 80 }}\n          {field}\n"
        ))
    };
    let r = one(&probe("startSeconds: 45"));
    assert_eq!(
        r.spec["template"]["containers"][0]["liveness"]["startSeconds"],
        json!(45)
    );
    for bad in [
        "startSeconds: '45'",
        "startSeconds: -1",
        "start_seconds: 45",
        "initialDelaySeconds: 45",
    ] {
        let (_, _, msg) = err(&probe(bad));
        assert!(!msg.is_empty(), "{bad}");
    }
    let workload = KINDS.iter().find(|info| info.kind == "Workload").unwrap();
    assert!(
        workload.schema().to_string().contains("\"startSeconds\""),
        "the schema names it"
    );
}

#[test]
fn strings_are_never_coerced() {
    let r = one(&workload(
        "        args: [no, 1.0, true, 0x10]\n        resources: { cpu: 2, memory: 512Mi }\n  placement:\n    require: { rack: 12, ssd: yes }\n    prefer: [{ weight: 5, zone: 1.0 }]\n",
    ));
    let c = &r.spec["template"]["containers"][0];
    assert_eq!(c["args"], json!(["no", "1.0", "true", "0x10"]));
    assert_eq!(c["resources"]["cpu"], json!("2"));
    assert_eq!(
        r.spec["placement"],
        json!({"require": {"rack": "12", "ssd": "yes"}, "prefer": [{"weight": 5, "zone": "1.0"}]})
    );
    // And a number field does not take a string.
    let (line, _, msg) = err(&workload("  replicas: '2'\n"));
    assert_eq!(line, 10, "{msg}");
}

#[test]
fn errors_point_at_the_mistake() {
    // Unknown field, three levels down.
    let (l, c, m) = err(&workload("        imagePullPolicy: Always\n"));
    assert_eq!((l, c), (10, 9), "{m}");
    assert!(m.contains("unknown field `imagePullPolicy`"), "{m}");
    // A bad quantity points at the value.
    let (l, c, m) = err(&workload("        resources:\n          memory: 2 gigs\n"));
    assert_eq!((l, c), (11, 19), "{m}");
    assert!(m.contains("invalid quantity `2 gigs`"), "{m}");
    // Kinds.
    assert_eq!(
        err("apiVersion: kith.dev/v1\nkind: workload\nmetadata: {name: a}\n"),
        (2, 7, "unknown kind `workload`, did you mean `Workload`?".into())
    );
    assert_eq!(
        err("apiVersion: kith.dev/v1\nkind: Deployment\nmetadata: {name: a}\n").0,
        2
    );
    assert_eq!(
        err("apiVersion: kith.dev/v1\nmetadata: {name: a}\n"),
        (1, 1, "missing field `kind`".into())
    );
    // Envelope rules.
    assert_eq!(err("apiVersion: apps/v1\nkind: Namespace\nmetadata: {name: a}\n").0, 1);
    let (l, c, m) = err("apiVersion: kith.dev/v1\nkind: Namespace\nmetadata:\n  name: Media_1\n");
    assert_eq!((l, c), (4, 9), "{m}");
    let (l, _, m) = err("apiVersion: kith.dev/v1\nkind: Node\nmetadata:\n  name: a\n  namespace: x\n");
    assert_eq!(l, 5, "{m}");
    assert!(m.contains("cluster-scoped"), "{m}");
    // A kind with required fields needs its spec.
    assert!(
        err("apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {name: a}\n")
            .2
            .contains("missing field `template`")
    );
    // Rules beyond the shape.
    let (l, _, m) = err(&workload(
        "        env:\n          - name: A\n            value: x\n            secret: {name: s, key: k}\n",
    ));
    assert_eq!(l, 6, "points into the spec: {m}");
    assert_eq!(
        m,
        "template, unit `web`, env `A`: set exactly one of `value`, `secret`, `configMap`, `field`"
    );
    assert!(
        err(&workload("      - name: web\n        image: other\n"))
            .2
            .contains("two units are named `web`")
    );
    assert!(
        err("apiVersion: kith.dev/v1\nkind: Job\nmetadata: {name: a}\nspec: {template: {}}\n")
            .2
            .contains("at least one")
    );
    // Enums list what is allowed.
    let (l, _, m) = err(&workload("  strategy: canary\n"));
    assert_eq!(l, 10);
    assert!(m.contains("`rolling`") && m.contains("`blueGreen`"), "{m}");
    // A later document's error still has its own line.
    assert_eq!(
        err(&format!("{JELLYFIN}---\napiVersion: kith.dev/v1\nkind: Nope\n")).0,
        JELLYFIN.lines().count() + 3
    );
}

#[test]
fn every_kind_has_a_schema_and_a_minimal_resource() {
    // (PLAN.md's 28, NodeKey and Blob. `Backup` is one of the 28. Then AccessLevel and
    // RemotePeer, docs/adr-people.md's.)
    assert_eq!(KINDS.len(), 38);
    for info in KINDS {
        let schema = info.schema();
        assert_eq!(schema["properties"]["kind"]["const"], json!(info.kind));
        assert_eq!(
            schema["required"],
            json!(["apiVersion", "kind", "metadata"]),
            "{}",
            info.kind
        );
        assert!(schema["properties"]["spec"].is_object(), "{}", info.kind);
        assert_eq!(kind(&info.kind.to_lowercase()).unwrap().kind, info.kind);
    }
    let workload = kind("Workload").unwrap().schema();
    let text = workload.to_string();
    assert!(text.contains("\"required\":[\"template\"]"), "{text}");
    assert!(text.contains("Ki|Mi|Gi|Ti"), "the quantity pattern is in the schema");
    assert!(text.contains("blueGreen"));
}

#[test]
fn yaml_output_reads_back_identically() {
    for r in load(JELLYFIN).into_iter().chain(load(WORKSTATION)) {
        assert_eq!(one(&r.to_yaml()), r, "{}", r.to_yaml());
    }
}

#[test]
fn apply_diff_and_revisions() {
    let mut store = Store::default();
    let v1 = one(&workload(""));

    let created = store.apply(v1.clone()).unwrap();
    assert_eq!(
        (created.action, created.after.metadata.revision),
        (Action::Created, Some(1))
    );
    assert!(
        created
            .diff()
            .starts_with("--- /dev/null\n+++ Workload/default/web (new)\n"),
        "{}",
        created.diff()
    );

    // Applying the same thing again changes nothing and records nothing.
    let again = store.apply(v1.clone()).unwrap();
    assert_eq!((again.action, again.diff().as_str()), (Action::Unchanged, ""));
    assert_eq!(store.history("Workload/default/web").unwrap().len(), 1);

    let v2 = one(&workload("  replicas: 3\n"));
    let planned = store.plan(v2.clone()).unwrap();
    assert_eq!(
        store.get("Workload/default/web").unwrap().metadata.revision,
        Some(1),
        "plan does not write"
    );
    let updated = store.apply(v2).unwrap();
    assert_eq!(planned, updated);
    assert_eq!(
        (updated.action, updated.after.metadata.revision),
        (Action::Updated, Some(2))
    );
    let diff = updated.diff();
    assert!(
        diff.contains("--- Workload/default/web (live)\n+++ Workload/default/web (desired)\n"),
        "{diff}"
    );
    assert!(diff.contains("\n+  replicas: 3\n"), "{diff}");
    assert!(!diff.contains("revision"), "{diff}");

    // Rolling back re-applies old content as a new revision.
    let back = store.rollback("Workload/default/web", 1).unwrap();
    assert_eq!((back.action, back.after.metadata.revision), (Action::Updated, Some(3)));
    assert_eq!(back.after.spec, v1.spec);
    assert!(back.diff().contains("\n-  replicas: 3\n"));
    assert!(matches!(
        store.rollback("Workload/default/web", 9),
        Err(store::Error::NotFound(_))
    ));
    let revisions: Vec<_> = store
        .history("Workload/default/web")
        .unwrap()
        .iter()
        .map(|r| r.resource.metadata.revision)
        .collect();
    assert_eq!(revisions, [Some(1), Some(2), Some(3)]);

    // The store survives a round trip through JSON.
    let saved: Store = serde_json::from_str(&serde_json::to_string(&store).unwrap()).unwrap();
    assert_eq!(saved, store);

    assert_eq!(store.list(Some("Workload")).count(), 1);
    assert_eq!(store.list(Some("Service")).count(), 0);
    assert_eq!(store.delete("Workload/default/web").unwrap().metadata.revision, Some(3));
    assert!(store.get("Workload/default/web").is_none());
    assert!(store.delete("Workload/default/web").is_err());
}

#[test]
fn apply_keeps_status_and_validates() {
    let mut store = Store::default();
    let mut sneaky = one(&workload(""));
    sneaky.status = Some(json!({"ready": 99}));
    assert_eq!(
        store.apply(sneaky).unwrap().after.status,
        None,
        "apply never writes status"
    );
    store
        .set_status("Workload/default/web", Some(json!({"ready": 1})))
        .unwrap();
    assert_eq!(
        store.history("Workload/default/web").unwrap().len(),
        1,
        "status is not versioned"
    );
    let change = store.apply(one(&workload("  replicas: 2\n"))).unwrap();
    assert_eq!(change.after.status, Some(json!({"ready": 1})));

    // `kith get -o yaml`, edit, apply: fine while the revision is still live, refused once it is stale.
    let mut edited = one(&store.get("Workload/default/web").unwrap().to_yaml());
    assert_eq!(edited.metadata.revision, Some(2));
    edited.spec["replicas"] = json!(5);
    assert_eq!(store.apply(edited.clone()).unwrap().after.metadata.revision, Some(3));
    edited.spec["replicas"] = json!(6);
    assert!(matches!(store.apply(edited), Err(store::Error::Conflict(m)) if m.contains("is at revision 3")));

    // Resources built in code go through the same validation as files.
    let mut bad = one(&workload(""));
    bad.spec["template"]["containers"][0]["image"] = json!(5);
    assert!(matches!(store.plan(bad), Err(store::Error::Invalid(m)) if m.contains("expected a string")));
    let mut bad = one(&workload(""));
    bad.kind = "Gadget".into();
    assert!(store.apply(bad).is_err());
}

#[test]
fn a_view_keeps_a_resource_as_it_was_sent() {
    let mut theirs = Store::default();
    for n in 1..=3 {
        theirs.apply(one(&workload(&format!("  replicas: {n}\n")))).unwrap();
    }
    let key = "Workload/default/web";
    theirs.set_status(key, Some(json!({ "ready": 3 }))).unwrap();
    let sent = theirs.get(key).unwrap().clone();
    // Its revision and status as they were, one revision of it and no history.
    let mut view = Store::default();
    view.put(sent.clone());
    view.put(sent.clone());
    assert_eq!(view.get(key), Some(&sent));
    assert_eq!(view.history(key).unwrap().len(), 1);
    assert!(view.remove(key) && !view.remove(key) && view.get(key).is_none());
}

#[test]
fn history_is_bounded() {
    let mut store = Store::default();
    for n in 0..HISTORY_LIMIT + 5 {
        store.apply(one(&workload(&format!("  replicas: {n}\n")))).unwrap();
    }
    let history = store.history("Workload/default/web").unwrap();
    assert_eq!(history.len(), HISTORY_LIMIT);
    assert_eq!(
        history.last().unwrap().resource.metadata.revision,
        Some(HISTORY_LIMIT as u64 + 5)
    );
}

/// When a resource was first made is kept once the store is marked: set by the change
/// that makes it, the same after its history is trimmed, gone with it, new when it is made
/// again; and a batch that is refused leaves no mark of what it would have made.
#[test]
fn born_is_set_once_and_outlives_the_history() {
    let key = "Workload/default/web";
    let web = |n: usize| one(&workload(&format!("  replicas: {n}\n")));
    let mut store = Store::default();
    store.at(Some(100));
    store.apply(web(0)).unwrap();
    assert!(!store.marked() && store.born(key).is_none());
    let unmarked = serde_json::to_string(&store).unwrap();
    assert!(!unmarked.contains("born"), "{unmarked}");
    // What was there when it is marked: the time of the oldest revision kept, of entry 0.
    store.mark();
    assert_eq!(store.born(key), Some((0, 100)));
    store.at(Some(200));
    for n in 1..HISTORY_LIMIT + 50 {
        store.entry(n as u64);
        store.apply(web(n)).unwrap();
    }
    assert_eq!(store.history(key).unwrap().first().unwrap().at, 200);
    assert_eq!(store.born(key), Some((0, 100)));
    store.mark();
    assert_eq!(store.born(key), Some((0, 100)));
    // It is read back as it was written.
    let read: Store = serde_json::from_str(&serde_json::to_string(&store).unwrap()).unwrap();
    assert_eq!(read.born(key), Some((0, 100)));
    // Deleted and made again: new, of the entry that made it.
    store.delete(key).unwrap();
    assert_eq!(store.born(key), None);
    store.entry(900);
    store.at(Some(300));
    store.apply(web(0)).unwrap();
    assert_eq!(store.born(key), Some((900, 300)));
    store.entry(901);
    store.rollback(key, 1).unwrap();
    assert_eq!(store.born(key), Some((900, 300)));
    // A batch that is refused, and one only tried, make nothing.
    let other = || one(&workload("  replicas: 1\n").replace("name: web", "name: other"));
    // (Based on a revision it is not at.)
    let mut refused = one(&workload("  replicas: 1\n").replace("name: web", "name: third"));
    refused.metadata.revision = Some(7);
    assert!(store.apply_all(vec![other(), refused]).is_err());
    store.dry_run(vec![other()]).unwrap();
    assert_eq!(store.born("Workload/default/other"), None);
    store.apply_all(vec![other()]).unwrap();
    assert_eq!(store.born("Workload/default/other"), Some((901, 300)));
    assert!(store.remove("Workload/default/other") && store.born("Workload/default/other").is_none());
}

#[test]
fn package_history() {
    let package = |n: usize| {
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: Package\nmetadata:\n  name: web\nspec:\n  version: 1.0.0\n  files:\n    package.yaml: \"n{n}\"\n"
        ))
    };
    let mut store = Store::default();
    for n in 0..10 {
        store.apply(package(n)).unwrap();
    }
    let history = store.history("Package/web").unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].resource.metadata.revision, Some(8));

    // Rolling back within what is kept works; further back is refused.
    assert!(store.rollback("Package/web", 7).is_err());
    store.rollback("Package/web", 8).unwrap();
    let live = store.get("Package/web").unwrap();
    assert_eq!(live.metadata.revision, Some(11));
    assert_eq!(live.spec["files"]["package.yaml"], json!("n7"));

    // Other kinds keep the full limit.
    for n in 0..HISTORY_LIMIT + 5 {
        store.apply(one(&workload(&format!("  replicas: {n}\n")))).unwrap();
    }
    assert_eq!(store.history("Workload/default/web").unwrap().len(), HISTORY_LIMIT);
}

/// A NodeKey keeps its live revision only: a key the cluster forgot is in no earlier one.
#[test]
fn node_key_history() {
    let key = |wrapped: &str| {
        let id = "ab".repeat(32);
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata:\n  name: n1\nspec:\n  id: \"{id}\"\n  wrapped: \"{wrapped}\"\n"
        ))
    };
    let wrapped = "c0ffee".repeat(10); // pragma: allowlist secret
    let mut store = Store::default();
    store.apply(key(&wrapped)).unwrap();
    store.apply(key("")).unwrap();
    let history = store.history("NodeKey/n1").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].resource.metadata.revision, Some(2));
    assert!(!serde_json::to_string(&store).unwrap().contains(&wrapped));

    // A batch that is refused puts back what was there, its one revision.
    let mut bad = one(&workload(""));
    bad.metadata.name = "Not Valid".into();
    assert!(store.apply_all(vec![key(&wrapped), bad.clone()]).is_err());
    assert_eq!(store.history("NodeKey/n1").unwrap().len(), 1);
    assert!(!serde_json::to_string(&store).unwrap().contains(&wrapped));
    store.apply(key(&wrapped)).unwrap();
    assert!(store.apply_all(vec![key(""), bad]).is_err());
    let history = store.history("NodeKey/n1").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].resource.spec["wrapped"], json!(wrapped));

    // Other kinds keep theirs.
    for n in 0..5 {
        store.apply(one(&workload(&format!("  replicas: {n}\n")))).unwrap();
    }
    assert_eq!(store.history("Workload/default/web").unwrap().len(), 5);
}

#[test]
fn node_key_history_from_before_is_cut() {
    let key = |wrapped: &str| {
        let id = "ab".repeat(32);
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: NodeKey\nmetadata:\n  name: n1\nspec:\n  id: \"{id}\"\n  wrapped: \"{wrapped}\"\n"
        ))
    };
    let wrapped = "c0ffee".repeat(10); // pragma: allowlist secret
    let mut store = Store::default();
    store.apply(key(&wrapped)).unwrap();
    let first = serde_json::to_value(&store.history("NodeKey/n1").unwrap()[0]).unwrap();
    store.apply(key("")).unwrap();
    for n in 0..5 {
        store.apply(one(&workload(&format!("  replicas: {n}\n")))).unwrap();
    }
    // As a store from before the one-revision limit has it: the key in an earlier revision.
    let mut old = serde_json::to_value(&store).unwrap();
    old["resources"]["NodeKey/n1"].as_array_mut().unwrap().insert(0, first);
    let mut store: Store = serde_json::from_value(old).unwrap();
    assert!(serde_json::to_string(&store).unwrap().contains(&wrapped));

    assert!(store.cut_node_key_histories());
    let history = store.history("NodeKey/n1").unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].resource.metadata.revision, Some(2));
    assert!(!serde_json::to_string(&store).unwrap().contains(&wrapped));
    assert_eq!(store.history("Workload/default/web").unwrap().len(), 5);
    // Nothing left to cut.
    assert!(!store.cut_node_key_histories());
}

#[test]
fn timestamps() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(rfc3339(1_794_476_096), "2026-11-12T09:34:56Z");
}

#[test]
fn file_store() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("kith-file-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("nested/store");

    // Reading a store that does not exist gives an empty one and creates nothing.
    assert_eq!(FileStore::read(&path).unwrap().store, Store::default());
    assert!(!dir.exists());

    let mut fs = FileStore::open(&path).unwrap();
    fs.store.apply(one(&workload(""))).unwrap();
    fs.save().unwrap();
    fs.save().unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600,
        "secrets live here"
    );
    assert!(!dir.join("nested/store.tmp").exists());
    assert_eq!(FileStore::read(&path).unwrap().store, fs.store);
    drop(fs);

    // Damaged stores are errors, not panics and not silent resets.
    std::fs::write(&path, &std::fs::read(&path).unwrap()[..40]).unwrap();
    assert!(matches!(FileStore::open(&path), Err(store::Error::Io(m)) if m.contains("is not a kith store")));
    std::fs::write(&path, r#"{"resources":{"Workload/default/web":[]}}"#).unwrap();
    let mut fs = FileStore::open(&path).unwrap();
    assert!(fs.store.get("Workload/default/web").is_none());
    assert_eq!(fs.store.list(None).count(), 0);
    assert!(fs.store.delete("Workload/default/web").is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn apply_all_is_all_or_nothing() {
    let mut store = Store::default();
    let mut bad = one(&workload(""));
    bad.metadata.name = "Not Valid".into();
    assert!(store.apply_all(vec![one(&workload("")), bad]).is_err());
    assert_eq!(store.list(None).count(), 0, "the good one was not applied either");
    let changes = store.apply_all(load(JELLYFIN)).unwrap();
    assert_eq!(changes.len(), 3);
    assert_eq!(store.list(None).count(), 3);
    // Changes travel over the API as JSON.
    let wire: Vec<store::Change> = serde_json::from_str(&serde_json::to_string(&changes).unwrap()).unwrap();
    assert_eq!(wire, changes);
}

#[test]
fn quantities_have_values() {
    let q = |s: &str| kinds::Quantity::try_from(s.to_string()).unwrap().value();
    assert_eq!(
        (q("2"), q("500m"), q("1.5"), q("64Mi"), q("2Gi"), q("1G")),
        (2.0, 0.5, 1.5, 67108864.0, 2147483648.0, 1e9)
    );
}

#[test]
fn expose_host_is_a_domain_name() {
    let service = |host: &str| {
        let spec =
            format!("selector: {{ app: web }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: '{host}', via: edge }}");
        let yaml = format!("apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\nspec:\n  {spec}\n");
        Resource::from_source(&yaml)
            .map_err(|e| e.msg)?
            .into_iter()
            .try_for_each(|doc| doc.map(drop).map_err(|e| e.msg))
    };
    assert_eq!(service("shop.example.org"), Ok(()));
    for bad in [
        "",
        "https://shop.example.org",
        "shop.example.org:443",
        "shop example",
        "*.example.org",
        "a..b",
        ".a",
    ] {
        let said = service(bad).unwrap_err();
        assert!(
            said.contains("expose.host") && said.contains("not a domain name"),
            "{bad}: {said}"
        );
    }
    let long = vec!["a".repeat(60); 5].join(".");
    assert!(service(&long).unwrap_err().contains("expose.host"));
}

/// A Service's and a Namespace's name, and a namespace, are one DNS label: no `.` (Kubernetes allows
/// none, and a dotted one would name another replica: `db-0.db-replicas` is replica 0 of `db` under
/// `db-replicas`). Refused when submitted, not parsed: see `replay_takes_a_dotted_service...`.
/// Other kinds keep their dots.
/// A kept object is as deep as it is sent; a resource is refused past `MAX_DEPTH` levels, the
/// deepest the Raft log can read back once it wraps the resource, and the limit is the same at
/// every submission (the API, the Kubernetes API, Releases).
#[test]
fn a_resource_nested_past_the_limit_is_not_submitted() {
    let kept = |levels: usize| {
        let mut object = json!(0);
        for _ in 0..levels {
            object = json!({ "x": object });
        }
        let object = json!({ "kind": "ServiceAccount", "deep": object });
        serde_json::from_value::<Resource>(json!({
            "apiVersion": "kith.dev/v1", "kind": "KubeObject",
            "metadata": { "name": "sa", "namespace": "default" }, "spec": { "object": object },
        }))
        .unwrap()
    };
    // The resource, spec and object add three edges before the value at "deep".
    // Compute the boundary independently of the nesting check under test.
    let limit = MAX_DEPTH - 3;
    kept(limit).submitted().unwrap();
    let why = kept(limit + 1).submitted().unwrap_err();
    assert!(why.contains("nests past"), "{why}");
}

#[test]
fn a_new_service_or_namespace_name_is_one_dns_label() {
    let read = |kind: &str, meta: &str, spec: &str| -> Result<Resource, String> {
        let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ {meta} }}\n{spec}");
        let docs = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        docs.map(|mut docs| docs.remove(0)).map_err(|e| e.msg)
    };
    let service = "spec: { selector: { app: web }, ports: [{ port: 80 }] }\n";
    // What is submitted: refused where a dot would make another name's (`submitted`).
    read("Service", "name: web", service).unwrap().submitted().unwrap();
    read("Namespace", "name: media", "").unwrap().submitted().unwrap();
    read("Secret", "name: a.b", "spec: { data: { k: v } }\n")
        .unwrap()
        .submitted()
        .unwrap();
    for bad in ["db-0.db-replicas", "a.b"] {
        let said = read("Service", &format!("name: '{bad}'"), service)
            .unwrap()
            .submitted()
            .unwrap_err();
        assert!(said.contains("one DNS label") && said.contains(bad), "{bad}: {said}");
        let said = read("Namespace", &format!("name: '{bad}'"), "")
            .unwrap()
            .submitted()
            .unwrap_err();
        assert!(said.contains("one DNS label") && said.contains(bad), "{bad}: {said}");
    }
    let said = read("Service", "name: web, namespace: db.prod", service)
        .unwrap()
        .submitted()
        .unwrap_err();
    assert!(said.contains("namespace") && said.contains("db.prod"), "{said}");
    let said = read("Secret", "name: x, namespace: a.b", "spec: { data: { k: v } }\n")
        .unwrap()
        .submitted()
        .unwrap_err();
    assert!(said.contains("namespace") && said.contains("a.b"), "{said}");
}

/// A Workload's replicas are named `NAME-N`, one DNS label (63 characters): a name whose longest
/// replica name passes that is refused by name when submitted, and not left without replica names.
/// Not in `validated`: replay takes what an older binary logged.
#[test]
fn replica_name_limit() {
    let workload = |name: &str, replicas: u32| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name} }}\nspec:\n  replicas: {replicas}\n  template:\n    containers: [{{ name: main, image: example.org/web }}]\n"
        );
        one(&text)
    };
    let (sixty, sixty_two, sixty_three) = ("a".repeat(60), "a".repeat(62), "a".repeat(63));
    workload(&sixty, 1).submitted().unwrap();
    // The longest replica name counts: `NAME-99` is 63 characters (100 replicas), `NAME-100` 64.
    workload(&"a".repeat(60), 100).submitted().unwrap();
    workload(&"a".repeat(60), 101).submitted().unwrap_err();
    for name in [&sixty_two, &sixty_three] {
        let said = workload(name, 1).submitted().unwrap_err();
        assert!(said.contains(name.as_str()) && said.contains("replica"), "{said}");
    }
    // Replay still takes it, and no replicas means no names to fit.
    assert!(Store::default().apply_all(vec![workload(&sixty_three, 1)]).is_ok());
    workload(&sixty_three, 0).submitted().unwrap();
    // Other kinds are not named `NAME-N`.
    one("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }\nspec: { data: { k: v } }\n")
        .submitted()
        .unwrap();
}

/// What `validated` reads and another reader of the same text would not, or would read as something
/// else: refused before the log, in every kind. (`validated` takes it: the log may hold it.)
#[test]
fn a_spec_that_can_be_read_two_ways_is_told_from_one_that_cannot() {
    let sent = |kind: &str, spec: Value| -> Resource {
        serde_json::from_value(
            json!({ "apiVersion": API_VERSION, "kind": kind, "metadata": { "name": "sent" }, "spec": spec }),
        )
        .unwrap()
    };
    let policy = |action: Value| json!({ "ingress": [{ "action": action, "peers": [{ "cidr": "10.0.0.0/8" }] }] });
    let template = json!({ "containers": [{ "name": "a", "image": "busybox" }] });
    let workload = |strategy: Value| json!({ "strategy": strategy, "template": template });
    let mut taken = Vec::new();
    for (kind, spec) in [
        ("Workload", workload(json!({ "rolling": 1 }))),
        ("Workload", workload(json!({ "rolling": null }))),
        ("NetworkPolicy", policy(json!({ "allow": 1 }))),
        ("NetworkPolicy", policy(json!({ "allow": null }))),
        ("Node", json!({ "trust": { "worker": null } })),
        ("Cluster", json!({ "signing": { "open": null } })),
        ("Device", json!({ "node": "n", "class": { "gpu": 1 } })),
        ("DNSZone", json!(["home.example", 60, [], "more"])),
        (
            "Backup",
            json!({ "volume": "v", "every": "24h", "s3": ["https://s3.example", "b", null, null, "s", "more"] }),
        ),
    ] {
        let resource = sent(kind, spec);
        if resource.read_one_way().is_ok() {
            taken.push(format!("{kind}: {}", resource.spec));
        }
    }
    assert!(taken.is_empty(), "submitted:\n{}", taken.join("\n"));
    sent("Workload", workload(json!("rolling"))).read_one_way().unwrap();
    sent("NetworkPolicy", policy(json!("allow"))).read_one_way().unwrap();
    // A spec that is left out reads as an empty one, here as there.
    sent("Namespace", Value::Null).read_one_way().unwrap();
}

/// Every resource of kith's examples, as the CLI sends it (read from its file, then as JSON) and as
/// the API gives it back, is one that can be submitted.
#[test]
fn the_examples_can_be_submitted_as_they_are_sent() {
    let mut folders = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples"
    ))];
    let mut seen = 0;
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            if path.extension().is_none_or(|end| end != "yaml") {
                continue;
            }
            // (Not all are kith's own resources: some are Kubernetes' or Compose's.)
            let Ok(read) = Resource::from_source(&std::fs::read_to_string(&path).unwrap()) else {
                continue;
            };
            for resource in read.into_iter().flatten() {
                let sent: Resource = serde_json::from_slice(&serde_json::to_vec(&resource).unwrap()).unwrap();
                sent.read_one_way()
                    .unwrap_or_else(|e| panic!("{} {}: {e}", path.display(), sent.key()));
                let again = sent.validated().unwrap();
                again
                    .read_one_way()
                    .unwrap_or_else(|e| panic!("{} {}: {e}", path.display(), again.key()));
                seen += 1;
            }
        }
    }
    assert!(seen > 5, "{seen} resources of the examples were read");
}

/// Replay takes what an older binary logged: a plain variant with a value, which only a new
/// submission is refused for. The entry is stored with all its batch, as the older members did.
#[test]
fn replay_takes_a_variant_with_a_value_an_older_binary_logged() {
    let logged: Resource = serde_json::from_value(json!({ "apiVersion": API_VERSION, "kind": "Workload",
        "metadata": { "name": "web" }, "spec": { "strategy": { "rolling": 5 },
        "template": { "containers": [{ "name": "web", "image": "busybox:1.36", "ports": [{ "port": 80, "protocol": { "tcp": null } }] }] } } }))
    .unwrap();
    let beside =
        one("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: beside }\nspec: { data: { a: b } }\n");
    let mut store = Store::default();
    store.apply_all(vec![beside, logged]).unwrap();
    let web = &store.get("Workload/default/web").unwrap().spec;
    assert_eq!(web["strategy"], "rolling");
    assert_eq!(web["template"]["containers"][0]["ports"][0]["protocol"], "tcp");
    assert!(store.get("ConfigMap/default/beside").is_some());
}

/// Replay takes what an older binary logged: a value under a plain variant's name, and a struct
/// written as a list with more in it than the struct has. What is stored is what main at bc423f4a
/// stored (its output, copied here): a member that refused it would drop the whole entry, and its
/// store would differ from the others'.
#[test]
fn replay_takes_what_a_type_has_no_place_for() {
    let logged = json!({ "apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": { "name": "web" }, "spec": {
        "strategy": { "rolling": 5 },
        "template": { "containers": [{ "name": "web", "image": "busybox:1.36",
            "ports": [["http", 8080, { "tcp": [1] }, null, "more", 9]] }] } } });
    let logged: Resource = serde_json::from_value(logged).unwrap();
    let stored = r#"{"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"web","namespace":"default"},"spec":{"strategy":"rolling","template":{"containers":[{"name":"web","image":"busybox:1.36","ports":[{"name":"http","port":8080,"protocol":"tcp"}]}]}}}"#;
    let read = logged.clone().validated().unwrap();
    assert_eq!(serde_json::to_string(&read).unwrap(), stored);
    let mut store = Store::default();
    let config =
        one("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: beside }\nspec: { data: { a: b } }\n");
    store.apply_all(vec![config, logged]).unwrap();
    assert_eq!(store.get("Workload/default/web").unwrap().spec, read.spec);
    assert!(store.get("ConfigMap/default/beside").is_some());
}

/// Replay takes what an older binary logged: a dotted Service and namespace are applied, as
/// they were, because the one-label rule is only at submission (`submitted`), not in `validated`.
#[test]
fn replay_takes_a_dotted_service_an_older_binary_logged() {
    let mut store = Store::default();
    let old = one(
        "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: 'db-0.db-replicas' }\nspec: { selector: { app: web }, ports: [{ port: 80 }] }\n",
    );
    let dotted_ns = one(
        "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: db-0, namespace: 'db.prod' }\nspec: { selector: { app: web }, ports: [{ port: 80 }] }\n",
    );
    store.apply_all(vec![old, dotted_ns]).unwrap();
    assert!(store.get("Service/default/db-0.db-replicas").is_some());
    assert!(store.get("Service/db.prod/db-0").is_some());
}

/// A DNS zone under the cluster's own names, and a Backup that runs more often than an hour, are
/// refused when submitted (`submitted_by_node`), not in `validated`: replay takes one an older
/// binary logged, as the zone's records are refused where they are served (dns.rs).
#[test]
fn a_zone_under_the_clusters_names_and_a_fast_backup_are_refused_when_submitted() {
    let read = |kind: &str, spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: n }}\nspec: {spec}\n");
        let docs = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        docs.map_err(|e| e.msg)
    };
    let submit = |kind: &str, spec: &str| -> Result<(), String> {
        read(kind, spec)?
            .iter()
            .try_for_each(|resource| resource.submitted_by_node())
    };
    submit("DNSZone", "{ domain: home.example }").unwrap();
    for domain in ["cluster.local", "svc.cluster.local", "Cluster.Local"] {
        let said = submit("DNSZone", &format!("{{ domain: {domain} }}")).unwrap_err();
        assert!(said.contains("cluster.local"), "{domain}: {said}");
    }
    // (`local` itself is a LAN's default domain, not the cluster's.)
    submit("DNSZone", "{ domain: local }").unwrap();
    submit("Backup", "{ volume: data, every: 1h }").unwrap();
    submit("Backup", "{ volume: data, every: 24h }").unwrap();
    // A schedule that fires more often than hourly is refused as a short `every` is: its extra
    // copies would never be made.
    for schedule in ["*/15 * * * *", "0,30 * * * *", "* * * * *"] {
        let said = submit("Backup", &format!("{{ volume: data, schedule: '{schedule}' }}")).unwrap_err();
        assert!(
            said.contains("schedule:") && said.contains("hour"),
            "{schedule}: {said}"
        );
    }
    submit("Backup", "{ volume: data, schedule: '0 * * * *' }").unwrap();
    submit("Backup", "{ volume: data, schedule: '0 3 * * *' }").unwrap();
    for every in ["1s", "59m"] {
        let said = submit("Backup", &format!("{{ volume: data, every: {every} }}")).unwrap_err();
        assert!(said.contains("every:") && said.contains("hour"), "{every}: {said}");
    }
    // Replay takes what an older binary logged: the zone and the fast backup are stored as they were.
    let logged = |kind: &str, spec: &str| read(kind, spec).unwrap().remove(0);
    let mut store = Store::default();
    store
        .apply_all(vec![
            logged("DNSZone", "{ domain: cluster.local }"),
            logged("Backup", "{ volume: data, every: 1s }"),
        ])
        .unwrap();
    assert!(store.list(Some("DNSZone")).count() == 1 && store.list(Some("Backup")).count() == 1);
}

/// Ingress from an IPv4 cidr is allowed (a LAN client of a published port comes from IPv4); a
/// cidr that cannot be read is still refused when submitted.
#[test]
fn a_network_policy_takes_an_ipv4_ingress_cidr_and_refuses_one_it_cannot_read() {
    let policy = |ingress: &str| Resource {
        api_version: API_VERSION.into(),
        kind: "NetworkPolicy".into(),
        metadata: serde_json::from_value(json!({ "name": "p" })).unwrap(),
        spec: serde_json::from_str(&format!("{{ \"ingress\": [{ingress}] }}")).unwrap(),
        status: None,
    };
    for ok in [
        r#"{ "action": "deny", "peers": [{ "cidr": "203.0.113.0/24" }] }"#,
        r#"{ "action": "allow", "peers": [{ "cidr": "10.0.0.0/8" }], "ports": [8080] }"#,
        r#"{ "action": "allow", "peers": [{ "cidr": "fd00::/8" }] }"#,
    ] {
        policy(ok).submitted_by_node().unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in [
        r#"{ "action": "deny", "peers": [{ "cidr": "nonsense" }] }"#,
        r#"{ "action": "allow", "peers": [{ "cidr": "::ffff:10.0.0.0/104" }] }"#,
        r#"{ "action": "allow", "peers": [{ "cidr": "10.0.0.0/33" }] }"#,
    ] {
        assert!(policy(bad).submitted_by_node().is_err(), "{bad}");
    }
}

/// Replay takes a NetworkPolicy an older binary logged with a cidr that cannot be read: refused
/// when submitted (`submitted`), not in `validated`, or the policy would vanish on replay and
/// the pods it holds would be open. (The enforcer keeps everybody out for it.)
#[test]
fn network_policy_cidr_replay_takes_one_an_older_binary_logged() {
    let logged = Resource {
        api_version: API_VERSION.into(),
        kind: "NetworkPolicy".into(),
        metadata: serde_json::from_value(json!({ "name": "old" })).unwrap(),
        spec: json!({ "ingress": [{ "action": "deny", "peers": [{ "cidr": "nonsense" }] }, { "action": "allow" }] }),
        status: None,
    };
    assert!(logged.submitted_by_node().is_err(), "a new one is refused");
    let mut store = Store::default();
    store.apply_all(vec![logged]).unwrap();
    assert!(store.get("NetworkPolicy/default/old").is_some());
}

/// A headless Service has no address to send a host to: it is refused with `expose` at apply,
/// and not served without its host (its name answers its replicas, and nothing else).
#[test]
fn a_headless_service_has_no_expose() {
    let read = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\n{spec}");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    read("spec: { selector: { app: web }, ports: [{ port: 80 }], headless: true }\n").unwrap();
    let said = read(
        "spec: { selector: { app: web }, ports: [{ port: 80 }], headless: true, expose: { host: shop.example.org, via: edge } }\n",
    )
    .unwrap_err();
    assert!(said.contains("headless") && said.contains("expose"), "{said}");
}

/// `lan` opts a Service in to `NAME.kith.local` on the LAN (T-1213): NAME is one DNS label, by
/// default the Service's name made one; a headless Service has no address to answer with.
#[test]
fn a_service_lan_name_is_one_dns_label() {
    let read = |name: &str, spec: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec: {{ selector: {{ app: web }}, ports: [{{ port: 80 }}], {spec} }}\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(|docs| docs.into_iter().next().unwrap()).map_err(|e| e.msg)
    };
    let lan = |name: &str, spec: &str| {
        let service = read(name, spec).unwrap();
        let spec: kinds::ServiceSpec = serde_json::from_value(service.spec).unwrap();
        spec.lan_name(name)
    };
    assert_eq!(lan("web", "lan: {}"), Some("web".into()));
    assert_eq!(lan("web", "lan: { name: shop }"), Some("shop".into()));
    assert_eq!(
        lan("a.b", "lan: {}"),
        Some("a-b".into()),
        "a Service's name with a dot is made one label"
    );
    assert_eq!(lan("web", "headless: false"), None, "not opted in");
    for bad in ["Shop", "a.b", "shop.kith.local", "-x", "x-", "''", "a_b", "shop name"] {
        let said = read("web", &format!("lan: {{ name: {bad} }}")).unwrap_err();
        assert!(said.contains("lan.name"), "{bad}: {said}");
    }
    let said = read("web", "headless: true, lan: {}").unwrap_err();
    assert!(said.contains("headless") && said.contains("lan"), "{said}");
    // The name is served over https: a Service with only a udp port has nothing to serve it.
    let udp = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: dns }\n\
               spec: { selector: { app: dns }, ports: [{ port: 53, protocol: udp }], lan: {} }\n";
    let said = Resource::from_source(udp)
        .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
        .map_err(|e| e.msg)
        .unwrap_err();
    assert!(said.contains("lan") && said.contains("TCP"), "{said}");
}

/// `scaleToZero` is two durations, on a Service that has an address and only TCP ports: the rest
/// is refused at apply, not left to sleep a Workload nothing can wake.
#[test]
fn scale_to_zero_is_checked_at_apply() {
    let read = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\n{spec}");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    let with = |s2z: &str, rest: &str| {
        read(&format!(
            "spec: {{ selector: {{ app: web }}, ports: [{{ port: 80 }}], scaleToZero: {s2z}{rest} }}\n"
        ))
    };
    with("{ idle: 5m, start: 30s }", "").unwrap();
    // The ends of what is allowed: `idle` 30 s to 30 days, `start` up to 10 minutes.
    with("{ idle: 30s, start: 10m }", "").unwrap();
    with("{ idle: 30d, start: 1s }", "").unwrap();
    for bad in [
        "{ idle: 29s, start: 30s }",
        "{ idle: 31d, start: 30s }",
        "{ idle: 213503982334601d, start: 30s }",
        "{ idle: 0s, start: 30s }",
        "{ idle: soon, start: 30s }",
        "{ idle: 5m, start: 0s }",
        "{ idle: 5m, start: 2h }",
    ] {
        let said = with(bad, "").unwrap_err();
        assert!(said.contains("scaleToZero"), "{bad}: {said}");
    }
    let said = with("{ idle: 5m, start: 30s }", ", headless: true").unwrap_err();
    assert!(said.contains("scaleToZero") && said.contains("headless"), "{said}");
    let said = read("spec: { selector: { app: web }, ports: [{ port: 80, protocol: udp }], scaleToZero: { idle: 5m, start: 30s } }\n")
        .unwrap_err();
    assert!(said.contains("scaleToZero") && said.contains("udp"), "{said}");
}

#[test]
fn expose_host_is_one_a_certificate_authority_issues_for() {
    for bad in [
        "203.0.113.7",
        "2130706433",
        "shop.example.123",
        "-shop.example.org",
        "shop-.example.org",
        "shop.-a.org",
        "my_shop.example.org",
        "web.kith.local",
        "kith.local",
    ] {
        let spec =
            format!("selector: {{ app: web }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: '{bad}', via: edge }}");
        let yaml = format!("apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\nspec:\n  {spec}\n");
        let said = Resource::from_source(&yaml).unwrap().remove(0).unwrap_err().msg;
        assert!(said.contains("expose.host") && said.contains(bad), "{bad}: {said}");
    }
    assert_eq!(crate::kinds::expose_host_refused("shop.example.org"), None);
    assert_eq!(crate::kinds::expose_host_refused("a-b.c1.org"), None);
    // Case does not change the answer: a name under kith.local is refused in any case.
    assert!(crate::kinds::expose_host_refused("WEB.KITH.LOCAL").is_some());
    assert!(crate::kinds::expose_host_refused("Kith.Local").is_some());
    assert_eq!(crate::kinds::expose_host_refused("Shop.Example.ORG"), None);
}

#[test]
fn namespace_hosts_refuse_kith_local_in_any_case() {
    for bad in ["*.kith.local", "*.KITH.LOCAL", "web.Kith.Local", "kith.local"] {
        let yaml = format!(
            "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: shop }}\nspec: {{ hosts: ['{bad}'] }}\n"
        );
        let said = Resource::from_source(&yaml).unwrap().remove(0).unwrap_err().msg;
        assert!(
            said.contains("hosts") && said.to_ascii_lowercase().contains(&bad.to_ascii_lowercase()),
            "{bad}: {said}"
        );
    }
}

#[test]
fn expose_asks_for_the_proxy_protocol() {
    let service = |expose: &str| {
        let yaml = format!(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\nspec:\n  \
             selector: {{ app: web }}\n  ports: [{{ port: 80 }}]\n  expose: {expose}\n"
        );
        let resource = Resource::from_source(&yaml).unwrap().remove(0).map_err(|e| e.msg)?;
        serde_json::from_value::<kinds::ServiceSpec>(resource.spec).map_err(|e| e.to_string())
    };
    let on = service("{ host: a.example.org, via: edge, proxyProtocol: true }").unwrap();
    assert_eq!(on.expose.unwrap().proxy_protocol, Some(true));
    let off = service("{ host: a.example.org, via: edge }").unwrap();
    assert_eq!(off.expose.unwrap().proxy_protocol, None);
    assert!(service("{ host: a.example.org, via: edge, proxyProtocol: yes please }").is_err());
    // Who vouches for the certificate: ACME unless it says `cluster`; nobody else.
    let issued = |issuer: &str| service(&format!("{{ host: a.home.lan, via: edge, issuer: {issuer} }}"));
    assert_eq!(
        issued("cluster").unwrap().expose.unwrap().issuer,
        Some(kinds::ExposeIssuer::Cluster)
    );
    assert_eq!(
        issued("acme").unwrap().expose.unwrap().issuer,
        Some(kinds::ExposeIssuer::Acme)
    );
    assert_eq!(
        service("{ host: a.home.lan, via: edge }")
            .unwrap()
            .expose
            .unwrap()
            .issuer,
        None
    );
    assert!(issued("letsencrypt").is_err());
}

#[test]
fn expose_paths_and_headers_are_checked_naming_the_field() {
    let service = |expose: &str| {
        let yaml = format!(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: web }}\nspec:\n  \
             selector: {{ app: web }}\n  ports: [{{ port: 80 }}]\n  expose: {expose}\n"
        );
        let resource = Resource::from_source(&yaml).unwrap().remove(0).map_err(|e| e.msg)?;
        serde_json::from_value::<kinds::ServiceSpec>(resource.spec).map_err(|e| e.to_string())
    };
    let host = "host: a.example.org, via: edge";
    let fine = service(&format!(
        "{{ {host}, paths: [{{ path: /, service: web, port: 80 }}, {{ path: /api/, exact: true, service: api, port: \
         8080 }}], headers: {{ X-Env: 'prod; a=b' }} }}"
    ))
    .unwrap()
    .expose
    .unwrap();
    assert_eq!(fine.paths.len(), 2);
    assert_eq!(fine.paths[1].exact, Some(true));
    assert_eq!(fine.headers["X-Env"], "prod; a=b");
    // A host without either reads as before, and writes as before.
    let plain = service(&format!("{{ {host} }}")).unwrap().expose.unwrap();
    assert!(plain.paths.is_empty() && plain.headers.is_empty());
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        serde_json::json!({"host": "a.example.org", "via": "edge"})
    );

    let refused = |expose: &str, field: &str| {
        let said = service(&format!("{{ {host}, {expose} }}")).unwrap_err();
        assert!(said.contains(field), "{expose}: {said}");
    };
    let path = |p: &str| format!("paths: [{{ path: '{p}', service: web, port: 80 }}]");
    for bad in ["app", "/a b", "/a?x=1", "/a#top", "/caf\u{e9}", "/a\tb", ""] {
        refused(&path(bad), "expose.paths[0].path");
    }
    refused(&path(&format!("/{}", "a".repeat(1100))), "expose.paths[0].path");
    refused(
        "paths: [{ path: /a, service: web, port: 80 }, { path: /a/, service: api, port: 80 }]",
        "expose.paths[1].path: `/a/` is there twice",
    );
    refused(
        "paths: [{ path: /a, service: Web_1, port: 80 }]",
        "expose.paths[0].service",
    );
    refused(
        "paths: [{ path: /a, service: ../x, port: 80 }]",
        "expose.paths[0].service",
    );
    refused("paths: [{ path: /a, service: web, port: 0 }]", "expose.paths[0].port");
    refused(
        "paths: [{ path: /a, service: web, port: 80, namespace: other }]",
        "namespace",
    );
    refused("proxyProtocol: true, headers: { X-A: b }", "expose.proxyProtocol");
    for name in [
        "Connection",
        "transfer-encoding",
        "Upgrade",
        "Host",
        "Content-Length",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Authorization",
        "X-Forwarded-For",
        "x-forwarded-proto",
        "X-Forwarded-Host",
        "Forwarded",
        "X A",
        "X:A",
        "",
    ] {
        refused(
            &format!("headers: {{ '{name}': v }}"),
            &format!("expose.headers[{name}]"),
        );
    }
    for value in ["a\\r\\nX-Evil: 1", "a\\nb", "a\\rb", "a\\u0000b", "\\u00e9t\\u00e9"] {
        refused(&format!("headers: {{ X-A: \"{value}\" }}"), "expose.headers[X-A]");
    }
    refused("headers: { X-A: a, x-a: b }", "named twice");
}

#[test]
fn dns_block_list_is_checked() {
    let list = |spec: &str| {
        let yaml = format!("apiVersion: kith.dev/v1\nkind: DNSBlockList\nmetadata: {{ name: ads }}\nspec: {spec}\n");
        let docs = Resource::from_source(&yaml).map_err(|e| e.msg)?;
        docs.into_iter().try_for_each(|doc| doc.map(drop).map_err(|e| e.msg))
    };
    let sha = "a".repeat(64);
    for ok in [
        "{ url: 'https://lists.example/hosts.txt' }".to_string(),
        format!("{{ url: 'https://lists.example:8443/h?x=1', sha256: {sha}, interval: 6h, answer: unspecified }}"),
        "{ configMap: { name: ads, key: hosts }, clients: [192.168.0.0/16, 'fd00::/8'] }".to_string(),
        "{ configMap: { name: ads, key: hosts }, answer: nxdomain }".to_string(),
    ] {
        assert_eq!(list(&ok), Ok(()), "{ok}");
    }
    for (bad, why) in [
        ("{}", "exactly one"),
        (
            "{ url: 'https://a.example/x', configMap: { name: a, key: b } }",
            "exactly one",
        ),
        ("{ url: 'http://a.example/x' }", "not an https://"),
        ("{ url: 'ftp://a.example/x' }", "not an https://"),
        ("{ url: 'https://' }", "needs a host"),
        ("{ url: 'https://user:pw@a.example/x' }", "no user or password"),
        ("{ url: 'https://a.example/a b' }", "space or control"),
        ("{ url: 'https://a.example/x', sha256: abc }", "64 hexadecimal"),
        ("{ url: 'https://a.example/x', interval: 1m }", "at least 5m"),
        ("{ url: 'https://a.example/x', interval: soon }", "not like"),
        ("{ configMap: { name: a, key: b }, interval: 1h }", "for a `url` list"),
        ("{ configMap: { name: '', key: b } }", "name and a key"),
        // (Read from kith-system only: there is no namespace to say.)
        ("{ configMap: { namespace: dns, name: a, key: b } }", "namespace"),
        ("{ url: 'https://a.example/x', clients: [lan] }", "not a network"),
        ("{ url: 'https://a.example/x', answer: redirect }", "unknown variant"),
        ("{ url: 'https://a.example/x', extra: 1 }", "extra"),
    ] {
        let said = list(bad).unwrap_err();
        assert!(said.contains(why), "{bad}: {said}");
    }
}

#[test]
fn dns_kinds_are_checked() {
    let zone = |spec: &str| format!("apiVersion: kith.dev/v1\nkind: DNSZone\nmetadata: {{ name: z }}\nspec: {spec}\n");
    let record =
        |spec: &str| format!("apiVersion: kith.dev/v1\nkind: DNSRecord\nmetadata: {{ name: r }}\nspec: {spec}\n");
    let good = |yaml: String| {
        let docs = Resource::from_source(&yaml).map_err(|e| e.msg)?;
        docs.into_iter().try_for_each(|doc| doc.map(drop).map_err(|e| e.msg))
    };
    let said = |yaml: String| good(yaml).unwrap_err();

    assert_eq!(
        good(zone(
            "{ domain: home.example, clients: [192.168.0.0/16, 'fd00::/8', 10.0.0.1] }"
        )),
        Ok(())
    );
    assert!(said(zone("{ domain: 'home example' }")).contains("not a domain name"));
    assert!(said(zone("{ domain: Node.Kith }")).contains("the cluster's own"));
    assert!(
        said(zone(&format!(
            "{{ domain: {}.example }}",
            vec!["a".repeat(60); 4].join(".")
        )))
        .contains("longer than 240")
    );
    assert!(said(zone("{ domain: a.b, clients: [10.0.0.0/33] }")).contains("prefix length"));
    assert!(said(zone("{ domain: a.b, clients: [lan] }")).contains("not a network"));

    for ok in [
        "{ zone: z, name: nas, type: A, values: [192.168.1.20, 192.168.1.21] }",
        "{ zone: z, name: '@', type: AAAA, values: ['fd00::1'], ttl: 60 }",
        "{ zone: z, name: '*.apps', type: CNAME, values: [nas.home.example.] }",
        "{ zone: z, name: _http._tcp, type: SRV, values: ['0 5 8080 nas.home.example'] }",
        "{ zone: z, name: '@', type: TXT, values: ['v=spf1 -all'] }",
    ] {
        assert_eq!(good(record(ok)), Ok(()), "{ok}");
    }
    for (bad, why) in [
        (
            "{ zone: z, name: nas, type: A, values: ['fd00::1'] }",
            "not an IPv4 address",
        ),
        ("{ zone: z, name: nas, type: A, values: [] }", "1 to 100 values"),
        (
            "{ zone: z, name: 'a b', type: A, values: [1.2.3.4] }",
            "not a name like",
        ),
        (
            "{ zone: z, name: nas, type: CNAME, values: [a.b, c.d] }",
            "a CNAME has one value",
        ),
        (
            "{ zone: z, name: nas, type: SRV, values: ['0 5 nas'] }",
            "priority weight port target",
        ),
        ("{ zone: z, name: nas, type: MX, values: [a.b] }", "MX"),
    ] {
        let said = said(record(bad));
        assert!(said.contains(why), "{bad}: {said}");
    }
}

const GAME: &str = "
apiVersion: kith.dev/v1
kind: KindDefinition
metadata: { name: gameserver }
spec:
  group: games.example.com
  version: v1
  kind: GameServer
  schema:
    type: object
    required: [map]
    additionalProperties: false
    properties:
      map: { type: string }
      players: { type: integer, minimum: 1, maximum: 64 }
  columns:
    - { name: Map, path: spec.map }
";

/// A kind may be of several versions at once: each resource is held to the schema of the one it
/// says it is of, may be written over as another, and what is stored outlives its version.
#[test]
fn a_kind_has_versions_side_by_side() {
    let two = format!(
        "{GAME}  versions:\n    - version: v2\n      schema: {{ type: object, required: [maps], additionalProperties: false, \
         properties: {{ maps: {{ type: array, items: {{ type: string }} }} }} }}\n"
    );
    let game = |version: &str, spec: &str| {
        one(&format!(
            "apiVersion: games.example.com/{version}\nkind: GameServer\nmetadata: {{ name: one }}\nspec: {spec}\n"
        ))
    };
    let mut store = Store::default();
    store.apply(one(&two)).unwrap();
    store.apply(game("v1", "{ map: dust }")).unwrap();
    for (version, spec, why) in [
        ("v2", "{ map: dust }", "spec.maps: is required"),
        ("v1", "{ maps: [dust] }", "spec.map: is required"),
        (
            "v3",
            "{ map: dust }",
            "GameServer is `games.example.com/v1` or `games.example.com/v2`, not `games.example.com/v3`",
        ),
    ] {
        let said = store.apply(game(version, spec)).unwrap_err().to_string();
        assert!(said.contains(why), "{said}");
    }
    let made = store.apply(game("v2", "{ maps: [dust, ice] }")).unwrap().after;
    assert_eq!(
        (made.api_version.as_str(), made.metadata.revision),
        ("games.example.com/v2", Some(2))
    );
    let back = store.rollback("GameServer/default/one", 1).unwrap().after;
    assert_eq!(back.api_version, "games.example.com/v1");

    // The version goes: what is stored of it stays, and its next write is told what there is.
    store.apply(game("v2", "{ maps: [dust] }")).unwrap();
    store.apply(one(GAME)).unwrap();
    assert!(store.get("GameServer/default/one").is_some());
    let gone = store.apply(game("v2", "{ maps: [ice] }")).unwrap_err().to_string();
    assert!(gone.contains("GameServer is `games.example.com/v1`, not"), "{gone}");

    for (bad, why) in [
        (two.replace("version: v2", "version: v1"), "is there twice"),
        (two.replace("version: v2", "version: two"), "must be like v1 or v1beta1"),
        (two.replace("items:", "minContains:"), "minContains"),
    ] {
        let refused = Resource::from_source(&bad).unwrap().remove(0);
        let said = match refused {
            Err(why) => format!("{why:?}"),
            Ok(read) => store.apply(read).unwrap_err().to_string(),
        };
        assert!(said.contains(why), "{said}");
    }
}

#[test]
fn custom_kinds_are_checked_by_the_store() {
    let mut store = Store::default();
    let server =
        |rest: &str| format!("apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: one }}\n{rest}");
    let refused = |store: &mut Store, src: &str| store.apply(one(src)).unwrap_err().to_string();

    // No definition, no kind; and kith's own apiVersion is for kith's own kinds.
    assert!(refused(&mut store, &server("spec: { map: dust }")).contains("no KindDefinition makes it"));
    assert!(
        err("apiVersion: kith.dev/v1\nkind: GameServer\nmetadata: { name: one }\n")
            .2
            .contains("unknown kind")
    );

    store.apply(one(GAME)).unwrap();
    let made = store
        .apply(one(&server("spec: { map: dust, players: 8 }")))
        .unwrap()
        .after;
    assert_eq!(
        (made.key().as_str(), made.api_version.as_str()),
        ("GameServer/default/one", "games.example.com/v1")
    );
    // One of kith's own kinds in other capitals is no kind of anyone's.
    let shouted = server("spec: {}").replace("GameServer", "WORKLOAD");
    assert!(err(&shouted).2.contains("did you mean `Workload`"));
    let mut forged = made.clone();
    (forged.kind, forged.metadata.revision) = ("SOURCE".into(), None);
    assert!(
        store
            .apply(forged)
            .unwrap_err()
            .to_string()
            .contains("did you mean `Source`")
    );
    assert_eq!(one(&made.to_yaml()), made);

    // What the schema says, with the path; the apiVersion; a spec that is no mapping.
    let wrong = refused(&mut store, &server("spec: { players: 99, cheats: true }"));
    for said in [
        "spec.map: is required",
        "spec.players: it must be at most 64",
        "spec.cheats: is not a field the schema has",
    ] {
        assert!(wrong.contains(said), "{wrong}");
    }
    let other = server("spec: { map: dust }").replace("example.com/v1", "example.com/v2");
    assert!(refused(&mut store, &other).contains("GameServer is `games.example.com/v1`"));
    assert!(err(&server("spec: [1]")).2.contains("spec"));
    assert!(
        err(&server("").replace("GameServer", "gameServer"))
            .2
            .contains("invalid kind")
    );

    // One definition for a kind; its kind and scope stay, and it stays, while it is used.
    let again = GAME.replace("name: gameserver", "name: again");
    let lower = again.replace("kind: GameServer", "kind: Gameserver");
    assert!(refused(&mut store, &lower).contains("already defines `GameServer`"));
    let second = refused(&mut store, &again);
    assert!(
        second.contains("KindDefinition/gameserver already defines `GameServer`"),
        "{second}"
    );
    let cluster = GAME.replace("version: v1\n", "version: v1\n  namespaced: false\n");
    assert!(refused(&mut store, &cluster).contains("1 `GameServer` resources exist"));
    assert!(
        store
            .delete("KindDefinition/gameserver")
            .unwrap_err()
            .to_string()
            .contains("delete them first")
    );
    store.delete("GameServer/default/one").unwrap();
    store.apply(one(&cluster)).unwrap();
    assert_eq!(
        store.apply(one(&server("spec: { map: dust }"))).unwrap().after.key(),
        "GameServer/one"
    );
    let placed = server("spec: { map: dust }").replace("name: one", "name: one, namespace: shop");
    assert!(refused(&mut store, &placed).contains("cluster-scoped"));
    store.delete("GameServer/one").unwrap();
    store.delete("KindDefinition/gameserver").unwrap();
}

#[test]
fn custom_kind_definitions_are_checked() {
    let wrong = |from: &str, to: &str| err(&GAME.replace(from, to)).2;
    assert!(wrong("kind: GameServer", "kind: Workload").contains("one of kith's own kinds"));
    assert!(wrong("kind: GameServer", "kind: game_server").contains("invalid kind"));
    // `Audit` is the role resource that reads the audit log: no definition takes it, in any case.
    assert!(wrong("kind: GameServer", "kind: Audit").contains("reserved"));
    assert!(wrong("kind: GameServer", "kind: AUDIT").contains("reserved"));
    // `Unconfined` is the right to run a container with no seccomp filter: a submission may not
    // name a kind so, in any case. (Not `check`: replay runs that again, and takes what was logged.)
    let submitted = |kind: &str| one(&GAME.replace("kind: GameServer", &format!("kind: {kind}"))).submitted();
    assert!(submitted("Unconfined").unwrap_err().contains("reserved"));
    assert!(submitted("UNCONFINED").unwrap_err().contains("reserved"));
    assert!(submitted("GameServer").is_ok());
    assert!(wrong("games.example.com", "kith.dev").contains("not kith.dev"));
    assert!(wrong("games.example.com", "games").contains("domain name"));
    assert!(wrong("version: v1", "version: one").contains("like v1 or v1beta1"));
    assert!(wrong("type: object", "oneOf: []").contains("`oneOf` is not a keyword kith checks"));
    assert!(wrong("path: spec.map", "path: 'spec..map'").contains("dotted path"));
}

/// A batch is all or nothing and a dry run changes nothing, without a copy of the store:
/// what they put back is the histories they touched.
#[test]
fn batches_and_dry_runs_leave_the_store_as_it_was() {
    let cm = |name: &str, value: &str| {
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ k: {value} }} }}"
        ))
    };
    let mut store = Store::default();
    store.apply_all(vec![cm("a", "1"), cm("b", "1")]).unwrap();
    let before = store.clone();
    // A dry run says what would happen (a later one sees an earlier) and changes nothing.
    let said = store
        .dry_run(vec![cm("a", "2"), cm("a", "3"), cm("c", "1"), cm("b", "1")])
        .unwrap();
    let actions: Vec<_> = said.iter().map(|c| (c.after.metadata.revision, c.action)).collect();
    let (updated, created, unchanged) = (Action::Updated, Action::Created, Action::Unchanged);
    assert_eq!(
        actions,
        [
            (Some(2), updated),
            (Some(3), updated),
            (Some(1), created),
            (Some(1), unchanged)
        ]
    );
    assert_eq!(store, before);
    // A refused one takes back the ones before it: an update, a new key.
    let mut refused = one("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: d }");
    refused.metadata.revision = Some(7);
    assert!(store.apply_all(vec![cm("a", "2"), cm("e", "1"), refused]).is_err());
    assert_eq!(store, before);
    // And a good one is kept.
    store.apply_all(vec![cm("a", "2"), cm("e", "1")]).unwrap();
    assert_eq!(store.get("ConfigMap/default/a").unwrap().metadata.revision, Some(2));
    assert!(store.get("ConfigMap/default/e").is_some());
}

#[test]
fn an_image_kind_names_a_volume_and_a_tag_a_registry_can_serve() {
    let image = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Image\nmetadata: {{ name: hello }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    image("{ volume: out }").unwrap();
    image("{ volume: out, tag: v1.2_rc-3, job: build, entrypoint: [/bin/hello], env: ['A=b=c', 'EMPTY='], workingDir: /srv }").unwrap();
    assert!(image("{ tag: '1' }").unwrap_err().contains("volume"));
    for bad in ["a/b", "a:b", "-a", ".a", "é", "'a b'", "''"] {
        assert!(
            image(&format!("{{ volume: out, tag: {bad} }}"))
                .unwrap_err()
                .contains("tag:"),
            "{bad}"
        );
    }
    assert!(
        image("{ volume: out, env: [NOPE] }")
            .unwrap_err()
            .contains("NAME=value")
    );
    assert!(
        image("{ volume: out, env: ['=x'] }")
            .unwrap_err()
            .contains("NAME=value")
    );
    assert!(
        image("{ volume: out, workingDir: srv }")
            .unwrap_err()
            .contains("workingDir")
    );
}

#[test]
fn a_backup_says_how_often_and_sends_keys_over_tls_only() {
    use crate::kinds::every;
    assert_eq!(
        (every("90s"), every("30m"), every("24h"), every("7d")),
        (Some(90), Some(1800), Some(86400), Some(604_800))
    );
    for bad in ["", "h", "0h", "-1h", "1.5h", "24", "24 h", "1w", "5é", "é", "+5h"] {
        assert_eq!(every(bad), None, "{bad}");
    }
    let backup = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Backup\nmetadata: {{ name: nightly }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    backup("{ volume: data, every: 24h }").unwrap();
    assert!(backup("{ volume: data, every: daily }").unwrap_err().contains("every:"));
    let s3 = |endpoint: &str, bucket: &str| {
        backup(&format!(
            "{{ volume: data, every: 1h, s3: {{ endpoint: '{endpoint}', bucket: '{bucket}', secret: keys }} }}"
        ))
    };
    backup("{ volume: data, schedule: '0 3 * * *' }").unwrap();
    for bad in [
        "{ volume: data }",
        "{ volume: data, every: 1d, schedule: '0 3 * * *' }",
        "{ volume: data, schedule: '0 25 * * *' }",
    ] {
        assert!(backup(bad).unwrap_err().contains("schedule"), "{bad}");
    }
    s3("https://s3.example.org", "backups").unwrap();
    assert!(s3("http://127.0.0.1:9000", "backups").unwrap_err().contains("https://"));
    assert!(s3("http://s3.example.org", "backups").unwrap_err().contains("https://"));
    assert!(
        s3("http://127.0.0.1.example.org", "backups")
            .unwrap_err()
            .contains("https://")
    );
    assert!(s3("https://s3.example.org", "a/../b").unwrap_err().contains("bucket"));
}

#[test]
fn seat_socket_names_have_no_slashes() {
    let seat = |field: &str, name: &str| {
        let name = serde_json::to_string(name).unwrap();
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Seat\nmetadata: {{ name: desk }}\nspec: {{ node: a, {field}: {name} }}\n"
        );
        Resource::from_source(&text).unwrap().remove(0).map_err(|e| e.msg)
    };
    for field in ["wayland", "pipewire"] {
        for name in ["wayland-1", "pw_3.sock", &"a".repeat(97)] {
            assert_eq!(seat(field, name).unwrap().spec[field], name);
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "/outside",
            "../escape",
            "bad\nname",
            &"a".repeat(98),
        ] {
            assert!(seat(field, bad).unwrap_err().contains(field), "{field} {bad:?}");
        }
    }
}

#[test]
fn a_volumes_replicas_are_at_least_itself_and_synced_no_more_often_than_every_ten_seconds() {
    let volume = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {{ name: data }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    volume("{ node: a, path: d, replicas: 2, sync: 10s }").unwrap();
    volume("{ node: a, path: d, replicas: 2, keepPrevious: 30d }").unwrap();
    for bad in ["0s", "never", "1.5h"] {
        assert!(
            volume(&format!("{{ node: a, path: d, replicas: 2, keepPrevious: {bad} }}"))
                .unwrap_err()
                .contains("keepPrevious")
        );
    }
    assert!(
        volume("{ node: a, path: d, replicas: 0 }")
            .unwrap_err()
            .contains("replicas:")
    );
    assert!(
        volume("{ node: a, path: d, replicas: 2, sync: 9s }")
            .unwrap_err()
            .contains("under 10s")
    );
    assert!(
        volume("{ node: a, path: d, replicas: 2, sync: often }")
            .unwrap_err()
            .contains("sync:")
    );
}

#[test]
fn a_share_names_who_may_use_it_and_no_range_wider_than_a_slash_eight() {
    let share = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: Share\nmetadata: {{ name: films }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    share("{ volume: media, nfs: { clients: [192.168.1.20, 192.168.1.0/24] }, readOnly: true }").unwrap();
    share("{ volume: media, users: [ada], uid: 1000, gid: 1000 }").unwrap();
    for bad in ["a:b", "@wheel", "+staff", "a b", ""] {
        let refused = share(&format!("{{ volume: media, users: ['{bad}'] }}"));
        assert!(refused.unwrap_err().contains("not an Identity's name"), "{bad}");
    }
    // (Given to nobody yet: its status says so.)
    share("{ volume: media }").unwrap();
    for bad in ["0.0.0.0/0", "10.0.0.0/7"] {
        let refused = share(&format!("{{ volume: media, nfs: {{ clients: [{bad}] }} }}"));
        assert!(refused.unwrap_err().contains("wider than a /8"), "{bad}");
    }
    for bad in ["lan", "fd00::1", "10.0.0.1/33", "10.0.0.1/+8", "10.0.0/24"] {
        let refused = share(&format!("{{ volume: media, nfs: {{ clients: ['{bad}'] }} }}"));
        assert!(refused.unwrap_err().contains("not an IPv4 address or range"), "{bad}");
    }
}

#[test]
fn a_vm_unit_names_what_it_starts_by_absolute_paths_and_its_memory() {
    let job = |vm: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: boot }}\nspec:\n  template:\n    vms:\n      - {vm}\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    job("{ name: vm, kernel: /boot/vmlinuz, cmdline: 'console=ttyS0', memory: 256Mi }").unwrap();
    job("{ name: vm, hypervisor: cloudHypervisor, disks: [{ path: /var/lib/vm/disk.raw, readOnly: true }], cpus: 4, memory: 2Gi }").unwrap();
    job("{ name: vm, kernel: /k, memory: 1Gi, ports: [{ name: ssh, port: 8022, guest: 22, publish: true }, { port: 8022, protocol: udp }] }")
        .unwrap();
    for (bad, why) in [
        ("{ name: vm, memory: 256Mi }", "nothing to start"),
        (
            "{ name: vm, disks: [{ path: /d.raw }], cmdline: quiet, memory: 256Mi }",
            "are a `kernel`'s",
        ),
        ("{ name: vm, kernel: vmlinuz, memory: 256Mi }", "absolute path"),
        ("{ name: vm, kernel: '/boot/a,b', memory: 256Mi }", "no comma"),
        (
            "{ name: vm, disks: [{ path: '/d.raw,format=qcow2' }], memory: 256Mi }",
            "no comma",
        ),
        (
            "{ name: vm, kernel: /k, cmdline: \"a\\nb\", memory: 256Mi }",
            "one line",
        ),
        (
            "{ name: vm, kernel: /k, memory: 256Mi, ports: [{ port: 0 }] }",
            "1 to 65535",
        ),
        (
            "{ name: vm, kernel: /k, memory: 256Mi, ports: [{ port: 22, guest: 0 }] }",
            "1 to 65535",
        ),
        (
            "{ name: vm, kernel: /k, memory: 256Mi, ports: [{ port: 22 }, { port: 22, guest: 23 }] }",
            "there twice",
        ),
        (
            "{ name: vm, kernel: /k, hypervisor: cloudHypervisor, memory: 256Mi, ports: [{ port: 22 }] }",
            "under QEMU only",
        ),
        ("{ name: vm, kernel: /k, cpus: 0, memory: 256Mi }", "cpus:"),
        ("{ name: vm, kernel: /k, memory: 8Mi }", "at least 16Mi"),
        (
            "{ name: vm, kernel: /k, hypervisor: xen, memory: 256Mi }",
            "unknown variant `xen`",
        ),
    ] {
        let refused = job(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
    // A VM's name is a unit's name, like a container's.
    let twice = "{ name: vm, kernel: /k, memory: 256Mi }\n      - { name: vm, kernel: /k, memory: 256Mi }";
    assert!(job(twice).unwrap_err().contains("two units are named `vm`"));
}

/// A VM's disk is a path on the node or a Volume's file, never both, and a Volume's needs a size.
#[test]
fn a_vm_disk_is_a_path_or_a_volume_and_a_volumes_has_a_size() {
    let job = |disk: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: boot }}\nspec:\n  template:\n    vms:\n      - {{ name: vm, firmware: /f, memory: 1Gi, disks: [{disk}] }}\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    job("{ volume: home, size: 20Gi }").unwrap();
    job("{ volume: home, file: root.img, size: 1Mi, readOnly: true }").unwrap();
    for (bad, why) in [
        ("{ path: /d.raw, volume: home, size: 1Gi }", "exactly one of"),
        ("{ readOnly: true }", "exactly one of"),
        ("{ path: /d.raw, size: 1Gi }", "are a `volume`'s"),
        ("{ path: /d.raw, file: a.img }", "are a `volume`'s"),
        ("{ volume: home }", "needs a size"),
        ("{ volume: home, size: 1Ki }", "needs a size"),
        ("{ volume: home, size: 2000Ti }", "needs a size"),
        ("{ volume: home, file: ../x, size: 1Gi }", "one name"),
        ("{ volume: home, file: a/b, size: 1Gi }", "one name"),
        ("{ volume: home, file: 'a,b', size: 1Gi }", "no comma"),
        ("{ volume: home, file: '', size: 1Gi }", "one name"),
        ("{ volume: ../x, size: 1Gi }", "volume"),
    ] {
        let refused = job(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// A release may hand its key over to others: what it says is checked for its shape when
/// it is applied (whether it is signed, by the node that would take it).
#[test]
fn handover_names_keys_and_carries_two_signatures() {
    let release = |handover: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: OSRelease\nmetadata: {{ name: r }}\nspec: {{ version: '2', image: 'http://h/u', {handover} }}\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    let (key, signature) = ("ab".repeat(32), "cd".repeat(64));
    release("publicKey: aa").unwrap();
    release(&format!(
        "handover: {{ keys: [{key}, {}], signature: {signature}, proof: {signature} }}",
        key.to_uppercase()
    ))
    .unwrap();
    // (A key of digits and one `e` is a number to most YAML readers: here it is the text it is.)
    let number = format!("1e{}", "7".repeat(62));
    release(&format!(
        "handover: {{ keys: [{number}], signature: {signature}, proof: {signature} }}"
    ))
    .unwrap();
    let nine = [key.as_str(); 9].join(", ");
    for (wrong, said) in [
        (
            format!("handover: {{ keys: [], signature: {signature}, proof: {signature} }}"),
            "1 to 8 keys",
        ),
        (
            format!("handover: {{ keys: [{nine}], signature: {signature}, proof: {signature} }}"),
            "1 to 8 keys",
        ),
        (
            format!("handover: {{ keys: [{key}zz], signature: {signature}, proof: {signature} }}"),
            "64 hex digits",
        ),
        (
            format!("handover: {{ keys: [{key}], signature: {key}, proof: {signature} }}"),
            "`signature`",
        ),
        (
            format!("handover: {{ keys: [{key}], signature: {signature}, proof: later }}"),
            "`proof`",
        ),
        (
            format!("handover: {{ keys: [{key}], signature: {signature} }}"),
            "proof",
        ),
        (
            format!("handover: {{ keys: [{key}], signature: {signature}, proof: {signature}, to: all }}"),
            "to",
        ),
    ] {
        let e = release(&wrong).expect_err(&wrong);
        assert!(e.contains(said), "{wrong}: {e}");
    }
}

/// A Cluster's fields that nothing reads are named, each one that is set; `images`, which
/// is read, is not, and no other kind is named for anything.
#[test]
fn cluster_fields_nothing_reads_are_named() {
    let read = |text: &str| Resource::from_source(text).unwrap().remove(0).unwrap();
    let cluster = |spec: &str| {
        read(&format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {spec}\n"
        ))
    };
    let all = "{ domain: example.org, voters: [a], updatePolicy: { windows: [Sat 02:00-05:00] }, \
               mesh: { port: 51820, enabled: true, cidr: 'fd00::/64', ipv4: true }, values: { a: 1 }, images: [], ntp: 10.0.0.7 }";
    let named = ["domain", "voters", "updatePolicy", "mesh.cidr", "mesh.ipv4", "values"];
    assert_eq!(cluster(all).not_acted_on(), named);
    // The mesh fields kithd reads are not named; the ones nothing reads (`cidr`, `ipv4`) are.
    assert!(
        cluster("{ mesh: { enabled: true, port: 51820 } }")
            .not_acted_on()
            .is_empty()
    );
    assert_eq!(cluster("{ mesh: { cidr: 'fd00::/64' } }").not_acted_on(), ["mesh.cidr"]);
    assert_eq!(cluster("{ mesh: { ipv4: false } }").not_acted_on(), ["mesh.ipv4"]);
    assert_eq!(cluster("{ voters: [a] }").not_acted_on(), ["voters"]);
    for none in ["{}", "{ images: [] }", "{ voters: [] }"] {
        assert!(cluster(none).not_acted_on().is_empty(), "{none}");
    }
    let other = "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: { name: values }\n";
    assert!(read(other).not_acted_on().is_empty());
}

/// A Cluster's time server (`spec.ntp`, which every node reads) is an address, or an address and
/// a port, as `kith.ntp` is: anything else is refused when it is applied, naming the field.
#[test]
fn cluster_ntp_is_an_address_or_an_address_and_port() {
    let cluster = |ntp: &str| {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  ntp: '{ntp}'\n");
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map(|mut docs| docs.remove(0))
            .map_err(|e| e.msg)
    };
    for good in ["10.0.0.7", "10.0.2.2:5123", "fd00::7", "[fd00::7]:99"] {
        let read = cluster(good).unwrap_or_else(|e| panic!("{good}: {e}"));
        assert_eq!(read.spec["ntp"], good);
        assert!(read.not_acted_on().is_empty(), "{good}");
    }
    for wrong in [
        "pool.ntp.org",
        "",
        "10.0.0.7:",
        "10.0.0.7:99999",
        "10.0.0.7 10.0.0.8",
        "10.0.0.7:0",
    ] {
        let e = cluster(wrong).expect_err(wrong);
        assert!(e.contains("spec.ntp"), "{wrong}: {e}");
    }
    assert_eq!(kinds::ntp_server("10.0.0.7"), Some("10.0.0.7:123".parse().unwrap()));
    assert_eq!(kinds::ntp_server("[fd00::7]:99"), Some("[fd00::7]:99".parse().unwrap()));
    // Port 0 is no server's: nothing answers there (kith.ntp reads the same).
    assert_eq!(kinds::ntp_server("[fd00::7]:0"), None);
}

/// The LAN domains the cluster's LAN CA signs under (`spec.lanDomains`) are domain names that are
/// none of the cluster's own zones, and the one rule that says which host `issuer: cluster` may
/// have is shared by the apply of a Service and the signer.
#[test]
fn lan_domains_and_the_hosts_the_cluster_issuer_signs_for() {
    let apply = |kind_spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\n{kind_spec}");
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map(|mut docs| docs.remove(0))
            .map_err(|e| e.msg)
    };
    let cluster = |domains: &str| {
        apply(&format!(
            "kind: Cluster\nmetadata: {{ name: home }}\nspec:\n  lanDomains: {domains}\n"
        ))
    };
    let read = cluster("[home.arpa, Lan]").unwrap();
    assert_eq!(read.spec["lanDomains"], serde_json::json!(["home.arpa", "Lan"]));
    assert!(read.not_acted_on().is_empty());
    // A single label outside LAN_DOMAINS, and a public suffix, would let the LAN CA sign for a
    // public domain: refused. The LAN_DOMAINS, and a domain of one's own, are not.
    // (Submitted: `check` takes them as replay does, so an older binary's Cluster still applies.)
    for public in ["[com]", "[Com]", "[co.uk]", "[com.au]", "[home.arpa, com]"] {
        let e = cluster(public).unwrap().submitted().expect_err(public);
        assert!(e.contains("spec.lanDomains") && e.contains("public"), "{public}: {e}");
    }
    cluster("[Lan, internal, corp.example, example.co.uk, local, home.arpa]").unwrap();
    for wrong in [
        "[cluster.local]",
        "[kith]",
        "[a.kith]",
        "[x.cluster.local]",
        "['a b']",
        "['']",
    ] {
        let e = cluster(wrong).expect_err(wrong);
        assert!(e.contains("spec.lanDomains"), "{wrong}: {e}");
    }
    assert!(cluster("[a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p, q]").is_err());
    // The apply of a Service: what the signer would refuse, whatever the domains.
    let service = |host: &str, issuer: &str| {
        apply(&format!(
            "kind: Service\nmetadata: {{ name: web }}\nspec:\n  selector: {{ app: web }}\n  \
             ports: [{{ port: 80 }}]\n  expose: {{ host: {host}, via: edge{issuer} }}\n"
        ))
    };
    for host in ["nas", "a.kith", "kith", "a.cluster.local", "cluster.local", "A.Kith"] {
        let e = service(host, ", issuer: cluster").expect_err(host);
        assert!(e.contains("issuer: `cluster`"), "{host}: {e}");
        // (ACME has its own say: these pass its apply check or fail on their own account.)
        assert!(
            !service(host, "").err().is_some_and(|e| e.contains("issuer: `cluster`")),
            "{host}"
        );
    }
    service("nas.lan", ", issuer: cluster").unwrap();
    service("nas.example.com", ", issuer: cluster").unwrap();
    // The shared rule: known domains refuse what is outside them.
    let own = |names: &[&str]| names.iter().map(|d| d.to_string()).collect::<Vec<_>>();
    assert_eq!(kinds::cluster_host_refused("nas.lan", Some(&own(&[]))), None);
    assert_eq!(kinds::cluster_host_refused("a.b.home.arpa", Some(&own(&[]))), None);
    assert_eq!(kinds::cluster_host_refused("nas.local", Some(&own(&[]))), None);
    let e = kinds::cluster_host_refused("nas.example.com", Some(&own(&[]))).unwrap();
    assert!(e.contains("home.arpa, lan, internal, local"), "{e}");
    assert!(kinds::cluster_host_refused("nas.lan", Some(&own(&["home.arpa"]))).is_some());
    assert_eq!(
        kinds::cluster_host_refused("nas.home.arpa", Some(&own(&["home.arpa"]))),
        None
    );
    assert_eq!(kinds::cluster_host_refused("nas.lan", Some(&own(&["LAN"]))), None);
    assert!(kinds::cluster_host_refused("notlan", Some(&own(&[]))).is_some());
    assert!(kinds::cluster_host_refused("xlan.example", Some(&own(&["lan"]))).is_some());
    assert!(kinds::cluster_host_refused("a.cluster.local", Some(&own(&[]))).is_some());
    assert!(kinds::cluster_host_refused("a.kith", Some(&own(&["kith"]))).is_some());
}

/// The house address and its endpoint are checked when a Cluster is applied, by the one parser
/// kithd reads them with: each thing a LAN cannot have is refused, and says which.
#[test]
fn the_house_address_and_endpoint_are_checked_when_a_cluster_is_applied() {
    let cluster = |home: &str| {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  home: {home}\n");
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map(drop)
            .map_err(|e| e.msg)
    };
    assert_eq!(
        kinds::home_address("10.9.0.100/24"),
        Ok((std::net::Ipv4Addr::new(10, 9, 0, 100), 24))
    );
    cluster("{ address: 192.168.1.250/24, endpoint: 'house.example.org:51820' }").unwrap();
    cluster("{ address: 192.168.1.250/24, endpoint: '203.0.113.7:51820' }").unwrap();
    cluster("{ address: 192.168.1.250/24, endpoint: '[2001:db8::1]:51820' }").unwrap();
    for (wrong, said) in [
        ("", "IPv4 address with its prefix"),
        ("10.9.0.100", "IPv4 address with its prefix"),
        (" 10.9.0.100/24", "IPv4 address with its prefix"),
        ("house.example.org/24", "IPv4 address with its prefix"),
        ("fd00::1/64", "IPv4 address with its prefix"),
        ("10.9.0.100/0", "prefix length is 1 to 30"),
        ("10.9.0.100/31", "prefix length is 1 to 30"),
        ("10.9.0.100/33", "prefix length is 1 to 30"),
        ("10.9.0.0/24", "network address of its prefix"),
        ("10.9.0.255/24", "broadcast address of its prefix"),
        ("127.0.0.1/8", "loopback"),
        ("224.0.0.1/24", "multicast"),
        ("169.254.1.1/16", "link-local"),
        ("0.1.2.3/24", "0.0.0.0/8"),
        ("0.0.0.0/24", "0.0.0.0/8"),
        ("255.255.255.255/24", "broadcast address 255.255.255.255"),
        ("100.88.3.4/16", "default pod range"),
        ("100.89.3.4/24", "people range"),
    ] {
        let e = kinds::home_address(wrong).unwrap_err();
        assert!(e.contains(said), "{wrong:?}: {e}");
        let e = cluster(&format!("{{ address: \"{wrong}\" }}")).unwrap_err();
        assert!(e.contains("spec.home.address") && e.contains(said), "{wrong:?}: {e}");
    }
    // (10.9.0.255 is no broadcast address of a /23, only of a /24.)
    assert!(kinds::home_address("10.9.0.255/23").is_ok());
    for wrong in [
        "house.example.org",
        "house.example.org:0",
        "house.example.org:70000",
        ":51820",
        "a b:80",
        "-a.example:80",
        "[nope]:80",
        "a..b:80",
    ] {
        let e = cluster(&format!("{{ address: 10.9.0.100/24, endpoint: \"{wrong}\" }}")).unwrap_err();
        assert!(e.contains("spec.home.endpoint"), "{wrong:?}: {e}");
    }
}

/// An identity among a rule's signers (signed without a kept key): its issuer, its subject,
/// its authority's certificates and its log's key, each checked for its shape when the
/// Cluster is applied; and what is neither a key nor an identity refused.
#[test]
fn keyless_identities_in_image_rules_are_checked_when_a_cluster_is_applied() {
    let cluster = |images: &str| {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  images: {images}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    let p256 = format!("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==", "A".repeat(86));
    let cert = "\"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n\"";
    let identity = |issuer: &str, subject: &str, authority: &str, log: &str| {
        format!(
            "[{{ prefix: ghcr.io, signedBy: [{{ issuer: \"{issuer}\", subject: \"{subject}\", authority: {authority}, log: {log} }}] }}]"
        )
    };
    let issuer = "https://token.actions.githubusercontent.com";
    let subject = "https://github.com/acme/tool/.github/workflows/release.yml@refs/heads/main";
    let good = identity(issuer, subject, &format!("[{cert}]"), &p256);
    cluster(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
    // A key and an identity, side by side.
    let both = good.replace("signedBy: [", &format!("signedBy: [{p256}, "));
    cluster(&both).unwrap_or_else(|e| panic!("{both}: {e}"));
    for (bad, why) in [
        (
            identity("", subject, &format!("[{cert}]"), &p256),
            "names its issuer and its subject",
        ),
        (
            identity(issuer, "", &format!("[{cert}]"), &p256),
            "names its issuer and its subject",
        ),
        (identity(issuer, subject, "[]", &p256), "1 to 4 PEM certificates"),
        (
            identity(issuer, subject, &format!("[{}]", [cert; 5].join(", ")), &p256),
            "1 to 4 PEM certificates",
        ),
        (
            identity(issuer, subject, "[cosign.pub]", &p256),
            "1 to 4 PEM certificates",
        ),
        (
            identity(issuer, subject, &format!("[{cert}]"), "rekor.pub"),
            "log is not an ECDSA P-256 public key",
        ),
        // (An identity with a field it does not know, or without one, is neither.)
        (good.replace("log:", "logs:"), "signedBy"),
        (
            "[{ prefix: ghcr.io, signedBy: [{ issuer: x, subject: y }] }]".to_string(),
            "signedBy",
        ),
    ] {
        let said = cluster(&bad).err().unwrap_or_default();
        assert!(said.contains(why), "{bad}: expected `{why}`, got `{said}`");
    }
}

/// An identity's optional `tsa` (the timestamp authority's certificates, 1 to 4 PEM): read when
/// given, shape-checked, and left out of what is stored when it is not (so an older rule is
/// the same text as before).
#[test]
fn an_identity_may_name_its_timestamp_authority() {
    let cluster = |tsa: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  images:\n  - prefix: ghcr.io\n    signedBy:\n    - issuer: https://issuer.example\n      subject: someone@example.test\n      authority: [\"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n\"]\n      log: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==\n{tsa}",
            "A".repeat(86)
        );
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map_err(|e| e.msg)
    };
    let cert = "\"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n\"";
    let stored = |docs: Vec<Resource>| serde_json::to_string(&docs[0]).unwrap();
    assert!(!stored(cluster("").unwrap()).contains("tsa"));
    let given = cluster(&format!("      tsa: [{cert}]\n")).unwrap();
    assert!(stored(given).contains("\"tsa\":[\"-----BEGIN CERTIFICATE"));
    for (tsa, why) in [
        ("[]", "tsa"),
        (&format!("[{}]", [cert; 5].join(", ")), "tsa"),
        ("[tsa.pem]", "tsa"),
    ] {
        let said = cluster(&format!("      tsa: {tsa}\n")).err().unwrap_or_default();
        assert!(said.contains(why) && said.contains("1 to 4"), "{tsa}: {said}");
    }
}

/// An identity's optional `tlog` (the transparency log's Ed25519 key, its origin and its name):
/// read when given, its key shape-checked, and left out of what is stored when it is not.
#[test]
fn an_identity_may_name_a_transparency_log() {
    let cluster = |tlog: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  images:\n  - prefix: ghcr.io\n    signedBy:\n    - issuer: https://issuer.example\n      subject: someone@example.test\n      authority: [\"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n\"]\n      log: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==\n{tlog}",
            "A".repeat(86)
        );
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map_err(|e| e.msg)
    };
    let stored = |docs: Vec<Resource>| serde_json::to_string(&docs[0]).unwrap();
    assert!(!stored(cluster("").unwrap()).contains("tlog"));
    let ed25519 = format!("MCowBQYDK2VwAyEA{}", "A".repeat(44));
    let given = cluster(&format!(
        "      tlog: {{ key: {ed25519}, origin: rekor.example/v2, name: rekor.example }}\n"
    ))
    .unwrap();
    assert!(stored(given).contains("\"tlog\":{\"key\":\"MCowBQYDK2VwAyEA"));
    for tlog in [
        format!(
            "{{ key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==, origin: rekor.example/v2, name: rekor.example }}",
            "A".repeat(86)
        ),
        format!("{{ key: {ed25519}, origin: \"\", name: rekor.example }}"),
    ] {
        let said = cluster(&format!("      tlog: {tlog}\n")).err().unwrap_or_default();
        assert!(said.contains("tlog") && said.contains("Ed25519"), "{tlog}: {said}");
    }
}

/// The Cluster's rules for whose signatures images are taken by: a prefix that is a registry
/// or a registry and a path, keys of the shape a template's are, and no more than 32 rules.
#[test]
fn image_rules_are_checked_when_a_cluster_is_applied() {
    let cluster = |images: &str| {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  images: {images}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    let p256 = format!("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==", "A".repeat(86));
    let ed = format!("MCowBQYDK2VwAyEA{}=", "A".repeat(43));
    let rule = |prefix: &str| format!("{{ prefix: \"{prefix}\", signedBy: [{ed}] }}");
    for good in [
        "[]".to_string(),
        format!("[{}]", rule("")),
        format!("[{{ signedBy: [{p256}, {ed}] }}]"),
        format!(
            "[{}, {}, {}]",
            rule("ghcr.io"),
            rule("ghcr.io/acme"),
            rule("ghcr.io/acme/tools")
        ),
        format!("[{}, {}]", rule("registry.example:5000/team"), rule("localhost:5000")),
    ] {
        cluster(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    let many: Vec<String> = (0..33).map(|n| rule(&format!("r{n}.example"))).collect();
    for (bad, why) in [
        ("[{ prefix: ghcr.io, signedBy: [] }]".to_string(), "names no key"),
        ("[{ prefix: ghcr.io }]".to_string(), "signedBy"),
        (
            "[{ prefix: ghcr.io, signedBy: [cosign.pub] }]".to_string(),
            "is not a public key kith can check",
        ),
        (
            format!("[{{ prefix: ghcr.io, signedBy: [{}] }}]", [ed.as_str(); 17].join(", ")),
            "at most 16 keys",
        ),
        (format!("[{}]", many.join(", ")), "at most 32 rules"),
        (format!("[{}, {}]", rule("ghcr.io/acme"), rule("ghcr.io/acme")), "twice"),
        // (A path alone is under no registry: `library/nginx` is `docker.io/library/nginx`.)
        (format!("[{}]", rule("library")), "starts with a registry"),
        (format!("[{}]", rule("acme/tools")), "starts with a registry"),
        (
            format!("[{}]", rule("ghcr.io/")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("/ghcr.io")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("ghcr.io//acme")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("GHCR.io/acme")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("ghcr.io/acme:1")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("ghcr.io/acme@sha256")),
            "is not a registry or a registry and a path",
        ),
        (
            format!("[{}]", rule("ghcr.io/ac*")),
            "is not a registry or a registry and a path",
        ),
    ] {
        let refused = cluster(&bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// A container's user and what its filter lets through: said by the template, and checked
/// when it is applied.
#[test]
fn hardened_containers_say_who_they_are_and_what_they_call() {
    let job = |container: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: j }}\nspec:\n  template:\n    containers: [{{ name: c, image: i, {container} }}]\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    // (The shape of a key: what a P-256 and an Ed25519 public key file start with, and how long each is.)
    let p256 = format!("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE{}==", "A".repeat(86));
    let ed = format!("MCowBQYDK2VwAyEA{}=", "A".repeat(43));
    let pem = format!(
        "\"-----BEGIN PUBLIC KEY-----\\n{}\\n{}\\n-----END PUBLIC KEY-----\\n\"",
        &p256[..64],
        &p256[64..]
    );
    for good in [
        format!("signedBy: [{p256}, {ed}]"),
        format!("signedBy: [{pem}]"),
        "signedBy: []".to_string(),
    ] {
        job(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        (
            format!("signedBy: [{}]", &p256[..100]),
            "is not a public key kith can check",
        ),
        (
            "signedBy: [cosign.pub]".to_string(),
            "`cosign.pub` is not a public key kith can check",
        ),
        (
            format!("signedBy: [{}]", [ed.as_str(); 17].join(", ")),
            "at most 16 keys",
        ),
        (format!("signedBy: {ed}"), "expected a sequence"),
    ] {
        let refused = job(&bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
    for good in [
        "runAsUser: 0",
        "runAsUser: 1000",
        "seccomp: { unconfined: true }",
        "seccomp: { allow: [unshare, clone, clone3] }",
        "seccomp: {}",
    ] {
        job(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        ("runAsUser: 4294967295", "is no user"),
        ("runAsUser: -1", "expected u32"),
        ("runAsUser: nobody", "expected u32"),
        (
            "seccomp: { allow: [read] }",
            "`read` is not a call the filter refuses (it refuses: mount, umount2,",
        ),
        (
            "seccomp: { allow: [Mount] }",
            "`Mount` is not a call the filter refuses",
        ),
        ("seccomp: unconfined", "expected struct Seccomp"),
        ("seccomp: { deny: [read] }", "deny"),
    ] {
        let refused = job(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// What a pod of Kubernetes has that a 1.0 template had not: containers that run first,
/// ConfigMaps and Secrets as files, a directory of the replica's own, every key of a map
/// as a variable, something of the replica itself as one, capabilities dropped, and not
/// root. Each is checked when applied, and a path never climbs out of what is mounted.
#[test]
fn a_template_says_what_a_pod_says() {
    let job = |template: &str, container: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: j }}\nspec:\n  template:\n    {template}\n    containers: [{{ name: c, image: i, {container} }}]\n"
        );
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map_err(|e| e.msg)
    };
    let mount = |mount: &str| job("restartPolicy: never", &format!("volumeMounts: [{{ {mount} }}]"));
    for good in [
        "volume: data, path: /data",
        "volume: data, path: /data, readOnly: true",
        "configMap: site, path: /etc/site",
        "configMap: site, path: /etc/site, items: { index: conf.d/index.html }, mode: 0440",
        "secret: tls, path: /etc/tls/key.pem, subPath: tls.key, mode: 400",
        "scratch: cache, path: /cache",
        "scratch: cache, path: /cache, memory: true",
        "scratch: home, path: /home/w, private: true",
        "scratch: home, path: /home/w, private: true, memory: true",
        "volume: data, path: /var/lib/postgresql/data, subPath: pg/15",
        "scratch: cache, path: /cache, subPath: a",
    ] {
        mount(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        (
            "path: /data",
            "set exactly one of `volume`, `configMap`, `secret`, `scratch`",
        ),
        ("volume: a, secret: b, path: /data", "set exactly one of"),
        (
            "volume: data, path: /d, items: { a: b }",
            "`items` and `mode` are a `configMap`'s or a `secret`'s",
        ),
        ("scratch: s, path: /d, mode: 0400", "`items` and `mode` are"),
        ("volume: data, path: /d, memory: true", "`memory` is a `scratch`'s"),
        ("volume: data, path: /d, private: true", "`private` is a `scratch`'s"),
        (
            "configMap: c, path: /d, items: { a: ../b }",
            "items: `../b` is not a path inside it",
        ),
        (
            "configMap: c, path: /d, items: { a: /etc/passwd }",
            "items: `/etc/passwd` is not a path inside it",
        ),
        ("configMap: c, path: /d, items: { a: 'b/' }", "is not a path inside it"),
        (
            "secret: s, path: /d, subPath: a/../../b",
            "subPath: `a/../../b` is not a path inside it",
        ),
        (
            "secret: v, path: /d, subPath: ''",
            "subPath: `` is not a path inside it",
        ),
        (
            "configMap: c, path: /d, items: { a: ..data }",
            "items: `..data` is not a path inside it",
        ),
        (
            "volume: v, path: /d, subPath: pg/../../etc",
            "subPath: `pg/../../etc` is not a path inside it",
        ),
        (
            "scratch: s, path: /d, subPath: /etc",
            "subPath: `/etc` is not a path inside it",
        ),
        (
            "secret: s, path: /d, items: { a: f, b: f }",
            "items: `f` is named twice",
        ),
        (
            "secret: s, path: /d, items: { a: f, b: f/g }",
            "items: `f` is named twice, or is a file with files under it",
        ),
        ("scratch: a/b, path: /d", "scratch: `a/b` is not a name"),
        ("scratch: .., path: /d", "scratch: `..` is not a name"),
        (
            "secret: s, path: /d, mode: 0888",
            "mode: `0888` is not a file's mode in octal",
        ),
        ("secret: s, path: /d, mode: 04000", "is not a file's mode in octal"),
        ("secret: s, path: /d, mode: rw", "is not a file's mode in octal"),
    ] {
        let refused = mount(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
        assert!(refused.contains("container `c`, mount at `/d"), "{bad}: {refused}");
    }

    for good in [
        "envFrom: [{ configMap: site }, { secret: keys, prefix: KEY_ }]",
        "env: [{ name: ME, field: name }, { name: AT, field: address }, { name: ON, field: node }, { name: NS, field: namespace }]",
        "dropCapabilities: [all]",
        "dropCapabilities: [NET_RAW, MKNOD]",
        "runAsNonRoot: true",
        "runAsNonRoot: true, runAsUser: 1000",
    ] {
        job("restartPolicy: never", good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        (
            "envFrom: [{ prefix: A_ }]",
            "envFrom: set exactly one of `configMap`, `secret`",
        ),
        ("envFrom: [{ configMap: a, secret: b }]", "envFrom: set exactly one of"),
        ("env: [{ name: ME, field: uid }]", "unknown variant `uid`"),
        (
            "env: [{ name: ME, field: name, value: x }]",
            "set exactly one of `value`, `secret`, `configMap`, `field`",
        ),
        (
            "dropCapabilities: [NET_RWA]",
            "`NET_RWA` is not a capability: `all`, or one of CHOWN,",
        ),
        ("dropCapabilities: [ALL]", "`ALL` is not a capability"),
        ("dropCapabilities: [CAP_NET_RAW]", "`CAP_NET_RAW` is not a capability"),
        (
            "runAsNonRoot: true, runAsUser: 0",
            "runAsNonRoot, and runAsUser: 0 is root",
        ),
    ] {
        let refused = job("restartPolicy: never", bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }

    // Containers that run first: each a container as any other, checked as one.
    let first = "initContainers: [{ name: first, image: i, volumeMounts: [{ scratch: s, path: /s }] }]";
    let read = job(first, "volumeMounts: [{ scratch: s, path: /s }]").unwrap();
    assert_eq!(read[0].spec["template"]["initContainers"][0]["name"], "first");
    for (bad, why) in [
        ("initContainers: [{ name: c, image: i }]", "two units are named `c`"),
        (
            "initContainers: [{ name: first, image: i, readiness: { tcp: { port: 1 } } }]",
            "container `first`: an init container runs to its end, and has no probes",
        ),
        (
            "initContainers: [{ name: first, image: i, volumeMounts: [{ secret: s, path: /d, subPath: .. }] }]",
            "container `first`, mount at `/d`: subPath: `..` is not a path inside it",
        ),
        (
            "initContainers: [{ name: first, image: i, dropCapabilities: [x] }]",
            "container `first`: dropCapabilities",
        ),
    ] {
        let refused = job(bad, "command: [a]").unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
    // A private scratch is one user's: the containers that share it say so, and the same user.
    let share = |first: &str, second: &str| {
        let first = format!("initContainers: [{{ name: first, image: i, {first} }}]");
        job(&first, second)
    };
    let home = "volumeMounts: [{ scratch: h, path: /h, private: true }]";
    let open = "volumeMounts: [{ scratch: h, path: /h }]";
    let kept = "volumeMounts: [{ scratch: h, path: /h, memory: true }]";
    job("restartPolicy: never", home).unwrap();
    share(&format!("{home}, runAsUser: 7"), &format!("{home}, runAsUser: 7")).unwrap();
    // (Of one name, and in memory: another directory.)
    share(home, kept).unwrap();
    for (first, second, why) in [
        (
            home.to_string(),
            open.to_string(),
            "is private in one mount and not in another",
        ),
        (
            open.to_string(),
            home.to_string(),
            "is private in one mount and not in another",
        ),
        (
            format!("{home}, runAsUser: 7"),
            format!("{home}, runAsUser: 8"),
            "each has to say the same `runAsUser`",
        ),
        (
            format!("{home}, runAsUser: 7"),
            home.to_string(),
            "each has to say the same `runAsUser`",
        ),
        // (Their images may name two users, which is not known where this is checked.)
        (
            home.to_string(),
            home.to_string(),
            "each has to say the same `runAsUser`",
        ),
    ] {
        let refused = share(&first, &second).unwrap_err();
        assert!(
            refused.contains("containers `first` and `c`: scratch `h`") && refused.contains(why),
            "{refused}"
        );
    }
    let alone = "apiVersion: kith.dev/v1\nkind: Job\nmetadata: { name: j }\nspec:\n  template:\n    initContainers: [{ name: first, image: i }]\n    exec: [{ name: e, command: [a] }]\n";
    let refused = Resource::from_source(alone).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
    assert!(
        refused
            .unwrap_err()
            .msg
            .contains("initContainers run before `containers`, and there are none")
    );

    // A 1.0 file reads as it did, and is written back as it was: nothing new in it.
    let old = job("restartPolicy: never", "volumeMounts: [{ volume: data, path: /data }]").unwrap();
    let container = &old[0].spec["template"]["containers"][0];
    assert_eq!(
        container["volumeMounts"],
        serde_json::json!([{ "volume": "data", "path": "/data" }])
    );
    assert_eq!(container.as_object().unwrap().len(), 3);
}

/// `encrypted: true` on a Volume and `confidential: true` on a template: what each needs,
/// and what neither can be yet.
#[test]
fn an_encrypted_volume_and_a_confidential_template_are_checked() {
    let read = |text: String| {
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map(drop).map_err(|e| e.msg)
    };
    let volume = |spec: &str| {
        read(format!(
            "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {{ name: vault }}\nspec: {spec}\n"
        ))
    };
    volume("{ node: a, path: data, size: 1Gi, encrypted: true }").unwrap();
    volume("{ node: a, path: data, size: 8Mi, encrypted: true }").unwrap();
    volume("{ node: a, path: data, encrypted: false, shared: true }").unwrap();
    for (bad, why) in [
        ("{ node: a, path: data, encrypted: true }", "needs a `size`"),
        ("{ node: a, path: data, size: 4Mi, encrypted: true }", "at least 8Mi"),
        (
            "{ node: a, path: data, size: 1Gi, encrypted: true, shared: true }",
            "cannot be encrypted yet",
        ),
        (
            "{ node: a, path: data, size: 1Gi, encrypted: true, replicas: 2 }",
            "cannot be encrypted yet",
        ),
    ] {
        let refused = volume(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }

    let job = |template: &str| {
        read(format!(
            "apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: sealed }}\nspec:\n  template: {template}\n"
        ))
    };
    let vm = "{ name: vm, firmware: /usr/share/ovmf/OVMF.fd, disks: [{ path: /var/d.raw }], memory: 1Gi }";
    job(&format!("{{ confidential: true, vms: [{vm}] }}")).unwrap();
    for (bad, why) in [
        (format!("{{ confidential: true, vms: [{vm}], containers: [{{ name: c, image: i }}] }}"), "only `vms`"),
        (format!("{{ confidential: true, vms: [{vm}], exec: [{{ name: e, command: [/bin/true] }}] }}"), "only `vms`"),
        ("{ confidential: true, vms: [{ name: vm, kernel: /k, memory: 1Gi }] }".to_string(), "needs a `firmware`"),
        (
            "{ confidential: true, vms: [{ name: vm, firmware: /f, disks: [{ path: /d }], hypervisor: cloudHypervisor, memory: 1Gi }] }".to_string(),
            "QEMU as its hypervisor",
        ),
    ] {
        let refused = job(&bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// `resources.storage` on a container: how much its pod may write outside its Volumes, a
/// whole number of bytes, checked when applied. An exec unit and a VM have no root of their
/// own to count, and are refused one.
#[test]
fn storage_limit_is_bytes_a_container_may_write() {
    let job = |template: &str| {
        let text =
            format!("apiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: j }}\nspec:\n  template: {template}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map_err(|e| e.msg)
    };
    let read = job("{ containers: [{ name: c, image: i, resources: { storage: 1Gi } }] }").unwrap();
    assert_eq!(
        read[0].spec["template"]["containers"][0]["resources"],
        json!({ "storage": "1Gi" })
    );
    for good in [
        "{ containers: [{ name: c, image: i, resources: { storage: 500M, memory: 1Gi } }] }",
        "{ initContainers: [{ name: f, image: i, resources: { storage: 1Gi } }], containers: [{ name: c, image: i }] }",
    ] {
        job(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for (bad, why) in [
        (
            "{ containers: [{ name: c, image: i, resources: { storage: 500m } }] }",
            "container `c`: resources.storage: `500m` is not a whole number of bytes",
        ),
        (
            "{ containers: [{ name: c, image: i, resources: { storage: 0 } }] }",
            "`0` is not a whole number of bytes from 1 to 2^53 - 1",
        ),
        (
            "{ containers: [{ name: c, image: i, resources: { storage: 9007199254740992 } }] }",
            "from 1 to 2^53 - 1",
        ),
        // (Less than the directories kithd makes a pod's containers would hold by themselves.)
        (
            "{ containers: [{ name: c, image: i, resources: { storage: 4Ki } }] }",
            "container `c`: resources.storage: `4Ki` is less than 64Ki",
        ),
        (
            "{ containers: [{ name: c, image: i, resources: { storage: lots } }] }",
            "invalid quantity `lots`",
        ),
        (
            "{ exec: [{ name: e, command: [a], resources: { storage: 1Gi } }] }",
            "exec `e`: resources.storage: an exec unit has no root of its own to count",
        ),
        (
            "{ vms: [{ name: v, kernel: /k, memory: 1Gi, resources: { storage: 1Gi } }] }",
            "vm `v`: resources.storage: a VM writes to its disks, not to a root of its own",
        ),
    ] {
        let refused = job(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
    // Resources is shared with what a node keeps back, a namespace's quota and a seat's
    // reserve: none of them reads storage, so none takes it.
    let read = |kind: &str, spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: n }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map_err(|e| e.msg)
    };
    for (kind, spec, field) in [
        ("Node", "{ reserved: { storage: 1Gi } }", "reserved"),
        ("Namespace", "{ quota: { storage: 1Gi } }", "quota"),
        ("Seat", "{ node: a, reserve: { storage: 1Gi } }", "reserve"),
    ] {
        let refused = read(kind, spec).unwrap_err();
        assert!(
            refused.contains(&format!("{field}.storage: is not read here")),
            "{kind}: {refused}"
        );
        let without = spec.replace("storage", "memory");
        read(kind, &without).unwrap_or_else(|e| panic!("{kind} {without}: {e}"));
    }
}

/// An Exit names its node, its Secret and the namespaces that may use it; a pod leaves by
/// one only as a Workload's pod of containers, and only a pod publishes a port.
/// A build that knows no `exit` refuses a template that names one (unknown fields are
/// errors), so no older node runs such a pod with the node's own way out.
#[test]
fn an_exit_and_a_published_port_are_checked() {
    let read = |kind: &str, spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: n }}\nspec: {spec}\n");
        let read = Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>());
        read.map_err(|e| e.msg)
    };
    let exit = "{ node: n1, secret: vpn, namespaces: [media], dns: [10.2.0.1] }";
    read("Exit", exit).unwrap();
    // (Levels of the people, with or without namespaces.)
    read("Exit", "{ node: n1, secret: vpn, levels: [family] }").unwrap();
    read(
        "Exit",
        "{ node: n1, secret: vpn, namespaces: [media], levels: [family] }",
    )
    .unwrap();
    assert!(!kind("Exit").unwrap().namespaced);
    for (bad, why) in [
        ("{ node: n1, secret: vpn, namespaces: [] }", "namespaces: at least one"),
        ("{ node: n1, secret: vpn, levels: [Family] }", "levels: invalid name"),
        (
            "{ node: n1, secret: vpn, namespaces: [Media] }",
            "namespaces: invalid name",
        ),
        (
            "{ node: n1, secret: vpn, namespaces: [m], dns: [fd00::1] }",
            "dns: `fd00::1` is not an IPv4",
        ),
        ("{ node: n1, namespaces: [m] }", "secret"),
        (
            "{ node: n1, secret: vpn, namespaces: [m], key: x }",
            "unknown field `key`",
        ),
    ] {
        let refused = read("Exit", bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
    let template = |extra: &str, ports: &str| {
        format!("{{ template: {{ {extra} containers: [{{ name: c, image: i, ports: [{ports}] }}] }} }}")
    };
    read(
        "Workload",
        &template("pod: true, exit: vpn,", "{ port: 8080, publish: true }"),
    )
    .unwrap();
    let both = "{ port: 6881, publish: true }, { port: 6881, protocol: udp, publish: true }";
    read("Workload", &template("pod: true,", both)).unwrap();
    read("NodeWorkload", &template("pod: true,", "{ port: 8080, publish: true }")).unwrap();
    // (Ports below 1024 are asked for at apply too: whether this node publishes one is its own policy's, at start.)
    read("Workload", &template("pod: true,", "{ port: 80, publish: true }")).unwrap();
    read(
        "Workload",
        &template("pod: true,", "{ port: 53, protocol: udp, publish: true }"),
    )
    .unwrap();
    for (kind, bad, why) in [
        ("Workload", template("exit: vpn,", ""), "exit: only a `pod`"),
        ("Workload", template("pod: true, exit: Vpn,", ""), "exit: invalid name"),
        (
            "Workload",
            "{ template: { pod: true, exit: vpn, exec: [{ name: e, command: [x] }] } }".into(),
            "exit: only containers",
        ),
        (
            "NodeWorkload",
            template("pod: true, exit: vpn,", ""),
            "a NodeWorkload cannot leave by an Exit",
        ),
        (
            "Job",
            template("pod: true, exit: vpn,", ""),
            "only a Workload leaves by an Exit",
        ),
        (
            "Workload",
            template("", "{ port: 8080, publish: true }"),
            "publish: only a `pod`",
        ),
        (
            "Workload",
            template("pod: true,", "{ port: 0, publish: true }"),
            "publish: port 0 is no port",
        ),
        (
            "Workload",
            template("pod: true,", "{ port: 7443, publish: true }"),
            "port 7443 is kithd's own (its API",
        ),
        (
            "Workload",
            template("pod: true,", "{ port: 51820, protocol: udp, publish: true }"),
            "port 51820 is kithd's own (its mesh",
        ),
        (
            "Workload",
            template("pod: true,", "{ port: 5000, publish: true }"),
            "port 5000 is kithd's own (its registry",
        ),
        (
            "Workload",
            template(
                "pod: true,",
                "{ port: 8080, publish: true }, { port: 8080, publish: true }",
            ),
            "published twice",
        ),
        (
            "Workload",
            template(
                "pod: true,",
                &(8080..8089)
                    .map(|port| format!("{{ port: {port}, publish: true }}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            "at most 8 ports",
        ),
        (
            "Workload",
            template("pod: true, exitt: vpn,", ""),
            "unknown field `exitt`",
        ),
    ] {
        let refused = read(kind, &bad).unwrap_err();
        assert!(refused.contains(why), "{kind} {bad}: {refused}");
    }
}

/// An AccessLevel says what its peers reach: ranges, Services, a resolver, and the internet by
/// this home's own connection or by one Exit, not both. Documentation addresses only.
#[test]
fn an_access_level_is_checked() {
    let read = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: AccessLevel\nmetadata: {{ name: family }}\nspec: {spec}\n");
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map_err(|e| e.msg)
    };
    assert!(!kind("AccessLevel").unwrap().namespaced);
    for ok in [
        "{ networks: [192.0.2.0/24, 198.51.100.0/24], services: ['*'], api: true, dns: 192.0.2.53, internet: true }",
        "{ networks: [192.0.2.0/24, 'fd00::/8'], services: [media/films, home/photos], dns: 'fd00::53', exit: nl-1 }",
        "{ services: [media/films], dns: 192.0.2.53, internet: true }",
        "{ dns: 192.0.2.53, exit: nl-1, internet: false }",
        "{}",
    ] {
        read(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for (bad, why) in [
        ("{ networks: [192.0.2.0] }", "networks: `192.0.2.0` is not a range"),
        (
            "{ networks: [192.0.2.0/33] }",
            "networks: `192.0.2.0/33` is not a range",
        ),
        (
            "{ networks: [example.org/24] }",
            "networks: `example.org/24` is not a range",
        ),
        (
            "{ networks: ['192.0.2.5/24'] }",
            "networks: `192.0.2.5/24` is not a range",
        ),
        ("{ networks: ['fd00::1/8'] }", "networks: `fd00::1/8` is not a range"),
        (
            "{ networks: ['0.0.0.0/0'] }",
            "networks: `0.0.0.0/0` is the whole internet",
        ),
        ("{ networks: ['::/0'] }", "networks: `::/0` is the whole internet"),
        (
            "{ services: [Media/films] }",
            "services: `Media/films` is not namespace/name",
        ),
        ("{ services: [films] }", "services: `films` is not namespace/name"),
        ("{ services: ['media/*'] }", "services: `media/*` is not namespace/name"),
        ("{ dns: example.org }", "dns: `example.org` is not an IP address"),
        ("{ dns: '192.0.2.0/24' }", "dns: `192.0.2.0/24` is not an IP address"),
        (
            "{ dns: 192.0.2.53, internet: true, exit: nl-1 }",
            "internet and exit: not both",
        ),
        ("{ internet: true }", "internet: needs `dns`"),
        ("{ exit: nl-1 }", "exit: needs `dns`"),
        ("{ dns: 192.0.2.53, exit: Nl-1 }", "exit: invalid name"),
        ("{ dns: 192.0.2.53, internet: true, extra: 1 }", "unknown field `extra`"),
    ] {
        let refused = read(bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// What is refused of a new level and a new peer is not of one that an older kithd logged: every node takes the
/// log's entry as the others do, or their stores are two.
#[test]
fn a_new_level_and_a_new_peer_meet_more_than_a_logged_one() {
    let read = |kind: &str, spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: {kind}\nmetadata: {{ name: one }}\nspec: {spec}\n");
        Resource::from_source(&text).unwrap().remove(0).unwrap()
    };
    for dns in ["0.0.0.0", "::", "224.0.0.251", "ff02::fb", "::ffff:0.0.0.0"] {
        let level = read("AccessLevel", &format!("{{ dns: '{dns}' }}"));
        store::Store::default().apply(level.clone()).unwrap();
        for why in [level.submitted(), level.submitted_by_node()] {
            let why = why.unwrap_err();
            assert_eq!(why, format!("dns: `{dns}` is not the address of one machine to ask"));
        }
    }
    let peer = |key: &str| {
        let spec = format!("{{ node: n1, level: family, publicKey: '{key}' }}");
        read("RemotePeer", &spec)
    };
    let zeros = peer("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    store::Store::default().apply(zeros.clone()).unwrap();
    assert!(zeros.submitted().unwrap_err().contains("nobody's key"));
    for fine in [
        read("AccessLevel", "{ dns: 192.0.2.53 }"),
        read("AccessLevel", "{}"),
        peer("AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
    ] {
        fine.submitted().unwrap();
    }
}

/// A RemotePeer names its node, its level and its WireGuard public key: 32 bytes in base64,
/// 44 characters with one `=` at the end whose last data character has no bits set past the
/// 256th. Its private key is never given to kith.
#[test]
fn a_remote_peer_is_checked() {
    let read = |spec: &str| {
        let text = format!("apiVersion: kith.dev/v1\nkind: RemotePeer\nmetadata: {{ name: phone-1 }}\nspec: {spec}\n");
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map_err(|e| e.msg)
    };
    assert!(!kind("RemotePeer").unwrap().namespaced);
    let zeros = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let peer = |key: &str| format!("{{ node: n1, level: family, publicKey: '{key}' }}");
    for key in [zeros, "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="] {
        read(&peer(key)).unwrap_or_else(|e| panic!("{key}: {e}"));
    }
    let stars = format!("{}*=", "A".repeat(42));
    let bits = format!("{}B=", "A".repeat(42));
    for (bad, why) in [
        (
            "{ node: N1, level: family, publicKey: 'AAAA' }".to_string(),
            "node: invalid name",
        ),
        (
            "{ node: n1, level: Family, publicKey: 'AAAA' }".to_string(),
            "level: invalid name",
        ),
        ("{ node: n1, level: family }".to_string(), "publicKey"),
        (peer(&"A".repeat(43)), "not 32 bytes of base64"),
        (peer(&format!("{}=", "A".repeat(44))), "not 32 bytes of base64"),
        (peer(&"A".repeat(44)), "not 32 bytes of base64"),
        (peer(&format!("{}==", "A".repeat(42))), "not 32 bytes of base64"),
        (peer(&stars), "a character that is not in base64"),
        (peer(&bits), "a bit set past the 32nd byte"),
        (
            "{ node: n1, level: family, publicKey: 'AAAA', key: x }".to_string(),
            "unknown field `key`",
        ),
    ] {
        let refused = read(&bad).unwrap_err();
        assert!(refused.contains(why), "{bad}: {refused}");
    }
}

/// An Identity says which Workloads may run as it (`workloads`: a namespace, and maybe
/// names), and a Workload which Identity it runs as (`identity`): both names are checked,
/// and an Identity bound to a key of its own runs as no Workload.
#[test]
fn an_identity_names_the_workloads_that_run_as_it() {
    let read = |text: String| {
        Resource::from_source(&text)
            .and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
            .map_err(|e| e.msg)
    };
    let identity = |spec: &str| {
        read(format!(
            "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{ name: gateway }}\nspec: {spec}\n"
        ))
    };
    let read_back = identity("{ workloads: [{ namespace: edge }, { namespace: web, names: [proxy, api] }] }").unwrap();
    let spec = &read_back[0].spec;
    assert_eq!(spec["workloads"][1]["names"][1], "api", "{spec}");
    for bad in [
        "{ workloads: [{ namespace: Edge }] }",
        "{ workloads: [{ namespace: web, names: ['a b'] }] }",
    ] {
        assert!(identity(bad).unwrap_err().contains("invalid name"), "{bad}");
    }
    let keyed = identity("{ publicKey: abc, workloads: [{ namespace: edge }] }").unwrap_err();
    assert!(keyed.contains("workloads") && keyed.contains("publicKey"), "{keyed}");

    let workload = |identity: &str| {
        read(format!(
            "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: proxy, namespace: web }}\n\
             spec: {{ identity: {identity}, template: {{ containers: [{{ name: c, image: i }}] }} }}\n"
        ))
    };
    assert_eq!(workload("gateway").unwrap()[0].spec["identity"], "gateway");
    assert!(workload("'Gate way'").unwrap_err().contains("identity"));
    assert!(workload("gate.way").unwrap_err().contains("no `.`"));
    // Only containers are given the certificate: a template with anything else is refused.
    let exec = read(
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: proxy }\n\
         spec: { identity: gateway, template: { exec: [{ name: e, command: [sh] }] } }\n"
            .into(),
    );
    assert!(exec.unwrap_err().contains("only containers"));
}

const ALPHA: &str = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: alpha }\nspec: {}\n";
const HOME_ZONE: &str =
    "apiVersion: kith.dev/v1\nkind: DNSZone\nmetadata: { name: home }\nspec: { domain: home.example }\n";

#[test]
fn changes_count_an_apply_a_status_and_a_delete_of_their_kind_only() {
    let mut store = Store::default();
    assert_eq!(store.changes("Node"), 0);
    store.apply(one(ALPHA)).unwrap();
    assert_eq!((store.changes("Node"), store.changes("DNSZone")), (1, 0));
    store.apply(one(HOME_ZONE)).unwrap();
    assert_eq!((store.changes("Node"), store.changes("DNSZone")), (1, 1));
    store.set_status("Node/alpha", Some(json!({"state": "ready"}))).unwrap();
    assert_eq!((store.changes("Node"), store.changes("DNSZone")), (2, 1));
    store.delete("DNSZone/home").unwrap();
    assert_eq!((store.changes("Node"), store.changes("DNSZone")), (2, 2));
    assert_eq!(store.changes("Service"), 0);
}

#[test]
fn changes_of_a_write_that_changes_nothing_move_nothing() {
    let mut store = Store::default();
    store.apply(one(ALPHA)).unwrap();
    store.set_status("Node/alpha", Some(json!({"state": "ready"}))).unwrap();
    let before = store.changes("Node");
    // The same spec again, and the same status again: no change.
    assert_eq!(store.apply(one(ALPHA)).unwrap().action, Action::Unchanged);
    store.set_status("Node/alpha", Some(json!({"state": "ready"}))).unwrap();
    // A delete that finds nothing, and a status for a key there is not.
    assert!(store.delete("Node/ghost").is_err());
    assert!(store.set_status("Node/ghost", None).is_err());
    assert_eq!(store.changes("Node"), before);
    assert_eq!(store.changes("DNSZone"), 0);
}

#[test]
fn changes_go_on_when_a_store_is_replaced_whole() {
    let mut before = Store::default();
    before.apply(one(ALPHA)).unwrap();
    // A store brought in (an import, a snapshot) keeps no counts, and has a zone this one lacks.
    let mut brought = Store::default();
    brought.apply(one(HOME_ZONE)).unwrap();
    brought.apply(one(ALPHA)).unwrap();
    let mut brought: Store = serde_json::from_str(&serde_json::to_string(&brought).unwrap()).unwrap();
    assert_eq!(brought.changes("Node"), 0);
    brought.continue_changes(&before);
    assert!(brought.changes("Node") > before.changes("Node"));
    assert!(brought.changes("DNSZone") > before.changes("DNSZone"));
    assert!(brought.get("Node/alpha").is_some());
}

#[test]
fn a_node_says_its_lan_address_before_its_mesh_one() {
    let mut node = one(ALPHA);
    let said = |node: &Resource| node.node_addresses().map(str::to_string).collect::<Vec<_>>();
    assert!(said(&node).is_empty());
    node.status = Some(json!({ "address": "10.9.0.2:7443" }));
    assert_eq!(said(&node), ["10.9.0.2:7443"]);
    // Moved onto the mesh by the leader: both, the LAN one first (and it is the LAN address).
    node.status = Some(json!({ "address": "[fd00::2]:7443", "lan": "10.9.0.2:7443" }));
    assert_eq!(said(&node), ["10.9.0.2:7443", "[fd00::2]:7443"]);
    assert_eq!(node.lan_address().map(|ip| ip.to_string()).as_deref(), Some("10.9.0.2"));
}

const WORKLOADS_GUIDE: &str = include_str!("../../../docs/guide/workloads.md");

/// The guide's section for a workload that outlives its node (T-1131): up to the next heading.
fn session_section() -> &'static str {
    let from = WORKLOADS_GUIDE
        .find("### A workload that outlives its node")
        .expect("docs/guide/workloads.md has a section '### A workload that outlives its node'");
    let section = &WORKLOADS_GUIDE[from..];
    let end = section[4..].find("\n#").map_or(section.len(), |at| at + 4);
    &section[..end]
}

/// The yaml blocks of `text`, each as written.
fn yaml_blocks(text: &str) -> Vec<String> {
    text.split("```yaml\n")
        .skip(1)
        .map(|block| block.split("```").next().unwrap().to_string())
        .collect()
}

/// Every yaml block of the section is taken by kith-api whole, and together they are the recipe:
/// a Volume with replicas and a short sync, a Secret, one Workload of one replica that mounts the
/// Volume and reads the Secret into its env, and Jobs that mount the same Volume.
#[test]
fn session_recipe_validates() {
    let blocks = yaml_blocks(session_section());
    assert!(!blocks.is_empty(), "the section has no yaml block");
    let mut kinds = Vec::new();
    for block in &blocks {
        let docs = Resource::from_source(block).unwrap_or_else(|e| panic!("{e}\n{block}"));
        for doc in docs {
            let doc = doc.map_err(|e| e.to_string()).and_then(Resource::validated);
            let doc = doc.unwrap_or_else(|e| panic!("{e}\n{block}"));
            kinds.push((doc.kind.clone(), doc.metadata.name.clone(), doc.spec.clone()));
        }
    }
    let of = |kind: &str| kinds.iter().filter(|(k, ..)| k == kind).collect::<Vec<_>>();
    let [(_, home, volume)] = of("Volume")[..] else {
        panic!("one Volume: {kinds:?}")
    };
    assert!(
        volume["replicas"].as_u64() >= Some(2),
        "the home has a copy on another node: {volume}"
    );
    let sync = volume["sync"].as_str().expect("the home says its sync");
    let seconds = sync.strip_suffix('s').and_then(|s| s.parse::<u64>().ok());
    assert!(
        seconds.is_some_and(|s| (10..=60).contains(&s)),
        "a short sync in seconds: {sync}"
    );
    let [(_, secret, _)] = of("Secret")[..] else {
        panic!("one Secret: {kinds:?}")
    };
    let [(_, _, workload)] = of("Workload")[..] else {
        panic!("one Workload: {kinds:?}")
    };
    assert_eq!(workload["replicas"], 1, "one replica: {workload}");
    let unit = &workload["template"]["containers"][0];
    let mounts = |unit: &Value| unit["volumeMounts"].as_array().cloned().unwrap_or_default();
    assert!(
        mounts(unit).iter().any(|m| m["volume"] == home.as_str()),
        "the home is mounted: {unit}"
    );
    let env = unit["env"].as_array().cloned().unwrap_or_default();
    assert!(
        env.iter().any(|e| e["secret"]["name"] == secret.as_str()),
        "the key is read from the Secret: {unit}"
    );
    let jobs = of("Job");
    assert!(jobs.len() >= 2, "long commands are separate Jobs: {kinds:?}");
    for (_, name, job) in jobs {
        let unit = &job["template"]["containers"][0];
        assert!(
            mounts(unit).iter().any(|m| m["volume"] == home.as_str()),
            "Job {name} works in the home: {job}"
        );
    }
}

/// Reconnecting after a move uses the Service's stable name and the port on the replacement.
#[test]
fn session_recipe_reconnects_through_an_internal_service() {
    let docs: Vec<_> = yaml_blocks(session_section())
        .iter()
        .flat_map(|block| load(block))
        .collect();
    let resource = |kind: &str| {
        docs.iter()
            .find(|r| r.kind == kind)
            .unwrap_or_else(|| panic!("missing {kind}"))
    };
    let session = resource("Workload");
    let service = resource("Service");
    assert_eq!(service.metadata.namespace, session.metadata.namespace);
    let selector = service.spec["selector"].as_object().unwrap();
    assert!(!selector.is_empty());
    for (key, value) in selector {
        assert_eq!(session.metadata.labels.get(key).map(String::as_str), value.as_str());
    }
    let port = &service.spec["ports"][0];
    let template = &session.spec["template"];
    assert_eq!(
        template["pod"], true,
        "the session needs its own network to bind the Service port"
    );
    let container = &template["containers"][0];
    let app = &container["ports"][0];
    assert!(app["name"].is_string());
    assert_eq!(port["targetPort"], app["name"]);
    assert_eq!(container["readiness"]["tcp"]["port"], app["port"]);
    assert!(service.spec["expose"].is_null());
    let address = format!("{}.default.kith:{}", service.metadata.name, port["port"]);
    assert!(session_section().contains(&address), "missing {address}");
}

/// The section says what each of three restarts costs, as a table, with the sync's number.
#[test]
fn session_recipe_costs_are_said() {
    let section = session_section();
    let sync = yaml_blocks(section)
        .iter()
        .flat_map(|block| Resource::from_source(block).unwrap())
        .map(|doc| doc.unwrap())
        .find(|doc| doc.kind == "Volume")
        .and_then(|doc| doc.spec["sync"].as_str().map(str::to_string))
        .expect("the recipe's Volume says its sync");
    let seconds = sync.trim_end_matches('s');
    let row = |first: &str| {
        let row = section
            .lines()
            .find(|line| line.starts_with('|') && line[1..].trim_start().starts_with(first));
        row.unwrap_or_else(|| panic!("the cost table has no row for {first:?}"))
            .to_lowercase()
    };
    let planned = row("A planned drain, or an OS update");
    assert!(
        planned.contains("handed over") && planned.contains("seconds"),
        "{planned}"
    );
    assert!(planned.contains("nothing is lost"), "{planned}");
    // An OS update is a handover only through a plan that drains; without it the reboot is a loss.
    assert!(planned.contains("`drain: true`"), "{planned}");
    assert!(planned.contains("image pull"), "{planned}");
    let lost = row("A crash or a lost node");
    assert!(lost.contains("without `drain: true`"), "{lost}");
    assert!(lost.contains("5 minutes") && lost.contains("--lost-after 10"), "{lost}");
    assert!(
        lost.contains(&format!("up to {seconds} seconds")),
        "the row says the sync's {seconds} seconds: {lost}"
    );
    assert!(lost.contains("last sync"), "{lost}");
    let job = row("A Job that was running");
    assert!(job.contains("waits") && job.contains("starts over"), "{job}");
}

#[test]
fn device_path_and_extra_nodes_are_plain_names_under_dev() {
    let read = |fields: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Device\nmetadata: {{ name: card }}\nspec: {{ node: n1, class: gpu, {fields} }}\n"
        );
        Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
    };
    read("path: /dev/dri/card0, nodes: [/dev/dri/renderD128, /dev/nvidia-uvm]").unwrap();
    read("nodes: []").unwrap();
    for path in [
        "",
        "/dev",
        "/dev/",
        "dev/card0",
        "/dev/a/",
        "/dev/a/../b",
        "/dev//a",
        "/dev/./a",
        "//dev/a",
        "/tmp/a",
    ] {
        for fields in [format!("path: '{path}'"), format!("nodes: [/dev/ok, '{path}']")] {
            let error = read(&fields).expect_err(&fields);
            assert!(error.msg.contains("/dev/"), "{fields}: {}", error.msg);
        }
    }
}

/// A PCI device (`class: pci`) is its sysfs directory and no device node: the address of a
/// device a VM may take, as the kernel writes it. Any other path or node of a PCI device, and a PCI
/// path on another class, is refused.
#[test]
fn a_pci_device_is_its_sysfs_address_and_no_device_node() {
    let read = |class: &str, fields: &str| {
        let text = format!(
            "apiVersion: kith.dev/v1\nkind: Device\nmetadata: {{ name: card }}\nspec: {{ node: n1, class: {class}, {fields} }}\n"
        );
        Resource::from_source(&text).and_then(|docs| docs.into_iter().collect::<Result<Vec<_>, _>>())
    };
    // Submitted: the shape is what `submitted` says. (Replay takes a stored one as it was, so
    // `check` does not refuse a path that is not under /dev for a pci device.)
    let submitted = |docs: Vec<Resource>| docs[0].submitted();
    let good = read("pci", "path: /sys/bus/pci/devices/0000:01:00.0").unwrap();
    assert_eq!(good[0].spec["class"], "pci");
    submitted(good).unwrap();
    submitted(read("pci", "path: /sys/bus/pci/devices/10000:e0:00.0").unwrap()).unwrap();
    for fields in [
        "path: /dev/null",
        "path: /sys/bus/pci/devices/0000:01:00",
        "path: /sys/bus/pci/devices/0000:01:00.0/driver",
        "path: /sys/bus/pci/devices/0000:0g:00.0",
        "path: /sys/bus/pci/devices/0000:01:00.0/../0000:02:00.0",
        "path: /sys/bus/pci/devices/0000:01:00.0, nodes: [/dev/null]",
        "nodes: []",
    ] {
        let said = submitted(read("pci", fields).unwrap()).expect_err(fields);
        assert!(said.contains("path") || said.contains("nodes"), "{fields}: {said}");
    }
    // A PCI path on another class is refused by `check`, as any path that is not under /dev.
    for fields in [
        "path: /sys/bus/pci/devices/0000:01:00.0",
        "path: /dev/dri/card0, nodes: [/sys/bus/pci/devices/0000:01:00.0]",
    ] {
        let error = read("gpu", fields).expect_err(fields);
        assert!(
            error.msg.contains("path") || error.msg.contains("nodes"),
            "{fields}: {}",
            error.msg
        );
    }
}

/// Replay takes what an older binary logged that a submission now refuses: a KindDefinition named
/// `Unconfined`, a Cluster whose `lanDomains` names a public domain, a pci Device whose path is no
/// sysfs address. Each is applied, with what came in its batch, and nothing is undone.
#[test]
fn replay_takes_a_reserved_or_public_name_an_older_binary_logged() {
    let kind = one(&GAME.replace("kind: GameServer", "kind: Unconfined"));
    let cluster = one(
        "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: { name: home }\nspec: { ntp: 10.0.0.7, lanDomains: [com] }\n",
    );
    let device = one(
        "apiVersion: kith.dev/v1\nkind: Device\nmetadata: { name: n1-pci }\nspec: { node: n1, class: pci, path: /dev/null }\n",
    );
    let other = one("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: x }\nspec: { data: { k: v } }\n");
    for logged in [&kind, &cluster, &device] {
        assert!(logged.submitted().is_err(), "{}: a new one is refused", logged.kind);
    }
    let mut store = Store::default();
    store
        .apply_all(vec![kind, cluster, device, other])
        .expect("replay takes all four");
    assert!(store.get("KindDefinition/gameserver").is_some());
    assert_eq!(store.get("Cluster/home").unwrap().spec["ntp"], "10.0.0.7");
    assert!(store.get("Device/n1-pci").is_some());
    assert!(store.get("ConfigMap/default/x").is_some(), "the batch is not undone");
}

/// The LAN domains a stored Cluster names are read as the CA reads them: a public one is not
/// among them, and a list of nothing else is the defaults.
#[test]
fn a_stored_public_lan_domain_is_not_read() {
    use crate::kinds::{LAN_DOMAINS, lan_domains};
    assert_eq!(lan_domains(&["com".into()]), LAN_DOMAINS.map(String::from));
    assert_eq!(lan_domains(&["co.uk".into()]), LAN_DOMAINS.map(String::from));
    assert_eq!(lan_domains(&["com".into(), "Corp.example".into()]), ["corp.example"]);
    assert_eq!(
        lan_domains(&["Lan".into(), "example.co.uk".into()]),
        ["lan", "example.co.uk"]
    );
}

#[test]
fn namespace_blob_quota_is_an_optional_positive_whole_byte_quantity() {
    let ns = |amount: &str| {
        format!("apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: team }}\nspec: {{ blobs: '{amount}' }}\n")
    };
    assert_eq!(one(&ns("10Gi")).spec["blobs"], "10Gi");
    for size in ["0", "1.5", "500m", "9007199254740992"] {
        assert!(err(&ns(size)).2.contains("blobs"), "{size}");
    }
}

#[test]
fn namespace_blob_quota_checked_in_order_credits_existing_content_and_releases_on_delete() {
    let mut store = Store::default();
    let ns = one("apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: { name: team }\nspec: { blobs: '5' }\n");
    store.apply(ns).unwrap();
    let blob = |namespace: &str, name: &str, size: u64| {
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name}, namespace: {namespace} }}\nspec: {{ size: {size} }}\n"
        ))
    };
    let a = blob("team", "a", 3);
    let b = blob("team", "b", 3);
    assert!(store.plan(a.clone()).is_ok() && store.plan(b.clone()).is_ok());
    let err = store.apply_all(vec![a.clone(), b.clone()]).unwrap_err().to_string();
    assert!(err.contains("quota") && err.contains("team"), "{err}");
    assert!(store.get(&a.key()).is_none(), "batch failed as a whole");
    store.apply(a.clone()).unwrap();
    assert!(store.apply(b.clone()).is_err(), "a stale plan cannot overcommit");
    let mut stale = b.clone();
    stale.metadata.revision = Some(1);
    assert!(matches!(store.plan(stale), Err(store::Error::Conflict(_))));
    store.apply(blob("team", "c", 2)).unwrap();
    store.apply(blob("other", "b", u64::MAX)).unwrap();
    let mut more = a.clone();
    more.spec["copies"] = json!(3);
    store.apply(more).unwrap();
    assert!(
        store.apply(blob("team", "a", 1)).is_err(),
        "size belongs to the content"
    );
    store.delete(&a.key()).unwrap();
    store.apply(b).unwrap();
    // Backup and Image writers can still publish their generated content.
    for maker in ["backup", "image"] {
        let mut automatic = blob("team", maker, 5);
        automatic
            .metadata
            .annotations
            .insert("kith.dev/made-by".into(), maker.into());
        store.apply(automatic).unwrap();
    }
    assert!(store.apply(blob("team", "d", 1)).is_err());
}

/// The root socket finding of the kith audit (K-06): root's socket is `/run/kith/kithd.sock` whatever its environment says, as kithd's own
/// `memory` has it: a root login session has `XDG_RUNTIME_DIR` and the service has none, and both must
/// agree. Not root: `KITH_SOCKET`, then the runtime directory, then `/run` when there is no runtime directory.
#[test]
fn default_socket_is_roots_run_socket_whatever_the_runtime_directory() {
    use std::path::PathBuf;
    let run = PathBuf::from("/run/kith/kithd.sock");
    let xdg = Some(std::ffi::OsString::from("/run/user/0"));
    let kith = Some(std::ffi::OsString::from("/tmp/x.sock"));
    assert_eq!(super::socket_choice(true, None, xdg.clone(), true), Some(run.clone()));
    assert_eq!(super::socket_choice(true, None, None, true), Some(run.clone()));
    assert_eq!(
        super::socket_choice(true, kith.clone(), xdg.clone(), true),
        Some(PathBuf::from("/tmp/x.sock"))
    );
    assert_eq!(
        super::socket_choice(false, None, xdg.clone(), true),
        Some(PathBuf::from("/run/user/0/kith/kithd.sock"))
    );
    assert_eq!(super::socket_choice(false, None, None, true), Some(run.clone()));
    assert_eq!(super::socket_choice(false, None, None, false), None);
    // An empty variable is no value.
    assert_eq!(
        super::socket_choice(false, Some("".into()), xdg, true),
        Some(PathBuf::from("/run/user/0/kith/kithd.sock"))
    );
}

/// Review 5: a root with `XDG_RUNTIME_DIR` set had its socket there before the root rule. That old path is
/// named when the new one does not answer, and only for root with no `KITH_SOCKET` (which is the choice).
#[test]
fn previous_root_socket_is_the_runtime_directory_one_for_root_only() {
    use std::path::PathBuf;
    let xdg = Some(std::ffi::OsString::from("/run/user/0"));
    let old = PathBuf::from("/run/user/0/kith/kithd.sock");
    assert_eq!(super::previous_choice(true, None, xdg.clone()), Some(old.clone()));
    assert_eq!(super::previous_choice(true, Some("".into()), xdg.clone()), Some(old));
    assert_eq!(super::previous_choice(true, Some("/x.sock".into()), xdg.clone()), None);
    assert_eq!(super::previous_choice(false, None, xdg), None);
    assert_eq!(super::previous_choice(true, None, None), None);
}

/// `cgroupDelegation` is a container's own opening: parsed, written back as it was, and off
/// (None, never written) when not said.
#[test]
fn cgroup_delegation_round_trips() {
    let container = |extra: serde_json::Value| -> Result<kinds::Container, serde_json::Error> {
        let mut c = json!({ "name": "a", "image": "x" });
        c.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value(c)
    };
    let on = container(json!({ "cgroupDelegation": true })).unwrap();
    assert_eq!(on.cgroup_delegation, Some(true));
    assert_eq!(serde_json::to_value(&on).unwrap()["cgroupDelegation"], json!(true));
    let off = container(json!({})).unwrap();
    assert_eq!(off.cgroup_delegation, None);
    assert!(serde_json::to_value(&off).unwrap().get("cgroupDelegation").is_none());
    // The schema the CLI checks a file against knows it.
    assert!(
        kind("Workload")
            .unwrap()
            .schema()
            .to_string()
            .contains("\"cgroupDelegation\""),
        "v1.schema.json has no cgroupDelegation"
    );
}

/// A DNSZone under the cluster's own zones is refused where it is submitted, and the check that
/// replay runs still passes it: a zone an older binary logged stays readable (and kithd does not
/// serve it, `zones_serving`).
#[test]
fn dns_zone_under_a_reserved_zone_is_refused_at_submission_not_at_check() {
    let zone = |domain: &str| {
        one(&format!(
            "apiVersion: kith.dev/v1\nkind: DNSZone\nmetadata: {{ name: z }}\nspec: {{ domain: '{domain}' }}\n"
        ))
    };
    for domain in ["cluster.local", "svc.cluster.local", "Cluster.Local"] {
        let made = zone(domain);
        assert!(made.submitted().is_err(), "{domain} is submitted");
        let spec: kinds::DnsZoneSpec = serde_json::from_value(made.spec.clone()).unwrap();
        assert!(kinds::Spec::check(&spec).is_ok(), "{domain} replays");
    }
    assert!(zone("home.example").submitted().is_ok());
    assert!(
        zone("notcluster.local").submitted().is_ok(),
        "a name that only ends in it is not under it"
    );
}

#[test]
fn voter_backup_is_signed_directly_and_never_relayed() {
    let path = "/v1/store/backup/elm";
    assert!(signed_over_tls("POST", path));
    assert!(!passed_on("POST", path));
    assert!(!signed_over_tls("GET", path));
    for other in [
        "/v1/store/backup/",
        "/v1/store/backup/elm/more",
        "/v1/store/backup/elm?other",
    ] {
        assert!(!signed_over_tls("POST", other));
    }
}

#[test]
fn a_copy_of_the_ca_is_signed_for_the_node_asked_and_never_relayed() {
    let path = "/v1/ca/backup/elm";
    assert_eq!(super::ca_copy(path), Some("elm"));
    assert!(signed_over_tls("POST", path) && !signed_over_tls("GET", path));
    assert!(!passed_on("POST", path));
    for other in [
        "/v1/ca/backup",
        "/v1/ca/backup/",
        "/v1/ca/backup/elm/more",
        "/v1/ca/backup/elm?other",
        "/v1/ca/backup/%65lm",
        "/v1/ca/lan",
    ] {
        assert!(
            super::ca_copy(other).is_none() && !signed_over_tls("POST", other),
            "{other}"
        );
    }
}

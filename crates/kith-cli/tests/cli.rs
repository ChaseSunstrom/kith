//! The Phase 0 acceptance line (PLAN.md §7): `kith diff` and `kith apply` work
//! against a local store, and bad YAML produces errors that point at the right
//! file and line.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{Sandbox, kith_command};

/// Make `path` an executable holding `text`, without this process ever opening it for
/// writing: while it does, another test thread that forks keeps a copy of the descriptor
/// until its exec, and running the file meanwhile fails with ETXTBSY. The text goes to a
/// draft that is never run, `cp` (the only writer, which forks nothing) copies it, and
/// chmod opens nothing.
fn write_executable(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    let mut draft = path.to_path_buf().into_os_string();
    draft.push(".draft");
    std::fs::write(&draft, text).unwrap();
    let copied = Command::new("cp").arg(&draft).arg(path).status().unwrap();
    assert!(copied.success(), "cp of {}: {copied}", path.display());
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

impl Sandbox {
    fn write(&self, file: &str, content: &str) {
        std::fs::write(self.path().join(file), content).unwrap();
    }

    /// Run `kith` in the sandbox; returns (exit code, stdout, stderr).
    fn kith(&self, args: &[&str]) -> (i32, String, String) {
        let out = kith_command(self.path())
            .args(args)
            .env("KITH_STORE", self.path().join("store/store.json"))
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
    }
}

#[test]
fn renew_tls_binds_the_warning_to_one_secret_and_never_prints_its_data() {
    use kith_api::store::FileStore;
    use serde_json::json;
    let sb = Sandbox::new("renew-tls");
    let path = sb.path().join("store/store.json");
    let mut file = FileStore::open(&path).unwrap();
    let service = "Service/shop/nas";
    let key = "Secret/shop/tls-nas.example.org";
    let apply = |store: &mut FileStore, value| {
        store.store.apply(serde_json::from_value(value).unwrap()).unwrap();
    };
    apply(
        &mut file,
        json!({
            "apiVersion":"kith.dev/v1","kind":"Service","metadata":{"name":"nas","namespace":"shop"},
            "spec":{"selector":{"app":"nas"},"ports":[{"port":80}],"expose":{"host":"nas.example.org","via":"edge"}}
        }),
    );
    for cert in ["first", "replacement"] {
        apply(
            &mut file,
            json!({
                "apiVersion":"kith.dev/v1","kind":"Secret",
                "metadata":{"name":"tls-nas.example.org","namespace":"shop","labels":{"keep":"me"},"annotations":{"keep":"me"}},
                "spec":{"data":{"tls.crt":cert,"tls.key":"fixture-private-value","another":"keep"}}
            }),
        );
    }
    let certificate: String = ring::digest::digest(&ring::digest::SHA256, b"replacement")
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let command = format!("kith renew-tls nas --namespace shop --revision 2 --certificate {certificate}");
    file.store
        .set_status(
            service,
            Some(json!({"tls":{
                "state":"owner-unknown", "source":"acme", "at":123, "expires":"2027-01-03T00:00:00Z",
                "secret":key, "uncertainRevision":2, "renew":command, "certificate":certificate
            }})),
        )
        .unwrap();
    file.save().unwrap();
    let original = file.store.get(key).unwrap().clone();
    drop(file);
    let run = |args: &[&str]| {
        let (code, out, err) = sb.kith(args);
        for text in [&out, &err] {
            assert!(!text.contains("fixture-private-value") && !text.contains("replacement"));
        }
        (code, out, err)
    };
    let (code, out, err) = run(&["get", "service", "--namespace", "shop"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("TLS owner unknown") && out.contains("2027-01-03T00:00:00Z") && out.contains(&command),
        "{out}"
    );
    let args: Vec<_> = command.split_whitespace().skip(1).collect();
    let before = std::fs::read(&path).unwrap();
    for (index, value) in [(5, "1"), (7, "old"), (3, "unrelated")] {
        let mut stale = args.clone();
        stale[index] = value;
        assert_ne!(run(&stale).0, 0);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    let (code, _, err) = run(&args);
    assert_eq!(code, 0, "{err}");
    let file = FileStore::open(&path).unwrap();
    let mut expected = original;
    expected.metadata.revision = Some(3);
    expected
        .metadata
        .annotations
        .insert("kith.dev/tls-issued-revision".into(), "3".into());
    assert!(
        file.store.get(key) == Some(&expected),
        "only the marker and revision change"
    );
    drop(file);
    let after = std::fs::read(&path).unwrap();
    assert_ne!(run(&args).0, 0);
    assert_eq!(std::fs::read(&path).unwrap(), after);
    // The old command and the Service warning still match. The Secret
    // has since been recreated, including the original revision number.
    let mut file = FileStore::open(&path).unwrap();
    file.store.delete(key).unwrap();
    for cert in ["first", "different"] {
        let mut next = expected.clone();
        next.metadata.revision = None;
        next.metadata.annotations.remove("kith.dev/tls-issued-revision");
        next.spec["data"]["tls.crt"] = json!(cert);
        file.store.apply(next).unwrap();
    }
    file.save().unwrap();
    drop(file);
    let after = std::fs::read(&path).unwrap();
    assert_ne!(run(&args).0, 0);
    assert_eq!(std::fs::read(&path).unwrap(), after);
}

#[test]
fn get_after_leaving_the_mesh() {
    use kith_api::store::FileStore;
    use serde_json::json;
    let sb = Sandbox::new("left-mesh");
    sb.write(
        "nodes.yaml",
        "apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: a}\nspec: {}\n---\n\
        apiVersion: kith.dev/v1\nkind: Node\nmetadata: {name: b}\nspec: {}\n---\n\
        apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {name: shop}\nspec: {}\n",
    );
    let (code, _, error) = sb.kith(&["apply", "-f", "nodes.yaml"]);
    assert_eq!(code, 0, "{error}");
    let path = sb.path().join("store/store.json");
    let mut file = FileStore::open(&path).unwrap();
    let left = json!({"mesh":null,"other":null,"state":"ready"});
    file.store.set_status("Node/a", Some(left.clone())).unwrap();
    file.store
        .set_status("Node/b", Some(json!({"mesh":{"port":4000}})))
        .unwrap();
    file.store.set_status("Namespace/shop", Some(left)).unwrap();
    file.save().unwrap();
    let mut a = file.store.get("Node/a").unwrap().clone();
    let b = file.store.get("Node/b").unwrap().clone();
    let shop = file.store.get("Namespace/shop").unwrap().clone();
    drop(file);
    let before = std::fs::read(&path).unwrap();
    a.status = Some(json!({"other":null,"state":"ready"}));
    let get = |name, output| {
        let (code, text, error) = sb.kith(&["get", name, "-o", output]);
        assert_eq!(code, 0, "{error}");
        text
    };
    let pretty = |v: &serde_json::Value| format!("{}\n", serde_json::to_string_pretty(v).unwrap());
    assert_eq!(get("node/a", "json"), pretty(&json!(a)));
    assert_eq!(get("node", "json"), pretty(&json!([a, b])));
    assert_eq!(get("node/a", "yaml"), format!("{}\n", a.to_yaml().trim_end()));
    assert_eq!(get("namespace/shop", "json"), pretty(&json!(shop)));
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[test]
fn controller_set_refuses_a_concurrent_edit() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};

    let sb = Sandbox::new("controller-conflict");
    let definition = "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: gameserver }\n\
        spec: { group: games.example.com, version: v1, kind: GameServer, schema: { type: object } }\n";
    let apply = |source: &str| {
        sb.write("definition.yaml", source);
        let (code, _, error) = sb.kith(&["apply", "-f", "definition.yaml"]);
        assert_eq!(code, 0, "{error}");
    };
    apply(definition);

    // The command reads the module after listing definitions. Hold it there until the second edit lands.
    let fifo = sb.path().join("module");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
    let mut child = kith_command(sb.path())
        .args(["controller", "set", "GameServer", "--controller", "module"])
        .env("KITH_STORE", sb.path().join("store/store.json"))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(15);
    let mut writer = loop {
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&fifo);
        match opened {
            Ok(file) => break file,
            Err(e)
                if e.raw_os_error() == Some(nix::libc::ENXIO)
                    && Instant::now() < until
                    && child.try_wait().unwrap().is_none() =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "waiting for controller set: {e}, {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    };
    apply(&definition.replace("name: gameserver", "name: gameserver, labels: { updated: changed }"));
    writer.write_all(b"\0asm\x01\0\0\0").unwrap();
    drop(writer);
    let output = child.wait_with_output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        error.contains("at revision 2") && error.contains("based on revision 1"),
        "{error}"
    );
}

const WEB: &str = "\
apiVersion: kith.dev/v1
kind: Workload
metadata:
  name: web
  labels: { app: web }
spec:
  replicas: 1
  template:
    containers:
      - name: web
        image: nginx:1.27
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: web-config }
spec:
  data:
    motd: |
      hello
      world
";

#[test]
fn diff_apply_history_rollback() {
    let sb = Sandbox::new("lifecycle");
    sb.write("web.yaml", WEB);

    // Nothing is stored yet: diff shows two new resources and exits 1.
    let (code, out, err) = sb.kith(&["diff", "-f", "web.yaml"]);
    assert_eq!(code, 1, "{err}");
    assert!(out.contains("--- /dev/null\n+++ Workload/default/web (new)\n"), "{out}");
    assert!(out.contains("+        image: nginx:1.27\n"), "{out}");
    assert!(out.contains("+++ ConfigMap/default/web-config (new)"), "{out}");
    assert_eq!(err, "2 to create, 0 to update, 0 unchanged\n");
    assert_eq!(
        sb.kith(&["get"]).1,
        "KIND  NAMESPACE  NAME  REVISION  STATUS\n",
        "diff must not write"
    );

    // A dry run does not write either.
    let (code, out, _) = sb.kith(&["apply", "-f", "web.yaml", "--dry-run"]);
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            "Workload/default/web created (revision 1) (dry run)\nConfigMap/default/web-config created (revision 1) (dry run)\n"
        )
    );

    let (code, out, _) = sb.kith(&["apply", "-f", "web.yaml"]);
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            "Workload/default/web created (revision 1)\nConfigMap/default/web-config created (revision 1)\n"
        )
    );

    // Now diff is clean (exit 0) and apply is idempotent.
    let (code, out, err) = sb.kith(&["diff", "-f", "web.yaml"]);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (0, "", "0 to create, 0 to update, 2 unchanged\n")
    );
    let (_, out, _) = sb.kith(&["apply", "-f", "web.yaml"]);
    assert_eq!(
        out,
        "Workload/default/web unchanged (revision 1)\nConfigMap/default/web-config unchanged (revision 1)\n"
    );

    // Change one field: diff shows exactly that, apply bumps only that resource.
    sb.write("web.yaml", &WEB.replace("replicas: 1", "replicas: 3"));
    let (code, out, err) = sb.kith(&["diff", "-f", "web.yaml"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("--- Workload/default/web (live)\n+++ Workload/default/web (desired)\n"),
        "{out}"
    );
    assert!(out.contains("-  replicas: 1\n+  replicas: 3\n"), "{out}");
    assert!(!out.contains("ConfigMap"), "{out}");
    assert_eq!(err, "0 to create, 1 to update, 1 unchanged\n");
    let (_, out, _) = sb.kith(&["apply", "-f", "web.yaml"]);
    assert_eq!(
        out,
        "Workload/default/web updated (revision 2)\nConfigMap/default/web-config unchanged (revision 1)\n"
    );

    // get: table, one resource as YAML (which applies back cleanly), JSON.
    let (_, out, _) = sb.kith(&["get"]);
    assert_eq!(
        out,
        "KIND       NAMESPACE  NAME        REVISION  STATUS\nConfigMap  default    web-config  1\nWorkload   default    web         2\n"
    );
    let (_, yaml, _) = sb.kith(&["get", "workload/web", "-o", "yaml"]);
    assert!(
        yaml.contains("  revision: 2\n") && yaml.contains("  replicas: 3\n"),
        "{yaml}"
    );
    sb.write("fetched.yaml", &yaml);
    assert_eq!(sb.kith(&["diff", "-f", "fetched.yaml"]).0, 0);
    let (_, out, _) = sb.kith(&["get", "configmap", "web-config", "-o", "json"]);
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["spec"]["data"]["motd"], "hello\nworld\n");
    let (_, out, _) = sb.kith(&["get", "configmap", "-o", "json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(sb.kith(&["get", "workload", "-n", "elsewhere"]).1.lines().count(), 1);

    // history and rollback.
    let (_, out, _) = sb.kith(&["history", "Workload/web"]);
    let revisions: Vec<_> = out
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(revisions, ["1", "2"], "{out}");
    let (code, out, _) = sb.kith(&["rollback", "Workload/web", "--to", "1"]);
    assert_eq!(
        (code, out.as_str()),
        (0, "Workload/default/web rolled back to revision 1 (now revision 3)\n")
    );
    assert!(
        sb.kith(&["get", "Workload/web", "-o", "yaml"])
            .1
            .contains("  replicas: 1\n")
    );
    // The fetched copy is now stale: applying it is refused, not silently merged.
    let (code, _, err) = sb.kith(&["apply", "-f", "fetched.yaml"]);
    assert_eq!(code, 2);
    assert!(
        err.contains("is at revision 3, but this edit is based on revision 2"),
        "{err}"
    );

    let (code, out, _) = sb.kith(&["delete", "configmap", "web-config"]);
    assert_eq!((code, out.as_str()), (0, "ConfigMap/default/web-config deleted\n"));
    let (code, _, err) = sb.kith(&["delete", "configmap/web-config"]);
    assert_eq!(
        (code, err.as_str()),
        (2, "error: ConfigMap/default/web-config not found\n")
    );
}

#[test]
fn bad_yaml_points_at_file_and_line() {
    let sb = Sandbox::new("errors");

    // A syntax error.
    sb.write(
        "syntax.yaml",
        "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata:\n  name: a\n name: b\n",
    );
    let (code, out, err) = sb.kith(&["apply", "-f", "syntax.yaml"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.starts_with("syntax.yaml:5:2: "), "{err}");

    // A duplicate key, with the offending line quoted.
    sb.write(
        "dup.yaml",
        "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata:\n  name: a\n  name: b\n",
    );
    let (_, _, err) = sb.kith(&["diff", "-f", "dup.yaml"]);
    assert_eq!(err, "dup.yaml:5:3: duplicate key `name`\n  |   name: b\n  |   ^\n");

    // Schema errors: every problem in every file is reported in one run.
    sb.write("good.yaml", WEB);
    sb.write(
        "schema.yaml",
        &format!(
            "{}---\n{}",
            WEB.replace("replicas: 1", "replicas: yes"),
            WEB.replace("image:", "imagee:")
        ),
    );
    sb.write(
        "kind.json",
        "{\n  \"apiVersion\": \"kith.dev/v1\",\n  \"kind\": \"Deployment\",\n  \"metadata\": {\"name\": \"x\"}\n}\n",
    );
    let (code, out, err) = sb.kith(&["apply", "-f", "good.yaml", "-f", "schema.yaml", "-f", "kind.json"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(
        err.contains(
            "schema.yaml:7:13: invalid type: string \"yes\", expected u32\n  |   replicas: yes\n  |             ^\n"
        ),
        "{err}"
    );
    assert!(err.contains("schema.yaml:32:9: unknown field `imagee`"), "{err}");
    assert!(err.contains("kind.json:3:11: unknown kind `Deployment`"), "{err}");
    // One bad file means nothing was applied, including the good one.
    assert_eq!(sb.kith(&["get"]).1.lines().count(), 1);

    // lint needs no store and reads directories and stdin.
    let (code, _, err) = sb.kith(&["lint", "-f", "."]);
    assert_eq!(code, 2);
    assert_eq!(err.matches("unknown kind").count(), 1, "{err}");
    let (code, _, err) = sb.kith(&["lint", "-f", "missing.yaml"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("error: missing.yaml: "), "{err}");

    // A store that is not a store is reported, never overwritten.
    std::fs::create_dir_all(sb.path().join("store")).unwrap(); // nothing so far created it
    sb.write("store/store.json", "not json");
    let (code, _, err) = sb.kith(&["apply", "-f", "good.yaml"]);
    assert_eq!(code, 2);
    assert!(err.contains("is not a kith store"), "{err}");
    assert_eq!(
        std::fs::read_to_string(sb.path().join("store/store.json")).unwrap(),
        "not json"
    );
}

#[test]
fn schema_says_when_the_cluster_query_failed() {
    let sb = Sandbox::new("schema-failed");
    std::fs::create_dir_all(sb.path().join("store")).unwrap();
    sb.write("store/store.json", "not json");
    let (code, table, err) = sb.kith(&["schema"]);
    assert_eq!(code, 0);
    assert!(table.contains("Workload"));
    assert!(err.contains("KindDefinition") && err.contains("store.json"), "{err}");
    let (code, _, err) = sb.kith(&["schema", "Workload"]);
    assert_eq!((code, err.as_str()), (0, ""));
}

#[test]
fn examples_and_schemas() {
    let sb = Sandbox::new("examples");
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
    let (code, out, err) = sb.kith(&["lint", "-f", examples]);
    assert_eq!((code, out.as_str()), (0, "10 resources ok\n"), "{err}");
    let (code, out, _) = sb.kith(&["apply", "-f", examples]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 10);
    assert_eq!(sb.kith(&["diff", "-f", examples]).0, 0);

    let (_, out, _) = sb.kith(&["schema"]);
    // (A heading and the 38 kinds the README counts.)
    assert_eq!(out.lines().count(), 39);
    let (_, out, _) = sb.kith(&["schema", "workload"]);
    let schema: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(schema["title"], "Workload");
    assert_eq!(sb.kith(&["schema", "gadget"]).0, 2);
}

#[test]
fn a_silent_daemon_times_out() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let sb = Sandbox::short("silent");
    let socket = sb.path().join("kithd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(["--timeout", "1", "get"])
        .env("KITH_SOCKET", &socket)
        .env_remove("KITH_STORE")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Process startup on a busy builder is separate from waiting on a silent
    // socket. Hold the connection without replying. Bound both waits even if
    // the CLI stops timing out entirely.
    let start = Instant::now();
    let _silent = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(30)
                    && child.try_wait().unwrap().is_none() =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("waiting for the CLI to connect: {e}");
            }
        }
    };
    let connected = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if connected.elapsed() >= Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the CLI did not time out on the silent connection");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        err,
        "error: kithd has not answered for 1 s (--timeout sets how long to wait)\n"
    );
}

/// `kith node encrypt` against a stand-in kithd on a socket: it asks the route the node serves, the
/// recovery key it is given reaches stdout once and not stderr, and `--cancel` asks the same route
/// with the cancel flag and shows no key. (That kithd's own output holds no key is
/// `crypt::encrypt_verb` in kithd: its audit log is searched there.)
#[test]
fn node_encrypt_asks_its_route_and_shows_the_recovery_key_once() {
    use std::io::{Read, Write};
    let sb = Sandbox::short("node-encrypt");
    let socket = sb.path().join("kithd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let key = "0123 4567 89ab cdef 0123 4567 89ab cdef";
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..4 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, sent) = loop {
                let n = conn.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let head = text[..end].to_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if got.len() >= end + 4 + length || n == 0 {
                        break (text[..end].to_string(), text[end + 4..].to_string());
                    }
                }
            };
            let first = head.lines().next().unwrap().to_string();
            let body = if first.contains("/v1/cluster") {
                "{}".to_string()
            } else if sent.contains("true") {
                r#"{"node":"n1","cancelled":true}"#.to_string()
            } else {
                format!(r#"{{"node":"n1","recovery":"{key}"}}"#)
            };
            seen.push(first);
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kith"))
            .args(args)
            .env("KITH_SOCKET", &socket)
            .env_remove("KITH_STORE")
            .output()
            .unwrap()
    };
    let started = run(&["node", "encrypt", "n1"]);
    let (out, err) = (
        String::from_utf8(started.stdout).unwrap(),
        String::from_utf8(started.stderr).unwrap(),
    );
    assert_eq!(started.status.code(), Some(0), "{err}");
    assert_eq!(out.matches(key).count(), 1, "{out}");
    assert!(!err.contains(key) && !err.contains("0123"), "{err}");
    let cancelled = run(&["node", "encrypt", "n1", "--cancel"]);
    let (out, err) = (
        String::from_utf8(cancelled.stdout).unwrap(),
        String::from_utf8(cancelled.stderr).unwrap(),
    );
    assert_eq!(cancelled.status.code(), Some(0), "{err}");
    assert!(
        out.contains("cancelled") && !out.contains(key) && !err.contains(key),
        "{out}{err}"
    );
    let seen = server.join().unwrap();
    assert!(
        seen.iter()
            .filter(|l| l.starts_with("POST /v1/lock/n1/encrypt "))
            .count()
            == 2,
        "{seen:?}"
    );
}

/// `kith node disk list` against a stand-in kithd on a socket: it asks `GET /v1/disks/{node}` and
/// shows the disks the node reports, the data disks and the ones left alone, each as the node
/// says (and its refusal, a 409, as `error:` on stderr with exit 2). (That kithd's own answer is
/// `data_disk::verbs` in kithd.)
#[test]
fn node_disk_list_asks_its_route_and_shows_the_disks() {
    use std::io::{Read, Write};
    let sb = Sandbox::short("node-disk-list");
    let socket = sb.path().join("kithd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for answer in [
            (
                200,
                r#"{"known":[{"disk":"sdb","serial":"S1","state":"open","id":"ab12"}],"unknown":[{"disk":"sda","serial":"R0","state":"holds the system"}]}"#,
            ),
            (409, r#"{"error":"this machine is not running as the machine's init"}"#),
        ] {
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while !String::from_utf8_lossy(&got).contains("\r\n\r\n") {
                let n = conn.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            seen.push(String::from_utf8_lossy(&got).lines().next().unwrap_or("").to_string());
            let (code, body) = answer;
            let reply = format!(
                "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kith"))
            .args(args)
            .env("KITH_SOCKET", &socket)
            .env_remove("KITH_STORE")
            .output()
            .unwrap()
    };
    let listed = run(&["node", "disk", "list", "n1"]);
    let (out, err) = (
        String::from_utf8(listed.stdout).unwrap(),
        String::from_utf8(listed.stderr).unwrap(),
    );
    assert_eq!(listed.status.code(), Some(0), "{err}");
    assert_eq!(
        out, "data disks:\n  sdb  open  id ab12\nleft alone:\n  sda  holds the system\n",
        "{err}"
    );
    let refused = run(&["node", "disk", "list", "n1"]);
    let err = String::from_utf8(refused.stderr).unwrap();
    assert_eq!(refused.status.code(), Some(2), "{err}");
    assert!(err.contains("not running as the machine's init"), "{err}");
    let seen = server.join().unwrap();
    assert!(seen.iter().all(|l| l.starts_with("GET /v1/disks/n1 ")), "{seen:?}");
}

/// The interpreter the carrier runs under: what the `python3` on PATH says it is, resolved. A
/// python3 on PATH may be a wrapper; one that answers with itself falls back to /usr/bin/python3.
fn real_python3() -> std::path::PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let first = std::env::split_paths(&path)
        .map(|dir| dir.join("python3"))
        .find(|python| python.is_file())
        .and_then(|python| std::fs::canonicalize(python).ok());
    let asked = std::process::Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| std::fs::canonicalize(text.trim()).ok());
    let fallback = std::path::Path::new("/usr/bin/python3");
    match asked {
        Some(python) if Some(&python) != first.as_ref() => python,
        _ if fallback.is_file() => fallback.into(),
        _ => first.unwrap_or_else(|| "python3".into()),
    }
}

/// A fake carrier (what `waypipe client` is to `kith run`) that writes its pid beside itself,
/// listens on the socket it is given, takes the connection and then does `after`; and a fake
/// kithd that answers `101` to the ask and then holds the tunnel (`hold`) or closes it. Starts
/// `kith run` against them, with its temp dir in the sandbox; the receiver says when the tunnel
/// is up.
fn kith_run(
    sb: &Sandbox,
    tmp: &Path,
    after: &str,
    hold: bool,
) -> (std::process::Child, std::sync::mpsc::Receiver<()>, PathBuf) {
    use std::io::{Read, Write};
    let socket = sb.path().join("kithd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let (up, tunnel) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let (mut conn, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8];
                if conn.read(&mut byte).unwrap() == 0 {
                    return;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let length = head.split("content-length:").nth(1).unwrap().lines().next().unwrap();
            conn.read_exact(&mut vec![0; length.trim().parse().unwrap()]).unwrap();
            if head.starts_with("get ") {
                // kith asks the cluster whether its writes are signed first: they are not.
                let body = r#"{"signing":"none"}"#;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                conn.write_all(reply.as_bytes()).unwrap();
                continue;
            }
            conn.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: kith-run\r\n\r\n")
                .unwrap();
            let _ = up.send(());
            if hold {
                // Until kith lets go of it.
                let _ = conn.read_to_end(&mut Vec::new());
            }
            return;
        }
    });
    let carrier = sb.path().join("carrier");
    let script = format!(
        "#!{}\nimport os, socket, sys, time\nargs = sys.argv[1:]\nif args[0] == \"--secctx\":\n    args = args[2:]\nopen(sys.argv[0] + \".pid\", \"w\").write(str(os.getpid()))\ns = socket.socket(socket.AF_UNIX)\ns.bind(args[1])\ns.listen(1)\ns.accept()\n{after}\n",
        real_python3().display()
    );
    write_executable(&carrier, &script);
    let child = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(["--timeout", "60", "run", "--on", "b", "--via"])
        .arg(&carrier)
        .args(["--", "true"])
        .env("KITH_SOCKET", &socket)
        .env("TMPDIR", tmp)
        .env_remove("KITH_STORE")
        .spawn()
        .unwrap();
    (child, tunnel, carrier)
}

fn run_dirs(sb: &Sandbox) -> usize {
    let names = std::fs::read_dir(sb.path()).unwrap().map(|e| e.unwrap().file_name());
    names
        .filter(|name| name.to_string_lossy().starts_with("kith-run-"))
        .count()
}

/// The carrier's word is the one `kith run` has of how the run went: its exit status is `kith`'s.
#[test]
fn kith_run_returns_the_status_the_carrier_ends_with() {
    let sb = Sandbox::short("run-status");
    let (mut kith, _, _) = kith_run(&sb, sb.path(), "sys.exit(7)", false);
    assert_eq!(kith.wait().unwrap().code(), Some(7));
    assert_eq!(run_dirs(&sb), 0, "the run's directory stays");
}

/// A carrier a signal ended has no code: `kith run` ends with the shell's 128 and the signal's
/// number, not with 0 (a run that went well).
#[test]
fn kith_run_ends_with_128_and_the_signal_for_a_carrier_a_signal_ended() {
    let sb = Sandbox::short("run-signalled");
    let (mut kith, _, _) = kith_run(&sb, sb.path(), "os.kill(os.getpid(), 9)", false);
    assert_eq!(kith.wait().unwrap().code(), Some(137));
    assert_eq!(run_dirs(&sb), 0, "the run's directory stays");
}

/// A socket with a longer name than a Unix socket can have: `kith` says which, how long it is, what the limit is and
/// what to do; not to start kithd, which could not have it either.
#[test]
fn a_socket_with_too_long_a_name_is_said_with_the_limit() {
    let socket = format!("/tmp/{}/kithd.sock", "a".repeat(98));
    assert_eq!(socket.len(), 114);
    let asked = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(["get", "node"])
        .env("KITH_SOCKET", &socket)
        .env_remove("KITH_STORE")
        .env("HOME", "/nonexistent")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&asked.stderr);
    assert_eq!(asked.status.code(), Some(2), "{said}");
    for part in [socket.as_str(), "114 bytes", "107 at most", "--socket ./kithd.sock"] {
        assert!(said.contains(part), "no `{part}`: {said}");
    }
    assert!(!said.contains("SUN_LEN") && !said.contains("Start kithd"), "{said}");
}

/// A TMPDIR too long for the carrier's socket (past the 107 bytes of `sun_path`, as a build's
/// is) is passed over: the carrier binds, the run goes, and no run directory is made there.
#[test]
fn kith_run_keeps_its_socket_short_whatever_the_temp_dir() {
    let sb = Sandbox::short("run-long");
    let long = sb.path().join("a".repeat(60)).join("b".repeat(60));
    std::fs::create_dir_all(&long).unwrap();
    let (mut kith, _, _) = kith_run(&sb, &long, "sys.exit(7)", false);
    assert_eq!(
        kith.wait().unwrap().code(),
        Some(7),
        "the carrier could not bind its socket"
    );
    assert_eq!(
        std::fs::read_dir(&long).unwrap().count(),
        0,
        "a run directory is in the long temp dir"
    );
}

/// An interrupt ends the run as an end of the tunnel does: the carrier is killed, the directory
/// goes, and the exit status is the shell's for the signal (128 + 2).
#[test]
fn kith_run_cleans_up_and_exits_130_on_an_interrupt() {
    let sb = Sandbox::short("run-interrupt");
    let (mut kith, tunnel, carrier) = kith_run(&sb, sb.path(), "time.sleep(300)", true);
    tunnel.recv_timeout(std::time::Duration::from_secs(90)).unwrap();
    assert_eq!(run_dirs(&sb), 1, "the run's directory is not there while it runs");
    let pid = std::fs::read_to_string(format!("{}.pid", carrier.display())).unwrap();
    let sent = Command::new("kill")
        .args(["-INT", &kith.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    assert_eq!(kith.wait().unwrap().code(), Some(130));
    assert_eq!(run_dirs(&sb), 0, "the run's directory stays after an interrupt");
    let alive = || Path::new(&format!("/proc/{pid}")).exists();
    for _ in 0..100 {
        if !alive() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!alive(), "the carrier stays after an interrupt");
}

/// The nas package: a Share for the volume, and (when it names SMB users) the Samba
/// container with the volume mounted and each user's password from the Secret.
/// The kith-build package: a Volume for what the build leaves, a Job that runs the steps
/// with it at /out, and an Image of that volume, made when that Job has succeeded.
#[test]
fn the_kith_build_package_renders_a_volume_a_job_and_an_image() {
    let sandbox = Sandbox::new("kith-build");
    let package = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/kith-build");
    let (code, out, err) = sandbox.kith(&["package", "lint", package]);
    assert_eq!((code, out.as_str()), (0, "kith-build 0.1.0 ok\n"), "{err}");
    let mine = "node: n1\nbuilder: localhost:5000/default/tools:3\nscript: |\n  cp /bin/hello /out/hello\n  echo 'it''s \"done\"'\ntag: v2\nentrypoint: [/hello]\nenv: [A=b]\n";
    sandbox.write("mine.yaml", mine);
    let (code, out, notes) = sandbox.kith(&["package", "render", package, "--name", "hello", "-f", "mine.yaml"]);
    assert_eq!(code, 0, "{notes}");
    let kinds: Vec<&str> = out.lines().filter(|line| line.starts_with("kind: ")).collect();
    assert_eq!(kinds, ["kind: Volume", "kind: Job", "kind: Image"], "{out}");
    let name = "hello-kith-build";
    assert!(out.contains("  node: n1\n  path: root\n"), "{out}");
    assert!(
        out.contains(&format!("          - volume: {name}-root\n            path: /out\n")),
        "{out}"
    );
    assert!(out.contains("image: localhost:5000/default/tools:3"), "{out}");
    // (The script is one argument, whatever is in it; and it is root's, as an image's files are.)
    let script = "          - |\n            cp /bin/hello /out/hello\n            echo 'it''s \"done\"'\n        runAsUser: 0\n        resources:";
    assert!(out.contains(script), "{out}");
    let image = format!(
        "  volume: {name}-root\n  tag: v2\n  job: {name}-build\n  entrypoint:\n    - /hello\n  env:\n    - A=b\n  copies: 2\n"
    );
    assert!(out.contains(&image), "{out}");
    assert!(notes.contains(&format!("localhost:5000/default/{name}:v2")), "{notes}");
}

/// The optional pod changes only the build Job. Existing recipes keep the same output.
#[test]
fn kith_build_uses_a_pod_only_on_request() {
    let sandbox = Sandbox::new("build-pod");
    let package = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/kith-build");
    let render = |extra: &[&str]| {
        let mut args = vec![
            "package",
            "render",
            package,
            "--name",
            "tool",
            "--set",
            "node=n1",
            "--set",
            "script=cp /bin/tool /out/tool",
        ];
        args.extend_from_slice(extra);
        let (code, out, notes) = sandbox.kith(&args);
        assert_eq!(code, 0, "{notes}");
        out
    };
    let plain = render(&[]);
    assert_eq!(render(&["--set", "pod=false"]), plain);
    let parsed = |text: &str| -> Vec<serde_json::Value> {
        text.split("\n---\n")
            .map(|doc| kith_yaml::from_str(doc).unwrap())
            .collect()
    };
    let mut expected = parsed(&plain);
    assert_eq!(expected[1]["kind"], "Job");
    let template = &mut expected[1]["spec"]["template"];
    assert!(template.get("pod").is_none());
    assert_eq!(template["containers"][0]["volumeMounts"][0]["path"], "/out");
    template["pod"] = true.into();
    assert_eq!(parsed(&render(&["--set", "pod=true"])), expected);
}

/// A definition the admin applied makes its controller the admin: `kith apply` says so, and not of one
/// with no controller or one an Identity applied (T-1120).
#[test]
fn apply_warns_of_a_controller_that_acts_as_the_admin() {
    let sandbox = Sandbox::new("admin-controller");
    let said = |who: &str, more: &str| {
        let kind = format!(
            "apiVersion: kith.dev/v1\nkind: KindDefinition\n\
             metadata: {{ name: game, annotations: {{ kith.dev/written-by: {who} }} }}\n\
             spec: {{ group: games.example.com, version: v1, kind: Game, schema: {{ type: object }}{more} }}\n"
        );
        sandbox.write("kind.yaml", &kind);
        let (code, out, err) = sandbox.kith(&["apply", "-f", "kind.yaml"]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("KindDefinition/game"), "{out}");
        err
    };
    let controller = ", controller: { wasm: AAEC }";
    assert!(said("local socket", controller).contains("acts as the admin"));
    assert_eq!(said("local socket", ""), "");
    assert_eq!(said("ann", controller), "");
}

/// `kith package render --live` gives `lookup` what is in the release's namespace, as an install
/// does; without it nothing is there, as before (T-1439).
#[test]
fn package_render_live_looks_up_what_is_there() {
    let sandbox = Sandbox::new("render-live");
    std::fs::create_dir_all(sandbox.path().join("p/templates")).unwrap();
    sandbox.write("p/package.yaml", "name: p\nversion: 0.1.0\n");
    let template = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: m }\n\
                    spec: { data: { was: \"{{ (lookup('ConfigMap', release.namespace, 'there').data | default({})).a | default('none') }}\" } }\n";
    sandbox.write("p/templates/m.yaml", template);
    let there = |namespace: &str, a: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: there, namespace: {namespace} }}\nspec: {{ data: {{ a: {a} }} }}\n"
        )
    };
    sandbox.write(
        "there.yaml",
        &format!("{}---\n{}", there("shop", "ours"), there("bank", "theirs")),
    );
    let (code, _, err) = sandbox.kith(&["apply", "-f", "there.yaml"]);
    assert_eq!(code, 0, "{err}");
    let render = |more: &[&str]| {
        let (code, out, err) = sandbox.kith(&[&["package", "render", "p"], more].concat());
        assert_eq!(code, 0, "{err}");
        let was = out.lines().find_map(|line| line.trim().strip_prefix("was: "));
        was.unwrap_or_else(|| panic!("{out}")).to_string()
    };
    assert_eq!(render(&["-n", "shop"]), "none");
    assert_eq!(render(&["-n", "shop", "--live"]), "ours");
    assert_eq!(render(&["--live"]), "none", "another namespace's is not seen");
}

/// `kith package render` of kith-dev as release `name`, with a node and an image, and then each
/// of `sets` as a `--set` (a later one overrides an earlier).
fn render_dev(sb: &Sandbox, package: &str, name: &str, sets: &[&str]) -> (i32, String, String) {
    let mut args = vec![
        "package",
        "render",
        package,
        "--name",
        name,
        "--set",
        "node=n1",
        "--set",
        "image=x:1",
    ];
    for set in sets {
        args.extend(["--set", set]);
    }
    sb.kith(&args)
}

/// The kith-dev package: a replicated Volume for the checkout and the home, and one pod
/// Workload that mounts it as the user the caller names, with the claims the caller names.
#[test]
fn the_kith_dev_package_renders_a_volume_and_a_pod_workload() {
    let sandbox = Sandbox::new("kith-dev");
    let package = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/kith-dev");
    let (code, out, err) = sandbox.kith(&["package", "lint", package]);
    assert_eq!((code, out.as_str()), (0, "kith-dev 0.1.0 ok\n"), "{err}");
    let mine = "node: n1\nimage: registry.example/dev:1\nuser: 1234\ndeviceClaims: [ci-kvm-n1, seat]\nreplicas: 3\nencrypted: false\n";
    sandbox.write("mine.yaml", mine);
    let (code, out, notes) = sandbox.kith(&["package", "render", package, "--name", "dev", "-f", "mine.yaml"]);
    assert_eq!(code, 0, "{notes}");
    let kinds: Vec<&str> = out.lines().filter(|line| line.starts_with("kind: ")).collect();
    assert_eq!(kinds, ["kind: Volume", "kind: Workload"], "{out}");
    // The Volume's path is named for the release (a Volume's path is in its namespace's
    // directory: two renders with two names must not share one), and a sync every 6 hours
    // (each sync resends the whole Volume), not encrypted (an encrypted one has no copies).
    assert!(
        out.contains("  node: n1\n  path: dev-kith-dev-work\n  replicas: 3\n  sync: 6h\n"),
        "{out}"
    );
    assert!(!out.contains("encrypted"), "{out}");
    // The build output and cargo's registry are off the Volume.
    assert!(
        out.contains("- name: CARGO_HOME\n            value: /var/tmp/cargo\n          - name: RUSTUP_HOME\n            value: /var/tmp/rustup\n          - name: CARGO_TARGET_DIR\n            value: /var/tmp/target\n"),
        "{out}"
    );
    // The pod's reservation is the guide's 2 CPUs and 4Gi, and what it may write outside the
    // Volume (where those are) is bound.
    assert!(
        out.contains("resources:\n          cpu: \"2\"\n          memory: 4Gi\n          storage: 50Gi\n"),
        "{out}"
    );
    assert!(out.contains("    pod: true\n"), "{out}");
    assert!(
        out.contains("    deviceClaims:\n      - ci-kvm-n1\n      - seat\n"),
        "{out}"
    );
    assert!(out.contains("        runAsUser: 1234\n"), "{out}");
    assert!(out.contains("image: registry.example/dev:1"), "{out}");
    assert!(
        out.contains("volume: dev-kith-dev-work\n            path: /work\n"),
        "{out}"
    );
    // The notes name the pod the Workload runs (`NAME-0`, not the Workload's own name), the
    // reservation and the claims, and say what is on the Volume.
    assert!(
        notes.contains("in the pod dev-kith-dev-0, which runs \"registry.example/dev:1\" as user 1234, holding \"2\" CPU and \"4Gi\", and may write \"50Gi\" outside the Volume and the claims [\"ci-kvm-n1\", \"seat\"]."),
        "{notes}"
    );
    assert!(notes.contains("(3 copies, plain on each node's disk)"), "{notes}");
    assert!(
        notes.contains("\n  kith exec dev-kith-dev-0 -n default -- sh\n"),
        "{notes}"
    );
    assert!(notes.contains("are under \"/var/tmp\", off the Volume"), "{notes}");
    assert!(notes.contains("Each copy includes HOME in plain text"), "{notes}");
    assert!(notes.contains("allow namespace default"), "{notes}");
    // An empty node is refused: the Volume would begin nowhere.
    let (code, _, _) = render_dev(&sandbox, package, "dev", &["node="]);
    assert_ne!(code, 0, "a render with an empty node must fail");
    // A caller piping the output to apply must supply a node, even though lint has an example.
    let (code, out, err) = sandbox.kith(&["package", "render", package, "--name", "dev", "--set", "image=x:1"]);
    assert_ne!(code, 0, "rendered a Volume without a node");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("values.node: is required"), "{err}");
    // What is to run in the session is started anew each time the pod is, in a tmux of its own,
    // and the pod calls the cluster as the Identity it is given (T-1624).
    let sets = ["resume=\"claude --continue 'a b'\"", "identity=roller"];
    let (code, out, notes) = render_dev(&sandbox, package, "dev", &sets);
    assert_eq!(code, 0, "{notes}");
    let workload = out.rsplit("\n---\n").next().unwrap();
    let workload: serde_json::Value = kith_yaml::from_str(workload).unwrap();
    let container = &workload["spec"]["template"]["containers"][0];
    let command = container["command"].as_array().unwrap();
    assert_eq!((&command[0], &command[1]), (&"sh".into(), &"-c".into()), "{out}");
    assert_eq!(command[4], "claude --continue 'a b'", "{out}");
    assert_eq!(command[5], "/work", "{out}");
    assert_eq!(workload["spec"]["identity"], "roller");
    let env = container["env"].as_array().unwrap();
    let says = serde_json::json!({ "name": "KITH_IDENTITY", "value": "/run/kith/identity" });
    assert!(env.contains(&says), "{out}");
    assert!(
        env.contains(&serde_json::json!({"name": "TERM", "value": "xterm"})),
        "{out}"
    );
    assert!(
        notes.contains("kith exec dev-kith-dev-0 -n default -- tmux attach -t resume"),
        "{notes}"
    );
    // A command of one's own and one to resume are two answers to one question.
    let (code, _, err) = render_dev(&sandbox, package, "dev", &["resume=x", "command=[sh]"]);
    assert!(code != 0 && err.contains("resume"), "{err}");
    // By default the Volume is one plain copy (no token is spread to other disks) and the pod
    // asks for the node's /dev/kvm claim, ci-kvm-NODE, as ci/remote.sh names it.
    let (code, out, err) = render_dev(&sandbox, package, "dev", &[]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("        runAsUser: 1000\n"), "{out}");
    assert!(out.contains("  replicas: 1\n  sync: 6h\n"), "{out}");
    assert!(!out.contains("name: TERM"), "{out}");
    assert!(!out.contains("encrypted"), "{out}");
    // The default claim follows the node named: node=n1 asks for ci-kvm-n1, not the placeholder.
    assert!(out.contains("    deviceClaims:\n      - ci-kvm-n1\n"), "{out}");
    assert!(err.contains("Losing this node loses the only copy"), "{err}");
    assert!(err.contains("Going over \"50Gi\" replaces the pod"), "{err}");
    // A workspace can reserve more space for a build without changing the Volume
    // or the default CPU and memory. The CI device grant is specific to its namespace.
    let (code, out, notes) = sandbox.kith(&[
        "package",
        "render",
        package,
        "--name",
        "dev",
        "-n",
        "lab",
        "--set",
        "node=n1",
        "--set",
        "image=x:1",
        "--set",
        "reserve.storage=96Gi",
    ]);
    assert_eq!(code, 0, "{notes}");
    assert!(
        out.contains("resources:\n          cpu: \"2\"\n          memory: 4Gi\n          storage: 96Gi\n"),
        "{out}"
    );
    assert!(notes.contains("Going over \"96Gi\" replaces the pod"), "{notes}");
    assert!(notes.contains("allow namespace lab"), "{notes}");
    assert!(notes.contains("grants access only to ci"), "{notes}");
    // A node name that reads as a number is a number to --set, which the schema refuses (a node
    // is text): quoted for YAML it is the text it is.
    let (code, _, err) = render_dev(&sandbox, package, "dev", &["node=2"]);
    assert_ne!(code, 0, "an unquoted numeric node is a number, not a string");
    assert!(err.contains("node"), "{err}");
    let (code, out, err) = render_dev(&sandbox, package, "dev", &["node=\"2\""]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("  node: \"2\"\n"), "{out}");
    assert!(out.contains("      - ci-kvm-2\n"), "{out}");
    // An encrypted Volume (one copy, all of `size` taken from the start): the Volume says so,
    // and so do the notes.
    let (code, out, notes) = render_dev(&sandbox, package, "dev", &["encrypted=true"]);
    assert_eq!(code, 0, "{notes}");
    assert!(
        out.contains("  size: 20Gi\n  replicas: 1\n  sync: 6h\n  encrypted: true\n"),
        "{out}"
    );
    assert!(
        notes.contains("Volume dev-kith-dev-work (encrypted, \"20Gi\") is mounted"),
        "{notes}"
    );
    // An encrypted Volume starts as a file system of 8Mi at least: apply refuses less (kith-api's
    // rule), so the render does too, and 8Mi renders.
    let (code, _, err) = render_dev(&sandbox, package, "dev", &["encrypted=true", "size=4Mi"]);
    assert_ne!(code, 0, "an encrypted Volume under 8Mi must fail the render");
    assert!(err.contains("at least 8Mi"), "{err}");
    let (code, _, err) = render_dev(&sandbox, package, "dev", &["encrypted=true", "size=8Mi"]);
    assert_eq!(code, 0, "{err}");
    // A value with control bytes reaches neither the notes nor the manifests as them.
    sandbox.write("bell.yaml", "node: n1\nimage: \"x\\x07\\x1b[2J:1\"\n");
    let (code, out, notes) = sandbox.kith(&["package", "render", package, "--name", "dev", "-f", "bell.yaml"]);
    assert_eq!(code, 0, "{notes}");
    assert!(!notes.contains('\x07') && !notes.contains('\x1b'), "{notes:?}");
    assert!(notes.contains("x\\u0007\\u001b[2J:1"), "{notes}");
    assert!(!out.contains('\x07') && !out.contains('\x1b'), "{out:?}");
    // The C1 control U+009B starts a sequence on an 8-bit terminal: it is escaped the same way.
    sandbox.write("csi.yaml", "node: n1\nimage: \"x\\u009b31m:1\"\n");
    let (code, out, notes) = sandbox.kith(&["package", "render", package, "--name", "dev", "-f", "csi.yaml"]);
    assert_eq!(code, 0, "{notes}");
    assert!(!notes.contains('\u{9b}') && !out.contains('\u{9b}'), "{notes:?}");
    assert!(notes.contains("x\\u009b31m:1"), "{notes}");
    // No claims is said with an empty list.
    sandbox.write("none.yaml", "node: n1\nimage: x:1\ndeviceClaims: []\n");
    let (code, out, err) = sandbox.kith(&["package", "render", package, "--name", "dev", "-f", "none.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("deviceClaims"), "{out}");
    assert!(!err.contains("allow namespace"), "{err}");
    // An encrypted Volume has no copies: encrypted with copies is refused.
    let (code, _, err) = render_dev(&sandbox, package, "dev", &["encrypted=true", "replicas=2"]);
    assert_ne!(code, 0, "an encrypted Volume with copies must fail the render");
    assert!(err.contains("encrypted Volume cannot have replicas"), "{err}");
    // A whole-number float is the integer it is: a u32 field takes no `1000.0`.
    let (code, out, err) = render_dev(&sandbox, package, "dev", &["user=1000.0"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("        runAsUser: 1000\n"), "{out}");
    // The session is never root: user 0 is refused by the schema's minimum, and so is one past
    // the last uid. Both are the package's own promise (values.yaml: never root).
    for user in ["user=0", "user=65536"] {
        let (code, _, err) = render_dev(&sandbox, package, "dev", &[user]);
        assert_ne!(code, 0, "{user} must fail the render: {err}");
        assert!(err.contains("user"), "{err}");
    }
    // A relative mount path is refused at render, not when the pod starts.
    let (code, _, _) = render_dev(&sandbox, package, "dev", &["mountPath=work"]);
    assert_ne!(code, 0, "a relative mountPath must fail the render");
    // Scratch is off the Volume: a scratch path equal to or under the mount path (a trailing
    // slash or not) would put the build output on it, so it is refused; a path that
    // only starts with the same letters is not under it. A path with . or .. or empty segments
    // is refused too: it can resolve under the mount path while its text does not show it.
    for (mount, scratch) in [
        ("/work", "/work"),
        ("/work", "/work/tmp"),
        ("/work/", "/work/tmp"),
        ("/work", "/work/"),
        ("/work", "/workspace/../work/tmp"),
        ("/work", "/./work/tmp"),
        ("/work", "/work//tmp"),
        ("/work", "//work/tmp"),
    ] {
        let (code, _, err) = render_dev(
            &sandbox,
            package,
            "dev",
            &[&format!("mountPath={mount}"), &format!("scratch={scratch}")],
        );
        assert_ne!(
            code, 0,
            "scratch {scratch} under mountPath {mount} must fail the render"
        );
        assert!(err.contains("scratch"), "{err}");
    }
    let (code, out, err) = render_dev(&sandbox, package, "dev", &["mountPath=/work", "scratch=/workspace/tmp"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("            value: /workspace/tmp/target\n"), "{out}");
    // A release name whose Volume (NAME-work) would be over 63 characters is refused at render:
    // a 50-character name is 59 with the package's, and its Volume 64.
    let long = "a".repeat(50);
    let (code, _, err) = render_dev(&sandbox, package, &long, &[]);
    assert_ne!(
        code, 0,
        "a release name whose Volume is over 63 characters must fail the render"
    );
    assert!(err.contains("the full name (the release name and -kith-dev"), "{err}");
    // One shorter is 58 with the package's, and its Volume 63: it renders.
    let fits = "a".repeat(49);
    let (code, out, err) = render_dev(&sandbox, package, &fits, &[]);
    assert_eq!(code, 0, "{err}");
    // What it renders is what `kith apply` takes.
    sandbox.write("rendered.yaml", &out);
    let (code, _, err) = sandbox.kith(&["apply", "-f", "rendered.yaml"]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn nas_image_script_is_built_by_kith_build() {
    let sandbox = Sandbox::new("nas-build");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/nas/image.sh");
    let recipe = std::fs::read_to_string(script).expect("packages/nas/image.sh");
    assert!(Command::new("sh").args(["-n", script]).status().unwrap().success());
    for part in ["smbd", "smbpasswd", "libnss_wrapper.so", "/share", "/out"] {
        assert!(recipe.contains(part), "recipe is missing {part}");
    }
    let mut values = String::from("script: |\n");
    for line in recipe.lines() {
        values.push_str(&format!("  {line}\n"));
    }
    sandbox.write("samba.yaml", &values);
    let build = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/kith-build");
    let (code, out, notes) = sandbox.kith(&[
        "package",
        "render",
        build,
        "--name",
        "samba",
        "--set",
        "node=n1",
        "--set",
        "pod=true",
        "--set",
        "builder=mirror.gcr.io/library/alpine:3.23",
        "-f",
        "samba.yaml",
    ]);
    assert_eq!(code, 0, "{notes}");
    let docs: Vec<serde_json::Value> = out.split("\n---\n").map(|s| kith_yaml::from_str(s).unwrap()).collect();
    let [volume, job, image] = &docs[..] else {
        panic!("{out}")
    };
    assert_eq!(volume["kind"], "Volume");
    assert_eq!(job["kind"], "Job");
    assert_eq!(job["spec"]["template"]["pod"], true);
    let build = &job["spec"]["template"]["containers"][0];
    assert_eq!(build["command"], serde_json::json!(["/bin/sh", "-c", recipe]));
    assert_eq!(build["volumeMounts"][0]["path"], "/out");
    assert_eq!(image["kind"], "Image");
    assert_eq!(image["spec"]["volume"], volume["metadata"]["name"]);
    assert_eq!(image["spec"]["job"], job["metadata"]["name"]);
    assert!(notes.contains("localhost:5000/default/samba-kith-build:1"), "{notes}");
}

#[test]
fn nas_pod_and_share_use_the_same_writable_owner() {
    let sandbox = Sandbox::new("nas-owner");
    let package = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/nas");
    for (extra, uid, gid) in [("", 65533, 65533), ("uid: 4201\ngid: 4202\n", 4201, 4202)] {
        sandbox.write(
            "owners.yaml",
            &format!("users: [ada]\npasswords: users\npodPort: 1445\n{extra}"),
        );
        let (code, out, err) = sandbox.kith(&["package", "render", package, "--name", "films", "-f", "owners.yaml"]);
        assert_eq!(code, 0, "{err}");
        let (share, workload) = out.rsplit_once("\n---\n").unwrap();
        let share: serde_json::Value = kith_yaml::from_str(share).unwrap();
        let workload: serde_json::Value = kith_yaml::from_str(workload).unwrap();
        let env = workload["spec"]["template"]["containers"][0]["env"].as_array().unwrap();
        for (field, name, value) in [("uid", "KITH_SHARE_UID", uid), ("gid", "KITH_SHARE_GID", gid)] {
            assert_eq!(share["spec"][field], value);
            let setting = env.iter().find(|v| v["name"] == name).unwrap();
            assert_eq!(setting["value"], value.to_string());
        }
    }
}

/// The controller's script reaches the cluster whole, the password as a reference to its Secret,
/// and a UniFi key is not sent anywhere without a pin. (What the script does: ci/test_home_dns.py.)
#[test]
fn the_home_dns_package_renders_its_controller() {
    let sandbox = Sandbox::new("home-dns");
    let package = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/home-dns");
    let (code, out, err) = sandbox.kith(&["package", "lint", package]);
    assert_eq!((code, out.as_str()), (0, "home-dns 0.1.0 ok\n"), "{err}");
    let render = |values: &str| {
        sandbox.write("mine.yaml", values);
        sandbox.kith(&["package", "render", package, "--name", "home-dns", "-f", "mine.yaml"])
    };
    let plain = "kind: adguard\nurl: http://192.0.2.2:3000\ndomains: [a.test, b.test]\n";
    let (code, _, err) = render(plain);
    assert!(code != 0 && err.contains("plain: true"), "{err}");
    let (code, out, err) = render(&format!("{plain}plain: true\n"));
    assert_eq!(code, 0, "{err}");
    let made: Vec<serde_json::Value> = out
        .split("\n---\n")
        .map(|doc| kith_yaml::from_str(doc).unwrap())
        .collect();
    let of = |kind: &str| made.iter().find(|r| r["kind"] == kind).unwrap();
    let script = std::fs::read_to_string(format!("{package}/templates/_push.py")).unwrap();
    let kept = of("ConfigMap")["spec"]["data"]["push.py"].as_str().unwrap();
    assert_eq!(kept.trim_end(), script.trim_end());
    let workload = of("Workload");
    assert_eq!(workload["spec"]["identity"], "home-dns");
    let env = workload["spec"]["template"]["containers"][0]["env"].as_array().unwrap();
    let named = |name: &str| env.iter().find(|v| v["name"] == name);
    assert_eq!(named("DNS_DOMAINS").unwrap()["value"], "a.test b.test");
    assert_eq!(named("DNS_PASSWORD").unwrap()["secret"]["key"], "password");
    assert!(named("DNS_TOKEN").is_none());
    assert_eq!(named("DNS_PLAIN").unwrap()["value"], "true");
    assert_eq!(named("DNS_REMOVE").unwrap()["value"], "false");
    sandbox.write("rendered.yaml", &out);
    let (code, _, err) = sandbox.kith(&["lint", "-f", "rendered.yaml"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = render("kind: unifi\nurl: https://192.0.2.1\ndomains: [a.test]\n");
    assert!(code != 0 && err.contains("pin is the SHA-256"), "{err}");
}

#[test]
fn the_nas_package_renders_a_share_and_its_smb_server() {
    let sandbox = Sandbox::new("nas");
    let nas = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/nas");
    let (code, out, err) = sandbox.kith(&["package", "lint", nas]);
    assert_eq!((code, out.as_str()), (0, "nas 0.1.0 ok\n"), "{err}");
    // NFS alone: the Share, and no server of the package's.
    let nfs = [
        "package",
        "render",
        nas,
        "--name",
        "films",
        "--set",
        "nfs.clients=[192.168.1.0/24]",
    ];
    let (code, out, err) = sandbox.kith(&nfs);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("kind: Share") && out.contains("- 192.168.1.0/24"), "{out}");
    assert!(!out.contains("kind: Workload"), "{out}");
    // With users: the server, as the volume's user, each password from the Secret by name.
    let mine = "volume: media\nusers: [ada, bob]\npasswords: nas-passwords\nuid: 1000\nreadOnly: true\n";
    sandbox.write("mine.yaml", mine);
    let (code, out, notes) = sandbox.kith(&["package", "render", nas, "--name", "films", "-f", "mine.yaml"]);
    assert_eq!(code, 0, "{notes}");
    assert!(out.contains("kind: Workload") && out.contains("exec smbd"), "{out}");
    // (smbd is started as root: nobody takes port 445 or becomes another user.)
    assert!(out.contains("        runAsUser: 0\n"), "{out}");
    assert!(
        out.contains("volume: media\n            path: /share\n            readOnly: true"),
        "{out}"
    );
    let password =
        "name: KITH_SMB_PASSWORD_2\n            secret:\n              name: nas-passwords\n              key: bob";
    assert!(out.contains(password), "{out}");
    assert!(
        out.contains("users:\n    - ada\n    - bob") && out.contains("uid: 1000"),
        "{out}"
    );
    assert!(notes.contains("port 445, for ada, bob"), "{notes}");

    // And it is what `kith apply` takes.
    sandbox.write("rendered.yaml", &out);
    let (code, out, err) = sandbox.kith(&["apply", "-f", "rendered.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.matches("created").count(), 2, "{out}");

    // Samba changes its groups. For the supplied recipe it runs in a pod's user namespace.
    let (code, pod, msg) = sandbox.kith(&[
        "package",
        "render",
        nas,
        "--name",
        "films",
        "-f",
        "mine.yaml",
        "--set",
        "podPort=1445",
    ]);
    assert_eq!(code, 0, "{msg}");
    let workload: serde_json::Value = kith_yaml::from_str(pod.rsplit("\n---\n").next().unwrap()).unwrap();
    let template = &workload["spec"]["template"];
    assert_eq!(template["pod"], true);
    let smb = &template["containers"][0];
    assert_eq!(smb["ports"][0], serde_json::json!({"port":1445,"publish":true}));
    assert!(
        smb["env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "KITH_SMB_PORT" && e["value"] == "1445")
    );
    assert!(msg.contains("port 1445, for ada, bob"), "{msg}");
    sandbox.write("smb-pod.yaml", &pod);
    let (code, _, err) = sandbox.kith(&["apply", "-f", "smb-pod.yaml"]);
    assert_eq!(code, 0, "{err}");

    // What the container runs, with stand-ins for Samba's two programs and a directory
    // here for /run/samba: each user is given its own password, and the server its share.
    let script = std::fs::read_to_string(format!("{nas}/templates/_serve.sh")).unwrap();
    let run = sandbox.path().join("run");
    let bin = sandbox.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let stand_in = |name: &str, does: &str| {
        write_executable(&bin.join(name), &format!("#!/bin/sh\n{does}\n"));
    };
    stand_in(
        "smbpasswd",
        &format!("echo \"$* $(tr '\\n' ' ')\" >>{}/added", run.display()),
    );
    stand_in("smbd", &format!("echo \"$*\" >{}/served", run.display()));
    let script = script.replace("d=/run/samba", &format!("d={}", run.display()));
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let ran = std::process::Command::new("sh")
        .args(["-c", &script])
        .env("PATH", path)
        .env("KITH_SHARE_NAME", "films-nas")
        .env("KITH_SHARE_READ_ONLY", "yes")
        .env("KITH_SHARE_UID", "1000")
        .env("KITH_SHARE_GID", "100")
        .env("KITH_SMB_USERS", "ada bob")
        .env("KITH_SMB_PASSWORD_1", "one $HOME `id`")
        .env("KITH_SMB_PASSWORD_2", "two")
        .output()
        .unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
    let read = |name: &str| std::fs::read_to_string(run.join(name)).unwrap();
    let conf = read("smb.conf");
    assert!(
        conf.contains("[films-nas]\npath = /share\nread only = yes\nvalid users = ada bob\n"),
        "{conf}"
    );
    assert!(
        conf.contains("force user = kith-share") && conf.contains("map to guest = never"),
        "{conf}"
    );
    let passwd = read("passwd");
    assert!(
        passwd.contains("kith-share:x:1000:100:") && passwd.contains("bob:x:60002:100:"),
        "{passwd}"
    );
    let added = read("added");
    assert!(added.contains("-s -a ada one $HOME `id` one $HOME `id`"), "{added}");
    assert!(added.contains("-s -a bob two two"), "{added}");
    assert!(read("served").contains("--foreground"));
}

/// A browser desktop: a pod (its image writes under /), port 8080 behind a Service, and the
/// password of both the browser's login and the desktop's user from one Secret, never a value.
#[test]
fn the_selkies_package_is_a_pod_behind_a_password_from_a_secret() {
    let sandbox = Sandbox::new("selkies");
    let selkies = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/selkies");
    let (code, out, err) = sandbox.kith(&["package", "lint", selkies]);
    assert_eq!((code, out.as_str()), (0, "selkies 0.1.0 ok\n"), "{err}");
    let (code, out, notes) = sandbox.kith(&["package", "render", selkies, "--name", "desk", "-n", "home"]);
    assert_eq!(code, 0, "{notes}");
    assert!(out.contains("    pod: true\n") && out.contains("port: 8080"), "{out}");
    // The desktop's resources are its memory alone: a container's cpu would be both its scheduler
    // request and its hard cpu.max, and a desktop with no Seat has no CPUs set aside.
    assert!(out.contains("resources:\n          memory: 1Gi\n"), "{out}");
    assert!(!out.contains("cpu"), "{out}");
    for name in ["SELKIES_BASIC_AUTH_PASSWORD", "PASSWD"] {
        let from = format!(
            "name: {name}\n            secret:\n              name: selkies-password\n              key: password"
        );
        assert!(out.contains(&from), "{name}: {out}");
    }
    assert!(
        !out.contains("kind: Secret"),
        "the password is the owner's to make: {out}"
    );
    // With no Secret named, nothing renders.
    let (code, _, err) = sandbox.kith(&[
        "package",
        "render",
        selkies,
        "--name",
        "desk",
        "--set",
        "passwordSecret=",
    ]);
    assert_ne!(code, 0, "{err}");
    // What it renders, and the Secret as its notes make it, are what `kith apply` takes.
    sandbox.write("rendered.yaml", &out);
    let (code, _, err) = sandbox.kith(&["apply", "-f", "rendered.yaml"]);
    assert_eq!(code, 0, "{err}");
    let secret = notes
        .split("<<< '")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .unwrap();
    sandbox.write("secret.json", secret);
    let (code, out, err) = sandbox.kith(&["apply", "-f", "secret.json"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Secret/home/selkies-password created"), "{out}");
}

#[test]
fn package_render_and_lint() {
    let sandbox = Sandbox::new("package");
    let web = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/web");
    let (code, out, _) = sandbox.kith(&["package", "lint", web]);
    assert_eq!((code, out.as_str()), (0, "web 0.1.0 ok\n"));

    // What it renders to is what `kith apply` takes.
    sandbox.write("mine.yaml", "replicas: 2\nexpose: { host: shop.example.org }\n");
    let args = [
        "package",
        "render",
        web,
        "--name",
        "shop",
        "-n",
        "store",
        "-f",
        "mine.yaml",
    ];
    let (code, out, notes) = sandbox.kith(&[&args[..], &["--set", "replicas=3", "--set", "env.MODE=fast"]].concat());
    assert_eq!(code, 0, "{notes}");
    assert!(notes.contains("https://shop.example.org/"), "{notes}");
    assert!(out.contains("replicas: 3") && out.contains("namespace: store"), "{out}");
    assert!(
        out.contains("kith.dev/release: shop") && out.contains("value: fast"),
        "{out}"
    );
    sandbox.write("rendered.yaml", &out);
    let (code, out, err) = sandbox.kith(&["apply", "-f", "rendered.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.matches("created").count(), 3, "{out}");

    // Values the package does not have, and a package that is not there.
    let (code, _, err) = sandbox.kith(&["package", "render", web, "--set", "colour=red"]);
    assert_eq!(code, 2);
    assert!(err.contains("values.colour: is not a field the schema has"), "{err}");
    let (code, _, err) = sandbox.kith(&["package", "lint", "nowhere"]);
    assert!(code == 2 && err.contains("nowhere: no package.yaml"), "{err}");
}

/// A package for a newer kith than this one is warned of, by push and by render, and
/// still goes through: the cluster's kithd is what refuses it (T-0990).
#[test]
fn package_kith_version_warns_when_this_kith_does_not_fit() {
    let sandbox = Sandbox::new("package-kith-version");
    for (asked, warned) in [(">=99", true), (">=0.1", false)] {
        let dir = format!("pkg{warned}");
        std::fs::create_dir_all(sandbox.path().join(&dir).join("templates")).unwrap();
        sandbox.write(
            &format!("{dir}/package.yaml"),
            &format!("name: late\nversion: 1.0.0\nkithVersion: '{asked}'\n"),
        );
        sandbox.write(
            &format!("{dir}/templates/map.yaml"),
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: late }\nspec: { data: { a: b } }\n",
        );
        let path = sandbox.path().join(&dir);
        let path = path.to_str().unwrap();
        for args in [["package", "render", path], ["package", "push", path]] {
            let (code, _, err) = sandbox.kith(&args);
            assert_eq!(code, 0, "{asked} {args:?}: {err}");
            let said = err.contains("warning: late 1.0.0 needs kith >=99, and this kith is ");
            assert_eq!(said, warned, "{asked} {args:?}: {err}");
        }
    }
}

const K8S: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  selector:
    matchLabels: { app: web }
  template:
    metadata:
      labels: { app: web }
    spec:
      containers:
        - name: web
          image: nginx:1.27
          ports:
            - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector: { app: web }
  ports:
    - port: 80
---
apiVersion: v1
kind: Secret
metadata:
  name: creds
data:
  token: aHVudGVyMg==
";

#[test]
fn import_k8s_output_applies_and_the_report_gives_the_exit_code() {
    let sb = Sandbox::new("import-k8s");
    sb.write("k8s.yaml", K8S);
    let (code, out, err) = sb.kith(&["import", "k8s", "-f", "k8s.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, "3 resources, 0 things not translated\n");
    assert_eq!(out.matches("---\n").count(), 2, "{out}");
    sb.write("kith.yaml", &out);
    let (code, out, err) = sb.kith(&["apply", "-f", "kith.yaml"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.matches("created").count(), 3, "{out}");

    // Something left out: still printed, exit 1, named on stderr.
    sb.write(
        "more.yaml",
        &format!("{K8S}---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: lone\n"),
    );
    let (code, out, err) = sb.kith(&["import", "k8s", "-f", "more.yaml"]);
    assert_eq!(code, 1, "{err}");
    assert!(out.contains("kind: Workload"), "{out}");
    assert!(err.contains("not translated: Pod/lone:"), "{err}");

    // Unreadable input.
    let (code, _, err) = sb.kith(&["import", "k8s", "-f", "nowhere.yaml"]);
    assert!(code == 2 && err.contains("nowhere.yaml"), "{err}");
    sb.write("bad.yaml", "a: [unclosed\n");
    let (code, out, err) = sb.kith(&["import", "k8s", "-f", "bad.yaml"]);
    assert!(code == 2 && out.is_empty() && err.contains("bad.yaml"), "{err}");
}

/// `kith` with `path` as the only directory on PATH.
fn kith_with_path(sb: &Sandbox, path: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(args)
        .current_dir(sb.path())
        .env("PATH", path)
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
}

#[test]
fn import_helm_runs_helm_template_and_translates() {
    let sb = Sandbox::new("import-helm");
    // A stand-in `helm`: it records its arguments and prints a rendered chart.
    let bin = sb.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    sb.write("rendered.yaml", K8S);
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{0}/args.txt'\nexec /bin/cat '{0}/rendered.yaml'\n",
        sb.path().display()
    );
    write_executable(&bin.join("helm"), &script);

    let (code, out, err) = kith_with_path(
        &sb,
        &bin,
        &[
            "import", "helm", "./shop", "--name", "shop", "-n", "store", "-f", "v.yaml",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("kind: Workload") && out.contains("kind: Secret"), "{out}");
    let args = std::fs::read_to_string(sb.path().join("args.txt")).unwrap();
    assert_eq!(args, "template\nshop\n./shop\n--namespace\nstore\n-f\nv.yaml\n");

    // A chart that looks like a flag is not handed to helm.
    let (code, _, err) = kith_with_path(&sb, &bin, &["import", "helm", "--", "-evil"]);
    assert!(code == 2 && err.contains("starts with `-`"), "{err}");
}

#[test]
fn import_helm_without_helm_says_what_to_do() {
    let sb = Sandbox::new("import-no-helm");
    let empty = sb.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let (code, out, err) = kith_with_path(&sb, &empty, &["import", "helm", "./shop"]);
    assert_eq!(code, 2);
    assert!(out.is_empty());
    assert!(
        err.contains("helm is not installed: install it, or pipe `helm template ... | kith import k8s -f -`"),
        "{err}"
    );
}

#[test]
fn switch_hands_a_device_claim_to_a_workload() {
    let sb = Sandbox::new("switch");
    sb.write(
        "gpu.yaml",
        "\
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: desktop }
spec:
  replicas: 1
  template:
    containers:
      - { name: desktop, image: desktop:1 }
---
apiVersion: kith.dev/v1
kind: Workload
metadata: { name: game }
spec:
  replicas: 1
  template:
    containers:
      - { name: game, image: game:1 }
---
apiVersion: kith.dev/v1
kind: DeviceClaim
metadata: { name: gpu }
spec:
  device: gpu0
",
    );
    assert_eq!(sb.kith(&["apply", "-f", "gpu.yaml"]).0, 0);

    // One apply of the claim: revision 2. What came of it is the claim's status, not this line.
    let (code, out, err) = sb.kith(&["switch", "gpu", "game"]);
    assert_eq!(
        (code, out.as_str()),
        (
            0,
            "DeviceClaim/default/gpu asks for Workload/game (revision 2): `kith get deviceclaim gpu` shows who holds it\n"
        ),
        "{err}"
    );
    let (_, yaml, _) = sb.kith(&["get", "DeviceClaim/gpu", "-o", "yaml"]);
    assert!(yaml.contains("holder: Workload/game\n"), "{yaml}");

    // A holder that is not there, or not a workload, changes nothing.
    let (code, _, err) = sb.kith(&["switch", "gpu", "Job/nobody"]);
    assert_eq!(code, 2);
    assert!(err.contains("Job/nobody"), "{err}");
    let (code, _, err) = sb.kith(&["switch", "gpu", "Seat/game"]);
    assert_eq!(code, 2);
    assert!(err.contains("not a workload of this namespace"), "{err}");
    let (_, out, _) = sb.kith(&["history", "DeviceClaim/gpu"]);
    assert_eq!(out.lines().count(), 3, "{out}");
}

/// T-0031: the context verbs over a HOME of their own, and which of the file, the environment
/// and the flags a command takes its server from (a kith without `remote` names the server and
/// identity it was to call, which is all that is read here).
#[test]
fn context_verbs_and_the_order_of_what_names_the_server() {
    let sb = Sandbox::new("contexts");
    for dir in ["alice", "bob"] {
        std::fs::create_dir(sb.path().join(dir)).unwrap();
    }
    let kith = |env: &[(&str, &str)], args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kith"));
        command
            .args(args)
            .current_dir(sb.path())
            .env("HOME", sb.path().join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("KITH_STORE")
            .env_remove("KITH_SERVER")
            .env_remove("KITH_IDENTITY")
            .env_remove("KITH_CONTEXT")
            .env_remove("KITH_SOCKET")
            .envs(env.iter().copied());
        let out = command.output().unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
    };
    let file = sb.path().join("home/.config/kith/contexts.yaml");
    let (code, _, err) = kith(
        &[],
        &[
            "context",
            "add",
            "lab",
            "--server",
            "lab.test:7443",
            "--identity",
            "alice",
        ],
    );
    assert_eq!(code, 0, "{err}");
    kith(
        &[],
        &[
            "context",
            "add",
            "other",
            "--server",
            "other.test:7443",
            "--identity",
            "bob",
        ],
    );
    assert!(file.is_file());
    // No current one yet: a command that needs kithd goes to the socket, not to a server.
    let (_, _, err) = kith(&[], &["get"]);
    assert!(!err.contains("test:7443"), "{err}");
    assert_eq!(kith(&[], &["context", "use", "lab"]).0, 0);
    let (code, listing, _) = kith(&[], &["context", "ls"]);
    assert!(
        code == 0 && listing.contains("* lab\tlab.test:7443\t") && listing.contains("  other\t"),
        "{listing}"
    );

    // The current one, the environment's, then the flag's: each names the server it was to call.
    let (_, _, err) = kith(&[], &["get"]);
    assert!(err.contains("lab.test:7443") && err.contains("alice"), "{err}");
    let (_, _, err) = kith(&[("KITH_CONTEXT", "other")], &["get"]);
    assert!(err.contains("other.test:7443") && err.contains("bob"), "{err}");
    let (_, _, err) = kith(&[("KITH_CONTEXT", "other")], &["--context", "lab", "get"]);
    assert!(err.contains("lab.test:7443"), "{err}");
    // A flag wins over the file, each half on its own.
    let (_, _, err) = kith(&[], &["--server", "flag.test:1", "--identity", "bob", "get"]);
    assert!(err.contains("flag.test:1") && err.contains("bob"), "{err}");
    let (_, _, err) = kith(&[], &["--context", "lab", "--identity", "bob", "get"]);
    assert!(err.contains("lab.test:7443") && err.contains("bob"), "{err}");
    // A store, or a socket, named as well: the file's current context is not what is meant.
    let store = sb.path().join("store/store.json").display().to_string();
    let (code, _, err) = kith(&[], &["--store", &store, "get"]);
    assert_eq!(code, 0, "{err}");
    let (_, _, err) = kith(&[], &["--socket", "none.sock", "get"]);
    assert!(!err.contains("test:7443"), "{err}");

    // An unknown name and a missing identity directory name the file.
    let (code, _, err) = kith(&[], &["--context", "nope", "get"]);
    assert!(
        code == 2 && err.contains("no context") && err.contains("contexts.yaml"),
        "{err}"
    );
    std::fs::remove_dir(sb.path().join("alice")).unwrap();
    let (code, _, err) = kith(&[], &["get"]);
    assert!(
        code == 2 && err.contains("identity directory") && err.contains("contexts.yaml"),
        "{err}"
    );
    // A command that calls no kithd does not read the file.
    assert_eq!(kith(&[], &["schema"]).0, 0);

    // rm: the current one is gone, and a second rm says so.
    assert_eq!(kith(&[], &["context", "rm", "lab"]).0, 0);
    assert_eq!(kith(&[], &["context", "rm", "lab"]).0, 2);
    let (_, listing, _) = kith(&[], &["context", "ls"]);
    assert_eq!(listing.lines().count(), 1, "{listing}");
    let (_, _, err) = kith(&[], &["get"]);
    assert!(!err.contains("test:7443"), "{err}");
}

/// A Cluster's fields that nothing reads: `kith lint` says so of each one the file sets, on
/// stderr, and the file is still fine.
#[test]
fn cluster_fields_nothing_reads_are_said() {
    let sandbox = Sandbox::new("cluster-fields");
    let cluster = "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: { name: home }\nspec:\n";
    sandbox.write("set.yaml", &format!("{cluster}  voters: [a]\n  images: []\n"));
    let (code, _, said) = sandbox.kith(&["lint", "-f", "set.yaml"]);
    let note = "note: Cluster/home: spec.voters is kept and not acted on";
    assert!(code == 0 && said.contains(note), "{code}: {said}");
    assert!(!said.contains("spec.images"), "{said}");
    sandbox.write("read.yaml", &format!("{cluster}  images: []\n"));
    let (code, _, said) = sandbox.kith(&["lint", "-f", "read.yaml"]);
    assert!(code == 0 && !said.contains("note:"), "{code}: {said}");
}

/// The socket [`fake_kithd`] binds: removed when the test is done with it.
struct Socket(PathBuf);

impl std::ops::Deref for Socket {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A kithd on a unix socket that answers each request with `answer(method, path, body)`, a JSON
/// text, and keeps what it was asked as `METHOD PATH BODY`. (The cluster's signing is open.)
fn fake_kithd(
    sb: &Sandbox,
    answer: impl Fn(&str, &str, &str) -> String + Send + 'static,
) -> (Socket, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    // A unix socket path is cut at about 100 bytes, and a lane's target dir is longer: bind in
    // the short temp dir, named by the sandbox.
    let name = sb.path().file_name().unwrap().to_string_lossy().to_string();
    let socket = std::env::temp_dir().join(format!("kfk-{}-{name}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut got = Vec::new();
            let mut byte = [0u8; 1];
            while !got.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                got.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&got).to_string();
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|n| n.trim().parse().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0u8; length];
            stream.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let mut words = head.split(' ');
            let (method, path) = (words.next().unwrap(), words.next().unwrap());
            let reply = match path {
                "/v1/cluster" => r#"{"signing":"open","clusterId":"c-test"}"#.to_string(),
                _ => {
                    kept.lock().unwrap().push(format!("{method} {path} {body}"));
                    answer(method, path, &body)
                }
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    (Socket(socket), seen)
}

fn kith_at(socket: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(args)
        .env("KITH_SOCKET", socket)
        .env_remove("KITH_STORE")
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
}

#[test]
fn node_key_sends_the_pair_or_removes_both_on_the_named_node() {
    let sb = Sandbox::short("node-keys");
    let (socket, seen) = fake_kithd(&sb, |_, _, _| r#"{"note":"state key unchanged"}"#.into());
    for (verb, count) in [("add", 2), ("remove", 0)] {
        let (code, out, err) = kith_at(&socket.0, &["node", "key", verb, "rack/2?east"]);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            seen.lock().unwrap().pop().unwrap(),
            format!(r#"POST /v1/lock/rack%2F2%3Feast/fido2 {{"keys":{count}}}"#)
        );
        assert_eq!(out.contains("state key unchanged"), count == 0);
    }
    let (code, _, _) = kith_at(&socket.0, &["node", "key", "replace", "node"]);
    assert_ne!(code, 0);
    assert!(seen.lock().unwrap().is_empty());
}

/// Check the requests from the binary so every dispatch arm keeps the name in one segment.
#[test]
fn node_lock_escapes_the_name_on_the_wire() {
    let sb = Sandbox::short("lock-urls");
    let (socket, seen) = fake_kithd(&sb, |_, _, _| "{}".into());
    let name = "rack/2?east";
    for (verb, options, suffix) in [
        ("lock", &[][..], "?do=lock"),
        ("unlock", &[], "?do=unlock"),
        ("seal", &[], "?do=seal"),
        ("seal", &["--off"], "?do=unseal"),
        ("wipe", &["--erase", name], "?do=wipe"),
        ("duress", &["--off"], "?do=no-duress"),
        ("recovery", &[], "/recovery"),
        ("encrypt", &["--cancel"], "/encrypt"),
        ("pin", &["--off"], "/pin"),
        ("passphrase", &["--off"], "/passphrase"),
    ] {
        let mut args = vec!["node", verb, name];
        args.extend_from_slice(options);
        let (code, _, err) = kith_at(&socket.0, &args);
        assert_eq!(code, 0, "{args:?}: {err}");
        let mut requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 1, "{args:?}");
        let request = requests.pop().unwrap();
        assert!(
            request.starts_with(&format!("POST /v1/lock/rack%2F2%3Feast{suffix} ")),
            "{request}"
        );
    }
}

/// `kith admin key` derives the admin's key from the passphrase it is given. An empty one, a blank
/// line or nothing at all on stdin, is refused before anything is derived or written. (Run under
/// `setsid`: no controlling terminal, so a run from a terminal does not wait for typing.)
#[test]
fn admin_key_refuses_an_empty_passphrase_and_writes_nothing() {
    use std::io::Write;
    use std::process::Stdio;
    let sb = Sandbox::short("admin-key");
    let cluster = r#"[{"apiVersion":"kith.dev/v1","kind":"Cluster","metadata":{"name":"c"},"spec":{}}]"#;
    let (socket, seen) = fake_kithd(&sb, move |method, _, _| match method {
        "GET" => cluster.into(),
        _ => "{}".into(),
    });
    for input in [None, Some("\n")] {
        // Isolated as kith_command isolates it: no caller's KITH_CONTEXT or home config reaches it.
        let mut child = Command::new("setsid")
            .args(["-w", env!("CARGO_BIN_EXE_kith"), "admin", "key"])
            .current_dir(sb.path())
            .env("HOME", sb.path())
            .env("XDG_CONFIG_HOME", sb.path().join("config"))
            .env_remove("KITH_CONTEXT")
            .env("KITH_SOCKET", &*socket)
            .env_remove("KITH_STORE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(text) = input {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{input:?}: an empty passphrase must be refused: {err}"
        );
        assert!(err.contains("no passphrase was given"), "{input:?}: {err}");
        // A read checks whether the existing key needs replacing. Both
        // forms of empty input must stop there.
        let calls = std::mem::take(&mut *seen.lock().unwrap());
        assert_eq!(calls, ["GET /v1/resources?kind=Cluster "], "{input:?}");
    }
}

/// `kith rollback --base REV` sends revision `to` as an apply laid over REV, the head it read: the
/// store refuses that if the head moved, so the undo is decided on what the user saw (T-1547).
#[test]
fn rollback_base_sends_the_old_revision_as_an_apply_over_the_head_read() {
    let sb = Sandbox::short("rollback-base");
    let revision = |n: u64, v: &str| {
        format!(
            r#"{{"at":{n},"resource":{{"apiVersion":"kith.dev/v1","kind":"ConfigMap","metadata":{{"name":"c","namespace":"default","revision":{n}}},"spec":{{"data":{{"v":"{v}"}}}}}}}}"#
        )
    };
    let history = format!("[{},{}]", revision(1, "1"), revision(2, "2"));
    let change = r#"[{"action":"updated","after":{"apiVersion":"kith.dev/v1","kind":"ConfigMap","metadata":{"name":"c","namespace":"default","revision":4},"spec":{"data":{"v":"1"}}}}]"#;
    let (socket, seen) = fake_kithd(&sb, move |method, path, _| {
        if method == "GET" && path.starts_with("/v1/history/") {
            history.clone()
        } else {
            change.into()
        }
    });
    let (code, out, err) = kith_at(&socket.0, &["rollback", "ConfigMap/c", "--to", "1", "--base", "3"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("rolled back to revision 1"), "{out}");
    let requests = seen.lock().unwrap().clone();
    assert_eq!(
        requests.len(),
        2,
        "a history read and one apply, no rollback: {requests:?}"
    );
    assert!(requests[0].starts_with("GET /v1/history/"), "{requests:?}");
    assert!(requests[1].starts_with("POST /v1/apply "), "{requests:?}");
    assert!(
        requests[1].contains(r#""revision":3"#) && requests[1].contains(r#""v":"1""#),
        "{requests:?}"
    );
}

/// `kith audit` prints one row per entry, whatever a refused caller sent: a kind or name with a
/// newline or an escape sequence is shown with `?` in its place, not as text the terminal obeys.
#[test]
fn audit_prints_one_row_per_entry_whatever_a_caller_sent() {
    let sb = Sandbox::short("audit-rows");
    let entries = r#"[{"at":1,"who":"mallory","verb":"apply","what":["ConfigMap/x\nDID  ok\u001b[2J"],"ok":false,"error":"refused\nforged"}]"#;
    let (socket, _) = fake_kithd(&sb, move |_, _, _| entries.into());
    let (code, out, err) = kith_at(&socket.0, &["audit"]);
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "a header and one row: {out:?}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert!(lines[1].contains("ConfigMap/x?DID  ok?[2J"), "{out:?}");
}

fn bare(
    kind: &str,
    namespace: &str,
    name: &str,
    spec: serde_json::Value,
    status: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "apiVersion": "kith.dev/v1", "kind": kind,
        "metadata": { "name": name, "namespace": namespace },
        "spec": spec, "status": status,
    })
}

/// `kith ca export FILE` writes the LAN CA's certificate, the public half, for a phone or a
/// laptop to trust once; without a FILE it prints it. A reply that carries a key is refused and
/// nothing is written: the CA key stays where it is.
#[test]
fn ca_export_writes_the_lan_ca_certificate_only() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBcluster\n-----END CERTIFICATE-----\n";
    let sb = Sandbox::new("ca-export");
    let (socket, seen) = fake_kithd(&sb, move |_, _, _| pem.to_string());
    let file = sb.path().join("kith-ca.crt");
    let (code, _, said) = kith_at(&socket, &["ca", "export", file.to_str().unwrap()]);
    assert_eq!(code, 0, "{said}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), pem);
    // (The LAN CA's certificate, the one the name constraints bind; never the cluster root.)
    assert_eq!(seen.lock().unwrap().as_slice(), ["GET /v1/ca/lan "]);
    // Without a file: on stdout, for a pipe.
    let (code, out, said) = kith_at(&socket, &["ca", "export"]);
    assert!(code == 0 && out == pem, "{code}: {out} {said}");

    // A distinct endpoint keeps an older daemon from returning the wrong root.
    let (code, out, said) = kith_at(&socket, &["ca", "export", "--mdns"]);
    assert!(code == 0 && out == pem, "{code}: {said}");
    assert_eq!(seen.lock().unwrap().last().unwrap(), "GET /v1/ca/mdns ");

    let leaky = format!("{pem}-----BEGIN PRIVATE KEY-----\nMIIsecret\n-----END PRIVATE KEY-----\n");
    let sb = Sandbox::new("ca-export-leak");
    let (socket, _) = fake_kithd(&sb, move |_, _, _| leaky.clone());
    let other = sb.path().join("never.crt");
    let (code, out, said) = kith_at(&socket, &["ca", "export", other.to_str().unwrap()]);
    assert!(
        code != 0 && !out.contains("secret") && !said.contains("secret"),
        "{code}: {out} {said}"
    );
    assert!(said.contains("private key"), "{said}");
    assert!(!other.exists(), "a refused export wrote a file");
}

/// `kith launch IMAGE -- CMD` applies a Job that never retries, prints the unit's output as it
/// comes and exits with the unit's code; its name is the first free `IMAGE-N`.
#[test]
fn launch_makes_a_job_follows_its_logs_and_exits_with_its_code() {
    let sb = Sandbox::short("launch-job");
    let polled = std::sync::atomic::AtomicUsize::new(0);
    let (socket, seen) = fake_kithd(&sb, move |method, path, body| match (method, path) {
        ("GET", "/v1/resources?kind=Job") => serde_json::json!([bare(
            "Job",
            "default",
            "alpine-1",
            serde_json::json!({}),
            serde_json::json!({})
        )])
        .to_string(),
        ("POST", "/v1/apply") => {
            let sent: serde_json::Value = serde_json::from_str(body).unwrap();
            serde_json::json!([{ "action": "created", "before": null, "after": sent[0] }]).to_string()
        }
        ("GET", p) if p.starts_with("/v1/logs/Job/default/alpine-2?replica=0&unit=main&stderr=true") => {
            match p.ends_with("&offset=0") {
                true => r#"{"data":"boom\n","next":5,"more":false}"#.into(),
                false => r#"{"data":"","next":5,"more":false}"#.into(),
            }
        }
        ("GET", p) if p.starts_with("/v1/logs/Job/default/alpine-2?replica=0&unit=main") => {
            let n = polled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match n {
                0 => r#"{"data":"","next":0,"more":true}"#.into(),
                1 => r#"{"data":"hi\n","next":3,"more":true}"#.into(),
                _ => r#"{"data":"","next":3,"more":false}"#.into(),
            }
        }
        ("GET", "/v1/resources/Job/default/alpine-2") => {
            // (The shape kithd gives a finished Job: no containers, the culprit in the message,
            // crates/kithd/src/controller.rs `job.message = Some(format!("run {run}, {}: {why}"`.)
            let status = serde_json::json!({ "state": "failed", "message": "run 0, main: exited with code 3", "containers": [] });
            bare("Job", "default", "alpine-2", serde_json::json!({}), status).to_string()
        }
        _ => panic!("unexpected {method} {path}"),
    });
    let (code, out, err) = kith_at(
        &socket,
        &["launch", "alpine:3.20", "-e", "A=b=c", "-p", "8080", "--", "echo", "hi"],
    );
    assert_eq!((code, out.as_str()), (3, "hi\n"), "{err}");
    assert!(err.contains("exited with code 3") && err.contains("boom"), "{err}");
    let seen = seen.lock().unwrap();
    let applied = seen.iter().find_map(|s| s.strip_prefix("POST /v1/apply ")).unwrap();
    let job: serde_json::Value = serde_json::from_str(applied).unwrap();
    assert_eq!(job[0]["kind"], "Job");
    assert_eq!(job[0]["metadata"]["name"], "alpine-2");
    assert_eq!(job[0]["spec"]["retries"], 0);
    let template = &job[0]["spec"]["template"];
    assert_eq!(template["restartPolicy"], "never");
    let unit = &template["containers"][0];
    assert_eq!(
        (
            &unit["image"],
            &unit["command"],
            &unit["env"][0]["value"],
            &unit["ports"][0]["port"]
        ),
        (
            &"alpine:3.20".into(),
            &serde_json::json!(["echo", "hi"]),
            &"b=c".into(),
            &8080.into()
        )
    );
}

/// A Job that succeeded exits 0.
#[test]
fn launch_exits_0_for_a_job_that_succeeded() {
    let sb = Sandbox::short("launch-ok");
    let (socket, _) = fake_kithd(&sb, |method, path, body| match (method, path) {
        ("GET", "/v1/resources?kind=Job") => "[]".into(),
        ("POST", "/v1/apply") => {
            let sent: serde_json::Value = serde_json::from_str(body).unwrap();
            serde_json::json!([{ "action": "created", "before": null, "after": sent[0] }]).to_string()
        }
        ("GET", p) if p.contains("&stderr=true") => r#"{"data":"","next":0,"more":false}"#.into(),
        ("GET", p) if p.ends_with("/v1/logs/Job/team/batch?replica=0&unit=main&offset=0") => {
            r#"{"data":"done\n","next":5,"more":false}"#.into()
        }
        ("GET", p) if p.ends_with("&offset=5") => r#"{"data":"","next":5,"more":false}"#.into(),
        ("GET", "/v1/resources/Job/team/batch") => {
            let status = serde_json::json!({ "state": "succeeded", "containers": [] });
            bare("Job", "team", "batch", serde_json::json!({}), status).to_string()
        }
        _ => panic!("unexpected {method} {path}"),
    });
    let (code, out, err) = kith_at(&socket, &["launch", "-n", "team", "--name", "batch", "busybox"]);
    assert_eq!((code, out.as_str()), (0, "done\n"), "{err}");
}

/// `-d` makes a Workload of one replica and returns: no logs are asked for.
#[test]
fn launch_detached_makes_a_workload_of_one_replica() {
    let sb = Sandbox::short("launch-detached");
    let (socket, seen) = fake_kithd(&sb, |method, path, body| match (method, path) {
        ("GET", "/v1/resources?kind=Workload") => "[]".into(),
        ("POST", "/v1/apply") => {
            let sent: serde_json::Value = serde_json::from_str(body).unwrap();
            serde_json::json!([{ "action": "created", "before": null, "after": sent[0] }]).to_string()
        }
        _ => panic!("unexpected {method} {path}"),
    });
    let (code, out, err) = kith_at(&socket, &["launch", "-d", "ghcr.io/acme/Web:1", "-p", "8080"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Workload/default/web-1 created"), "{out}");
    let seen = seen.lock().unwrap();
    assert!(seen.iter().all(|s| !s.contains("/v1/logs")), "{seen:?}");
    let applied = seen.iter().find_map(|s| s.strip_prefix("POST /v1/apply ")).unwrap();
    let workload: serde_json::Value = serde_json::from_str(applied).unwrap();
    assert_eq!(
        (&workload[0]["kind"], &workload[0]["spec"]["replicas"]),
        (&"Workload".into(), &1.into())
    );
}

/// `kith share` prints a link, and makes a Service of its own that only the link's key opens: the
/// one that is shared stays as it was, and the store holds no key.
#[test]
fn share_prints_a_link_and_leaves_the_service_as_it_is() {
    let sb = Sandbox::new("share");
    sb.write(
        "web.yaml",
        "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web }\nspec: { selector: { app: web }, ports: [{ port: 80 }] }\n",
    );
    assert_eq!(sb.kith(&["apply", "-f", "web.yaml"]).0, 0);
    let share = |domain: &str| {
        let (code, link, err) = sb.kith(&["share", "web", "--host", domain, "--for", "2h"]);
        assert_eq!(code, 0, "{err}");
        let (host, key) = link
            .trim()
            .strip_prefix("https://")
            .unwrap()
            .split_once("/?kith-share=")
            .unwrap();
        if let Some(suffix) = domain.strip_prefix('*') {
            assert!(host.ends_with(suffix) && !host.starts_with('*'), "{host}");
        } else {
            assert_eq!(host, domain);
        }
        assert!(key.len() == 32 && !err.contains(key));
        let (code, all, err) = sb.kith(&["get", "service", "-o", "yaml"]);
        assert_eq!(code, 0, "{err}");
        assert!(!all.contains(key));
        let mut services = kith_api::Resource::from_source(&all)
            .unwrap()
            .into_iter()
            .map(Result::unwrap);
        assert!(services.any(|s| s.spec["expose"]["host"] == host), "missing {host}");
        link
    };
    let link = share("*.share.example.org");
    let (_, web, _) = sb.kith(&["get", "service/web", "-o", "yaml"]);
    assert!(!web.contains("expose"), "{web}");
    // Another is another link, and what is asked wrongly makes nothing.
    assert!(share("*.share.example.org") != link);
    // A generated label can begin with 0b, which makes the YAML writer quote the host.
    share("0b1234abcd.fixed.example.org");
    for (args, why) in [
        (["share", "none", "--host", "x.example.org", "--for", "2h"], "not found"),
        (
            ["share", "web", "--host", "x.example.org", "--for", "60d"],
            "from 1m to 30d",
        ),
        (
            ["share", "web", "--host", "x_y.example.org", "--for", "2h"],
            "no certificate authority issues for it",
        ),
    ] {
        let (code, _, err) = sb.kith(&args);
        assert!(code != 0 && err.contains(why), "{why}: {err}");
    }
    let (_, out, _) = sb.kith(&["get", "service"]);
    assert_eq!(out.matches("web-share-").count(), 3, "{out}");
}

/// Against a store file: a launch in front has no logs to follow, `-d` works and numbers its
/// names, a taken `--name` is refused, and a bad `-e` is said before anything is made.
#[test]
fn launch_against_a_store_file() {
    let sb = Sandbox::new("launch-store");
    let (code, _, err) = sb.kith(&["launch", "alpine"]);
    assert!(code == 2 && err.contains("use -d"), "{code}: {err}");
    for want in ["Workload/default/alpine-1 created", "Workload/default/alpine-2 created"] {
        let (code, out, err) = sb.kith(&["launch", "-d", "alpine", "--", "sleep", "9"]);
        assert!(code == 0 && out.contains(want), "{code}: {out}{err}");
    }
    let (code, _, err) = sb.kith(&["launch", "-d", "--name", "alpine-2", "alpine"]);
    assert!(code == 2 && err.contains("already there"), "{code}: {err}");
    assert!(err.contains("`kith delete workload/alpine-2`"), "{err}");
    sb.kith(&["launch", "-d", "-n", "team", "--name", "x", "alpine"]);
    let (_, _, err) = sb.kith(&["launch", "-d", "-n", "team", "--name", "x", "alpine"]);
    assert!(err.contains("`kith delete workload/x -n team`"), "{err}");
    let (code, _, err) = sb.kith(&["launch", "-d", "-e", "NOEQUALS", "alpine"]);
    assert!(code == 2 && err.contains("KEY=VALUE"), "{code}: {err}");
    let (code, out, err) = sb.kith(&["get", "workload"]);
    assert!(
        out.contains("alpine-1") && out.contains("alpine-2") && !out.contains("alpine-3"),
        "{code}: {out}{err}"
    );
}

/// `kith ps` has one row for each unit of each Workload, Job and exec unit: where, state,
/// code, what it runs and its age; `-n` and `-A` choose the namespaces.
#[test]
fn ps_lists_replicas_job_runs_and_exec_units() {
    let sb = Sandbox::short("ps");
    let three_hours_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3 * 3600
        - 5;
    let unit = |name: &str, replica: u32, node: &str, state: &str| serde_json::json!({ "name": name, "replica": replica, "node": node, "state": state });
    let web = serde_json::json!({ "template": { "containers": [{ "name": "web", "image": "nginx:1.27" }] } });
    let tick = serde_json::json!({ "template": { "exec": [{ "name": "t", "command": ["sleep", "9"] }] } });
    let job = serde_json::json!({ "template": { "containers": [{ "name": "main", "image": "alpine" }] } });
    let (socket, _) = fake_kithd(&sb, move |_, path, _| {
        let at = |key: &str| serde_json::json!([{ "at": three_hours_ago, "resource": bare("Job", "x", key, serde_json::json!({}), serde_json::json!({})) }]);
        match path {
            "/v1/resources?kind=Workload" => serde_json::json!([
                bare("Workload", "default", "web", web.clone(), serde_json::json!({ "containers": [unit("web", 0, "a", "running"), unit("web", 1, "b", "running")] })),
                bare("Workload", "default", "tick", tick.clone(), serde_json::json!({ "containers": [unit("t", 0, "a", "running")] })),
                bare("Workload", "team", "api", web.clone(), serde_json::json!({ "containers": [unit("web", 0, "c", "running")] })),
            ]).to_string(),
            "/v1/resources?kind=NodeWorkload" => "[]".into(),
            "/v1/resources?kind=Job" => {
                // (A finished Job as kithd writes it: no containers; the code is in the message.)
                let failed = serde_json::json!({ "state": "failed", "message": "run 0, main: exited with code 3", "containers": [] });
                let ok = serde_json::json!({ "state": "succeeded", "containers": [] });
                serde_json::json!([
                    bare("Job", "default", "alpine-1", job.clone(), failed),
                    bare("Job", "default", "alpine-2", job.clone(), ok),
                ]).to_string()
            }
            p if p.starts_with("/v1/history/") => at("h").to_string(),
            _ => panic!("unexpected {path}"),
        }
    });
    let rows = |args: &[&str]| {
        let (code, out, err) = kith_at(&socket, args);
        assert_eq!(code, 0, "{err}");
        out.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rows(&["ps"]),
        [
            "NAMESPACE KIND NAME UNIT NODE STATE EXIT IMAGE/COMMAND AGE",
            "default workload web-0 web a running - nginx:1.27 3h",
            "default workload web-1 web b running - nginx:1.27 3h",
            "default workload tick-0 t a running - sleep 9 3h",
            "default job alpine-1 main - failed 3 alpine 3h",
            "default job alpine-2 main - succeeded 0 alpine 3h",
        ]
    );
    let team = rows(&["ps", "-n", "team"]);
    assert_eq!(team.len(), 2, "{team:?}");
    assert!(team[1].starts_with("team workload api-0 web c running"), "{team:?}");
    assert_eq!(rows(&["ps", "-A"]).len(), 7);
    assert_eq!(kith_at(&socket, &["ps", "-A", "-n", "team"]).0, 2);
}

/// `kith run` is still the waypipe verb (`--on` required), and the help lists `launch` and `ps`
/// beside it: a one-off container is `launch`, not `run`.
#[test]
fn help_lists_launch_and_ps_and_run_keeps_its_meaning() {
    let sb = Sandbox::new("help");
    let (code, out, _) = sb.kith(&["--help"]);
    assert_eq!(code, 0);
    for verb in ["launch", "ps", "run"] {
        assert!(
            out.lines().any(|l| l.trim_start().starts_with(&format!("{verb} "))),
            "{verb}: {out}"
        );
    }
    let (code, _, err) = sb.kith(&["run", "--", "app"]);
    assert!(code == 2 && err.contains("--on"), "{code}: {err}");
    let (_, out, _) = sb.kith(&["run", "--help"]);
    assert!(out.contains("waypipe"), "{out}");
    let (_, out, _) = sb.kith(&["launch", "--help"]);
    assert!(out.contains("Job") && out.contains("--detach"), "{out}");
}

// Exercise the actual CLI with less address space than the file. The mock only
// keeps one block and checks every uploaded byte, including the final chunk.
#[test]
fn blob_put_and_get_stream_a_64_mib_blob_within_a_memory_cap() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixListener;
    use std::process::Stdio;
    let sb = Sandbox::short("blob-stream");
    let socket = sb.path().join("daemon");
    let listener = UnixListener::bind(&socket).unwrap();
    let input = sb.path().join("in");
    const SIZE: usize = 64 << 20;
    let block = vec![0x5a; 64 << 10];
    let write = |to: &mut dyn Write| {
        for _ in 0..SIZE / block.len() {
            to.write_all(&block).unwrap();
        }
    };
    write(&mut std::fs::File::create(&input).unwrap());
    let cli = |args: &[&str]| {
        Command::new("sh")
            .args(["-c", "ulimit -c 0 && ulimit -v 49152 && exec \"$@\"", "blob"])
            .arg(env!("CARGO_BIN_EXE_kith"))
            .arg("blob")
            .args(args)
            .current_dir(sb.path())
            .env_remove("KITH_STORE")
            .env("KITH_SOCKET", &socket)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let serve = |child: &mut std::process::Child, required: bool| {
        listener.set_nonblocking(true).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let (conn, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if child.try_wait().unwrap().is_some() {
                        return;
                    }
                    assert!(std::time::Instant::now() < until, "the CLI made no request");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                Err(e) => panic!("{e}"),
            };
            conn.set_nonblocking(false).unwrap();
            conn.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut stream = BufReader::new(conn);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert!(stream.read_line(&mut head).unwrap() > 0);
            }
            if head.starts_with("GET /v1/cluster ") {
                let body = if required { r#"{"signing":"required"}"# } else { "{}" };
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                continue;
            }
            assert!(!required, "no unsigned upload to a signed cluster");
            if head.starts_with("PUT /v1/blobs?namespace=default&copies=3 ") {
                assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"));
                let mut got = 0;
                let mut buf = vec![0; block.len()];
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    let n = usize::from_str_radix(line.trim(), 16).unwrap();
                    stream.read_exact(&mut buf[..n]).unwrap();
                    assert_eq!(buf[..n], block[..n]);
                    let mut end = [0; 2];
                    stream.read_exact(&mut end).unwrap();
                    assert_eq!(end, *b"\r\n");
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                assert_eq!(got, SIZE);
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{{\"name\":\"abc\"}}"
                )
                .unwrap();
            } else {
                let short = head.starts_with("GET /v1/blobs/default/short ");
                assert!(short || head.starts_with("GET /v1/blobs/default/abc "));
                write!(stream.get_mut(), "HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n").unwrap();
                if short {
                    stream.get_mut().write_all(b"short").unwrap();
                } else {
                    write(stream.get_mut());
                }
            }
            return;
        }
    };
    let mut put = cli(&["put", "in", "--copies", "3"]);
    serve(&mut put, false);
    let out = put.wait_with_output().unwrap();
    assert!(out.status.success(), "put: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"abc\n");
    let mut get = cli(&["get", "abc", "-o", "out"]);
    serve(&mut get, false);
    let out = get.wait_with_output().unwrap();
    assert!(out.status.success(), "get: {}", String::from_utf8_lossy(&out.stderr));
    let output = sb.path().join("out");
    let mut file = std::fs::File::open(&output).unwrap();
    assert_eq!(file.metadata().unwrap().len(), SIZE as u64);
    let mut buf = vec![0; block.len()];
    for _ in 0..SIZE / block.len() {
        file.read_exact(&mut buf).unwrap();
        assert_eq!(buf, block);
    }
    sb.write("out", "keep me");
    let mut short = cli(&["get", "short", "-o", "out"]);
    serve(&mut short, false);
    assert!(!short.wait().unwrap().success());
    assert_eq!(std::fs::read(&output).unwrap(), b"keep me");
    std::fs::File::options()
        .write(true)
        .open(input)
        .unwrap()
        .set_len(SIZE as u64 + 1)
        .unwrap();
    let mut signed = cli(&["put", "in"]);
    serve(&mut signed, true);
    let out = signed.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("64 MiB"));
}

#[test]
fn seat_activity_posts_the_state() {
    use std::io::{BufRead, BufReader, Write};
    let sb = Sandbox::short("seat-activity");
    let socket = sb.path().join("kithd.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let run = |seat: &str, state: &str| {
        Command::new(env!("CARGO_BIN_EXE_kith"))
            .args(["seat", "activity", seat, state])
            .env("KITH_SOCKET", &socket)
            .env_remove("KITH_STORE")
            .output()
            .unwrap()
    };
    let server = std::thread::spawn(move || {
        let answer = |reply: &str| {
            let (mut stream, _) = listener.accept().unwrap();
            let lines: Vec<_> = BufReader::new(&stream)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();

            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            lines[0].clone()
        };
        assert_eq!(answer("{}"), "GET /v1/cluster HTTP/1.1");
        answer(r#"{"seat":"a-seat0","activity":"fullscreen"}"#)
    });
    let result = run("a-seat0", "fullscreen");
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stdout).contains("fullscreen"));
    assert_eq!(
        server.join().unwrap(),
        "POST /v1/seats/a-seat0/activity?state=fullscreen HTTP/1.1"
    );
    for (name, state, why) in [
        ("a-seat0", "other", "invalid value"),
        ("../desk", "active", "invalid name"),
    ] {
        let result = run(name, state);
        assert!(!result.status.success());
        let reason = String::from_utf8_lossy(&result.stderr);
        assert!(reason.contains(why), "{reason}");
    }
}

#[test]
fn backup_now_waits_for_the_requested_archive() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let sb = Sandbox::short("backup-now");
    let polls = AtomicUsize::new(0);
    let (socket, seen) = fake_kithd(&sb, move |method, _, _| {
        if method == "POST" {
            return r#"{"asked":100}"#.into();
        }
        let at = if polls.fetch_add(1, Ordering::Relaxed) == 0 {
            99
        } else {
            101
        };
        serde_json::json!({"status":{"tried":98,"backups":[{"at":at}]}}).to_string()
    });
    // Exercise a stale archive followed by the requested one. Only the
    // separate timeout case below needs a short deadline.
    let (code, out, err) = kith_at(
        &socket.0,
        &["backup", "now", "nightly", "-n", "team", "--timeout", "30"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("nightly") && out.contains("101"), "{out}");
    let calls = seen.lock().unwrap();
    assert_eq!(calls[0], "POST /v1/backups/team/nightly/now ");
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[1], "GET /v1/resources/Backup/team/nightly ");
    assert_eq!(calls[1], calls[2]);
}

#[test]
fn backup_now_reports_a_failed_try_and_times_out_without_a_second_request() {
    // Only the still-waiting case needs a short deadline. A busy host may
    // take over a second to serve even the first reply.
    for (tag, tried, timeout, expected) in [("failed", 100, "30", "archive failed"), ("waiting", 98, "1", "timeout")] {
        let sb = Sandbox::short(tag);
        let (socket, seen) = fake_kithd(&sb, move |method, _, _| {
            if method == "POST" {
                return r#"{"asked":100}"#.into();
            }
            serde_json::json!({"status":{"tried":tried,"message":"archive failed"}}).to_string()
        });
        let (code, _, err) = kith_at(&socket.0, &["backup", "now", "nightly", "--timeout", timeout]);
        assert_ne!(code, 0);
        assert!(err.contains(expected), "{err}");
        let calls = seen.lock().unwrap();
        assert_eq!(calls.iter().filter(|s| s.starts_with("POST ")).count(), 1);
        assert!(calls.len() <= 3, "busy poll");
    }
}

#[test]
fn backup_restore_into_and_replace_are_explicit_on_the_wire() {
    let sb = Sandbox::short("backup-replace");
    let (socket, seen) = fake_kithd(&sb, |_, _, _| {
        r#"{"restored":{"at":54},"volume":"spare","node":"local"}"#.into()
    });
    let (code, _, err) = kith_at(&socket.0, &["backup", "restore", "nightly"]);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = kith_at(
        &socket.0,
        &[
            "backup",
            "restore",
            "nightly",
            "-n",
            "team",
            "--at",
            "54",
            "--into",
            "spare",
            "--replace",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("spare"), "{out}");
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "POST /v1/backups/default/nightly/restore ",
            "POST /v1/backups/team/nightly/restore-to/spare?at=54&replace=true "
        ]
    );
}

#[test]
fn replicas_move_waits_until_the_selected_copy_is_primary() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let sb = Sandbox::short("volume-move");
    let polls = AtomicUsize::new(0);
    let (socket, seen) = fake_kithd(&sb, move |method, _, _| {
        if method == "POST" {
            return r#"{"to":"b"}"#.into();
        }
        let primary = if polls.fetch_add(1, Ordering::Relaxed) == 0 {
            "a"
        } else {
            "b"
        };
        serde_json::json!({"status":{"primary":primary}}).to_string()
    });
    let (code, out, err) = kith_at(
        &socket.0,
        &["volume", "move", "data", "--to", "b", "-n", "team", "--timeout", "5"],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("primary") && out.contains("data") && out.contains('b'),
        "{out}"
    );
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "POST /v1/volume-move/team/data?to=b ",
            "GET /v1/resources/Volume/team/data ",
            "GET /v1/resources/Volume/team/data "
        ]
    );
}

#[test]
fn replicas_move_surfaces_the_failure_instead_of_claiming_success() {
    let sb = Sandbox::short("volume-move-error");
    let (socket, _) = fake_kithd(&sb, |method, _, _| {
        if method == "POST" {
            return r#"{"to":"b"}"#.into();
        }
        r#"{"status":{"primary":"a","move-error":{"to":"b","why":"sync was refused"}}}"#.into()
    });
    let (code, _, err) = kith_at(&socket.0, &["volume", "move", "data", "--to", "b", "--timeout", "2"]);
    assert_ne!(code, 0);
    assert!(err.contains("sync was refused"), "{err}");
}

/// `kith get -o yaml > backup.yaml` on a full disk is a failure, not a backup that succeeded:
/// the output cannot be written, so the command says so and exits non-zero. (Stdout set to
/// /dev/full: every write there fails with ENOSPC, as a full disk's does.)
#[test]
fn a_failed_stdout_write_is_an_error_not_a_success() {
    let sb = Sandbox::new("stdout-full");
    sb.write(
        "cm.yaml",
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: web-config }\nspec: { data: { motd: hi } }\n",
    );
    let (code, _, err) = sb.kith(&["apply", "-f", "cm.yaml"]);
    assert_eq!(code, 0, "{err}");
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kith"))
        .args(["get", "configmap", "web-config", "-o", "yaml"])
        .current_dir(sb.path())
        .env("KITH_STORE", sb.path().join("store/store.json"))
        .stdout(full)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "a full stdout exited {:?} with: {err}",
        out.status
    );
    assert!(err.contains("stdout"), "the failed write is said on stderr: {err}");
}

#[test]
fn a_deletion_reports_only_the_machines_that_have_not_confirmed_it() {
    let sb = Sandbox::new("readback");
    for (kind, name, key) in [("node", "elm", "Node/elm"), ("identity", "kit", "Identity/kit")] {
        let (socket, seen) = fake_kithd(&sb, move |method, path, _| {
            if method == "DELETE" {
                let resource = if kind == "node" { "Node" } else { "Identity" };
                return serde_json::json!({"apiVersion":"kith.dev/v1","metadata":{"name":name},"kind":resource,"spec":{}}).to_string();
            }
            if path == "/v1/access-readback" {
                return r#"["cedar","willow"]"#.into();
            }
            "[]".into()
        });
        let (code, out, err) = kith_at(&socket.0, &["delete", kind, name]);
        assert_eq!(code, 0, "{err}");
        assert!(!out.is_empty());
        assert!(
            err.contains("not yet confirmed")
                && err.contains("cedar")
                && err.contains("willow")
                && err.contains("this daemon"),
            "{err}"
        );
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|s| s.starts_with("POST /v1/access-readback ") && s.contains(key))
        );
    }
}

#[test]
fn readback_failure_does_not_turn_a_committed_withdrawal_into_a_failed_write() {
    let sb = Sandbox::new("readback-unavailable");
    let (socket, _) = fake_kithd(&sb, |method, _, _| {
        if method == "DELETE" {
            return r#"{"apiVersion":"kith.dev/v1","metadata":{"name":"elm"},"kind":"Node","spec":{}}"#.into();
        }
        "unavailable".into()
    });
    let (code, out, err) = kith_at(&socket.0, &["delete", "node", "elm"]);
    assert_eq!(code, 0);
    assert!(!out.is_empty());
    assert!(
        err.contains("write succeeded") && err.contains("could not confirm"),
        "{err}"
    );
}

#[test]
fn normal_resource_deletion_has_no_extra_readback() {
    let sb = Sandbox::new("readback-unrelated");
    let (socket, seen) = fake_kithd(&sb, |_, _, _| {
        r#"{"apiVersion":"kith.dev/v1","metadata":{"name":"map","namespace":"default"},"kind":"ConfigMap","spec":{}}"#
            .into()
    });
    let (code, _, err) = kith_at(&socket.0, &["delete", "configmap", "map"]);
    assert_eq!(code, 0, "{err}");
    assert!(seen.lock().unwrap().iter().all(|s| !s.contains("readback")));
}

#[test]
fn closed_stderr_preserves_the_error_exit_code() {
    let sb = Sandbox::new("closed-stderr");
    let run = || {
        let mut cmd = kith_command(sb.path());
        cmd.env("KITH_STORE", sb.path().join("store.json"))
            .args(["apply", "-f", "missing.yaml"]);
        cmd
    };
    let ordinary = run().output().unwrap();
    assert_eq!(ordinary.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&ordinary.stderr).contains("missing.yaml"));
    // Close the reader before spawning so even the first diagnostic gets EPIPE.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = run().stderr(writer).status().unwrap();
    assert_eq!(status.code(), Some(2));
}

/// A current context that cannot be used ends the command: what was meant for its cluster is not
/// done to the kithd of this machine, whose socket is there and answers.
#[test]
fn a_current_context_that_cannot_be_used_does_not_fall_back_to_this_machine() {
    let sb = Sandbox::short("ctx-gone");
    let (socket, seen) = fake_kithd(&sb, |_, _, _| "[]".into());
    let run = sb.path().join("run/kith");
    std::fs::create_dir_all(&run).unwrap();
    std::os::unix::fs::symlink(&socket.0, run.join("kithd.sock")).unwrap();
    std::fs::create_dir(sb.path().join("alice")).unwrap();
    let kith = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_kith"))
            .args(args)
            .current_dir(sb.path())
            .env("HOME", sb.path().join("home"))
            .env("XDG_RUNTIME_DIR", sb.path().join("run"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("KITH_STORE")
            .env_remove("KITH_SERVER")
            .env_remove("KITH_IDENTITY")
            .env_remove("KITH_CONTEXT")
            .env_remove("KITH_SOCKET")
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // (Root's socket is another one, whatever its runtime directory says.)
    if std::fs::read_to_string("/proc/self/status").is_ok_and(|text| text.contains("\nUid:\t0\t")) {
        return;
    }
    // (No file: this machine's kithd is what is meant.)
    let (code, err) = kith(&["delete", "workload", "web"]);
    assert!(
        !seen.lock().unwrap().is_empty(),
        "this machine's kithd was not asked: {code} {err}"
    );
    let add = [
        "context",
        "add",
        "lab",
        "--server",
        "lab.test:7443",
        "--identity",
        "alice",
    ];
    assert_eq!(kith(&add).0, 0);
    assert_eq!(kith(&["context", "use", "lab"]).0, 0);
    let file = sb.path().join("home/.config/kith/contexts.yaml");
    let refused = |why: &str| {
        seen.lock().unwrap().clear();
        let (code, err) = kith(&["delete", "workload", "web"]);
        assert_eq!(code, 2, "{why}: {err}");
        assert!(
            err.contains("contexts.yaml") && err.contains("--socket"),
            "{why}: {err}"
        );
        assert!(seen.lock().unwrap().is_empty(), "{why}: this machine's kithd was asked");
        err
    };
    std::fs::remove_dir(sb.path().join("alice")).unwrap();
    assert!(refused("the identity directory is gone").contains("use or rm repairs it"));
    // What the refusal says to repair it with is not refused itself.
    let two = add.map(|word| if word == "lab" { "two" } else { word });
    std::fs::create_dir(sb.path().join("alice")).unwrap();
    assert_eq!(kith(&two).0, 0);
    std::fs::remove_dir(sb.path().join("alice")).unwrap();
    for repair in [["context", "rm", "two"], ["context", "rm", "lab"]] {
        let (code, err) = kith(&repair);
        assert_eq!(code, 0, "{repair:?}: {err}");
    }
    std::fs::write(&file, "contexts: [1, 2]\n").unwrap();
    // (Those two read it first, and repair no file that does not read.)
    let err = refused("the file is no list of contexts");
    assert!(err.contains("correct the file") && !err.contains("use or rm"), "{err}");
}

/// The private key of `kith identity cert` is in a file of its owner's alone, whatever was at its
/// name: one that others may read, or a link to somebody's file, gets nothing of it.
#[test]
fn identity_cert_writes_its_key_for_the_owner_alone_over_what_is_there() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::short("cert-mode");
    let (socket, _) = fake_kithd(&sb, |_, _, _| r#"{"cert":"CERT","ca":"CA"}"#.into());
    let out = sb.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let key = out.join("alice.key");
    std::fs::write(&key, "old").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut reader = std::fs::File::open(&key).unwrap();
    let theirs = sb.path().join("theirs");
    std::fs::write(&theirs, "theirs").unwrap();
    std::os::unix::fs::symlink(&theirs, out.join("alice.crt")).unwrap();
    let to = out.display().to_string();
    let (code, _, err) = kith_at(&socket.0, &["identity", "cert", "alice", "--out", &to]);
    assert_eq!(code, 0, "{err}");
    let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{mode:o}");
    assert!(std::fs::read_to_string(&key).unwrap().contains("PRIVATE KEY"));
    let mut held = String::new();
    std::io::Read::read_to_string(&mut reader, &mut held).unwrap();
    assert_eq!(held, "old", "who had the old file open reads the new key");
    assert_eq!(
        std::fs::read_to_string(&theirs).unwrap(),
        "theirs",
        "a link was followed"
    );
    let left: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(left.len(), 3, "a draft was left: {left:?}");
}

#[test]
fn store_backup_requires_a_live_voter_and_never_replaces_a_file() {
    let sb = Sandbox::new("store-backup");
    std::fs::write(sb.path().join("archive"), "kept").unwrap();
    let out = kith_command(sb.path())
        .env("KITH_STORE", sb.path().join("local"))
        .args([
            "store",
            "backup",
            "--node",
            "elm",
            "--recipient",
            &"ab".repeat(32),
            "--output",
            "archive",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("voter"));
    assert_eq!(std::fs::read(sb.path().join("archive")).unwrap(), b"kept");
}

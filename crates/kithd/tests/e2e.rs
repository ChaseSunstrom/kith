//! kithd through the `kith` CLI, the way a user drives it.
//!
//! `api_through_the_cli` needs nothing special. `workloads_run` pulls an image
//! and runs containers, so it is opt-in like kith-runtime's e2e:
//!
//! ```sh
//! KITH_E2E=1 cargo test -p kithd --test e2e
//! ```

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
#[path = "common/memory.rs"]
mod memory;
#[path = "common/serves.rs"]
mod serves;
use common::unique;

struct Daemon {
    child: Child,
    dir: PathBuf,
    args: &'static [&'static str],
    kith: PathBuf,
    /// Its XDG_RUNTIME_DIR, where it is not this process's.
    runtime: Option<PathBuf>,
}

impl Daemon {
    fn start(name: &str) -> Daemon {
        Daemon::start_with(name, &[])
    }

    fn start_with(name: &str, args: &'static [&'static str]) -> Daemon {
        Daemon::start_in(name, args, None)
    }

    fn start_in(name: &str, args: &'static [&'static str], runtime: Option<&Path>) -> Daemon {
        // `kith` is another package's binary: cargo only builds it when asked.
        let built = Command::new(env!("CARGO"))
            // (With `remote`: a context test calls kithd's TLS port with it; it is the same kith otherwise. So every
            // test builds it: the two would be one file, and take each other's place under a test that runs.)
            .args(["build", "--quiet", "-p", "kith-cli", "--features", "remote"])
            .status()
            .unwrap();
        assert!(built.success());
        let kithd = Path::new(env!("CARGO_BIN_EXE_kithd"));
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut daemon = Daemon {
            child: Daemon::spawn(&dir, args, runtime),
            dir,
            args,
            kith: kithd.with_file_name("kith"),
            runtime: runtime.map(Path::to_path_buf),
        };
        // Fail at once if kithd exited (a socket path it could not bind, say), not after the wait.
        wait_for("kithd to serve", || {
            if let Some(status) = daemon.child.try_wait().unwrap() {
                panic!(
                    "kithd exited ({status}) before serving {}",
                    daemon.dir.join("kithd.sock").display()
                );
            }
            serves::serves(&daemon.dir)
        });
        daemon
    }

    fn spawn(dir: &Path, args: &[&str], runtime: Option<&Path>) -> Child {
        // (One place says it: said twice, a folder of its own took the place of the one a test shares.)
        let memory = match runtime {
            Some(shared) => Some(("XDG_RUNTIME_DIR", shared.to_path_buf())),
            None => memory::own(dir),
        };
        Command::new(env!("CARGO_BIN_EXE_kithd"))
            .envs(memory)
            // A relative state directory has to work too.
            .current_dir(dir)
            .args(["--state", "state"])
            // (No two of these on one machine serve Images on one port: only who asks does.)
            .args(if args.contains(&"--registry-port") {
                vec![]
            } else {
                vec!["--registry-port", "0"]
            })
            .args(["--socket", "kithd.sock"])
            .args(args)
            .stdin(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Stop it and start it again on the same state.
    fn restart(&mut self) {
        self.stop();
        self.child = Daemon::spawn(&self.dir, self.args, self.runtime.as_deref());
        wait_for("kithd to serve again", || serves::serves(&self.dir));
    }

    /// Every process that kithd started and that has ended is collected, and none left as its zombie. (One that ends
    /// as this is asked is one for a moment: it is asked again.)
    fn leaves_no_zombies(&self) {
        wait_for("kithd to collect every child that ended", || {
            let ps = Command::new("ps")
                .args(["--ppid", &self.child.id().to_string(), "-o", "stat="])
                .output()
                .unwrap();
            !String::from_utf8_lossy(&ps.stdout).contains('Z')
        });
    }

    /// The output so far of a unit, by its id.
    fn log(&self, id: &str) -> String {
        std::fs::read_to_string(self.dir.join("state/logs").join(format!("{id}.out"))).unwrap_or_default()
    }

    /// Run `kith` against this daemon; returns (exit code, stdout, stderr).
    fn kith(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(&self.kith)
            .args(args)
            .current_dir(&self.dir)
            .env("KITH_SOCKET", "kithd.sock")
            .env_remove("KITH_STORE")
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, out, err) = self.kith(args);
        assert_eq!(code, 0, "kith {args:?}: {err}");
        out
    }

    fn apply(&self, yaml: &str) -> String {
        std::fs::write(self.dir.join("apply.yaml"), yaml).unwrap();
        self.ok(&["apply", "-f", "apply.yaml"])
    }

    fn status(&self, target: &str) -> serde_json::Value {
        let resource: serde_json::Value = serde_json::from_str(&self.ok(&["get", target, "-o", "json"])).unwrap();
        resource["status"].clone()
    }

    /// SIGTERM, as systemd would, and wait for it to finish cleaning up.
    fn stop(&mut self) {
        let _ = Command::new("kill")
            .arg(self.child.id().to_string())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Connect to the socket kithd serves in `dir`, named through an fd of the folder: the path the
/// kernel gets is `/proc/self/fd/N/kithd.sock`, short whatever the folder's own path is (a Unix
/// socket's path holds 107 bytes, and a builder worktree's TMPDIR can be longer than that).
fn connect(dir: &Path) -> std::os::unix::net::UnixStream {
    use std::os::fd::AsRawFd;
    let folder = std::fs::File::open(dir).unwrap();
    let path = format!("/proc/self/fd/{}/kithd.sock", folder.as_raw_fd());
    std::os::unix::net::UnixStream::connect(path).unwrap()
}

const CONFIG: &str = "\
apiVersion: kith.dev/v1
kind: ConfigMap
metadata:
  name: settings
spec:
  data: { greeting: hello }
";

/// A kithd that is stopping and is told to stop again ends at once. Its stop is held here by
/// a request left half sent on its socket, which it waits for as long as that client stays.
#[test]
fn a_second_signal_ends_a_stopping_kithd() {
    use std::io::{Read, Write};
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("second-signal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut kithd = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(&dir)
        .args(["--state", "state", "--registry-port", "0", "--socket", "kithd.sock"])
        .envs(memory::own(&dir))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for("kithd to serve", || serves::serves(&dir));
    let mut held = connect(&dir);
    held.write_all(b"GET /v1/resources HTTP/1.1\r\nHost: x\r\n").unwrap();
    // (kithd takes connections in order: once it has answered one made after it, it has this one. It reads what
    // was sent on it a moment later.)
    let mut after = connect(&dir);
    after
        .write_all(b"GET /v1/resources HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    after.read_to_string(&mut String::new()).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let mut told = |wait: Duration| {
        Command::new("kill").arg(kithd.id().to_string()).status().unwrap();
        let until = Instant::now() + wait;
        loop {
            match kithd.try_wait().unwrap() {
                Some(ended) => return Some(ended),
                None if Instant::now() > until => return None,
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    };
    let first = told(Duration::from_secs(2));
    // (A second is what is promised; a loaded machine is given five.)
    let second = told(Duration::from_secs(5));
    let _ = kithd.kill();
    let _ = kithd.wait();
    let mut said = String::new();
    kithd.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert_eq!(first, None, "its stop was not held, so this shows nothing: {said}");
    assert_eq!(second.and_then(|ended| ended.code()), Some(1), "{said}");
    assert!(said.contains("told to stop twice"), "{said}");
}

/// A request left half sent on kithd's socket does not hold its stop, and one it is answering
/// when it is told to stop is answered whole.
#[test]
fn a_held_request_does_not_hold_a_stop() {
    use std::io::Write;
    let mut daemon = Daemon::start("held-request");
    settled(&daemon);
    let g = watch_request(&daemon, "")["generation"].as_u64().unwrap();
    let mut held = connect(&daemon.dir);
    held.write_all(b"GET /v1/resources HTTP/1.1\r\nHost: x\r\n").unwrap();
    // The watch is sent, and the stop only once kithd has answered a request sent after it:
    // kithd takes connections in order, so by then it holds the watch. (A stop sent after a
    // fixed wait could reach kithd first on a loaded machine, and the watch never be answered.)
    let watch = watch_send(&daemon, &format!("?after={g}&wait=20"));
    watch_request(&daemon, "");
    Command::new("kill")
        .arg(daemon.child.id().to_string())
        .status()
        .unwrap();
    let (answered, told) = (watch_read(watch), Instant::now());
    assert_eq!(answered["generation"], g, "{answered}");
    // (Three seconds is what it waits; a loaded machine is given eight.)
    let ended = loop {
        match daemon.child.try_wait().unwrap() {
            Some(ended) => break Some(ended),
            None if told.elapsed() > Duration::from_secs(8) => break None,
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    if ended.is_none() {
        let _ = daemon.child.kill();
    }
    assert!(
        ended.is_some_and(|ended| ended.success()),
        "kithd waited for a request that was never finished: {ended:?}"
    );
}

/// A long alias can fail to connect even though removing it would unlink a live listener.
#[test]
fn too_long_a_socket_alias_leaves_the_listener_alone() {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    let dir = Path::new("/tmp").join(unique("socket-alias"));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("é");
    let listener = UnixListener::bind(&path).unwrap();
    let alias = format!("{}é", "./".repeat(53));
    assert_eq!(alias.len(), 108);
    let out = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(&dir)
        .args(["--state", "state", "--registry-port", "0", "--socket", &alias])
        .output()
        .unwrap();
    let reachable = UnixStream::connect(&path).is_ok();
    let created = dir.join("state").exists();
    drop(listener);
    std::fs::remove_dir_all(dir).unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(reachable, "lost the original listener: {said}");
    assert!(!created, "created state before rejecting the socket: {said}");
    for part in [alias.as_str(), "108 bytes", "107 at most", "--socket ./kithd.sock"] {
        assert!(said.contains(part), "no `{part}`: {said}");
    }
}

/// A daemon serves from a folder whose path is longer than a Unix socket path may be (a builder
/// worktree's TMPDIR is): its socket is still made, and a `kith` reaches it.
#[test]
fn a_daemon_answers_under_a_path_longer_than_a_socket_holds() {
    let prefix = "a_daemon_answers_under_a_long_path_";
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let padding = 160usize.saturating_sub(base.as_os_str().len() + 1 + prefix.len());
    let daemon = Daemon::start(&format!("{prefix}{}", "p".repeat(padding)));
    assert!(daemon.dir.as_os_str().len() > 150, "{}", daemon.dir.display());
    daemon.ok(&["get", "node"]);
    let _held = connect(&daemon.dir);
}

#[test]
fn api_through_the_cli() {
    let mut daemon = Daemon::start("api");
    assert_eq!(
        daemon.apply(CONFIG),
        "ConfigMap/default/settings created (revision 1)\n"
    );
    assert_eq!(
        daemon.apply(CONFIG),
        "ConfigMap/default/settings unchanged (revision 1)\n"
    );

    // diff is a dry run on the daemon: it reports and changes nothing.
    let changed = CONFIG.replace("hello", "hi");
    std::fs::write(daemon.dir.join("changed.yaml"), &changed).unwrap();
    let (code, out, _) = daemon.kith(&["diff", "-f", "changed.yaml"]);
    assert_eq!(code, 1);
    assert!(out.contains("-    greeting: hello\n+    greeting: hi\n"), "{out}");
    assert!(
        daemon
            .ok(&["get", "ConfigMap/settings", "-o", "yaml"])
            .contains("greeting: hello")
    );

    assert!(daemon.apply(&changed).contains("updated (revision 2)"));
    assert_eq!(daemon.ok(&["history", "ConfigMap/settings"]).lines().count(), 3);
    assert!(
        daemon
            .ok(&["rollback", "ConfigMap/settings", "--to", "1"])
            .contains("now revision 3")
    );
    assert!(
        daemon
            .ok(&["get", "ConfigMap", "settings", "-o", "yaml"])
            .contains("greeting: hello")
    );
    assert!(daemon.ok(&["get"]).contains("ConfigMap  default    settings  3"));

    // Errors come back as the store's own messages, with exit code 2.
    let stale = CONFIG.replace("name: settings", "name: settings\n  revision: 1");
    std::fs::write(daemon.dir.join("stale.yaml"), stale).unwrap();
    let (code, _, err) = daemon.kith(&["apply", "-f", "stale.yaml"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("error: ") && err.contains("revision"), "{err}");
    let (code, _, err) = daemon.kith(&["get", "ConfigMap/nope"]);
    assert_eq!((code, err.as_str()), (2, "error: ConfigMap/default/nope not found\n"));
    // One bad resource and the whole apply is refused.
    let two = format!(
        "{}---\n{}",
        CONFIG.replace("settings", "other"),
        CONFIG.replace("name: settings", "name: settings\n  revision: 1")
    );
    std::fs::write(daemon.dir.join("two.yaml"), two).unwrap();
    assert_eq!(daemon.kith(&["apply", "-f", "two.yaml"]).0, 2);
    assert_eq!(daemon.kith(&["get", "ConfigMap/other"]).0, 2);

    assert_eq!(
        daemon.ok(&["delete", "ConfigMap/settings"]),
        "ConfigMap/default/settings deleted\n"
    );
    assert_eq!(daemon.ok(&["get"]).lines().count(), 1);

    // A second kithd on the same socket refuses to start; the socket is the owner's alone.
    let second = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(&daemon.dir)
        .args(["--state", "state", "--socket", "kithd.sock"])
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already serving"));
    // So does one on another socket but the same state: it says who has it instead of waiting.
    let second = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(&daemon.dir)
        .args(["--state", "state", "--socket", "other.sock"])
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("is in use by another kithd"));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(daemon.dir.join("kithd.sock"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // Without a daemon the CLI says what to do; the next kithd has what the last one was given.
    daemon.apply(CONFIG);
    daemon.stop();
    assert!(!daemon.dir.join("kithd.sock").exists(), "the socket is removed on exit");
    let (code, _, err) = daemon.kith(&["get"]);
    assert_eq!(code, 2);
    assert!(err.contains("cannot reach kithd") && err.contains("--store"), "{err}");
    daemon.restart();
    assert!(daemon.ok(&["get"]).contains("settings"));

    // The store of a kithd from before replication is brought in, once.
    daemon.stop();
    let state = daemon.dir.join("state");
    std::fs::remove_dir_all(state.join("raft")).unwrap();
    let old = state.join("store.json");
    std::fs::write(daemon.dir.join("old.yaml"), CONFIG.replace("settings", "from-before")).unwrap();
    daemon.ok(&["--store", old.to_str().unwrap(), "apply", "-f", "old.yaml"]);
    daemon.restart();
    assert!(daemon.ok(&["get"]).contains("from-before"));
    assert!(!old.exists() && state.join("store.json.imported").exists());
}

#[test]
fn workloads_run() {
    if std::env::var_os("KITH_E2E").is_none() {
        eprintln!("skipped: set KITH_E2E=1 (needs network and a delegated cgroup)");
        return;
    }
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    let mut daemon = Daemon::start("workloads");
    let workload = |name: &str, script: &str, policy: &str| {
        format!(
            "{CONFIG}---
apiVersion: kith.dev/v1
kind: Workload
metadata:
  name: {name}
spec:
  replicas: 2
  template:
    restartPolicy: {policy}
    containers:
      - name: main
        image: {image}
        command: [sh, -c, '{script}']
        env:
          - name: GREETING
            configMap: {{ name: settings, key: greeting }}
        resources: {{ memory: 32Mi, cpu: 250m }}
"
        )
    };

    let (hello_name, flaky_name, once_name, broken_name) =
        (unique("hello"), unique("flaky"), unique("once"), unique("broken"));
    // Apply: both replicas come up, with the ConfigMap value in their environment.
    daemon.apply(&workload(
        &hello_name,
        "echo $GREETING from $(hostname); sleep 300",
        "always",
    ));
    wait_for("hello to be ready", || {
        daemon.status(&format!("Workload/{hello_name}"))["ready"] == 2
    });
    let logs = daemon.dir.join("state/logs");
    let log = |id: &str| std::fs::read_to_string(logs.join(format!("{id}.out"))).unwrap_or_default();
    wait_for("the output of each container", || {
        ["0", "1"].iter().all(|replica| {
            let id = format!("w_default_{hello_name}_{replica}_main");
            log(&id).contains(&format!("hello from {id}"))
        })
    });
    assert!(daemon.ok(&["get", "Workload"]).contains("2/2 ready"));

    // Scaling up adds a replica and leaves the running ones alone.
    let hello = workload(&hello_name, "echo $GREETING from $(hostname); sleep 300", "always");
    daemon.apply(&hello.replace("replicas: 2", "replicas: 3"));
    wait_for("the third replica", || {
        daemon.status(&format!("Workload/{hello_name}"))["ready"] == 3
    });
    assert_eq!(
        log(&format!("w_default_{hello_name}_0_main")).lines().count(),
        1,
        "replica 0 was not restarted"
    );
    daemon.apply(&hello);
    wait_for("the third replica to go", || {
        daemon.status(&format!("Workload/{hello_name}"))["replicas"] == 2
    });
    // Stopped containers are collected, not left as zombies of kithd.
    daemon.leaves_no_zombies();

    // A container that exits is restarted, and the status says so.
    daemon.apply(&workload(&flaky_name, "sleep 1; exit 3", "always"));
    wait_for("flaky to be restarted", || {
        let status = daemon.status(&format!("Workload/{flaky_name}"));
        status["containers"][0]["restarts"].as_u64() >= Some(1) && status["containers"][0]["exitCode"] == 3
    });
    // A changed Workload replaces its containers.
    daemon.apply(&workload(&hello_name, "echo changed; sleep 300", "always"));
    wait_for("the new revision to run", || {
        log(&format!("w_default_{hello_name}_0_main")).contains("changed")
    });

    // restartPolicy Never: it runs once.
    daemon.apply(&workload(&once_name, "exit 0", "never"));
    wait_for("once to finish", || {
        daemon.status(&format!("Workload/{once_name}"))["containers"][1]["state"] == "exited"
    });
    assert_eq!(
        daemon.status(&format!("Workload/{once_name}"))["containers"][0]["restarts"],
        0
    );

    // A Workload that cannot start says why.
    daemon
        .apply(&workload(&broken_name, "true", "always").replace(&image, "mirror.gcr.io/library/busybox:no-such-tag"));
    wait_for("broken to report", || {
        daemon.status(&format!("Workload/{broken_name}"))["containers"][0]["state"] == "failed"
    });
    assert!(daemon.status(&format!("Workload/{broken_name}"))["containers"][0]["message"].is_string());

    // Delete: its containers go away, the others stay.
    let running = daemon.dir.join("state/runtime/state");
    let count = |prefix: &str| {
        let entries = std::fs::read_dir(&running).unwrap().flatten();
        entries
            .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
            .count()
    };
    assert_eq!(count(&format!("w_default_{hello_name}_")), 2);
    daemon.ok(&["delete", &format!("Workload/{hello_name}")]);
    wait_for("hello's containers to stop", || {
        count(&format!("w_default_{hello_name}_")) == 0
    });

    // Stopping kithd stops everything it started.
    daemon.stop();
    assert_eq!(count(""), 0, "no container outlives kithd");
}

/// Under a Cluster's rule (`spec.images`) an image that no key of the rule signed is not
/// run, though its template names no key; with the rule gone it runs.
#[test]
fn image_rules_refuse_an_image_no_rule_key_signed() {
    if !e2e() {
        return;
    }
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    let daemon = Daemon::start("imagerules");
    // (A key's shape, and no one's key: nothing is signed by it.)
    let key = format!("MCowBQYDK2VwAyEA{}=", "A".repeat(43));
    let cluster = |images: &str| {
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec:\n  images: {images}\n")
    };
    daemon.apply(&cluster(&format!("[{{ signedBy: [{key}] }}]")));
    let plain_name = unique("plain");
    let workload = format!(
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {plain_name} }}\nspec:\n  template:\n    containers:\n      \
         - {{ name: main, image: '{image}', command: [sleep, '300'], resources: {{ memory: 32Mi, cpu: 250m }} }}\n"
    );
    daemon.apply(&workload);
    let container = || daemon.status(&format!("Workload/{plain_name}"))["containers"][0].clone();
    wait_for("the unsigned image to be refused", || container()["state"] == "failed");
    let message = container()["message"].as_str().unwrap_or_default().to_string();
    assert!(
        message.contains("is not signed by a key its template or the Cluster's rule for it names"),
        "{message}"
    );
    // The rule gone: the same Workload runs.
    daemon.apply(&cluster("[]"));
    wait_for("the image to run with no rule", || {
        daemon.status(&format!("Workload/{plain_name}"))["ready"] == 1
    });
}

/// README.md's first run, as it is written: every `kithd` and `kith` line of its steps
/// is run, in a directory with nothing in it and as whoever runs the tests, and what a
/// step says you should see is looked for in what came out (`…` stands for anything).
#[test]
fn readme_first_run_is_what_happens() {
    if !e2e() {
        return;
    }
    // (What the page asks of the machine besides the toolchain.)
    let scope = ["--user", "--scope", "--quiet"];
    let session = Command::new("systemd-run").args(scope).arg("true").status();
    if !session.is_ok_and(|status| status.success()) {
        eprintln!("skipped: the first run needs a systemd user session (`systemd-run --user --scope true` fails here)");
        return;
    }
    let readme = include_str!("../../../README.md");
    let part = readme
        .split("\n## First run\n")
        .nth(1)
        .expect("README.md has a First run");
    let mut pieces = part.split("\n## ").next().unwrap().split("You should see `");
    let (mut before, mut steps) = (pieces.next().unwrap(), Vec::new());
    for piece in pieces {
        let (seen, rest) = piece.split_once('`').expect("what is seen ends");
        let block = before.rsplit("```sh\n").next().unwrap().split("```").next().unwrap();
        steps.push((block.lines().map(str::trim).collect::<Vec<_>>(), seen));
        before = rest;
    }
    assert_eq!(
        steps.len(),
        7,
        "the first run has other steps than this test knows: {steps:?}"
    );
    for (_, seen) in &steps {
        let said = seen.split('…').any(|part| part.len() >= 4);
        assert!(said, "`{seen}` says nothing that can be looked for");
    }
    let built = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "-p", "kith-cli", "--features", "remote"])
        .status()
        .unwrap();
    assert!(built.success());
    let (kithd, root) = (
        Path::new(env!("CARGO_BIN_EXE_kithd")),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    );
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("first-run");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // (By this process's fd of the folder, as in `connect`: `kith` runs in another folder, so the socket's name has to
    // be whole, and the target folder's may be longer than a Unix socket's can be.)
    let folder = std::fs::File::open(&dir).unwrap();
    let fd = std::os::fd::AsRawFd::as_raw_fd(&folder);
    let socket = format!("/proc/{}/fd/{fd}/kithd.sock", std::process::id());
    let kith = |args: &[&str]| {
        let mut command = Command::new(kithd.with_file_name("kith"));
        command
            .args(args)
            .current_dir(&root)
            .env("KITH_SOCKET", &socket)
            .env_remove("KITH_STORE");
        command
    };
    let is = |said: &str, seen: &str| {
        let mut rest = said;
        seen.split('…')
            .all(|part| rest.find(part).map(|at| rest = &rest[at + part.len()..]).is_some())
    };
    let mut daemon = None;
    for (lines, seen) in steps {
        for line in lines {
            let words: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
            let mut said = String::new();
            match words.as_slice() {
                // (Where the page's kithd keeps its socket and state is this user's own: here, the directory.)
                // (`systemd-run --scope`, and `env`, become what they run: the child is kithd itself.)
                ["systemd-run", "--user", "--scope", "--quiet", "kithd", "&"] => {
                    let log = std::fs::File::create(dir.join("kithd.log")).unwrap();
                    let mut command = Command::new("systemd-run");
                    // (With a folder in memory of its own, or it would clear away what a kithd of this user's
                    // keeps there. Told to kithd alone: systemd-run finds the user's session by the real one.)
                    if let Some((name, own)) = memory::own(&dir) {
                        command.args(scope).arg("env").arg(format!("{name}={}", own.display()));
                    } else {
                        command.args(scope);
                    }
                    let state = ["--state", "state", "--registry-port", "0", "--socket"];
                    command.arg(kithd).current_dir(&dir).args(state);
                    // (With a folder before it, as the page's socket has.)
                    let child = command
                        .arg("./kithd.sock")
                        .stdin(Stdio::null())
                        .stderr(log)
                        .spawn()
                        .unwrap();
                    daemon = Some(Daemon {
                        runtime: None,
                        child,
                        dir: dir.clone(),
                        args: &[],
                        kith: kithd.with_file_name("kith"),
                    });
                    wait_for("kithd to say what the page says", || {
                        said = std::fs::read_to_string(dir.join("kithd.log")).unwrap();
                        is(&said, seen)
                    });
                }
                // (It serves until it is stopped: its address is all that is waited for.)
                ["kith", "ui"] => {
                    use std::io::BufRead;
                    let mut ui = kith(&["ui"]).stdout(Stdio::piped()).spawn().unwrap();
                    let lines = std::io::BufReader::new(ui.stdout.take().unwrap()).lines();
                    // (Read aside, so that a `kith ui` that never says it is given up on and ended.)
                    let (tell, told) = std::sync::mpsc::channel();
                    std::thread::spawn(move || lines.map_while(Result::ok).all(|line| tell.send(line).is_ok()));
                    while !is(&said, seen) {
                        match told.recv_timeout(Duration::from_secs(30)) {
                            Ok(line) => said += &line,
                            Err(_) => break,
                        }
                    }
                    ui.kill().unwrap();
                    let _ = ui.wait();
                }
                ["kith", args @ ..] => wait_for(&format!("`{line}` to say `{seen}`"), || {
                    let out = kith(args).output().unwrap();
                    said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
                    is(&said, seen)
                }),
                // (Building and the path: what `cargo test` did, and where the two are.)
                ["cargo", "build", "--release"] | ["export", _] | [] => continue,
                _ => panic!("the first run has a line this test does not run: {line}"),
            }
            assert!(is(&said, seen), "`{line}` said:\n{said}\nnot: {seen}");
        }
    }
    assert!(daemon.is_some(), "the first run never started kithd");
}

fn e2e() -> bool {
    let asked = std::env::var_os("KITH_E2E").is_some();
    if !asked {
        eprintln!("skipped: set KITH_E2E=1 to run");
    }
    asked
}

/// A Workload or Job whose one unit is an exec unit running `script` with the host's sh.
fn exec(kind: &str, name: &str, script: &str, rest: &str) -> String {
    format!(
        "apiVersion: kith.dev/v1
kind: {kind}
metadata:
  name: {name}
spec:
{rest}  template:
    restartPolicy: never
    exec:
      - name: main
        command: [sh, -c, '{script}']
"
    )
}

#[test]
fn logs_and_follow() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("logs");
    let talk_name = unique("talk");
    daemon.apply(&exec(
        "Workload",
        &talk_name,
        "echo one; echo two; echo oops >&2; sleep 2; echo three",
        "",
    ));
    // -f prints what is there, then what arrives, and ends when the unit has.
    assert_eq!(
        daemon.ok(&["logs", &format!("Workload/{talk_name}"), "-f"]),
        "one\ntwo\nthree\n"
    );
    assert_eq!(daemon.ok(&["logs", "Workload", &talk_name]), "one\ntwo\nthree\n");
    assert_eq!(
        daemon.ok(&["logs", &format!("Workload/{talk_name}"), "--tail", "1"]),
        "three\n"
    );
    assert_eq!(
        daemon.ok(&["logs", &format!("Workload/{talk_name}"), "--unit", "main", "--stderr"]),
        "oops\n"
    );
    assert_eq!(daemon.ok(&["logs", &format!("Workload/{talk_name}"), "--previous"]), "");

    // The file is found from the stored Workload, never from what was asked for.
    let (code, _, err) = daemon.kith(&["logs", &format!("Workload/{talk_name}"), "--unit", "../../store.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("has no unit `../../store.json`"), "{err}");
    assert!(
        daemon
            .kith(&["logs", &format!("Workload/{talk_name}"), "--replica", "3"])
            .2
            .contains("no replica 3")
    );
    daemon.apply(CONFIG);
    assert!(
        daemon
            .kith(&["logs", "ConfigMap/settings"])
            .2
            .contains("a ConfigMap runs nothing")
    );
    assert!(daemon.kith(&["logs", "Workload/nope"]).2.contains("not found"));
    let (code, _, err) = daemon.kith(&["--store", "s.json", "logs", &format!("Workload/{talk_name}")]);
    assert_eq!(
        (code, err.as_str()),
        (2, "error: logs are kept by kithd: leave out --store\n")
    );
}

#[test]
fn logs_are_capped_and_removed() {
    if !e2e() {
        return;
    }
    const CAP: u64 = 4096;
    let daemon = Daemon::start_with("logcap", &["--log-cap", "4096"]);
    // About 10 kB a second, for as long as it lives.
    let noisy = unique("noisy");
    let line = "x".repeat(99);
    daemon.apply(&exec(
        "Workload",
        &noisy,
        &format!("while true; do echo {line}; sleep 0.01; done"),
        "",
    ));
    let logs = daemon.dir.join("state/logs");
    let size = |name: &str| std::fs::metadata(logs.join(name)).map_or(0, |meta| meta.len());
    // Nothing pokes the controller here: its own tick (10 s) has to notice.
    wait_for("the log to be moved aside", || {
        size(&format!("w_default_{noisy}_0_main.out.1")) > CAP
    });
    // From then on the live file starts over every tick: it shrinks again and again, and is
    // never more than a tick's output (10 s at 10 kB/s, with room for a slow machine) above the cap.
    let tick_of_output = 10 * 10_000 * 2;
    let (mut before, mut shrank) = (size(&format!("w_default_{noisy}_0_main.out")), 0);
    wait_for("the log to start over twice more", || {
        let now = size(&format!("w_default_{noisy}_0_main.out"));
        assert!(now < CAP + tick_of_output, "the log grew to {now} bytes");
        shrank += u32::from(now < before);
        before = now;
        shrank >= 2
    });
    assert!(
        daemon
            .ok(&["logs", &format!("Workload/{noisy}"), "--previous", "--tail", "1"])
            .contains(&line)
    );

    // Deleting the Workload removes its logs, old copy included.
    daemon.ok(&["delete", &format!("Workload/{noisy}")]);
    wait_for("the logs to be removed", || {
        let files = std::fs::read_dir(&logs).unwrap().flatten();
        files.count() == 0
    });
}

/// `kith image scan` asks the node (here, the one this kithd is) and does not pull: an image it does not
/// have is said not to be there, and a name that is no image is refused before any look.
#[test]
fn scan_of_an_image_the_node_does_not_have_says_so_and_pulls_nothing() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("scan_not_here");
    let (code, out, err) = daemon.kith(&["image", "scan", "registry.invalid/none:1", "--node", "alpha"]);
    assert_eq!((code, out.as_str()), (2, ""), "{err}");
    assert!(
        err.contains("registry.invalid/none:1 is not on node alpha") && err.contains("nothing is pulled"),
        "{err}"
    );
    // (No pull: the store has no such image, nor a ref note of one.)
    for kept in ["images", "refs"] {
        let names = std::fs::read_dir(daemon.dir.join("state/runtime").join(kept)).unwrap();
        let names: Vec<_> = names
            .map(|e| e.unwrap().file_name())
            .filter(|n| !n.to_string_lossy().starts_with('.'))
            .collect();
        assert!(names.is_empty(), "{kept}: {names:?}");
    }
    let (code, _, err) = daemon.kith(&["image", "scan", "not an image", "--node", "alpha"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("not an image reference"), "{err}");
    // A node that is not this one, in a kithd with no cluster... is this one (one node, whatever it is called).
    let (_, _, err) = daemon.kith(&["image", "scan", "registry.invalid/none:1", "--node", "elsewhere"]);
    assert!(err.contains("is not on node elsewhere"), "{err}");
}

#[test]
fn node_workload_runs_one_copy_alone() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("nodewl");
    let agent_name = unique("agent");
    let agent = |selector: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: NodeWorkload\nmetadata: {{ name: {agent_name} }}\nspec:\n  {selector}\n  template:\n    \
             exec: [{{ name: run, command: [sh, -c, 'echo up; exec sleep 300'] }}]\n"
        )
    };
    daemon.apply(&agent("selector: {}"));
    wait_for("the copy", || {
        daemon.status(&format!("NodeWorkload/{agent_name}"))["ready"] == 1
    });
    assert!(daemon.ok(&["get", "nodeworkload"]).contains("1/1 ready"));
    wait_for("the copy's output", || {
        daemon.log(&format!("n_default_{agent_name}_0_run")) == "up\n"
    });
    // `kith logs` finds copy 0 though no scheduler numbered it.
    assert_eq!(daemon.ok(&["logs", &format!("nodeworkload/{agent_name}")]), "up\n");
    // Nothing here has the labels a selector asks for.
    daemon.apply(&agent("selector: { role: edge }"));
    wait_for("the copy to stop", || {
        daemon.status(&format!("NodeWorkload/{agent_name}"))["replicas"] == 0
    });
    assert_eq!(daemon.status(&format!("NodeWorkload/{agent_name}"))["ready"], 0);
}

/// What a node's owner turned off where its kithd is started is not run there, whoever
/// applied it and whatever the store says, and its status says which word turned it off.
#[test]
fn node_policy_refuses_what_the_node_turned_off() {
    // A word that is no word of the policy: the start is refused, with the word named.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("policy-wrong");
    std::fs::create_dir_all(&dir).unwrap();
    let wrong = [
        "--state",
        "state",
        "--registry-port",
        "0",
        "--socket",
        "kithd.sock",
        "--node-policy",
        "hardned",
    ];
    let ended = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(&dir)
        .args(wrong)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&ended.stderr);
    assert!(!ended.status.success() && !dir.join("kithd.sock").exists(), "{said}");
    assert!(said.contains("'hardned' is not a word of the policy"), "{said}");
    // Without a delegated cgroup kithd runs no workloads ("workloads will not run"), so nothing of
    // the Workload's status appears.
    if kith_runtime::skip_without_cgroup() {
        return;
    }
    let daemon = Daemon::start_with("policy", &["--node-policy", "no-exec-units"]);
    let tool = unique("tool");
    daemon.apply(&exec("Workload", &tool, "echo ran", ""));
    wait_for("the Workload to say this node's policy refuses it", || {
        let notes = daemon.status(&format!("workload/{tool}"))["notes"].to_string();
        notes.contains("execUnits is off") && notes.contains("--node-policy exec-units")
    });
    let status = daemon.status(&format!("workload/{tool}"));
    assert!(
        status["containers"].as_array().is_none_or(|units| units.is_empty()),
        "{status}"
    );
    assert_eq!(daemon.log(&format!("w_default_{tool}_0_main")), "", "nothing of it ran");
}

#[test]
fn exec_units_run() {
    if !e2e() {
        return;
    }
    let mut daemon = Daemon::start("exec");
    let (tool, forker) = (unique("tool"), unique("forker"));
    daemon.apply(&format!(
        "{CONFIG}---
apiVersion: kith.dev/v1
kind: Workload
metadata:
  name: {tool}
spec:
  template:
    exec:
      - name: run
        command: [sh, -c, 'sleep 300 & echo $GREETING $$ $!; cat /proc/self/cgroup; wait']
        env:
          - name: GREETING
            configMap: {{ name: settings, key: greeting }}
        resources: {{ memory: 32Mi, cpu: 250m }}
      - name: missing
        command: [/no/such/tool]
"
    ));
    wait_for("the exec unit's output", || {
        daemon.log(&format!("w_default_{tool}_0_run")).lines().count() >= 2
    });
    let out = daemon.log(&format!("w_default_{tool}_0_run"));
    let mut lines = out.lines();
    // A process of this host: its pids are real ones here.
    let first: Vec<&str> = lines.next().unwrap().split(' ').collect();
    let (pid, child) = (first[1], first[2]);
    assert_eq!(first[0], "hello");
    let alive = |pid: &str| Path::new("/proc").join(pid).exists();
    assert!(alive(pid) && alive(child));
    // In its own cgroup, with the limits asked for.
    let cgroup = lines.next().unwrap().strip_prefix("0::").unwrap();
    assert!(cgroup.ends_with(&format!("/kith-w_default_{tool}_0_run")), "{cgroup}");
    let cgroup = Path::new("/sys/fs/cgroup").join(cgroup.trim_start_matches('/'));
    let read = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap();
    assert_eq!(read("memory.max").trim(), (32 << 20).to_string());
    assert_eq!(read("memory.swap.max").trim(), "0");
    assert_eq!(read("cpu.max").trim(), "25000 100000");
    assert_eq!(read("pids.max").trim(), "4096");
    let members = read("cgroup.procs");
    assert!(
        members.lines().any(|p| p == pid) && members.lines().any(|p| p == child),
        "{members}"
    );

    // A command that cannot start is an exit like any other: reported, retried.
    wait_for("the missing tool to be reported", || {
        let status = daemon.status(&format!("Workload/{tool}"));
        status["containers"][0]["exitCode"] == 127 && status["containers"][0]["restarts"].as_u64() >= Some(1)
    });
    let err = std::fs::read_to_string(daemon.dir.join(format!("state/logs/w_default_{tool}_0_missing.err"))).unwrap();
    assert!(err.contains("/no/such/tool"), "{err}");

    // It is supervised: killed, it comes back.
    Command::new("kill").args(["-9", pid]).status().unwrap();
    wait_for("the exec unit to be restarted", || {
        daemon.status(&format!("Workload/{tool}"))["containers"][1]["restarts"].as_u64() >= Some(1)
            && daemon.status(&format!("Workload/{tool}"))["containers"][1]["state"] == "running"
    });
    // ...and what it had forked went with it, not on as an orphan.
    wait_for("the unit's child to be gone", || !alive(child));

    // Stopping kithd stops exec units too, children and cgroup included.
    // (It runs before it has written its two lines, under those of the first.)
    wait_for("the second run's output", || {
        daemon.log(&format!("w_default_{tool}_0_run")).lines().count() >= 4
    });
    let out = daemon.log(&format!("w_default_{tool}_0_run"));
    let second: Vec<&str> = out.lines().rev().nth(1).unwrap().split(' ').collect();
    assert!(alive(second[1]) && alive(second[2]));
    // Children that end while the unit lives on are collected too, not left as zombies of kithd.
    daemon.apply(&exec("Workload", &forker, "(sleep 0.2 &) ; echo forked; sleep 300", ""));
    wait_for("forker to run", || {
        daemon.log(&format!("w_default_{forker}_0_main")) == "forked\n"
    });
    std::thread::sleep(Duration::from_millis(600));
    daemon.leaves_no_zombies();
    daemon.stop();
    // (kithd is gone; what it had not collected yet is init's to collect, any moment now.)
    wait_for("the unit and its child to be gone", || {
        !alive(second[1]) && !alive(second[2])
    });
    assert!(!cgroup.exists(), "the cgroup is removed");
}

#[test]
fn jobs_run_to_completion() {
    if !e2e() {
        return;
    }
    let mut daemon = Daemon::start("jobs");
    fn state(daemon: &Daemon, name: &str) -> serde_json::Value {
        daemon.status(&format!("Job/{name}"))["state"].clone()
    }

    // Three runs, two at a time.
    let boxed_name = unique("boxed");
    let (ok_name, flaky_name, bad_name, twins_name, slow_name) = (
        unique("ok"),
        unique("flaky"),
        unique("bad"),
        unique("twins"),
        unique("slow"),
    );
    daemon.apply(&exec(
        "Job",
        &ok_name,
        "echo run",
        "  completions: 3\n  parallelism: 2\n",
    ));
    wait_for("ok to finish", || state(&daemon, &ok_name) == "succeeded");
    let status = daemon.status(&format!("Job/{ok_name}"));
    assert_eq!(
        (&status["state"], &status["succeeded"], &status["failed"]),
        (&"succeeded".into(), &3.into(), &0.into())
    );
    for run in 0..3 {
        assert_eq!(daemon.log(&format!("j_default_{ok_name}_{run}_main")), "run\n");
    }
    assert_eq!(
        daemon.ok(&["logs", &format!("Job/{ok_name}"), "--replica", "2"]),
        "run\n"
    );
    assert!(daemon.ok(&["get", "Job"]).contains("succeeded"));

    // Failed runs are retried, up to `retries` of them.
    let counter = daemon.dir.join("n");
    let count = counter.display();
    let flaky = format!("n=$(cat {count} 2>/dev/null || echo 0); echo $((n+1)) > {count}; [ $n -ge 2 ]");
    daemon.apply(&exec("Job", &flaky_name, &flaky, "  retries: 2\n"));
    wait_for("flaky to finish", || state(&daemon, &flaky_name) == "succeeded");
    let status = daemon.status(&format!("Job/{flaky_name}"));
    assert_eq!(
        (&status["state"], &status["failed"]),
        (&"succeeded".into(), &2.into()),
        "{status}"
    );

    // One failure too many and the Job has failed, saying why.
    daemon.apply(&exec("Job", &bad_name, "echo try; exit 7", "  retries: 1\n"));
    wait_for("bad to fail", || state(&daemon, &bad_name) == "failed");
    let status = daemon.status(&format!("Job/{bad_name}"));
    assert_eq!(status["failed"], 2);
    assert_eq!(status["message"], "run 0, main: exited with code 7");
    assert_eq!(daemon.log(&format!("j_default_{bad_name}_0_main")), "try\ntry\n");
    assert!(
        daemon
            .ok(&["get", &format!("Job/{bad_name}"), "-o", "table"])
            .contains("failed: run 0, main: exited with code 7")
    );

    // A Job with nothing that can run says so instead of running forever.
    let twins = exec("Job", &twins_name, "true", "").replace("name: main", "name: a_b");
    daemon.apply(&twins);
    wait_for("twins to fail", || state(&daemon, &twins_name) == "failed");
    assert_eq!(
        daemon.status(&format!("Job/{twins_name}"))["message"],
        "the template has nothing that can run"
    );

    // A Job that takes too long is stopped. (The time is checked on the controller's tick; applying wakes it.)
    daemon.apply(&exec("Job", &slow_name, "sleep 300", "  timeoutSeconds: 1\n"));
    wait_for("slow to time out", || {
        daemon.apply(CONFIG);
        state(&daemon, &slow_name) == "failed"
    });
    assert_eq!(
        daemon.status(&format!("Job/{slow_name}"))["message"],
        "not finished after 1 s"
    );
    assert_eq!(
        daemon.status(&format!("Job/{slow_name}"))["containers"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // A restarted kithd does not run finished Jobs again.
    daemon.restart();
    daemon.apply(CONFIG);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(daemon.log(&format!("j_default_{ok_name}_0_main")), "run\n");
    assert_eq!(daemon.log(&format!("j_default_{bad_name}_0_main")), "try\ntry\n");
    assert_eq!(state(&daemon, &ok_name), "succeeded");
    assert_eq!(state(&daemon, &bad_name), "failed");

    // A changed Job is a new Job: it runs again.
    daemon.apply(&exec("Job", &bad_name, "echo better", "  retries: 1\n"));
    wait_for("bad to succeed", || state(&daemon, &bad_name) == "succeeded");
    assert_eq!(
        daemon.log(&format!("j_default_{bad_name}_0_main")),
        "try\ntry\nbetter\n"
    );

    // Jobs run containers as well.
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Job
metadata:
  name: {boxed_name}
spec:
  template:
    containers:
      - name: main
        image: {image}
        command: [sh, -c, 'echo from $(hostname)']
"
    ));
    wait_for("boxed to finish", || state(&daemon, &boxed_name) == "succeeded");
    assert_eq!(
        daemon.log(&format!("j_default_{boxed_name}_0_main")),
        format!("from j_default_{boxed_name}_0_main\n")
    );
}

/// `GET /v1/watch` over the raw socket: (status line, JSON body).
fn watch_request(daemon: &Daemon, query: &str) -> serde_json::Value {
    watch_read(watch_send(daemon, query))
}

fn watch_send(daemon: &Daemon, query: &str) -> std::os::unix::net::UnixStream {
    use std::io::Write;
    let mut stream = connect(&daemon.dir);
    write!(
        stream,
        "GET /v1/watch{query} HTTP/1.1\r\nHost: kithd\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    stream
}

fn watch_read(mut stream: std::os::unix::net::UnixStream) -> serde_json::Value {
    use std::io::Read;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    serde_json::from_str(body).unwrap()
}

/// Each format mark advances the watch generation even on a single
/// node. Finish the initial upgrade before measuring an idle store.
fn settled(daemon: &Daemon) {
    let format = format!("store format: {}", kith_store::FORMAT);
    wait_for("the last store format mark", || {
        daemon.ok(&["node", "status"]).lines().any(|line| line == format)
    });
}

#[test]
fn watch_reports_changes() {
    let daemon = Daemon::start("watch");
    settled(&daemon);
    daemon.apply(CONFIG);
    let now = watch_request(&daemon, "");
    let g = now["generation"].as_u64().unwrap();
    assert_eq!(now["resources"].as_array().unwrap().len(), 1);

    // A generation other than the current one (older, or from before a restart) answers at once.
    let t = Instant::now();
    assert_eq!(
        watch_request(&daemon, &format!("?after={}&wait=20", g - 1))["generation"],
        g
    );
    assert_eq!(
        watch_request(&daemon, &format!("?after={}&wait=20", g + 1))["generation"],
        g
    );
    // Nothing changes: the wait runs out and the same state comes back.
    let quiet = watch_request(&daemon, &format!("?after={g}&wait=1"));
    assert_eq!(quiet["generation"], g);
    assert!(t.elapsed() >= Duration::from_secs(1) && t.elapsed() < Duration::from_secs(10));
    // The kind filter applies.
    let other = watch_request(&daemon, "?kind=Secret");
    assert_eq!(other["resources"].as_array().unwrap().len(), 0);

    // A change wakes a waiting request long before its wait is up.
    let t = Instant::now();
    let waiting = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| watch_request(&daemon, &format!("?after={g}&wait=20")));
        std::thread::sleep(Duration::from_millis(300));
        daemon.apply(&CONFIG.replace("hello", "goodbye"));
        waiting.join().unwrap()
    });
    assert!(t.elapsed() < Duration::from_secs(10));
    assert!(waiting["generation"].as_u64().unwrap() > g);
    assert_eq!(waiting["resources"][0]["metadata"]["revision"], 2);

    // `kith get -w`: the table, then the rows that change.
    let mut watcher = Command::new(&daemon.kith)
        .args(["get", "-w", "configmap"])
        .current_dir(&daemon.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .env_remove("KITH_STORE")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, lines) = std::sync::mpsc::channel();
    let stdout = watcher.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(stdout)) {
            let Ok(line) = line else { return };
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    let next = || {
        lines
            .recv_timeout(Duration::from_secs(20))
            .expect("a line from kith get -w")
    };
    assert!(next().starts_with("KIND"));
    assert!(next().contains("settings  2"));
    daemon.apply(&CONFIG.replace("hello", "again"));
    assert!(next().contains("settings  3"));
    daemon.ok(&["delete", "configmap/settings"]);
    assert!(next().ends_with("deleted"));
    // kithd stopping ends the watch without waiting out a long-poll.
    let t = Instant::now();
    let mut daemon = daemon;
    daemon.stop();
    assert!(t.elapsed() < Duration::from_secs(10));
    assert!(!watcher.wait().unwrap().success());

    // -w needs the daemon.
    let (code, _, err) = daemon.kith(&["--store", "x.json", "get", "-w"]);
    assert_eq!((code, err.contains("-w needs kithd")), (2, true), "{err}");
}

/// A KindDefinition makes a kind that the store and the CLI take like one of kith's own.
#[test]
fn custom_kind_works_like_a_builtin() {
    let daemon = Daemon::start("custom_kind");
    let definition = "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: gameserver }\nspec:\n  group: games.example.com\n  version: v1\n  kind: GameServer\n  schema:\n    type: object\n    required: [map]\n    additionalProperties: false\n    properties:\n      map: { type: string }\n      players: { type: integer, maximum: 64 }\n  columns:\n    - { name: Map, path: spec.map }\n    - { name: Players, path: spec.players }\n";
    let server = |name: &str, spec: &str| {
        format!("apiVersion: games.example.com/v1\nkind: GameServer\nmetadata: {{ name: {name} }}\nspec: {spec}\n")
    };
    let refused = |yaml: &str| {
        std::fs::write(daemon.dir.join("bad.yaml"), yaml).unwrap();
        let (code, _, err) = daemon.kith(&["apply", "-f", "bad.yaml"]);
        assert_eq!(code, 2, "{err}");
        err
    };

    // Not a kind until it is defined.
    assert!(
        daemon
            .kith(&["get", "gameserver"])
            .2
            .contains("unknown kind `gameserver`")
    );
    assert!(refused(&server("one", "{ map: dust }")).contains("no KindDefinition makes it"));

    // Defined and used in one apply (the definition first); then like any kind.
    let both = format!("{definition}---\n{}", server("one", "{ map: dust, players: 8 }"));
    assert!(daemon.apply(&both).contains("GameServer/default/one created"));
    let wrong = refused(&server("two", "{ players: 99, cheats: true }"));
    for said in [
        "spec.map: is required",
        "spec.players: it must be at most 64",
        "spec.cheats",
    ] {
        assert!(wrong.contains(said), "{wrong}");
    }
    daemon.apply(&server("two", "{ map: nuke }").replace("name: two", "name: two, namespace: shop"));
    let table = daemon.ok(&["get", "gameserver"]);
    let lines: Vec<Vec<&str>> = table.lines().map(|line| line.split_whitespace().collect()).collect();
    assert_eq!(lines[0], ["NAMESPACE", "NAME", "REVISION", "MAP", "PLAYERS"], "{table}");
    assert_eq!(
        (&lines[1], &lines[2]),
        (
            &vec!["default", "one", "1", "dust", "8"],
            &vec!["shop", "two", "1", "nuke"]
        )
    );
    assert!(
        daemon
            .ok(&["get", "GameServer/two", "-n", "shop", "-o", "yaml"])
            .contains("apiVersion: games.example.com/v1")
    );
    assert!(
        daemon
            .ok(&["schema"])
            .contains("games.example.com/v1 (KindDefinition/gameserver)")
    );
    assert!(daemon.ok(&["schema", "gameserver"]).contains("\"maximum\": 64"));
    let watched = watch_request(&daemon, "?kind=GameServer");
    assert_eq!(watched["resources"].as_array().unwrap().len(), 2);
    assert!(daemon.ok(&["history", "gameserver/one"]).contains('1'));

    // The definition stays while its kind is used; then both go.
    let (code, _, err) = daemon.kith(&["delete", "kinddefinition/gameserver"]);
    assert!(code == 2 && err.contains("2 `GameServer` resources exist"), "{err}");
    daemon.ok(&["delete", "gameserver/one"]);
    daemon.ok(&["delete", "gameserver", "two", "-n", "shop"]);
    daemon.ok(&["delete", "kinddefinition/gameserver"]);
    assert!(daemon.kith(&["get", "gameserver"]).2.contains("unknown kind"));
}

/// A Workload of busybox containers running `script`, with `extra` lines in the container.
fn boxed(name: &str, replicas: u32, strategy: &str, script: &str, extra: &str) -> String {
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    format!(
        "apiVersion: kith.dev/v1
kind: Workload
metadata:
  name: {name}
spec:
  replicas: {replicas}
  strategy: {strategy}
  template:
    containers:
      - name: main
        image: {image}
        command: [sh, -c, '{script}']
{extra}"
    )
}

/// A port nothing listens on right now.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn probes_gate_ready_and_restart() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("probes");
    let unit = |name: &str| daemon.status(&format!("Workload/{name}"))["containers"][0].clone();

    let web_name = unique("web");
    // Readiness: running is not ready until the probe passes, and not ready again when it stops passing. (The test is
    // what answers here, so it decides when that is, and no step is over before it was looked at.)
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let answer = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(503));
    let says = answer.clone();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for mut asked in listener.incoming().flatten() {
            // (The liveness probe only connects.)
            let _ = asked.set_read_timeout(Some(Duration::from_secs(1)));
            if asked.read(&mut [0; 1024]).is_ok_and(|read| read > 0) {
                let code = says.load(std::sync::atomic::Ordering::SeqCst);
                let _ = write!(
                    asked,
                    "HTTP/1.1 {code} -\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            }
        }
    });
    let answers = |code: u16| answer.store(code, std::sync::atomic::Ordering::SeqCst);
    let probes = format!(
        "        readiness: {{ http: {{ path: /ok, port: {port} }}, intervalSeconds: 1, failureThreshold: 1 }}
        liveness: {{ tcp: {{ port: {port} }}, intervalSeconds: 1, failureThreshold: 3 }}
"
    );
    daemon.apply(&boxed(&web_name, 1, "rolling", "sleep 300", &probes));
    wait_for("web to run, not ready yet", || unit(&web_name)["state"] == "running");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        (
            unit(&web_name)["ready"].clone(),
            daemon.status(&format!("Workload/{web_name}"))["ready"].clone()
        ),
        (false.into(), 0.into())
    );
    answers(200);
    wait_for("web to be ready", || {
        daemon.status(&format!("Workload/{web_name}"))["ready"] == 1
    });
    assert!(
        daemon
            .ok(&["get", &format!("Workload/{web_name}"), "-o", "table"])
            .contains("1/1 ready")
    );
    answers(404);
    wait_for("web to stop being ready", || {
        daemon.status(&format!("Workload/{web_name}"))["ready"] == 0
    });
    // Its port still answers, so it was never restarted.
    assert_eq!(
        (unit(&web_name)["state"].clone(), unit(&web_name)["restarts"].clone()),
        ("running".into(), 0.into())
    );

    // Liveness: a container that runs on but stopped answering is restarted. The test is
    // what answers here, so it decides when that is.
    let port = free_port();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let probes = format!("        liveness: {{ tcp: {{ port: {port} }}, intervalSeconds: 1, failureThreshold: 2 }}\n");
    let stuck = unique("stuck");
    daemon.apply(&boxed(&stuck, 1, "rolling", "echo up; sleep 300", &probes));
    wait_for("stuck to run", || unit(&stuck)["state"] == "running");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(unit(&stuck)["restarts"], 0, "restarted though its probe passes");
    drop(listener);
    wait_for("stuck to be restarted", || unit(&stuck)["restarts"].as_u64() >= Some(1));
    assert_eq!(unit(&stuck)["exitCode"], 137);
    wait_for("stuck to be up again", || {
        daemon.log(&format!("w_default_{stuck}_0_main")).starts_with("up\nup\n")
    });

    // An exec probe is run in the container, and is no problem for the status to say.
    let probes = "        readiness: { exec: [\"true\"] }\n";
    let plain_name = unique("plain");
    daemon.apply(&boxed(&plain_name, 1, "rolling", "sleep 300", probes));
    wait_for("plain to be ready", || {
        daemon.status(&format!("Workload/{plain_name}"))["ready"] == 1
    });
    assert!(daemon.status(&format!("Workload/{plain_name}"))["notes"][0].is_null());
}

/// Each variant changes one thing from `httpd -f -p PORT -h /tmp` as a pod: foreground or not,
/// the root at /tmp/www, and the user 0. Each runs in its own pod, which all share the node's
/// network where kithd is not root, so each takes its own free port. The failure names every
/// variant that did not stay up, with its exit code and what it wrote.
#[test]
fn httpd_variants_name_the_one_that_stops() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("httpd-variants");
    let unit = |name: &str| daemon.status(&format!("Workload/{name}"))["containers"][0].clone();
    let variants = [
        (
            unique("base"),
            format!("httpd -f -p {} -h /tmp", free_port()),
            "    pod: true\n".to_string(),
        ),
        (
            unique("not-foreground"),
            format!("httpd -p {} -h /tmp; sleep 300", free_port()),
            "    pod: true\n".to_string(),
        ),
        (
            unique("www"),
            format!("mkdir -p /tmp/www; httpd -f -p {} -h /tmp/www", free_port()),
            "    pod: true\n".to_string(),
        ),
        (
            unique("user-0"),
            format!("httpd -f -p {} -h /tmp", free_port()),
            "        runAsUser: 0\n    pod: true\n".to_string(),
        ),
    ];
    let names: Vec<&str> = variants.iter().map(|(name, _, _)| name.as_str()).collect();
    for (name, script, extra) in &variants {
        daemon.apply(&boxed(name, 1, "rolling", script, extra));
    }
    // Each one is up, or has been restarted at least once: then it has shown what it does. Waited for
    // 90 s at most; one that has done neither by then is named in the report below, not in a timeout.
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline
        && !names.iter().all(|name| {
            let unit = unit(name);
            unit["state"] == "running" || unit["restarts"].as_u64().unwrap_or(0) >= 1
        })
    {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(5));
    let mut report = String::new();
    for name in &names {
        let unit = unit(name);
        let target = format!("Workload/{name}");
        if unit["state"] != "running" || unit["restarts"].as_u64().unwrap_or(0) != 0 {
            report += &format!(
                "{name}: state {}, restarts {}, exitCode {}\n  stdout: {:?}\n  stderr: {:?}\n",
                unit["state"],
                unit["restarts"],
                unit["exitCode"],
                daemon.kith(&["logs", &target]).1,
                daemon.kith(&["logs", &target, "--stderr"]).1,
            );
        }
    }
    assert!(report.is_empty(), "variants that did not stay up:\n{report}");
}

/// What a unit's status says when its root is read-only: where a kithd that is not root asks for a
/// writable root and the kernel refuses the overlay it would be (kith-runtime's ROOT_READ_ONLY).
const READ_ONLY_ROOT: &str =
    "root is read-only: this kernel does not mount overlay in a user namespace (kithd is not root)";

/// A pod's root is writable unless it asks otherwise, and a kithd that is not root gets that root as
/// an overlay the kernel may refuse. Whichever way the kernel goes, the pod runs, and what it says
/// agrees with the write: `ok` with no message, or `denied` with the read-only root's message.
/// (T-0753 shipped a create that failed here and named no mount: the unit never ran.)
#[test]
fn a_writable_pod_runs_on_a_kithd_that_is_not_root() {
    if !e2e() {
        return;
    }
    if nix::unistd::getuid().is_root() {
        eprintln!("skipped: kithd runs as root here, so its pod roots are overlays it can always mount");
        return;
    }
    let daemon = Daemon::start("writable-pod");
    let writable_name = unique("writable");
    let target = format!("Workload/{writable_name}");
    let unit = || daemon.status(&target)["containers"][0].clone();
    daemon.apply(&boxed(
        &writable_name,
        1,
        "rolling",
        "if touch /w 2>/dev/null; then echo ok; else echo denied; fi; sleep 300",
        "    pod: true\n",
    ));
    let deadline = Instant::now() + Duration::from_secs(90);
    while unit()["state"] != "running" {
        assert!(
            Instant::now() < deadline,
            "writable never ran: {}\nstderr: {:?}",
            daemon.status(&target),
            daemon.kith(&["logs", &target, "--stderr"]).1,
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let verdict = || {
        daemon
            .kith(&["logs", &target])
            .1
            .lines()
            .find(|line| matches!(*line, "ok" | "denied"))
            .map(str::to_string)
    };
    wait_for("writable to write or be denied", || verdict().is_some());
    let message = unit()["message"].as_str().unwrap_or_default().to_string();
    let said = verdict().expect("wait_for saw ok or denied");
    eprintln!("writable: the write to / said {said}; its message: {message:?}");
    match said.as_str() {
        "denied" => assert_eq!(message, READ_ONLY_ROOT, "the write to / was denied"),
        _ => assert_eq!(message, "", "the write to / succeeded: no note, no error"),
    }
}

#[test]
fn rolling_updates_keep_replicas_ready() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("rolling");
    // The test answers the readiness probe itself: while it listens, replicas are ready.
    let port = free_port();
    let listen = || std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    // A replica that was ready stays so through 100 failures; a new one needs one success first.
    let roll = unique("roll");
    let probe =
        format!("        readiness: {{ tcp: {{ port: {port} }}, intervalSeconds: 1, failureThreshold: 100 }}\n");
    let version = |v: &str, strategy: &str| boxed(&roll, 3, strategy, &format!("echo {v}; sleep 300"), &probe);
    let ready = || {
        daemon.status(&format!("Workload/{roll}"))["ready"]
            .as_u64()
            .unwrap_or(0)
    };
    let on = |v: &str| {
        let has = |replica: u32| daemon.log(&format!("w_default_{roll}_{replica}_main")).contains(v);
        (0..3).filter(|replica| has(*replica)).count()
    };

    let listener = listen();
    daemon.apply(&version("v1", "rolling"));
    wait_for("v1 to be ready", || ready() == 3);

    // Nothing answers the probe: the first new replica never becomes ready, and the update stops there.
    drop(listener);
    daemon.apply(&version("v2", "rolling"));
    // (Its log is there before its status is.)
    wait_for("the first replica to be replaced", || (on("v2"), ready()) == (1, 2));
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        assert_eq!(
            (on("v2"), ready()),
            (1, 2),
            "the update went on past a replica that is not ready"
        );
    }
    let notes = daemon.status(&format!("Workload/{roll}"))["notes"].to_string();
    assert!(notes.contains("rolling update: replica 1 is next"), "{notes}");

    // Answer again: it goes on, one replica at a time, never more than one down.
    let listener = listen();
    wait_for("the update to finish", || {
        assert!(ready() >= 2, "more than one replica was down");
        on("v2") == 3 && ready() == 3
    });

    // strategy: recreate replaces everything at once, ready or not.
    drop(listener);
    daemon.apply(&version("v3", "recreate"));
    wait_for("all replicas to be replaced, and none to be ready", || {
        on("v3") == 3 && ready() == 0
    });
}

#[test]
fn config_changes_restart() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("config");
    let env = "        env:
          - name: GREETING
            configMap: { name: settings, key: greeting }
";
    let (greeter, bystander) = (unique("greeter"), unique("bystander"));
    daemon.apply(CONFIG);
    daemon.apply(&boxed(&greeter, 2, "rolling", "echo $GREETING; sleep 300", env));
    daemon.apply(&boxed(&bystander, 1, "rolling", "echo here; sleep 300", ""));
    let greeted = |with: &str| {
        let has = |replica: u32| {
            daemon
                .log(&format!("w_default_{greeter}_{replica}_main"))
                .contains(with)
        };
        (0..2).filter(|replica| has(*replica)).count()
    };
    wait_for("greeter to greet, and the other to be there", || {
        greeted("hello") == 2 && !daemon.log(&format!("w_default_{bystander}_0_main")).is_empty()
    });

    // The value changes: the containers that read it are restarted with the new one.
    daemon.apply(&CONFIG.replace("hello", "goodbye"));
    wait_for("greeter to say goodbye", || greeted("goodbye") == 2);
    wait_for("greeter to be ready again", || {
        daemon.status(&format!("Workload/{greeter}"))["ready"] == 2
    });
    // ...and nothing else is.
    assert_eq!(daemon.log(&format!("w_default_{bystander}_0_main")), "here\n");
    assert_eq!(daemon.log(&format!("w_default_{greeter}_0_main")), "hello\ngoodbye\n");

    // A value that is gone stops nothing: what runs keeps the value it was started with.
    daemon.ok(&["delete", "ConfigMap/settings"]);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(daemon.status(&format!("Workload/{greeter}"))["ready"], 2);
    assert_eq!(daemon.log(&format!("w_default_{greeter}_1_main")), "hello\ngoodbye\n");
}

/// Ask the DNS server on `port` for the A record of `name`, over UDP or TCP: the address,
/// or the response code.
fn resolve_over(tcp: bool, port: u16, name: &str) -> Result<[u8; 4], u8> {
    use std::io::{Read, Write};
    // Header: id, recursion desired, one question. Then the name, type A, class IN.
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    let wait = Some(Duration::from_secs(5));
    let reply = if tcp {
        // Over TCP every message has its length in front.
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(wait).unwrap();
        stream.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
        stream.write_all(&query).unwrap();
        let mut len = [0; 2];
        stream
            .read_exact(&mut len)
            .expect("an answer from kithd's DNS over TCP");
        let mut reply = vec![0; u16::from_be_bytes(len).into()];
        stream.read_exact(&mut reply).unwrap();
        reply
    } else {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(wait).unwrap();
        socket.send_to(&query, ("127.0.0.1", port)).unwrap();
        let mut reply = vec![0; 512];
        let (len, _) = socket.recv_from(&mut reply).expect("an answer from kithd's DNS");
        reply.truncate(len);
        reply
    };
    assert_eq!(reply[..2], query[..2]);
    match (reply[3] & 0x0f, reply[7]) {
        // The address is the last thing in a reply whose last record is an A.
        (0, 1..) => Ok(reply[reply.len() - 4..].try_into().unwrap()),
        (0, _) => Err(0),
        (code, _) => Err(code),
    }
}

fn resolve(port: u16, name: &str) -> Result<[u8; 4], u8> {
    resolve_over(false, port, name)
}

/// A resolver that says every name is at 198.51.100.7; returns its port.
fn upstream() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut query = [0; 512];
        while let Ok((len, from)) = socket.recv_from(&mut query) {
            let mut reply = query[..len].to_vec();
            // A response, recursion available, one answer: the question's name, A, IN, 60 s.
            (reply[2], reply[3], reply[7]) = (0x81, 0x80, 1);
            reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
            let _ = socket.send_to(&reply, from);
        }
    });
    port
}

#[test]
fn dns_answers_from_the_store() {
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let other: &'static str = Box::leak(format!("127.0.0.1:{}", upstream()).into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--dns", listen, "--dns-upstream", other]));
    let daemon = Daemon::start_with("dns", args);
    let home = include_str!("../../../examples/dns.yaml");
    daemon.apply(home);
    wait_for("the name to resolve", || {
        resolve(port, "nas.home.example") == Ok([192, 168, 1, 20])
    });
    // (It is answered with first, and said to be after.)
    wait_for("the record to be said to be served", || {
        daemon.status("dnsrecord/nas")["state"] == "served"
    });
    // No such name in our zone (3); a name that is not ours is what the other resolver says.
    assert_eq!(resolve(port, "printer.home.example"), Err(3));
    assert_eq!(resolve(port, "example.org"), Ok([198, 51, 100, 7]));
    // Our names over TCP too.
    assert_eq!(resolve_over(true, port, "nas.home.example"), Ok([192, 168, 1, 20]));
    assert_eq!(resolve_over(true, port, "printer.home.example"), Err(3));

    // A CNAME to a name outside the zone comes with the address the other resolver gives for it.
    daemon.apply(
        "apiVersion: kith.dev/v1\nkind: DNSRecord\nmetadata:\n  name: www\n\
         spec:\n  zone: home\n  name: www\n  type: CNAME\n  values: [example.org]\n",
    );
    wait_for("the CNAME", || daemon.status("dnsrecord/www")["state"] == "served");
    assert_eq!(resolve(port, "www.home.example"), Ok([198, 51, 100, 7]));

    // A record that changes is answered anew; one in a zone that is not there says so.
    daemon.apply(
        &home
            .replace("192.168.1.20", "192.168.1.30")
            .replace("zone: home\n  name: \"*.apps\"", "zone: away\n  name: \"*.apps\""),
    );
    wait_for("the new address", || {
        resolve(port, "nas.home.example") == Ok([192, 168, 1, 30])
    });
    wait_for("the report on the lost record", || {
        daemon.status("dnsrecord/apps")["state"] == "error"
    });
    let said = daemon.status("dnsrecord/apps")["message"].to_string();
    assert!(said.contains("no DNSZone named `away`"), "{said}");
    assert_eq!(resolve(port, "x.apps.home.example"), Err(3));
    daemon.ok(&["delete", "dnsrecord/nas"]);
    wait_for("the name to be gone", || resolve(port, "nas.home.example") == Err(3));
}

/// A `DNSBlockList` from a ConfigMap in `kith-system`: its names are not there for the
/// resolver's clients, every other name is what the other resolver says. Nothing is fetched.
#[test]
fn dns_block_lists_from_the_store() {
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let other: &'static str = Box::leak(format!("127.0.0.1:{}", upstream()).into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--dns", listen, "--dns-upstream", other]));
    let daemon = Daemon::start_with("dnsblock", args);
    wait_for("the other resolver's answer", || {
        resolve(port, "ads.example") == Ok([198, 51, 100, 7])
    });
    let list = |answer: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: lists, namespace: kith-system }}\n\
             spec:\n  data:\n    hosts: |\n      0.0.0.0 ads.example\n      ||tracker.example^\n      not a name!\n\
             ---\napiVersion: kith.dev/v1\nkind: DNSBlockList\nmetadata: {{ name: ads }}\n\
             spec:\n  configMap: {{ name: lists, key: hosts }}\n{answer}"
        )
    };
    daemon.apply(&list(""));
    wait_for("the list", || daemon.status("dnsblocklist/ads")["state"] == "loaded");
    let status = daemon.status("dnsblocklist/ads");
    assert_eq!(
        (&status["names"], &status["skipped"]),
        (&serde_json::json!(2), &serde_json::json!(1)),
        "{status}"
    );
    // A listed name and every name under it: not there (3), though it was answered and kept before.
    // (The list goes to what answers by itself, beside what is said of it; all of it at once.)
    wait_for("the list to be answered by", || resolve(port, "ads.example") == Err(3));
    for name in ["ads.example", "a.b.ads.example", "tracker.example"] {
        assert_eq!(resolve(port, name), Err(3), "{name}");
        assert_eq!(resolve_over(true, port, name), Err(3), "{name}");
    }
    assert_eq!(resolve(port, "example.org"), Ok([198, 51, 100, 7]));
    // `answer: unspecified` gives 0.0.0.0 in its place.
    daemon.apply(&list("  answer: unspecified\n"));
    wait_for("the other answer", || resolve(port, "ads.example") == Ok([0, 0, 0, 0]));
    // A list is read from kith-system only: the field for another namespace is not taken.
    let elsewhere = "apiVersion: kith.dev/v1\nkind: DNSBlockList\nmetadata: { name: theirs }\n\
                     spec:\n  configMap: { namespace: default, name: lists, key: hosts }\n";
    std::fs::write(daemon.dir.join("elsewhere.yaml"), elsewhere).unwrap();
    let (code, _, said) = daemon.kith(&["apply", "-f", "elsewhere.yaml"]);
    assert!(code != 0 && said.contains("namespace"), "{said}");
    // The list gone, the names are the other resolver's again.
    daemon.ok(&["delete", "dnsblocklist/ads"]);
    wait_for("the name to be back", || {
        resolve(port, "ads.example") == Ok([198, 51, 100, 7])
    });
}

/// A package pushed to the daemon, and a Release of it: installed, upgraded (what is no
/// longer rendered goes), rolled back, uninstalled. Only ConfigMaps: nothing is pulled.
#[test]
fn release_installs_a_package() {
    let daemon = Daemon::start("release");
    let package = daemon.dir.join("maps");
    std::fs::create_dir_all(package.join("templates")).unwrap();
    std::fs::write(package.join("package.yaml"), "name: maps\nversion: 1.0.0\n").unwrap();
    std::fs::write(package.join("values.yaml"), "colour: red\nextra: true\n").unwrap();
    let map = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: {{ name }} }\n\
               spec: { data: { colour: {{ values.colour }} } }\n\
               {% if values.extra %}---\napiVersion: kith.dev/v1\nkind: ConfigMap\n\
               metadata: { name: {{ name }}-extra }\nspec: { data: { a: b } }\n{% endif %}";
    std::fs::write(package.join("templates/map.yaml"), map).unwrap();
    assert_eq!(daemon.ok(&["package", "push", "maps"]), "Package/maps-1.0.0 created\n");
    assert_eq!(
        daemon.ok(&["package", "push", "maps"]),
        "Package/maps-1.0.0 unchanged\n"
    );

    let release = |values: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine }}\nspec: {{ package: {{ name: maps }}, autoUpgrade: true, values: {values} }}\n"
        )
    };
    let installed = |daemon: &Daemon, revision: u64| {
        wait_for("the release to be installed", || {
            let status = daemon.status("Release/mine");
            status["state"] == "installed" && status["observedRevision"] == revision
        });
    };
    let there = |target: &str| daemon.kith(&["get", target]).0 == 0;
    daemon.apply(&release("{}"));
    installed(&daemon, 1);
    assert!(
        daemon
            .ok(&["get", "ConfigMap/mine-maps", "-o", "yaml"])
            .contains("colour: red")
    );
    assert!(there("ConfigMap/mine-maps-extra"));
    assert_eq!(daemon.status("Release/mine")["version"], "1.0.0");

    // New values: one map changes, the other is no longer rendered and goes.
    daemon.apply(&release("{ colour: blue, extra: false }"));
    installed(&daemon, 2);
    assert!(
        daemon
            .ok(&["get", "ConfigMap/mine-maps", "-o", "yaml"])
            .contains("colour: blue")
    );
    assert!(!there("ConfigMap/mine-maps-extra"));

    // A second version, followed (autoUpgrade), makes a map of its own.
    std::fs::write(package.join("package.yaml"), "name: maps\nversion: 2.0.0\n").unwrap();
    let two =
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: {{ name }}-two }\nspec: { data: { a: b } }\n";
    std::fs::write(package.join("templates/two.yaml"), two).unwrap();
    assert_eq!(daemon.ok(&["package", "push", "maps"]), "Package/maps-2.0.0 created\n");
    wait_for("the release to follow 2.0.0", || {
        daemon.status("Release/mine")["version"] == "2.0.0" && there("ConfigMap/mine-maps-two")
    });

    // Back to how it was: a rollback of the Release is a rollback of what it installed, the
    // version too (not the newest, though it follows) and what that made.
    daemon.ok(&["rollback", "Release/mine", "--to", "1"]);
    installed(&daemon, 3);
    wait_for("the release to be on 1.0.0 again", || {
        daemon.status("Release/mine")["version"] == "1.0.0" && !there("ConfigMap/mine-maps-two")
    });
    assert_eq!(daemon.status("Release/mine")["pinned"], true);
    assert!(
        daemon
            .ok(&["get", "ConfigMap/mine-maps", "-o", "yaml"])
            .contains("colour: red")
    );
    assert!(there("ConfigMap/mine-maps-extra"));

    // Values the package's templates cannot take: said in the status, nothing torn down.
    daemon.apply(&release("{ colour: { not: text }, extra: [] }"));
    wait_for("the release to say what is wrong", || {
        daemon.status("Release/mine")["state"] == "error"
    });
    assert!(there("ConfigMap/mine-maps-extra"));

    daemon.ok(&["delete", "Release/mine"]);
    wait_for("what the release installed to go", || {
        !there("ConfigMap/mine-maps") && !there("ConfigMap/mine-maps-extra")
    });
    assert!(there("Package/maps-1.0.0"));
}

/// A package with a pre-install and a post-install hook Job: each writes a line to a file, and
/// the post one fails unless the pre one has. The Release is installed and both Jobs succeeded.
#[test]
fn release_hooks() {
    if !e2e() {
        return;
    }
    let daemon = Daemon::start("hooks");
    let (order, package) = (daemon.dir.join("order"), daemon.dir.join("hooked"));
    std::fs::create_dir_all(package.join("templates")).unwrap();
    std::fs::write(package.join("package.yaml"), "name: hooked\nversion: 1.0.0\n").unwrap();
    let job = |point: &str, script: String| {
        format!(
            "---\napiVersion: kith.dev/v1\nkind: Job\nmetadata: {{ name: {{{{ name }}}}-{point}, annotations: {{ 'kith.dev/hook': {point} }} }}\n\
             spec:\n  template:\n    exec: [{{ name: main, command: [sh, -c, '{script}'] }}]\n"
        )
    };
    let path = order.display();
    let pre = job("pre-install", format!("echo pre >> {path}"));
    let post = job("post-install", format!("grep -qx pre {path} && echo post >> {path}"));
    let map = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: {{ name }} }\nspec: { data: { a: b } }\n";
    std::fs::write(package.join("templates/all.yaml"), format!("{map}{pre}{post}")).unwrap();
    daemon.ok(&["package", "push", "hooked"]);
    daemon.apply(
        "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: mine }\nspec: { package: { name: hooked } }\n",
    );
    wait_for("the release to be installed", || {
        daemon.status("Release/mine")["state"] == "installed"
    });
    let said = |name: &str| daemon.status(&format!("Job/mine-hooked-{name}"))["state"].clone();
    wait_for("the hooks to have succeeded", || {
        said("pre-install") == "succeeded" && said("post-install") == "succeeded"
    });
    assert_eq!(std::fs::read_to_string(&order).unwrap(), "pre\npost\n");
    assert_eq!(
        daemon.status("Release/mine")["resources"],
        serde_json::json!(["ConfigMap/default/mine-hooked"])
    );
    // Gone with the Release.
    daemon.ok(&["delete", "Release/mine"]);
    wait_for("the hooks to go", || {
        daemon.kith(&["get", "Job/mine-hooked-pre-install"]).0 != 0
    });
}

/// Stops a helper process when the test is over.
struct Stop(Child);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A fake OCI registry on this machine: it, and its port.
fn registry(dir: &Path) -> (Stop, u16) {
    let port = free_port();
    let ready = dir.join("registry.ready");
    let registry = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake_registry.py"))
        .arg(port.to_string())
        .arg(&ready)
        .spawn()
        .unwrap();
    let registry = Stop(registry);
    wait_for("the registry to listen", || ready.exists());
    (registry, port)
}

/// Packages in a registry (a fake one, here): signed, pushed, pulled and checked through
/// the CLI; and a Release that names a Repository gets the newest version its range
/// allows, checked against the Repository's key, and follows newer ones.
#[test]
fn repository_supplies_releases() {
    let daemon = Daemon::start_with("repository", &["--repository-poll", "1"]);
    let (_registry, port) = registry(&daemon.dir);
    let url = format!("oci://127.0.0.1:{port}/packages");

    let package = |version: &str, colour: &str| {
        let dir = daemon.dir.join(format!("src-{version}"));
        std::fs::create_dir_all(dir.join("templates")).unwrap();
        std::fs::write(dir.join("package.yaml"), format!("name: maps\nversion: {version}\n")).unwrap();
        let map = format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {{{{ name }}}} }}\nspec: {{ data: {{ colour: {colour} }} }}\n"
        );
        std::fs::write(dir.join("templates/map.yaml"), map).unwrap();
        format!("src-{version}")
    };
    let public = daemon.ok(&["package", "keygen", "signing.key"]);
    let public = public.trim();
    let other = daemon.ok(&["package", "keygen", "other.key"]);
    let (code, _, err) = daemon.kith(&["package", "keygen", "signing.key"]);
    assert_eq!(code, 2, "a key is not written over: {err}");

    let pushed = daemon.ok(&[
        "package",
        "push",
        &package("1.0.0", "red"),
        "--to",
        &url,
        "--key",
        "signing.key",
    ]);
    assert_eq!(
        pushed,
        format!("127.0.0.1:{port}/packages/maps:1.0.0 pushed (signed)\n")
    );
    daemon.ok(&[
        "package",
        "push",
        &package("1.2.0", "green"),
        "--to",
        &url,
        "--key",
        "signing.key",
    ]);
    // (2.0.0 is outside what the Release will ask for; 1.3.0 is signed by someone else.)
    daemon.ok(&[
        "package",
        "push",
        &package("2.0.0", "black"),
        "--to",
        &url,
        "--key",
        "signing.key",
    ]);

    // Pulled back: the same files, checked against the key; not against another.
    let pulled = daemon.ok(&[
        "package",
        "pull",
        &url,
        "maps",
        "1.2.0",
        "--public-key",
        public,
        "-o",
        "back",
    ]);
    assert_eq!(pulled, "maps 1.2.0 in back (signature checked)\n");
    let same = |file: &str| {
        std::fs::read(daemon.dir.join("back").join(file)).unwrap()
            == std::fs::read(daemon.dir.join("src-1.2.0").join(file)).unwrap()
    };
    assert!(same("package.yaml") && same("templates/map.yaml"));
    let (code, _, err) = daemon.kith(&[
        "package",
        "pull",
        &url,
        "maps",
        "1.2.0",
        "--public-key",
        other.trim(),
        "-o",
        "not",
    ]);
    assert!(code == 2 && err.contains("the signature is not this key's"), "{err}");
    assert!(!daemon.dir.join("not").exists());
    let (code, _, err) = daemon.kith(&["package", "pull", &url, "maps", "1.2.0", "-o", "back"]);
    assert!(
        code == 2 && err.contains("back"),
        "a directory that is there is left alone: {err}"
    );

    // A Release from the Repository, on 1.x: 1.2.0 it is.
    daemon.apply(&format!("apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: ours }}\nspec: {{ url: '{url}', publicKey: {public} }}\n"));
    let release = |auto: bool| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: mine }}\nspec: {{ package: {{ repo: ours, name: maps, version: ^1 }}, autoUpgrade: {auto} }}\n"
        )
    };
    daemon.apply(&release(false));
    let on = |version: &str| {
        daemon.status("Release/mine")["version"] == version && daemon.status("Release/mine")["state"] == "installed"
    };
    wait_for("the release to be on 1.2.0", || on("1.2.0"));
    assert!(
        daemon
            .ok(&["get", "ConfigMap/mine-maps", "-o", "yaml"])
            .contains("colour: green")
    );
    // (Said once what was fetched is in the store.)
    wait_for("the repository to say that it was read", || {
        daemon.status("Repository/ours")["state"] == "ok"
    });

    // A newer one in its range: left alone until the Release follows (autoUpgrade).
    daemon.ok(&[
        "package",
        "push",
        &package("1.3.0", "blue"),
        "--to",
        &url,
        "--key",
        "signing.key",
    ]);
    std::thread::sleep(Duration::from_secs(3));
    assert!(on("1.2.0"));
    daemon.apply(&release(true));
    wait_for("the release to follow to 1.3.0", || on("1.3.0"));
    assert!(
        daemon
            .ok(&["get", "ConfigMap/mine-maps", "-o", "yaml"])
            .contains("colour: blue")
    );

    // A newer one still, signed with another key: passed over, the Repository says so,
    // and the release stays where it is; a new Release gets the newest that checks out.
    daemon.ok(&[
        "package",
        "push",
        &package("1.4.0", "stolen"),
        "--to",
        &url,
        "--key",
        "other.key",
    ]);
    let said = || daemon.status("Repository/ours")["message"].to_string();
    wait_for("the repository to say what it passed over", || {
        said().contains("passed over: maps 1.4.0: the signature is not this key's")
    });
    assert!(on("1.3.0") && daemon.kith(&["get", "Package/maps-1.4.0"]).0 != 0);
    daemon.apply(&release(false).replace("name: mine", "name: second"));
    wait_for("a second release to be on 1.3.0", || {
        daemon.status("Release/second")["version"] == "1.3.0"
    });

    // What kithd fetched and checked is marked so; nobody marks a Package so by hand.
    let fetched = daemon.ok(&["get", "Package/maps-1.3.0", "-o", "yaml"]);
    assert!(fetched.contains("kith.dev/repository: ours@"), "{fetched}");
    std::fs::write(
        daemon.dir.join("forged.yaml"),
        fetched
            .replace("maps-1.3.0", "maps-1.9.0")
            .replace("version: 1.3.0", "version: 1.9.0"),
    )
    .unwrap();
    let (code, _, err) = daemon.kith(&["apply", "-f", "forged.yaml"]);
    assert!(
        code == 2 && err.contains("which says kithd fetched and checked it"),
        "{err}"
    );

    // The Repository checks with another key from now on: what was fetched under the
    // old one is no longer its, and nothing in the registry is signed with the new one.
    daemon.apply(&format!("apiVersion: kith.dev/v1\nkind: Repository\nmetadata: {{ name: ours }}\nspec: {{ url: '{url}', publicKey: {} }}\n", other.trim()));
    wait_for("the newest signed with the new key to be fetched", || on("1.4.0"));
}

/// A Source: a commit to a git repository changes what is in the store (applied,
/// pruned, put back when someone changes it), a manual one waits to be approved, and
/// an OCI artifact syncs the same way.
#[test]
fn source_syncs_git_and_oci() {
    let daemon = Daemon::start_with("source", &["--local-sources"]);
    let repo = daemon.dir.join("repo");
    std::fs::create_dir_all(repo.join("conf")).unwrap();
    let git = |args: &[&str]| {
        let ran = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.org",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(
            ran.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    };
    let map = |name: &str, colour: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ colour: {colour} }} }}\n"
        )
    };
    let commit = |files: &[(&str, Option<String>)]| {
        for (path, text) in files {
            match text {
                Some(text) => std::fs::write(repo.join(path), text).unwrap(),
                None => std::fs::remove_file(repo.join(path)).unwrap(),
            }
        }
        git(&["add", "-A"]);
        git(&["commit", "--quiet", "-m", "change"]);
    };
    git(&["init", "--quiet", "-b", "main"]);
    // (Outside the Source's path, and a link out of the repository: neither is read.)
    std::fs::write(repo.join("elsewhere.yaml"), map("elsewhere", "red")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", repo.join("conf/link.yaml")).unwrap();
    commit(&[("conf/a.yaml", Some(map("a", "red")))]);

    let source = |more: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: repo }}\nspec:\n  git: {{ url: 'file://{}', rev: main }}\n  path: conf\n  intervalSeconds: 5\n  prune: true\n{more}",
            repo.display()
        )
    };
    let colour = |name: &str| {
        let (code, out, _) = daemon.kith(&["get", &format!("ConfigMap/{name}"), "-o", "json"]);
        (code == 0).then(|| serde_json::from_str::<serde_json::Value>(&out).unwrap()["spec"]["data"]["colour"].clone())
    };
    daemon.apply(&source(""));
    // (Said to be once it is.)
    wait_for("the source to be applied, and to say so", || {
        colour("a") == Some("red".into()) && daemon.status("Source/repo")["state"] == "synced"
    });
    let status = daemon.status("Source/repo");
    assert!(
        status["skipped"][0].as_str().unwrap().contains("conf/link.yaml"),
        "{status}"
    );
    assert_eq!(colour("elsewhere"), None);

    // A commit: one map changes, another comes; the next: one goes.
    commit(&[
        ("conf/a.yaml", Some(map("a", "blue"))),
        ("conf/b.yaml", Some(map("b", "red"))),
    ]);
    wait_for("the commit to be applied", || {
        colour("a") == Some("blue".into()) && colour("b").is_some()
    });
    commit(&[("conf/b.yaml", None)]);
    wait_for("what the source dropped to go", || colour("b").is_none());

    // Someone applies over what the source says: put back, and said.
    daemon.apply(&map("a", "pink"));
    wait_for("the map to be put back", || colour("a") == Some("blue".into()));
    wait_for("the drift to be said", || {
        daemon.status("Source/repo")["drift"][0] == "ConfigMap/default/a"
    });

    // Manual approval: a commit waits, and is applied once approved.
    daemon.apply(&source("  approval: manual\n"));
    let (code, _, err) = daemon.kith(&["source", "approve", "repo"]);
    assert!(code == 2 && err.contains("nothing waiting"), "{err}");
    commit(&[("conf/a.yaml", Some(map("a", "green")))]);
    wait_for("the commit to wait", || {
        daemon.status("Source/repo")["state"] == "pending"
    });
    assert_eq!(
        daemon.status("Source/repo")["pending"]["changes"][0],
        "ConfigMap/default/a"
    );
    assert_eq!(colour("a"), Some("blue".into()));
    assert!(daemon.ok(&["source", "approve", "repo"]).contains("approved"));
    wait_for("the approved commit to be applied", || {
        colour("a") == Some("green".into())
    });

    // A git URL that is no repository over the network is refused when not told otherwise
    // (here it is told otherwise: what is refused is a transport that runs a program).
    daemon.apply(
        &source("")
            .replace("name: repo", "name: bad")
            .replace("file://", "ext::sh -c id "),
    );
    wait_for("the bad URL to be refused", || {
        daemon.status("Source/bad")["message"]
            .to_string()
            .contains("a git URL is https:// or ssh://")
    });

    // The same from a registry.
    let (_registry, port) = registry(&daemon.dir);
    let to = format!("oci://127.0.0.1:{port}/sources/conf:v1");
    std::fs::remove_file(repo.join("conf/link.yaml")).unwrap();
    std::fs::write(repo.join("conf/o.yaml"), map("from-oci", "red")).unwrap();
    std::fs::remove_file(repo.join("conf/a.yaml")).unwrap();
    assert!(
        daemon
            .ok(&["source", "push", "repo/conf", "--to", &to])
            .contains("pushed (1 files)")
    );
    daemon.apply(&format!("apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: artifact, namespace: kith-system }}\nspec: {{ oci: '{to}', intervalSeconds: 5 }}\n"));
    let there = || daemon.kith(&["get", "ConfigMap/from-oci", "-n", "kith-system"]).0 == 0;
    wait_for("the artifact to be applied", there);
    // (Only the cluster's own Source is fetched from this very machine.)
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1\nkind: Source\nmetadata: {{ name: inward }}\nspec: {{ oci: '{to}' }}\n"
    ));
    wait_for("a namespace's Source to be refused this machine", || {
        daemon.status("Source/inward")["message"]
            .to_string()
            .contains("only a Source in kith-system")
    });

    // A Source gone takes what it applied with it.
    daemon.ok(&["delete", "Source/repo"]);
    wait_for("what the source applied to go", || colour("a").is_none());
    assert!(there());
}

/// An Identity with a certificate does over TLS what its Roles allow, and the audit
/// log says who did what. (Loopback and curl are all this needs.)
/// A Workload that runs as an Identity: its container finds the certificate, the key and
/// the API's address in memory, its user's alone, and calls the API with them as that
/// Identity, for what its Role allows and nothing else.
#[test]
fn a_container_runs_as_an_identity() {
    if std::env::var_os("KITH_E2E").is_none() {
        eprintln!("skipped: set KITH_E2E=1 (needs network and a delegated cgroup)");
        return;
    }
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--name", "alpha", "--listen", listen]));
    let daemon = Daemon::start_with("runsas", args);
    // (A fixture Secret: nothing of it is secret.)
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Identity
metadata: {{ name: gateway }}
spec: {{ workloads: [{{ namespace: default, names: [proxy] }}] }}
---
apiVersion: kith.dev/v1
kind: Role
metadata: {{ name: services }}
spec: {{ rules: [{{ kinds: [Service], verbs: [get, list] }}] }}
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: {{ name: gateway }}
spec: {{ role: services, subjects: [gateway] }}
---
apiVersion: kith.dev/v1
kind: Secret
metadata: {{ name: token }} # pragma: allowlist secret
spec: {{ data: {{ a: b }} }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: proxy }}
spec:
  identity: gateway
  template:
    containers:
      - name: main
        image: {image}
        command: [sh, -c, 'cd /run/kith/identity && stat -L -c \"%a %u\" tls.key && id -u && cat address && echo && cat tls.crt tls.key; exec sleep 300']
"
    ));
    let mut said = String::new();
    wait_for("the container to show its files", || {
        said = daemon.kith(&["logs", "Workload/proxy"]).1;
        said.contains("END PRIVATE KEY")
    });
    // Its user's alone.
    let mut lines = said.lines();
    let (mode, user) = lines.next().unwrap().split_once(' ').unwrap();
    assert_eq!((mode, user), ("400", lines.next().unwrap()), "{said}");
    assert_eq!(lines.next().unwrap(), listen, "the API's address: {said}");
    let pem = |label: &str| {
        let begin = said.find(&format!("-----BEGIN {label}-----")).unwrap();
        let end = said[begin..].find(&format!("-----END {label}-----")).unwrap() + begin;
        format!("{}-----END {label}-----\n", &said[begin..end])
    };
    let pod = daemon.dir.join("pod");
    std::fs::create_dir_all(&pod).unwrap();
    std::fs::write(pod.join("tls.crt"), pem("CERTIFICATE")).unwrap();
    std::fs::write(pod.join("tls.key"), pem("PRIVATE KEY")).unwrap();
    let call = |path: &str| {
        let mut curl = Command::new("curl");
        curl.args(["-sk", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}"]);
        curl.arg("--cert")
            .arg(pod.join("tls.crt"))
            .arg("--key")
            .arg(pod.join("tls.key"));
        let out = curl.arg(format!("https://{listen}{path}")).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(call("/v1/resources?kind=Service"), "200");
    assert_eq!(call("/v1/resources/Secret/default/token"), "403");
}

/// T-0031: `kith` over a context is the identity in the context's directory, held to its Role
/// as `--server --identity` is: what the Role does not allow is refused, with kithd's reason.
#[test]
fn an_identity_through_a_context_is_held_to_its_role() {
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--name", "alpha", "--listen", listen]));
    let daemon = Daemon::start_with("context", args);
    std::fs::create_dir_all(daemon.dir.join("alice")).unwrap();
    daemon.ok(&["identity", "cert", "alice", "--out", "alice"]);
    // Over TLS, from a HOME of its own: only the context says where kithd is and who calls it.
    let through = |args: &[&str]| {
        let out = Command::new(&daemon.kith)
            .args(args)
            .current_dir(&daemon.dir)
            .env("HOME", daemon.dir.join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("KITH_SOCKET")
            .env_remove("KITH_STORE")
            .env_remove("KITH_SERVER")
            .env_remove("KITH_IDENTITY")
            .env_remove("KITH_CONTEXT")
            .output()
            .unwrap();
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        (out.status.code().unwrap(), text(out.stdout), text(out.stderr))
    };
    let (code, _, err) = through(&["context", "add", "lab", "--server", listen, "--identity", "alice"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(through(&["context", "use", "lab"]).0, 0);

    // A certificate and no Role: known, and allowed nothing.
    let mut refused = String::new();
    wait_for("the TLS port to refuse alice", || {
        refused = through(&["get", "configmap"]).2;
        refused.contains("may not")
    });
    assert!(refused.contains("alice may not list"), "{refused}");

    // A Role that reads and lists ConfigMaps, and no more.
    daemon.apply(
        "
apiVersion: kith.dev/v1
kind: Role
metadata: { name: reader }
spec:
  rules: [{ kinds: [ConfigMap], verbs: [get, list] }]
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: alice-reader }
spec: { role: reader, subjects: [alice] }
---
apiVersion: kith.dev/v1
kind: ConfigMap
metadata: { name: site }
spec: { data: { k: one } }
",
    );
    let (code, out, err) = through(&["get", "configmap"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("site"), "{out}");
    // Named by the flag as well as by the file's current one.
    assert_eq!(through(&["--context", "lab", "get", "configmap"]).0, 0);
    let (code, _, err) = through(&["--context", "nope", "get", "configmap"]);
    assert!(
        code != 0 && err.contains("no context") && err.contains("contexts.yaml"),
        "{err}"
    );

    // What the Role does not allow is refused, through the context as over --server.
    std::fs::write(
        daemon.dir.join("more.yaml"),
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: more }\nspec: { data: { k: two } }\n",
    )
    .unwrap();
    let (code, _, err) = through(&["apply", "-f", "more.yaml"]);
    assert!(code != 0 && err.contains("alice may not"), "{err}");
    let (code, _, err) = through(&["get", "secret"]);
    assert!(code != 0 && err.contains("alice may not"), "{err}");
    assert!(!daemon.ok(&["get", "configmap"]).contains("more"));
}

#[test]
fn rbac_is_enforced_and_audited() {
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--name", "alpha", "--listen", listen]));
    let daemon = Daemon::start_with("rbac", args);
    // As whoever holds the certificate in `dir`: the status and the reply.
    let call = |dir: &str, method: &str, path: &str, body: &str| {
        let file = |name: &str| daemon.dir.join(dir).join(name);
        let mut curl = Command::new("curl");
        curl.args(["-s", "--max-time", "10", "-w", "\n%{http_code}", "-X", method])
            .arg("--cacert")
            .arg(file("ca.crt"))
            .args(["--resolve", &format!("kith:{port}:127.0.0.1")]);
        if dir != "nobody" {
            curl.arg("--cert").arg(file("alice.crt"));
            curl.arg("--key").arg(file("alice.key"));
        }
        if !body.is_empty() {
            curl.args(["-H", "Content-Type: application/json", "-d", body]);
        }
        let out = curl.arg(format!("https://kith:{port}{path}")).output().unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        let (reply, status) = out.rsplit_once('\n').unwrap_or_default();
        let reply = serde_json::from_str(reply).unwrap_or(serde_json::Value::Null);
        (status.parse::<u16>().unwrap_or(0), reply)
    };
    for dir in ["first", "second", "nobody"] {
        std::fs::create_dir_all(daemon.dir.join(dir)).unwrap();
    }
    let said = daemon.ok(&["identity", "cert", "alice", "--out", "first"]);
    assert!(said.contains("nothing, until a RoleBinding names it"), "{said}");
    std::fs::copy(daemon.dir.join("first/ca.crt"), daemon.dir.join("nobody/ca.crt")).unwrap();
    wait_for("the TLS port to answer", || {
        call("nobody", "GET", "/v1/ca", "").0 == 200
    });
    use std::os::unix::fs::PermissionsExt;
    let key = std::fs::metadata(daemon.dir.join("first/alice.key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o777, 0o600);

    // No certificate: nobody. A certificate and no Role: known, and allowed nothing.
    assert_eq!(call("nobody", "GET", "/v1/resources", "").0, 401);
    let (status, reply) = call("first", "GET", "/v1/resources", "");
    assert_eq!(status, 403, "{reply}");
    assert_eq!(
        reply["error"],
        "alice may not list anything: no Role bound to it allows that"
    );

    let map = |namespace: &str, name: &str, value: &str| {
        serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
            "metadata": { "name": name, "namespace": namespace }, "spec": { "data": { "k": value } },
        })
    };
    let admin = serde_json::json!([
        { "apiVersion": "kith.dev/v1", "kind": "Role", "metadata": { "name": "web-editor" }, "spec": { "rules": [
            { "kinds": ["ConfigMap"], "verbs": ["get", "list", "apply"], "namespaces": ["web"] },
        ] } },
        { "apiVersion": "kith.dev/v1", "kind": "RoleBinding", "metadata": { "name": "alice-web" },
          "spec": { "role": "web-editor", "subjects": ["alice"] } },
        map("web", "site", "one"),
        map("default", "other", "one"),
    ]);
    // (A JSON list is YAML too, but `kith apply` takes documents: one each.)
    let documents: Vec<String> = admin.as_array().unwrap().iter().map(|r| r.to_string()).collect();
    daemon.apply(&documents.join("\n---\n"));

    // She lists what she may see, and gets the same; the rest is refused with the reason.
    let (status, reply) = call("first", "GET", "/v1/resources", "");
    let keys = |reply: &serde_json::Value| -> Vec<String> {
        let all = reply.as_array().into_iter().flatten();
        let key = |r: &serde_json::Value| {
            let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
            format!("{}/{}", text(&r["metadata"]["namespace"]), text(&r["metadata"]["name"]))
        };
        all.map(key).collect()
    };
    assert_eq!((status, keys(&reply)), (200, vec!["web/site".to_string()]), "{reply}");
    assert_eq!(call("first", "GET", "/v1/resources/ConfigMap/web/site", "").0, 200);
    let (status, reply) = call("first", "GET", "/v1/resources/ConfigMap/default/other", "");
    assert_eq!(status, 403);
    assert_eq!(
        reply["error"],
        "alice may not get ConfigMap other in namespace default: no Role bound to it allows that"
    );
    assert_eq!(call("first", "GET", "/v1/resources?kind=Role", "").0, 403);
    assert_eq!(call("first", "GET", "/v1/watch", "").0, 403);
    assert_eq!(call("first", "GET", "/v1/audit", "").0, 403);
    assert_eq!(call("first", "DELETE", "/v1/resources/ConfigMap/web/site", "").0, 403);
    // What is the nodes' own is not hers, whatever a Role says.
    assert_eq!(call("first", "POST", "/v1/ping", "{}").0, 403);

    // She applies where she may; one resource she may not refuses the whole body.
    let body = serde_json::json!([map("web", "site", "two")]);
    let (status, reply) = call("first", "POST", "/v1/apply", &body.to_string());
    assert_eq!(status, 200, "{reply}");
    let both = serde_json::json!([map("web", "site", "three"), map("default", "other", "three")]);
    assert_eq!(call("first", "POST", "/v1/apply", &both.to_string()).0, 403);
    let grant = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "RoleBinding", "metadata": { "name": "mine" },
        "spec": { "role": "web-editor", "subjects": ["alice"] } }]);
    assert_eq!(call("first", "POST", "/v1/apply", &grant.to_string()).0, 403);
    let site = daemon.ok(&["get", "configmap/site", "-n", "web", "-o", "json"]);
    let site: serde_json::Value = serde_json::from_str(&site).unwrap();
    assert_eq!(site["spec"]["data"]["k"], "two");

    // The audit log: her change, her refusals, and the admin's own.
    let audit = daemon.ok(&["audit"]);
    let line = |who: &str, did: &str, what: &str, outcome: &str| {
        let found = audit.lines().any(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words.get(1..3) == Some(&[who, did]) && line.contains(what) && line.contains(outcome)
        });
        assert!(found, "no `{who} {did} {what} {outcome}` in:\n{audit}");
    };
    line("alice", "apply", "ConfigMap/web/site", "ok");
    line(
        "alice",
        "apply",
        "ConfigMap other in namespace default",
        "alice may not apply ConfigMap",
    );
    line(
        "alice",
        "delete",
        "ConfigMap site in namespace web",
        "alice may not delete",
    );
    line("alice", "apply", "RoleBinding", "alice may not apply RoleBinding");
    line("local", "socket", "Identity/alice", "ok");
    assert!(audit.contains("Role/web-editor"), "{audit}");

    // A new certificate ends the old one's access; deleting the Identity ends it all.
    daemon.ok(&["identity", "cert", "alice", "--out", "second"]);
    // (A replaced certificate is refused at the TLS handshake, so curl has no status: 0 here; T-1014.)
    let (status, reply) = call("first", "GET", "/v1/resources", "");
    assert_eq!(status, 0, "{reply}");
    assert_eq!(call("second", "GET", "/v1/resources/ConfigMap/web/site", "").0, 200);
    daemon.ok(&["delete", "identity/alice"]);
    assert_eq!(call("second", "GET", "/v1/resources/ConfigMap/web/site", "").0, 401);
}

/// The SDK's example, built to WebAssembly as its users would. `None` (and the test
/// skipped) where this Rust cannot build for wasm32: `rustup target add wasm32-unknown-unknown`.
/// KITH_REQUIRE_WASM=1 (CI) makes that a failure, so a lost target cannot skip these tests.
fn wasm_example() -> Option<PathBuf> {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().unwrap();
    let sysroot = PathBuf::from(String::from_utf8(sysroot.stdout).unwrap().trim());
    if !sysroot.join("lib/rustlib/wasm32-unknown-unknown").exists() {
        assert!(
            std::env::var_os("KITH_REQUIRE_WASM").as_deref() != Some(std::ffi::OsStr::new("1")),
            "KITH_REQUIRE_WASM=1 requires the wasm32-unknown-unknown target (rustup target add wasm32-unknown-unknown)"
        );
        eprintln!("skipped: no wasm32-unknown-unknown target (rustup target add wasm32-unknown-unknown)");
        return None;
    }
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/kith-controller/examples/gameserver");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("wasm-example");
    let built = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "--release", "--target", "wasm32-unknown-unknown"])
        .arg("--manifest-path")
        .arg(example.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target)
        // (Not this build's flags: that one is for another machine.)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .unwrap();
    assert!(built.success(), "the SDK example does not build");
    Some(target.join("wasm32-unknown-unknown/release/gameserver_controller.wasm"))
}

/// Two kinds of one's own, with the example module as the controller of both and the
/// admission hook of GameServer.
fn game_definitions() -> String {
    let kind = |kind: &str| {
        let name = kind.to_lowercase();
        format!(
            "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: {{ name: {name} }}\nspec:\n  group: games.example.com\n  \
             version: v1\n  kind: {kind}\n  schema:\n    type: object\n    required: [map]\n    additionalProperties: false\n    \
             properties:\n      map: {{ type: string }}\n      players: {{ type: integer, maximum: 64 }}\n"
        )
    };
    format!("{}---\n{}", kind("GameServer"), kind("Match"))
}

fn game_kinds(daemon: &Daemon, module: &Path) {
    daemon.apply(&game_definitions());
    let module = module.to_str().unwrap();
    let said = daemon.ok(&[
        "controller",
        "set",
        "gameserver",
        "--controller",
        module,
        "--admission",
        module,
    ]);
    assert!(said.contains("KindDefinition/gameserver: admission is"), "{said}");
    daemon.ok(&["controller", "set", "Match", "--controller", module]);
}

fn game(kind: &str, name: &str, spec: &str) -> String {
    format!("apiVersion: games.example.com/v1\nkind: {kind}\nmetadata: {{ name: {name} }}\nspec: {spec}\n")
}

fn json_of(daemon: &Daemon, target: &str) -> Option<serde_json::Value> {
    let (code, out, _) = daemon.kith(&["get", target, "-o", "json"]);
    (code == 0).then(|| serde_json::from_str(&out).unwrap())
}

#[test]
fn wasm_admission_refuses_and_changes_writes() {
    let Some(module) = wasm_example() else { return };
    let daemon = Daemon::start("wasm_admission");
    game_kinds(&daemon, &module);
    let refused = |yaml: &str, dry: bool| {
        std::fs::write(daemon.dir.join("bad.yaml"), yaml).unwrap();
        let mut args = vec!["apply", "-f", "bad.yaml"];
        args.extend(dry.then_some("--dry-run"));
        let (code, _, err) = daemon.kith(&args);
        assert_eq!(code, 2, "{err}");
        err
    };

    // Changed on the way in: the module fills in what was left out, and leaves what was said.
    daemon.apply(&game("GameServer", "one", "{ map: dust }"));
    assert_eq!(json_of(&daemon, "gameserver/one").unwrap()["spec"]["players"], 8);
    daemon.apply(&game("GameServer", "two", "{ map: dust, players: 4 }"));
    assert_eq!(json_of(&daemon, "gameserver/two").unwrap()["spec"]["players"], 4);

    // Refused, with the module's reason; a dry run says the same.
    for dry in [false, true] {
        let said = refused(&game("GameServer", "three", "{ map: lava }"), dry);
        let why = "GameServer/default/three: refused by GameServer's admission: the map lava is closed";
        assert!(said.contains(why), "{said}");
    }
    assert!(json_of(&daemon, "gameserver/three").is_none());
    // What the module makes of it still has to fit the kind's schema.
    assert!(refused(&game("GameServer", "four", "{ map: dust, players: 99 }"), false).contains("at most 64"));

    // A controller's writes are asked about like anyone's: a Match's server gets its players
    // from the admission hook, and one on a closed map is refused, which the Match says.
    daemon.apply(&game("Match", "final", "{ map: dust }"));
    wait_for("the match's server", || {
        json_of(&daemon, "gameserver/final-server").is_some()
    });
    assert_eq!(
        json_of(&daemon, "gameserver/final-server").unwrap()["spec"]["players"],
        8
    );
    daemon.apply(&game("Match", "doomed", "{ map: lava }"));
    wait_for("the match to say why it has no server", || {
        daemon.status("match/doomed")["controller"]["state"] == "error"
    });
    let said = daemon.status("match/doomed")["controller"]["message"].to_string();
    assert!(said.contains("the map lava is closed"), "{said}");
    assert!(json_of(&daemon, "gameserver/doomed-server").is_none());

    // A module that is not one is refused when it is set, and the kind keeps the one it had.
    std::fs::write(daemon.dir.join("not.wasm"), "not a module").unwrap();
    let (code, _, err) = daemon.kith(&["controller", "set", "GameServer", "--admission", "not.wasm"]);
    assert!(
        code == 2 && err.contains("admission.wasm: not a module that can run"),
        "{err}"
    );
    assert!(refused(&game("GameServer", "five", "{ map: lava }"), false).contains("lava is closed"));

    // A rollback is asked about too: what was written before the hook was there does not
    // come back past it. (The definitions applied again, as they were: without the modules.)
    daemon.apply(&game_definitions());
    daemon.apply(&game("GameServer", "six", "{ map: lava, players: 2 }"));
    daemon.apply(&game("GameServer", "six", "{ map: dust, players: 2 }"));
    game_kinds(&daemon, &module);
    let (code, _, err) = daemon.kith(&["rollback", "gameserver/six", "--to", "1"]);
    assert!(code == 2 && err.contains("the map lava is closed"), "{err}");
    assert_eq!(json_of(&daemon, "gameserver/six").unwrap()["spec"]["map"], "dust");
    daemon.apply(&game("GameServer", "six", "{ map: ice, players: 2 }"));
    daemon.ok(&["rollback", "gameserver/six", "--to", "2"]);
    assert_eq!(json_of(&daemon, "gameserver/six").unwrap()["spec"]["map"], "dust");
}

#[test]
fn wasm_controller_makes_what_its_resource_needs() {
    let Some(module) = wasm_example() else { return };
    let daemon = Daemon::start("wasm_controller");
    game_kinds(&daemon, &module);
    let data = |name: &str| json_of(&daemon, &format!("configmap/{name}")).map(|map| map["spec"]["data"].clone());

    // What the controller answers appears, as the resource's own, and the status says so.
    daemon.apply(&game("GameServer", "one", "{ map: dust, players: 4 }"));
    wait_for("the server's settings", || data("one-config").is_some());
    assert_eq!(
        data("one-config").unwrap(),
        serde_json::json!({ "map": "dust", "players": "4" })
    );
    wait_for("the server's status", || {
        let status = daemon.status("gameserver/one");
        status["state"] == "ready" && status["controller"]["state"] == "ok"
    });
    let status = daemon.status("gameserver/one");
    assert_eq!(status["resources"], serde_json::json!(["ConfigMap/default/one-config"]));
    let config = json_of(&daemon, "configmap/one-config").unwrap();
    assert_eq!(
        config["metadata"]["annotations"]["kith.dev/owned-by"],
        "GameServer/default/one"
    );

    // It follows the resource, and is put back when someone changes or removes it.
    daemon.apply(&game("GameServer", "one", "{ map: ice, players: 4 }"));
    wait_for("the settings to follow", || {
        data("one-config").is_some_and(|data| data["map"] == "ice")
    });
    daemon.ok(&["delete", "configmap/one-config"]);
    wait_for("the settings to come back", || data("one-config").is_some());

    // A chain: a Match's server has settings of its own; all of it goes with the Match.
    daemon.apply(&game("Match", "final", "{ map: dust }"));
    wait_for("the match's server's settings", || {
        data("final-server-config").is_some()
    });
    wait_for("the match's status", || daemon.status("match/final")["servers"] == 1);
    daemon.ok(&["delete", "match/final"]);
    wait_for("what the match made to go", || {
        json_of(&daemon, "gameserver/final-server").is_none() && data("final-server-config").is_none()
    });
    daemon.ok(&["delete", "gameserver/one"]);
    wait_for("the server's settings to go", || data("one-config").is_none());
}

/// curl, for the web UI's tests: (status, headers in lower case, body). Asked again while curl
/// got no answer (a host too loaded to answer in its 10 s), up to the suite's deadline.
fn fetch(args: &[&str]) -> (u16, String, String) {
    fetch_within(Duration::from_secs(90), args)
}

/// [`fetch`] with a deadline of `within`; an answer of any status ends it.
/// (ponytail: a POST whose answer was lost is sent again: the tests' posts are applies, which are idempotent.)
fn fetch_within(within: Duration, args: &[&str]) -> (u16, String, String) {
    let deadline = Instant::now() + within;
    loop {
        let out = Command::new("curl")
            .args(["-s", "-i", "--max-time", "10"])
            .args(args)
            .output()
            .unwrap();
        // (Lossy: a WebSocket's frames after the head are bytes.)
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        let (head, body) = out.split_once("\r\n\r\n").unwrap_or_default();
        let status = head.split(' ').nth(1).and_then(|status| status.parse().ok());
        if let Some(status) = status {
            return (status, head.to_lowercase(), body.to_string());
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for an answer from curl {}",
            args.join(" ")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A server that drops the first connection with no answer is asked again, and the second answer is the one returned.
#[test]
fn fetch_asks_again_while_curl_got_no_answer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        drop(listener.accept().unwrap());
        let (mut second, _) = listener.accept().unwrap();
        std::io::Write::write_all(&mut second, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi").unwrap();
    });
    let (status, _, body) = fetch_within(Duration::from_secs(30), &[&url]);
    assert_eq!((status, body.as_str()), (200, "hi"));
    server.join().unwrap();
}

/// Past its deadline with no answer, fetch says what it asked.
#[test]
#[should_panic(expected = "timed out waiting for an answer from curl http://127.0.0.1:1/")]
fn fetch_says_what_it_waited_for() {
    fetch_within(Duration::from_millis(300), &["http://127.0.0.1:1/"]);
}

#[test]
fn web_ui_is_served_and_asks_as_its_caller() {
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--name", "alpha", "--listen", listen]));
    let daemon = Daemon::start_with("web_ui", args);
    daemon.apply(&game_definitions());
    daemon.apply(&game("GameServer", "one", "{ map: dust }"));
    let rules = serde_json::json!([
        { "apiVersion": "kith.dev/v1", "kind": "Role", "metadata": { "name": "games" }, "spec": { "rules": [
            { "kinds": ["GameServer"], "verbs": ["get", "list", "watch", "apply"] },
            { "kinds": ["ConfigMap"], "verbs": ["apply"] },
        ] } },
        { "apiVersion": "kith.dev/v1", "kind": "RoleBinding", "metadata": { "name": "alice-games" },
          "spec": { "role": "games", "subjects": ["alice"] } },
    ]);
    let documents: Vec<String> = rules.as_array().unwrap().iter().map(|r| r.to_string()).collect();
    daemon.apply(&documents.join("\n---\n"));
    daemon.ok(&["identity", "cert", "alice", "--out", "."]);
    let json = |body: &str| serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();

    // On the TLS port: the page for anyone (it is the same for everyone, and locked down),
    // what it asks for only for who the certificate says.
    let resolve = format!("kith:{port}:127.0.0.1");
    let ca = daemon.dir.join("ca.crt");
    let tls = |path: &str, certificate: bool, body: Option<&str>| {
        let url = format!("https://kith:{port}{path}");
        let (cert, key) = (daemon.dir.join("alice.crt"), daemon.dir.join("alice.key"));
        let mut args = vec!["--cacert", ca.to_str().unwrap(), "--resolve", &resolve];
        if certificate {
            args.extend(["--cert", cert.to_str().unwrap(), "--key", key.to_str().unwrap()]);
        }
        if let Some(body) = body {
            // (No "Expect: 100-continue" curl adds to a big body: the status asked for is the last.)
            args.extend(["-H", "Content-Type: application/json", "-H", "Expect:", "-d", body]);
        }
        args.push(&url);
        fetch(&args)
    };
    wait_for("the TLS port to answer", || tls("/v1/ca", false, None).0 == 200);
    for (file, kind) in [
        ("", "text/html"),
        ("app.js", "text/javascript"),
        ("forms.js", "text/javascript"),
        ("app.css", "text/css"),
    ] {
        let (status, head, body) = tls(&format!("/ui/{file}"), false, None);
        assert_eq!(status, 200, "/ui/{file}");
        assert!(head.contains(&format!("content-type: {kind}")), "{head}");
        assert!(
            head.contains("content-security-policy: default-src 'none'; script-src 'self';"),
            "{head}"
        );
        assert!(
            head.contains("x-content-type-options: nosniff") && head.contains("referrer-policy: no-referrer"),
            "{head}"
        );
        assert!(body.len() > 500, "/ui/{file} is {} bytes", body.len());
    }
    let (status, head, _) = tls("/ui", false, None);
    assert!(status == 308 && head.contains("location: ui/"), "{head}");
    assert_eq!(tls("/ui/Cargo.toml", false, None).0, 404);
    for path in ["/v1/schemas", "/v1/watch", "/v1/resources"] {
        assert_eq!(tls(path, false, None).0, 401, "{path} without a certificate");
    }
    assert_eq!(tls("/v1/diff", false, Some("[]")).0, 401);
    assert_eq!(tls("/v1/convert", false, Some("{}")).0, 401);

    // Alice is told who she is and shown the one kind a Role gives her, with its schema.
    let (status, _, body) = tls("/v1/schemas", true, None);
    let said = json(&body);
    assert_eq!(status, 200, "{body}");
    assert_eq!(said["caller"], "alice");
    let kinds = said["kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), 2, "{body}");
    assert_eq!(
        (&kinds[0]["kind"], &kinds[0]["may"]),
        (&"ConfigMap".into(), &serde_json::json!(["apply"]))
    );
    assert_eq!(kinds[1]["kind"], "GameServer");
    assert_eq!(kinds[1]["may"], serde_json::json!(["get", "list", "watch", "apply"]));
    assert_eq!(kinds[1]["schema"]["properties"]["spec"]["required"][0], "map");

    // What the page does before a write: YAML to JSON, then the diff of a dry run, as her.
    let yaml = game("GameServer", "one", "{ map: ice }");
    let (status, _, body) = tls(
        "/v1/convert",
        true,
        Some(&serde_json::json!({ "yaml": yaml }).to_string()),
    );
    assert_eq!(status, 200, "{body}");
    let resources = json(&body)["resources"].clone();
    assert_eq!(resources[0]["spec"]["map"], "ice");
    // It is text a person typed: over 1 MB is refused before it is read (a file: an argument is too short).
    let big = daemon.dir.join("big.json");
    std::fs::write(&big, serde_json::json!({ "yaml": "#".repeat(1 << 20) }).to_string()).unwrap();
    let (status, _, body) = tls("/v1/convert", true, Some(&format!("@{}", big.display())));
    assert_eq!(status, 413, "{body}");
    let (status, _, body) = tls("/v1/diff", true, Some(&resources.to_string()));
    let plan = json(&body);
    assert_eq!(status, 200, "{body}");
    assert_eq!(plan[0]["key"], "GameServer/default/one");
    assert_eq!(plan[0]["action"], "updated");
    let diff = plan[0]["diff"].as_str().unwrap();
    assert!(diff.contains("-  map: dust") && diff.contains("+  map: ice"), "{diff}");
    // (Nothing was written by asking.)
    assert_eq!(json_of(&daemon, "gameserver/one").unwrap()["spec"]["map"], "dust");
    // What is wrong is said as the store says it; what is not hers to change is refused.
    let bad = serde_json::json!([{ "apiVersion": "games.example.com/v1", "kind": "GameServer",
        "metadata": { "name": "one" }, "spec": { "map": "dust", "players": 99 } }]);
    let (status, _, body) = tls("/v1/diff", true, Some(&bad.to_string()));
    assert!(status == 422 && body.contains("at most 64"), "{status} {body}");
    let other = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Namespace", "metadata": { "name": "x" }, "spec": {} }]);
    let (status, _, body) = tls("/v1/diff", true, Some(&other.to_string()));
    assert!(
        status == 403 && body.contains("alice may not apply Namespace"),
        "{status} {body}"
    );
    // What she may apply but not get, she is not shown as it was: neither asking nor applying.
    daemon.apply(
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: kept }\nspec: { data: { word: hush-hush } }\n",
    );
    let over = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
        "metadata": { "name": "kept" }, "spec": { "data": { "word": "loud" } } }]);
    for path in ["/v1/diff", "/v1/apply?dryRun=true", "/v1/apply"] {
        let (status, _, body) = tls(path, true, Some(&over.to_string()));
        assert!(
            status == 200 && body.contains("loud") && !body.contains("hush-hush"),
            "{path}: {status} {body}"
        );
    }
    // The write itself is `kith apply`'s call, and is in the audit log as hers.
    let (status, _, body) = tls("/v1/apply", true, Some(&resources.to_string()));
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_of(&daemon, "gameserver/one").unwrap()["spec"]["map"], "ice");
    let audit = daemon.ok(&["audit", "--tail", "5"]);
    assert!(
        audit
            .lines()
            .any(|line| line.contains("alice") && line.contains("GameServer/one") && line.ends_with("ok")),
        "{audit}"
    );

    // `kith ui`: the same page for a browser on this machine, as its administrator, behind
    // the address it prints and nothing else.
    let mut forwarder = Command::new(&daemon.kith)
        .args(["ui"])
        .current_dir(&daemon.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .env_remove("KITH_STORE")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut address = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(forwarder.stdout.take().unwrap()),
        &mut address,
    )
    .unwrap();
    let address = address
        .trim()
        .strip_suffix("/ui/")
        .expect("the address of the page")
        .to_string();
    let (origin, secret) = address.rsplit_once('/').unwrap();
    assert!(
        origin.starts_with("http://127.0.0.1:") && secret.len() == 32,
        "{address}"
    );
    let (status, head, body) = fetch(&[&format!("{address}/ui/")]);
    assert!(status == 200 && body.contains("<title>kith</title>"), "{status} {head}");
    assert!(head.contains("content-security-policy"), "{head}");
    let (status, _, body) = fetch(&[&format!("{address}/v1/schemas")]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json(&body)["caller"], "local socket");
    assert!(json(&body)["kinds"].as_array().unwrap().len() > 20);
    // A write through it, from the page's own origin.
    let new = serde_json::json!([{ "apiVersion": "games.example.com/v1", "kind": "GameServer",
        "metadata": { "name": "two" }, "spec": { "map": "dust" } }]);
    let post = |url: &str, more: &[&str]| {
        let body = new.to_string();
        let mut args = vec!["-H", "Content-Type: application/json", "-d", &body];
        args.extend(more);
        args.push(url);
        fetch(&args)
    };
    let (status, _, body) = post(&format!("{address}/v1/apply"), &["-H", &format!("Origin: {origin}")]);
    assert_eq!(status, 200, "{body}");
    assert_eq!(json_of(&daemon, "gameserver/two").unwrap()["spec"]["map"], "dust");
    // Refused: no secret, a wrong one, another site's page, a name pointed at this machine.
    let refusals = [
        post(&format!("{origin}/v1/apply"), &[]),
        post(&format!("{origin}/{}/v1/apply", "0".repeat(32)), &[]),
        post(&format!("{address}/v1/apply"), &["-H", "Origin: http://evil.example"]),
        post(&format!("{address}/v1/apply"), &["-H", "Host: evil.example"]),
        fetch(&[&format!("{origin}/ui/")]),
    ];
    for (status, _, body) in refusals {
        assert_eq!(status, 403, "{body}");
    }
    forwarder.kill().unwrap();
    forwarder.wait().unwrap();
}

/// The UI's terminal is `GET /v1/exec/NAMESPACE/POD`, a WebSocket of the same exec `kubectl exec` makes: the Exec
/// right on the Workload (and on `Node` for a NodeWorkload's pod) is asked before the request is read, so a caller
/// without it is 403 whatever it sends and whether or not the pod is there, and one with it is 404 for a pod that is
/// not and 101 for one that is. The UI's own page may open it (its Origin is the page's own); any other page may not.
#[test]
fn ui_exec_asks_the_exec_right_first_and_takes_only_the_uis_own_origin() {
    let web_name = unique("web");
    let (web_pod, web_j0) = (format!("{web_name}-0"), format!("{web_name}-j0"));
    let port = free_port();
    let listen: &'static str = Box::leak(format!("127.0.0.1:{port}").into_boxed_str());
    let args: &'static [&'static str] = Box::leak(Box::new(["--name", "alpha", "--listen", listen]));
    let daemon = Daemon::start_with("ui_exec", args);
    daemon.apply(
        "apiVersion: kith.dev/v1
kind: Role
metadata: { name: runner }
spec:
  rules:
    - kinds: [Workload]
      verbs: [get, exec]
      namespaces: [default]
---
apiVersion: kith.dev/v1
kind: Role
metadata: { name: reader }
spec:
  rules:
    - kinds: [Workload]
      verbs: [get, list, watch]
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: runner-runs }
spec: { role: runner, subjects: [runner] }
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: reader-reads }
spec: { role: reader, subjects: [reader] }
",
    );
    daemon.apply(&exec("Workload", &web_name, "sleep 300", "  replicas: 1\n"));
    for who in ["runner", "reader", "nobody"] {
        daemon.ok(&["identity", "cert", who, "--out", "."]);
    }
    let resolve = format!("kith:{port}:127.0.0.1");
    let ca = daemon.dir.join("ca.crt");
    let upgrade = [
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Protocol: v4.channel.k8s.io",
    ];
    // As `who` (none: no certificate), the upgrade `upgrading` of it (or a plain GET), with `more` headers.
    let ask = |who: Option<&str>, pod: &str, upgrading: bool, more: &[&str]| {
        let url = format!("https://kith:{port}/v1/exec/default/{pod}?command=sh&stdin=true&stdout=true&stderr=true");
        let mut args = vec![
            "--http1.1",
            "--max-time",
            "3",
            "--cacert",
            ca.to_str().unwrap(),
            "--resolve",
            &resolve,
        ];
        let cert = who.map(|who| {
            (
                daemon.dir.join(format!("{who}.crt")),
                daemon.dir.join(format!("{who}.key")),
            )
        });
        if let Some((cert, key)) = &cert {
            args.extend(["--cert", cert.to_str().unwrap(), "--key", key.to_str().unwrap()]);
        }
        for header in upgrade.iter().filter(|_| upgrading).chain(more) {
            args.extend(["-H", header]);
        }
        args.push(&url);
        fetch(&args)
    };
    wait_for("the TLS port to answer", || {
        fetch(&[
            "--cacert",
            ca.to_str().unwrap(),
            "--resolve",
            &resolve,
            &format!("https://kith:{port}/v1/ca"),
        ])
        .0 == 200
    });
    let status = |who: &str, pod: &str, upgrading: bool, more: &[&str]| ask(Some(who), pod, upgrading, more).0;

    // Without the right: 403 before the request is read (a plain GET and an upgrade alike), for a pod that is
    // there and one that is not.
    for who in ["reader", "nobody"] {
        for pod in [web_pod.as_str(), web_j0.as_str(), "nosuch-0"] {
            for upgrading in [false, true] {
                let (code, _, body) = ask(Some(who), pod, upgrading, &[]);
                assert_eq!(code, 403, "{who} {pod} {upgrading}: {body}");
                assert!(
                    body.contains("Forbidden") && body.contains("may not exec"),
                    "{who}: {body}"
                );
            }
        }
    }
    // Past that gate, a pod whose holder the caller has no right on is 404, as a name that is nothing (T-1005):
    // the runner holds Exec on Workload, not on NodeWorkload, so `agent-n0` is not there for it.
    assert_eq!(
        status("runner", "agent-n0", true, &[]),
        404,
        "a NodeWorkload's pod, to a caller without the right on NodeWorkload"
    );
    assert_eq!(ask(None, &web_pod, true, &[]).0, 401, "no certificate");
    // With it: a pod the store does not hold is 404 (as it is for kubectl), a pod it holds is the upgrade.
    // (A Job's pod the runner has no right on is nothing to it, as is a pod that is not there: T-1005.)
    for pod in ["nosuch-j0", "nosuch-0", "web"] {
        let (code, _, body) = ask(Some("runner"), pod, true, &[]);
        assert!(code == 404 && body.contains("NotFound"), "{pod}: {code} {body}");
    }
    assert_eq!(
        status("runner", &web_pod, false, &[]),
        400,
        "the pod is there: a plain GET is not an upgrade"
    );
    let (code, head, _) = ask(Some("runner"), &web_pod, true, &[]);
    assert!(
        code == 101 && head.contains("sec-websocket-protocol: v4.channel.k8s.io"),
        "{code} {head}"
    );

    // The page's own origin, with what a browser says of itself: the shell opens. A foreign page's: 403.
    let own = format!("Origin: https://kith:{port}");
    assert_eq!(status("runner", &web_pod, true, &[&own]), 101);
    assert_eq!(
        status("runner", &web_pod, true, &[&own, "Sec-Fetch-Site: same-origin"]),
        101
    );
    for (more, why) in [
        (vec!["Origin: https://evil.example"], "another site"),
        (vec!["Origin: https://kith:1"], "another port of this host"),
        (vec!["Origin: http://evil.example"], "a plain-http page of another site"),
        (vec!["Origin: null"], "an opaque origin"),
        (
            vec![own.as_str(), "Sec-Fetch-Site: cross-site"],
            "the browser says it is cross-site",
        ),
        (
            vec![own.as_str(), "Sec-Fetch-Site: same-site"],
            "the browser says it is only same-site",
        ),
    ] {
        let (code, _, body) = ask(Some("runner"), &web_pod, true, &more);
        assert!(code == 403 && body.contains("Forbidden"), "{why}: {code} {body}");
    }
    // (The right is asked before the Origin: a caller who may not is told so, whatever page it comes from.)
    assert_eq!(status("reader", &web_pod, true, &["Origin: https://evil.example"]), 403);
    // The Kubernetes route keeps its rule: kubectl sends no Origin, so any is refused there, the UI's own too.
    let (code, _, body) = fetch(&[
        "--http1.1",
        "--max-time",
        "3",
        "--cacert",
        ca.to_str().unwrap(),
        "--resolve",
        &resolve,
        "--cert",
        daemon.dir.join("runner.crt").to_str().unwrap(),
        "--key",
        daemon.dir.join("runner.key").to_str().unwrap(),
        "-H",
        &own,
        &format!("https://kith:{port}/api/v1/namespaces/default/pods/{web_pod}/exec?command=sh"),
    ]);
    assert!(code != 101, "{code} {body}");

    // Each decision is in the audit log, as a refusal or as ok.
    let audit = daemon.ok(&["audit", "--tail", "200"]);
    let of = |who: &str, ok: bool| {
        audit.lines().any(|line| {
            line.contains(&format!("pod default/{web_pod}"))
                && line.split_whitespace().nth(1) == Some(who)
                && line.ends_with(" ok") == ok
        })
    };
    assert!(of("runner", true) && of("reader", false), "{audit}");
}

/// Through `kith ui` (a loopback port, the UI's own origin there is `http://127.0.0.1:PORT`) the terminal's WebSocket
/// is passed on and stays open both ways; the pod here runs nothing (a test is not root), so what comes back is
/// the Status that says so, in the frames of the stream, as far as a shell would send its output.
#[test]
fn ui_exec_goes_through_the_forwarder_for_the_uis_own_origin_only() {
    let web_name = unique("web");
    let web_pod = format!("{web_name}-0");
    let daemon = Daemon::start("ui_exec_forwarded");
    daemon.apply(&exec("Workload", &web_name, "sleep 300", "  replicas: 1\n"));
    let mut forwarder = Command::new(&daemon.kith)
        .args(["ui"])
        .current_dir(&daemon.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .env_remove("KITH_STORE")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut address = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(forwarder.stdout.take().unwrap()),
        &mut address,
    )
    .unwrap();
    let address = address.trim().strip_suffix("/ui/").expect("the address of the page");
    let (origin, secret) = address.rsplit_once('/').unwrap();
    let host = origin.strip_prefix("http://").unwrap();
    let open = |origin: &str, path: &str| {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(host).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let head = format!(
            "GET /{secret}{path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut some = [0u8; 4096];
        // (Until it ends, or nothing more comes: the stream is the server's to close.)
        while let Ok(n) = stream.read(&mut some) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&some[..n]);
        }
        String::from_utf8_lossy(&got).into_owned()
    };
    let path = format!("/v1/exec/default/{web_pod}?command=sh&stdin=true&stdout=true&stderr=true");
    let said = open(origin, &path);
    assert!(said.starts_with("HTTP/1.1 101"), "{said}");
    assert!(
        said.to_lowercase()
            .contains("sec-websocket-protocol: v4.channel.k8s.io"),
        "{said}"
    );
    // After the head: the frames of the stream, which carry what the session says of the pod.
    let frames = said.split_once("\r\n\r\n").unwrap().1;
    assert!(
        frames.contains(&format!("w_default_{web_name}_0_main")),
        "the session answered on the stream: {said:?}"
    );
    // Another page's origin never reaches kithd; a pod it does not hold is the 404 of kubectl exec.
    assert!(open("http://evil.example", &path).starts_with("HTTP/1.1 403"));
    let said = open(origin, "/v1/exec/default/nosuch-0?command=sh");
    assert!(said.starts_with("HTTP/1.1 404"), "{said}");
    forwarder.kill().unwrap();
    forwarder.wait().unwrap();
}

/// A node with no shell (kith OS): its first admin is made over TLS, by whoever has the
/// token `--claim` prints while the cluster has no Identity.
#[test]
fn claim_makes_the_first_admin_over_tls() {
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("claim");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let kithd = Path::new(env!("CARGO_BIN_EXE_kithd"));
    // (Its own start: what kithd says is what is read here.)
    let spawn = |said: &str| {
        Command::new(kithd)
            .current_dir(&dir)
            .args(["--state", "state", "--name", "alpha", "--listen", &listen, "--claim"])
            .args(["--socket", "kithd.sock"])
            .envs(memory::own(&dir))
            .stdin(Stdio::null())
            .stderr(std::fs::File::create(dir.join(said)).unwrap())
            .spawn()
            .unwrap()
    };
    let mut daemon = Daemon {
        runtime: None,
        child: spawn("said"),
        dir: dir.clone(),
        args: &[],
        kith: kithd.with_file_name("kith"),
    };
    let token_in = |said: &str| {
        let said = std::fs::read_to_string(dir.join(said)).unwrap_or_default();
        let token = said.split_whitespace().find(|word| word.starts_with("kith1."));
        token.map(str::to_string)
    };
    wait_for("kithd to print a claim token", || token_in("said").is_some());
    let token = token_in("said").unwrap();

    let post = |path: &str, body: serde_json::Value| {
        let mut curl = Command::new("curl");
        curl.args(["-s", "-k", "--max-time", "10", "-w", "\n%{http_code}"])
            .args(["-H", "Content-Type: application/json", "-d", &body.to_string()])
            .arg(format!("https://127.0.0.1:{port}{path}"));
        let out = String::from_utf8(curl.output().unwrap().stdout).unwrap();
        let (reply, status) = out.rsplit_once('\n').unwrap_or_default();
        let reply = serde_json::from_str(reply).unwrap_or(serde_json::Value::Null);
        (status.parse::<u16>().unwrap_or(0), reply)
    };
    wait_for("the TLS port to answer", || {
        post("/v1/claim", serde_json::json!({ "token": "x", "name": "root" })).0 == 403
    });
    // Only a cluster with no Identity can be claimed: once the socket's admin has made
    // one, the token on the console is worth nothing (and takes nobody's name over).
    daemon.ok(&["identity", "cert", "alice", "--out", "."]);
    for name in ["alice", "root"] {
        let (status, reply) = post("/v1/claim", serde_json::json!({ "token": token, "name": name }));
        assert_eq!(status, 409, "{reply}");
    }
    assert!(!daemon.ok(&["get", "rolebinding"]).contains("cluster-admin"));
    daemon.ok(&["delete", "identity/alice"]);
    // Each token for its own use: one that admits a node makes no admin, and the reverse.
    let join = daemon.ok(&["node", "token"]);
    let join = join.split_whitespace().find(|word| word.starts_with("kith1.")).unwrap();
    let (status, reply) = post("/v1/claim", serde_json::json!({ "token": join, "name": "root" }));
    assert_eq!(status, 403, "{reply}");
    let (status, reply) = post(
        "/v1/join",
        serde_json::json!({ "token": token, "name": "beta", "port": 1 }),
    );
    assert_eq!(status, 403, "{reply}");
    // A name that cannot be an Identity's does not spend the token.
    let (status, reply) = post("/v1/claim", serde_json::json!({ "token": token, "name": "Not A Name" }));
    assert_eq!(status, 422, "{reply}");

    let (status, reply) = post("/v1/claim", serde_json::json!({ "token": token, "name": "root" }));
    assert_eq!(status, 200, "{reply}");
    for (file, field) in [("ca.crt", "ca"), ("root.crt", "cert"), ("root.key", "key")] {
        std::fs::write(dir.join(file), reply[field].as_str().unwrap()).unwrap();
    }
    // The token's last part is the CA's fingerprint, as openssl prints it: who claims
    // can tell the node is the one whose console showed the token.
    let print = Command::new("openssl")
        .args(["x509", "-noout", "-fingerprint", "-sha256", "-in"])
        .arg(dir.join("ca.crt"))
        .output()
        .unwrap();
    let print = String::from_utf8(print.stdout).unwrap().replace(':', "").to_lowercase();
    assert!(print.trim().ends_with(token.rsplit('.').next().unwrap()), "{print}");
    // Good once.
    let (status, reply) = post("/v1/claim", serde_json::json!({ "token": token, "name": "other" }));
    assert_eq!(status, 403, "{reply}");
    assert_eq!(
        reply["error"],
        "the claim token is wrong, already used, or older than an hour"
    );

    // With the certificate, and the node checked against the CA: everything.
    let call = |who: &str, method: &str, path: &str, body: &str| {
        let mut curl = Command::new("curl");
        curl.args([
            "-s",
            "--max-time",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            method,
        ])
        .arg("--cacert")
        .arg(dir.join("ca.crt"))
        .arg("--cert")
        .arg(dir.join(format!("{who}.crt")))
        .arg("--key")
        .arg(dir.join(format!("{who}.key")))
        .args(["--resolve", &format!("kith:{port}:127.0.0.1")]);
        if !body.is_empty() {
            curl.args(["-H", "Content-Type: application/json", "-d", body]);
        }
        let out = curl.arg(format!("https://kith:{port}{path}")).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(call("root", "GET", "/v1/resources", ""), "200");
    let role = serde_json::json!([{
        "apiVersion": "kith.dev/v1", "kind": "Role", "metadata": { "name": "reader" },
        "spec": { "rules": [{ "kinds": ["*"], "verbs": ["get", "list"] }] },
    }]);
    assert_eq!(call("root", "POST", "/v1/apply", &role.to_string()), "200");
    assert!(daemon.ok(&["get", "identity"]).contains("root"));
    assert!(daemon.ok(&["audit"]).contains("claim"), "the claim is in the audit log");
    // A join token, without the node's socket: for who may apply Nodes, and nobody else.
    assert_eq!(call("root", "POST", "/v1/tokens", ""), "200");
    daemon.ok(&["identity", "cert", "alice", "--out", "."]);
    assert_eq!(call("alice", "POST", "/v1/tokens", ""), "403");
    // Nor for one that may apply Nodes and no more: a node may do everything, so a
    // join token is for who could give itself every right anyway.
    let noder = serde_json::json!([
        { "apiVersion": "kith.dev/v1", "kind": "Role", "metadata": { "name": "noder" },
          "spec": { "rules": [{ "kinds": ["Node"], "verbs": ["get", "list", "apply"] }] } },
        { "apiVersion": "kith.dev/v1", "kind": "RoleBinding", "metadata": { "name": "noder-alice" },
          "spec": { "role": "noder", "subjects": ["alice"] } },
    ]);
    assert_eq!(call("root", "POST", "/v1/apply", &noder.to_string()), "200");
    assert_eq!(call("alice", "POST", "/v1/tokens", ""), "403");
    assert_eq!(post("/v1/tokens", serde_json::json!({})).0, 401);
    assert!(daemon.ok(&["node", "token"]).contains("kith1."));

    // There is an Identity now: a restart prints no token.
    daemon.stop();
    std::fs::remove_file(dir.join("kithd.sock")).ok();
    daemon.child = spawn("said-again");
    wait_for("kithd to serve again", || {
        std::fs::read_to_string(dir.join("said-again")).is_ok_and(|said| said.contains("serving other nodes"))
    });
    assert_eq!(token_in("said-again"), None);
}

/// A `vms` unit is a real machine: a Job boots a kernel under KVM, the machine's console is
/// the unit's log, and the Job is done when the machine ends (with no disk the kernel has no
/// root, gives up and restarts, which ends the hypervisor). Skipped where there is no KVM,
/// QEMU or kernel to boot (`KITH_E2E_KERNEL`, else the host's own).
#[test]
fn a_vm_unit_boots_a_kernel_and_its_console_is_the_log() {
    if !e2e() {
        return;
    }
    let kernel = std::env::var("KITH_E2E_KERNEL").ok().or_else(|| {
        let boot = std::fs::read_dir("/boot").ok()?;
        let mut found: Vec<_> = boot.flatten().map(|entry| entry.path()).collect();
        found.sort();
        let kernel = found.into_iter().find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("vmlinuz"))
                && std::fs::File::open(path).is_ok()
        })?;
        Some(kernel.to_string_lossy().into_owned())
    });
    let qemu = Command::new("qemu-system-x86_64").arg("--version").output().is_ok();
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    let (Some(kernel), true, true) = (kernel, qemu, kvm) else {
        eprintln!("skipped: needs /dev/kvm, qemu-system-x86_64 and a kernel (KITH_E2E_KERNEL)");
        return;
    };
    let daemon = Daemon::start("vm");
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Job
metadata:
  name: boot
spec:
  timeoutSeconds: 120
  template:
    restartPolicy: never
    vms:
      - name: machine
        kernel: {kernel}
        cmdline: console=ttyS0 loglevel=7 panic=-1
        cpus: 1
        memory: 256Mi
"
    ));
    wait_for("the machine to end", || daemon.status("Job/boot")["succeeded"] == 1);
    let console = daemon.ok(&["logs", "Job/boot", "--unit", "machine"]);
    assert!(console.contains("Linux version"), "{console}");
    assert!(
        console.contains("Kernel panic"),
        "it had no root to go on with: {console}"
    );
}

/// A template that is `confidential` runs nothing on a node whose processor keeps no guest's
/// memory encrypted, and its status says why. Skipped on a machine that would run it.
#[test]
fn a_confidential_template_runs_nothing_on_a_node_that_encrypts_no_guest() {
    if !e2e() {
        return;
    }
    let on = |path: &str| std::fs::read_to_string(path).is_ok_and(|said| said.trim() == "Y");
    if on("/sys/module/kvm_amd/parameters/sev_snp") || on("/sys/module/kvm_intel/parameters/tdx") {
        eprintln!("skipped: this machine has SEV-SNP or TDX, and would start the guest");
        return;
    }
    let daemon = Daemon::start("confidential");
    daemon.apply(
        "apiVersion: kith.dev/v1
kind: Job
metadata:
  name: sealed
spec:
  template:
    confidential: true
    vms:
      - name: machine
        firmware: /nowhere/OVMF.fd
        disks: [{ path: /nowhere/disk.raw }]
        memory: 256Mi
",
    );
    let notes = || daemon.status("Job/sealed")["notes"].to_string();
    wait_for("the node to say why it runs none of it", || {
        notes().contains("no AMD SEV-SNP and no Intel TDX")
    });
    // (Were the machine started, its hypervisor would have failed on the firmware by now.)
    std::thread::sleep(std::time::Duration::from_secs(2));
    let status = daemon.status("Job/sealed");
    assert!(status["succeeded"] != 1 && status["failed"] != 1, "{status}");
    assert!(
        status["containers"].as_array().is_none_or(|units| units.is_empty()),
        "{status}"
    );
}

/// The cluster makes an image of its own and runs it: a Job fills a Volume, an Image packs
/// the volume when the Job has succeeded, the node's registry serves it to kithd's own pull
/// and to nobody else, and a Job whose container is that image runs what was built; a
/// Workload of another namespace is not given it. (The container needs a program with no
/// libraries: kith built for musl, `sh ci/musl.sh`, or `KITH_E2E_STATIC`; without one the
/// test ends once the registry has served the image.)
#[test]
fn an_image_built_in_the_cluster_is_pulled_from_its_registry_and_run() {
    use std::io::{Read, Write};
    if !e2e() {
        return;
    }
    let port = free_port();
    let args: &'static [&'static str] = Box::leak(Box::new([
        "--registry-port",
        Box::leak(port.to_string().into_boxed_str()),
    ]));
    let daemon = Daemon::start_with("image", args);
    let musl = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/x86_64-unknown-linux-musl/release/kith");
    let fixed = std::env::var("KITH_E2E_STATIC")
        .ok()
        .map(PathBuf::from)
        .or(musl.exists().then_some(musl));
    let program = fixed.clone().unwrap_or(daemon.kith.clone());
    let root = daemon.dir.join("state/volumes/default/out/root");
    let build_name = unique("build");
    let build = format!(
        "mkdir -p {0}/bin && cp {1} {0}/bin/kith",
        root.display(),
        program.display()
    );
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Volume
metadata: {{ name: out }}
spec: {{ node: local, path: root }}
---
{}---
apiVersion: kith.dev/v1
kind: Image
metadata: {{ name: hello }}
spec:
  volume: out
  tag: '1'
  job: {build_name}
  entrypoint: [/bin/kith]
  cmd: [schema]
",
        exec("Job", &build_name, &build, "")
    ));
    wait_for("the image to be made", || {
        daemon.status("Image/hello")["digest"].is_string()
    });
    let status = daemon.status("Image/hello");
    let digest = status["digest"].as_str().unwrap();
    assert_eq!(status["blobs"].as_object().unwrap().len(), 3, "{status}");

    // The registry answers kithd's own pull and nothing else on the node: who asks it as
    // any process could (no TLS, no password) is told nothing, of an Image or at all.
    for path in ["/v2/", "/v2/default/hello/manifests/1"] {
        let mut registry = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        registry
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        // (In one write, and it may fail: the registry hangs up at the first bytes that
        // are not TLS.)
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let _ = registry.write_all(request.as_bytes());
        let mut reply = Vec::new();
        let _ = registry.read_to_end(&mut reply);
        let reply = String::from_utf8_lossy(&reply);
        assert!(
            !reply.contains("HTTP/1.1") && !reply.contains(digest),
            "{path}: {reply}"
        );
    }

    // Another namespace is not given the Image, by kithd's own pull either.
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Namespace
metadata: {{ name: other }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: theirs, namespace: other }}
spec:
  template:
    containers:
      - name: main
        image: localhost:{port}/default/hello:1
"
    ));
    let theirs = || -> serde_json::Value {
        let got = daemon.ok(&["get", "workload/theirs", "-n", "other", "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&got).unwrap()["status"]["containers"][0].clone()
    };
    wait_for("the other namespace to be refused", || theirs()["state"] == "failed");
    let why = theirs()["message"].to_string();
    assert!(why.contains("is the Image of namespace `default`"), "{why}");

    if fixed.is_none() {
        return eprintln!("skipped: the image was not run: no static program (sh ci/musl.sh, or KITH_E2E_STATIC)");
    }
    let run_name = unique("run");
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1
kind: Job
metadata: {{ name: {run_name} }}
spec:
  template:
    containers:
      - name: main
        image: 127.0.0.1:{port}/default/hello:1
"
    ));
    wait_for("what was built to run", || {
        let status = daemon.status(&format!("Job/{run_name}"));
        assert_ne!(
            status["state"],
            "failed",
            "{status} {}",
            daemon.log(&format!("j_default_{run_name}_0_main"))
        );
        status["state"] == "succeeded"
    });
    assert!(
        daemon.log(&format!("j_default_{run_name}_0_main")).contains("Workload"),
        "it ran `kith schema`"
    );
}

/// A Package whose template grows a value far past what it gives (a list repeated
/// lazily, written out whole): the Release says it was refused, and kithd, which renders
/// it in a kithd of its own with its memory held, neither grew by it nor stopped (T-0645,
/// review-2 templates H1). (Some 600 MB, were it rendered in kithd itself.)
#[test]
fn a_template_that_grows_past_its_limits_is_refused() {
    let daemon = Daemon::start("release-grows");
    let package = daemon.dir.join("big");
    std::fs::create_dir_all(package.join("templates")).unwrap();
    std::fs::write(package.join("package.yaml"), "name: big\nversion: 1.0.0\n").unwrap();
    // (Small with its own values, as `kith package push` renders it; the Release's are not.)
    std::fs::write(package.join("values.yaml"), "s: x\nn: 1\n").unwrap();
    let grows = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: {{ name }} }\n\
                 spec: { data: { a: '{{ ([values.s] * values.n) | toYaml | length }}' } }\n";
    std::fs::write(package.join("templates/map.yaml"), grows).unwrap();
    daemon.ok(&["package", "push", "big"]);
    let peak = |daemon: &Daemon| {
        let status = std::fs::read_to_string(format!("/proc/{}/status", daemon.child.id())).unwrap();
        let line = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap()
            .to_string();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap()
    };
    let before = peak(&daemon);
    let s = "x".repeat(100_000);
    daemon.apply(&format!(
        "apiVersion: kith.dev/v1\nkind: Release\nmetadata: {{ name: big }}\nspec: {{ package: {{ name: big }}, values: {{ s: {s}, n: 3000 }} }}\n"
    ));
    wait_for("the release to say it was refused", || {
        daemon.status("Release/big")["state"] == "error"
    });
    // kithd answers, and its peak grew by less than 64 MB; the status says why.
    daemon.ok(&["get", "Package/big-1.0.0"]);
    let after = peak(&daemon);
    assert!(
        after < before + (64 << 10),
        "kithd's peak went from {before} kB to {after} kB"
    );
    let said = daemon.status("Release/big")["message"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(said.contains("more memory"), "{said}");
}

/// Two kithds of one user, each of a cluster of its own, with a Workload and a Secret of the same names
/// (T-1842): each container reads its own cluster's Secret, whatever the other kithd does: it starts, sweeps,
/// is stopped, is killed and starts again. Once both are stopped, nothing of either is in memory.
#[test]
fn two_kithds_of_one_user_keep_their_secrets_apart() {
    if std::env::var_os("KITH_E2E").is_none() {
        eprintln!("skipped: set KITH_E2E=1 (needs network and a delegated cgroup)");
        return;
    }
    /// A runtime directory in memory for these two alone.
    struct Runtime(PathBuf);
    impl Drop for Runtime {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let within = std::env::var_os("XDG_RUNTIME_DIR").map_or("/dev/shm".into(), PathBuf::from);
    let runtime = Runtime(within.join(format!("kith-e2e-{}", std::process::id())));
    std::fs::create_dir(&runtime.0).unwrap();
    let image = std::env::var("KITH_E2E_IMAGE").unwrap_or("mirror.gcr.io/library/busybox:1.36".into());
    let start = |name: &str| {
        let daemon = Daemon::start_in(name, &[], Some(&runtime.0));
        // (A fixture Secret: nothing of it is secret.)
        daemon.apply(&format!(
            "apiVersion: kith.dev/v1
kind: Secret
metadata: {{ name: word }} # pragma: allowlist secret
spec: {{ data: {{ word: of-{name} }} }}
---
apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: web }}
spec:
  template:
    containers:
      - name: main
        image: {image}
        command: [sh, -c, 'while true; do echo \"$(cat /held/word 2>&1)\"; sleep 0.2; done']
        volumeMounts: [{{ secret: word, path: /held }}]
"
        ));
        daemon
    };
    let log = |daemon: &Daemon| daemon.log("w_default_web_0_main");
    // (Its container says this many more lines, each its own word and nothing else.)
    let reads = |daemon: &Daemon, word: &str| {
        let was = log(daemon).lines().count();
        wait_for("the container to read its Secret on", || {
            log(daemon).lines().count() > was + 15
        });
        let said = log(daemon);
        let odd: Vec<&str> = said.lines().filter(|line| *line != word).collect();
        assert!(odd.is_empty(), "{word}: {odd:?}");
    };
    let mut one = start("two-one");
    reads(&one, "of-two-one");
    let mut other = start("two-other");
    reads(&other, "of-two-other");
    reads(&one, "of-two-one");
    let folders = || std::fs::read_dir(runtime.0.join("kith/of")).map_or(0, Iterator::count);
    assert_eq!(folders(), 2, "the two do not share the runtime directory");
    other.stop();
    reads(&one, "of-two-one");
    assert_eq!(folders(), 1, "the one that was stopped left something");
    // Killed, and started again on what it left.
    one.child.kill().unwrap();
    one.child.wait().unwrap();
    assert_eq!(folders(), 1);
    one.child = Daemon::spawn(&one.dir, one.args, one.runtime.as_deref());
    reads(&one, "of-two-one");
    assert_eq!(folders(), 1);
    one.stop();
    assert_eq!(folders(), 0, "nothing stays in memory");
}

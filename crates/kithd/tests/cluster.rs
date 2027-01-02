//! Several kithd on one machine, as a cluster. Include the opt-in cases with
//!
//! ```sh
//! KITH_E2E=1 cargo test -p kithd --test cluster
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
#[path = "common/inside.rs"]
mod inside;
#[path = "common/memory.rs"]
mod memory;
#[path = "../src/scratch.rs"]
pub mod scratch;
#[path = "common/serves.rs"]
mod serves;
use common::unique;

// Cargo sets the test attribute at build time. A separately invoked binary
// (including --ignored) still needs the explicit opt-in at run time.
fn require_e2e() {
    assert!(std::env::var_os("KITH_E2E").is_some(), "set KITH_E2E=1");
}

/// How many times its base a deadline is given: the 1-minute load average over the CPU count,
/// at least 1 and at most 4 (a host loaded past that is not waited on for ever).
fn patience(load: f64, cpus: usize) -> f64 {
    // (clamp passes a NaN through.)
    if load.is_nan() {
        return 1.0;
    }
    (load / cpus.max(1) as f64).clamp(1.0, 4.0)
}

#[test]
fn deadlines_grow_with_the_load_within_bounds() {
    assert_eq!(patience(0.5, 16), 1.0);
    assert_eq!(patience(32.0, 16), 2.0);
    assert_eq!(patience(105.0, 16), 4.0);
    assert_eq!(patience(f64::NAN, 16), 1.0);
    assert_eq!(patience(1000.0, 0), 4.0);
}

/// The base deadline of a wait, grown by the load the host has now.
fn deadline_for(base: Duration) -> Duration {
    let load = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| text.split(' ').next()?.parse().ok())
        .unwrap_or(0.0);
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    base.mul_f64(patience(load, cpus))
}

// Remote summaries keep the panic site even when they truncate the message.
#[track_caller]
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + deadline_for(Duration::from_secs(30));
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

thread_local! {
    // Keep all peers, restarts and console logs together until the test thread exits.
    // A second run can share the Cargo target, but must never reuse a voter's state.
    static ROOT: scratch::Scratch = scratch::Scratch::canonical("kithd-cluster");

    /// The kithd that the nodes a test starts run from here on; none: the one just built.
    static RUNS: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

fn cluster_root() -> PathBuf {
    ROOT.with(|root| root.to_path_buf())
}

/// The nodes this test starts from here on run `kithd` (none: the one just built).
fn run_from_here_on(kithd: Option<&Path>) {
    RUNS.with(|runs| *runs.borrow_mut() = kithd.map(Path::to_path_buf));
}

struct Node {
    child: Child,
    dir: PathBuf,
    port: u16,
    /// The address it listens on.
    host: String,
}

impl Node {
    /// Start a kithd named `name` with its state under `test`, plus `args` (`--kithd PATH` first: that
    /// one in place of the one built here).
    fn start(test: &str, name: &str, args: &[&str]) -> Node {
        // free_port gives the port back before kithd binds it, and these tests run in parallel
        // (and beside other builds): another node can take it in between ("Address already in
        // use", kithd exits 1). A port nobody else holds comes from asking again.
        let mut last = String::new();
        for _ in 0..4 {
            match Node::try_start_in(None, "127.0.0.1", free_port(), test, name, args) {
                Ok(node) => return node,
                Err(why) => last = why,
            }
        }
        panic!("{last}")
    }

    /// The same, listening on `host:port`, in the network namespace `ns` if there is one.
    fn start_in(ns: Option<&str>, host: &str, port: u16, test: &str, name: &str, args: &[&str]) -> Node {
        Node::try_start_in(ns, host, port, test, name, args).unwrap_or_else(|why| panic!("{why}"))
    }

    /// `start_in`, giving the reason when kithd exits before it serves.
    fn try_start_in(
        ns: Option<&str>,
        host: &str,
        port: u16,
        test: &str,
        name: &str,
        args: &[&str],
    ) -> Result<Node, String> {
        let built = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "-p", "kith-cli", "--features", "remote"])
            .status()
            .unwrap();
        assert!(built.success());
        let dir = cluster_root().join(test).join(name);
        // A failed bind may have left state from the previous attempt.
        if let Err(error) = std::fs::remove_dir_all(&dir)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            panic!("cannot clear {dir:?}: {error}");
        }
        std::fs::create_dir_all(&dir).unwrap();
        let mut node = Node {
            child: Node::spawn_in(ns, host, &dir, name, port, args),
            dir,
            port,
            host: host.to_string(),
        };
        // Fail at once if kithd exited (a socket path it could not bind, say), not after the wait.
        let mut exited = None;
        wait_for("kithd to serve", || {
            if let Some(status) = node.child.try_wait().unwrap() {
                exited = Some(format!(
                    "kithd exited ({status}) before serving {}",
                    node.dir.join("kithd.sock").display()
                ));
                return true;
            }
            serves::serves(&node.dir)
        });
        match exited {
            Some(why) => Err(why),
            None => Ok(node),
        }
    }

    fn spawn(dir: &Path, name: &str, port: u16, args: &[&str]) -> Child {
        Node::spawn_in(None, "127.0.0.1", dir, name, port, args)
    }

    fn spawn_in(ns: Option<&str>, host: &str, dir: &Path, name: &str, port: u16, args: &[&str]) -> Child {
        let (kithd, args) = match args {
            ["--kithd", other, rest @ ..] => (PathBuf::from(*other), rest),
            _ => {
                let kithd = RUNS.with(|runs| runs.borrow().clone());
                (
                    kithd.unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_kithd"))),
                    args,
                )
            }
        };
        let mut command = match ns {
            // (nsenter, not `ip netns exec`: that hides the cgroups kithd puts its units in.)
            Some(ns) => {
                let mut command = Command::new("nsenter");
                command.arg(format!("--net=/run/netns/{ns}")).arg(kithd);
                command
            }
            None => Command::new(kithd),
        };
        command
            .current_dir(dir)
            .args(["--state", "state", "--socket", "kithd.sock", "--name", name])
            .args(["--listen", &format!("{host}:{port}")])
            // (No registry unless a test names one: every node would else try port 5000.)
            .args(if args.contains(&"--registry-port") {
                Vec::new()
            } else {
                vec!["--registry-port", "0"]
            })
            .args(args)
            .envs(memory::own(dir))
            .stdin(Stdio::null())
            // (To a file the test can read: [`Node::console`].)
            .stderr(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("kithd.log"))
                    .unwrap(),
            )
            .spawn()
            .unwrap()
    }

    /// What this node has said on its console since it was first started.
    fn console(&self) -> String {
        std::fs::read_to_string(self.dir.join("kithd.log")).unwrap_or_default()
    }

    fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Its name in the cluster, which is its folder's.
    fn name(&self) -> String {
        self.dir.file_name().unwrap().to_string_lossy().into_owned()
    }

    /// Run `kith` against this node; returns (exit code, stdout, stderr).
    fn kith(&self, args: &[&str]) -> (i32, String, String) {
        Node::kith_in(&self.dir, args)
    }

    /// The same, against the node whose folder is `dir`.
    fn kith_in(dir: &Path, args: &[&str]) -> (i32, String, String) {
        let kith = Path::new(env!("CARGO_BIN_EXE_kithd")).with_file_name("kith");
        let out = Command::new(kith)
            .args(args)
            .current_dir(dir)
            // Relative: a Unix socket's path holds 107 bytes, and a test's under a worktree's
            // target (as a lane's landing check runs it) is longer.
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

    /// The name and address of every Node this node lists.
    fn nodes(&self) -> Vec<(String, String)> {
        let nodes: serde_json::Value = serde_json::from_str(&self.ok(&["get", "node", "-o", "json"])).unwrap();
        let name_and_address = |node: &serde_json::Value| {
            let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
            (text(&node["metadata"]["name"]), text(&node["status"]["address"]))
        };
        nodes.as_array().unwrap().iter().map(name_and_address).collect()
    }

    fn stop(&mut self) {
        let _ = Command::new("kill")
            .arg(self.child.id().to_string())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.wait();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
        // (Its console is in a file, not the terminal: a failing test still shows it.)
        if std::thread::panicking() {
            eprintln!("--- console of {} ---\n{}", self.dir.display(), self.console());
        }
    }
}

/// Run a kithd that is expected to give up; returns what it said.
fn kithd_fails(dir: &Path, args: &[&str]) -> String {
    std::fs::create_dir_all(dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(dir)
        .args(["--state", "state", "--socket", "kithd.sock", "--listen", "127.0.0.1:0"])
        .args(args)
        .output()
        .unwrap();
    assert!(!out.status.success(), "kithd {args:?} was expected to fail");
    String::from_utf8(out.stderr).unwrap()
}

/// A raw HTTPS request with no client certificate; returns the status code.
fn status_without_certificate(address: &str, path: &str) -> String {
    let out = Command::new("curl")
        .args(["-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"])
        .arg(format!("https://{address}{path}"))
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn nodes_join_over_mutual_tls() {
    require_e2e();
    let test = "join";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    assert_eq!(alpha.nodes(), [("alpha".to_string(), alpha.address())]);

    // Without a certificate only the CA can be read: no resources, and no joining without a token.
    assert_eq!(status_without_certificate(&alpha.address(), "/v1/ca"), "200");
    assert_eq!(status_without_certificate(&alpha.address(), "/v1/resources"), "401");
    let scratch = cluster_root().join(test);
    let join = |dir: &str, name: &str, token: &str| {
        let args = ["--name", name, "--join", &alpha.address(), "--token", token];
        let _ = std::fs::remove_dir_all(scratch.join(dir));
        kithd_fails(&scratch.join(dir), &args)
    };
    let zeros = "0".repeat(64);
    // A token that names no node (as tokens from before did) is sent to whoever answers.
    let said = join("x1", "x1", &format!("kith1.{zeros}.{zeros}"));
    assert!(said.contains("its CA does not match the token"), "{said}");
    assert!(said.contains("this token names no node"), "{said}");

    let token = alpha.ok(&["node", "token"]);
    let token = token.trim();
    // A token for this cluster, but not one alpha made.
    let said = join(
        "x2",
        "x2",
        &format!("kith1.{zeros}.{}", token.split('.').nth(2).unwrap()),
    );
    assert!(said.contains("the join token is wrong"), "{said}");
    assert!(said.contains("this token names no node"), "{said}");
    // A name that is taken does not spend the token.
    let said = join("x3", "alpha", token);
    assert!(said.contains("already in the cluster"), "{said}");

    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token]);
    let both = [
        ("alpha".to_string(), alpha.address()),
        ("beta".to_string(), beta.address()),
    ];
    assert_eq!(alpha.nodes(), both);
    // beta is sent the store, and a change made through beta is seen on alpha.
    wait_for("beta to have the store", || beta.nodes() == both);
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: shared }\nspec: { data: { a: b } }\n";
    std::fs::write(beta.dir.join("cm.yaml"), config).unwrap();
    beta.ok(&["apply", "-f", "cm.yaml"]);
    assert!(alpha.ok(&["get", "ConfigMap/shared"]).contains("shared"));
    // beta's own port is for members only too.
    assert_eq!(status_without_certificate(&beta.address(), "/v1/resources"), "401");
    // Only the node with the CA key admits nodes, and beta says so.
    let (code, _, err) = beta.kith(&["node", "token"]);
    assert!(code != 0 && err.contains("the one the cluster was started on"), "{err}");
    // A token of alpha's taken to another node of the cluster: beta is sent nothing, and
    // the joiner says who it called and who answered.
    let elsewhere = alpha.ok(&["node", "token"]);
    let args = ["--name", "x6", "--join", &beta.address(), "--token", elsewhere.trim()];
    let _ = std::fs::remove_dir_all(scratch.join("x6"));
    let said = kithd_fails(&scratch.join("x6"), &args);
    assert!(
        said.contains("node alpha was called, and a certificate naming beta answered"),
        "{said}"
    );
    // A state directory that holds a store is not thrown away by joining.
    std::fs::create_dir_all(scratch.join("x5/state/raft")).unwrap();
    let args = ["--name", "x5", "--join", &alpha.address(), "--token", token];
    let said = kithd_fails(&scratch.join("x5"), &args);
    assert!(said.contains("already holds a store"), "{said}");

    // The token was good once.
    let said = join("x4", "gamma", token);
    assert!(said.contains("the join token is wrong"), "{said}");

    // beta is still a member after a restart, with no token.
    beta.stop();
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("beta to answer again", || beta.kith(&["get", "node"]).0 == 0);
    assert_eq!(beta.nodes(), both);
    assert!(beta.ok(&["get", "ConfigMap/shared"]).contains("shared"));
}

/// Stops `node` and starts it again, on the kithd the test runs now ([`run_from_here_on`]).
fn start_again(node: &mut Node, name: &str) {
    node.stop();
    node.child = Node::spawn(&node.dir, name, node.port, &[]);
    wait_for("it to answer again", || node.kith(&["get", "node"]).0 == 0);
}

/// [`wait_for`], for what a node looks for once a minute.
fn wait_minutes(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + deadline_for(Duration::from_secs(200));
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A ConfigMap `name` written through `through` comes to every one of `nodes`.
fn written_everywhere(name: &str, through: &Node, nodes: &[&Node]) {
    let text =
        format!("apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{}} }}\n");
    std::fs::write(through.dir.join("written.yaml"), text).unwrap();
    // (It may have to wait for a leader. It is never lost over a certificate, T-0731.)
    wait_for("a write to be taken", || {
        let (code, out, err) = through.kith(&["apply", "-f", "written.yaml"]);
        assert!(!format!("{out}{err}").contains("out of its time"), "{out}{err}");
        code == 0
    });
    wait_for("the write to be everywhere", || {
        nodes
            .iter()
            .all(|node| node.kith(&["get", &format!("ConfigMap/{name}")]).0 == 0)
    });
}

/// Each of `nodes` answers `kith get KEY` as the others do: the same resource, or that there is none.
///
/// A write is on the node that led and on the node it went through once it is answered, and on every other
/// node a moment later. So who asks another node next waits for this first, with a node that is known to have
/// the write among `nodes`: a node that never gets it is a failure still, and named.
fn alike(nodes: &[&Node], key: &str) {
    let said = |node: &&Node| match node.kith(&["get", key, "-o", "json"]) {
        (0, out, _) => Ok(out),
        (_, _, err) if err.contains("not found") => Ok("none".to_string()),
        (_, _, err) => Err(err),
    };
    let names: Vec<String> = nodes.iter().map(|node| node.name()).collect();
    let mut last = Vec::new();
    let deadline = Instant::now() + deadline_for(Duration::from_secs(30));
    loop {
        last.clear();
        last.extend(nodes.iter().map(said));
        if last[0].is_ok() && last.iter().all(|said| *said == last[0]) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {key} to be the same on {names:?}: {last:#?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The first node of a cluster has written itself down. (It answers before that, with no nodes.)
fn lists_itself(node: &Node) {
    let key = format!("node/{}", node.name());
    wait_for(&format!("{} to list itself", node.name()), || {
        node.kith(&["get", &key]).0 == 0
    });
}

/// Each of `nodes` has applied the store's `format`, or a later one. (Not that its log holds the mark: a node
/// applies an entry after it has it, a follower only with the leader's next message, and refuses until then
/// what the format allows. And each mark is a change of the store.)
fn in_format(nodes: &[&Node], format: u32) {
    let has = |node: &&Node| {
        let (_, said, _) = node.kith(&["node", "status"]);
        let line = said.lines().find_map(|line| line.strip_prefix("store format: "));
        line.is_some_and(|now| now.parse::<u32>().unwrap() >= format)
    };
    wait_for(&format!("every node to be in store format {format}"), || {
        nodes.iter().all(has)
    });
}

/// Which of `nodes` leads, once each of them says the same one does. (Never taken for given where three vote: one
/// that is held up for a second or two by a busy machine loses the lead to another.)
fn leads_of(nodes: &[&Node]) -> usize {
    let leader = |node: &Node| {
        let (_, said, _) = node.kith(&["node", "status"]);
        let line = said.lines().find_map(|line| line.strip_prefix("leader:    "));
        line.map(str::to_string)
    };
    let mut found = None;
    wait_for("the nodes to name one leader among them", || {
        let said = leader(nodes[0]);
        found = nodes.iter().position(|node| Some(node.name()) == said);
        found.is_some() && nodes.iter().all(|node| leader(node) == said)
    });
    found.unwrap()
}

/// `nodes`, all of which vote, with the one that leads first and the others in their order.
fn leader_first(nodes: [Node; 3]) -> [Node; 3] {
    let at = leads_of(&nodes.each_ref());
    let mut nodes = nodes;
    nodes[..=at].rotate_right(1);
    nodes
}

/// What `act` does at `node` while another of the voters leads. An election can give the lead back to `node` in
/// between, and what was done then shows nothing: `node` is started again (by `start`), so that another leads,
/// and it is done anew, five times at most. (`act` is told which time it is, for a name nobody has.)
fn while_it_follows<T>(
    node: &mut Node,
    others: &[&Node],
    start: impl Fn(&Node) -> Child,
    mut act: impl FnMut(&Node, u32) -> T,
) -> T {
    let leads = |node: &Node| {
        let all: Vec<&Node> = std::iter::once(node).chain(others.iter().copied()).collect();
        leads_of(&all) == 0
    };
    for time in 0..5 {
        while leads(node) {
            node.stop();
            leads_of(others);
            node.child = start(node);
        }
        let done = act(node, time);
        if !leads(node) {
            return done;
        }
        eprintln!("{} came to lead meanwhile: done again", node.name());
    }
    panic!("{} led again each of five times", node.name());
}

/// Each of `nodes` answers every other what only nodes ask, and only of a node that is current where the
/// certificate shown is out of its time or old.
fn all_answer(nodes: &[&Node]) {
    for asked in nodes {
        for asks in nodes.iter().filter(|asks| asks.port != asked.port) {
            wait_for("a node to answer another", || {
                status_as_node(&asked.address(), &asks.dir.join("state/pki"), "GET", "/v1/node-metrics") == "200"
            });
        }
    }
}

/// Writes one ConfigMap after another, through each of some nodes in turn, while a test stops and starts
/// them: what was taken may not be lost.
struct Writer {
    stop: Arc<AtomicBool>,
    /// The name of each that was taken, and when.
    taken: Arc<Mutex<Vec<(String, Instant)>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Writer {
    fn start(nodes: &[&Node]) -> Writer {
        let (stop, taken) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
        let dirs: Vec<PathBuf> = nodes.iter().map(|node| node.dir.clone()).collect();
        let (stopped, list) = (stop.clone(), taken.clone());
        let thread = std::thread::spawn(move || {
            for (n, dir) in dirs.iter().cycle().enumerate() {
                if stopped.load(Ordering::Relaxed) {
                    return;
                }
                let name = format!("written-{n}");
                let text = format!(
                    "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{}} }}\n"
                );
                std::fs::write(dir.join("stream.yaml"), text).unwrap();
                // (A node that is stopped, or has no leader for a moment, takes none: not counted.)
                if Node::kith_in(dir, &["apply", "-f", "stream.yaml"]).0 == 0 {
                    list.lock().unwrap().push((name, Instant::now()));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        Writer {
            stop,
            taken,
            thread: Some(thread),
        }
    }

    /// Writes are taken now, `when`.
    fn goes_on(&self, when: &str) {
        let was = self.taken.lock().unwrap().len();
        wait_for(&format!("writes to be taken {when}"), || {
            self.taken.lock().unwrap().len() >= was + 3
        });
    }

    /// No more writes: every one that was taken is on each of `nodes`, and there never was a minute without
    /// one, whichever node was stopped (a leader is elected again, and a write that waits for one is taken).
    fn all_on(mut self, nodes: &[&Node]) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
        let taken = std::mem::take(&mut *self.taken.lock().unwrap());
        let longest = taken.windows(2).map(|two| two[1].1 - two[0].1).max().unwrap();
        eprintln!(
            "{} writes were taken, and never none for longer than {longest:?}",
            taken.len()
        );
        assert!(
            longest < deadline_for(Duration::from_secs(60)),
            "no write was taken for {longest:?}"
        );
        for node in nodes {
            wait_for("each write that was taken to be on every node", || {
                let (code, listed, _) = node.kith(&["get", "configmap", "-o", "json"]);
                let listed: serde_json::Value = serde_json::from_str(&listed).unwrap_or_default();
                let listed = listed.as_array().cloned().unwrap_or_default();
                let has: BTreeSet<&str> = listed.iter().filter_map(|it| it["metadata"]["name"].as_str()).collect();
                code == 0 && taken.iter().all(|(name, _)| has.contains(name.as_str()))
            });
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Whether one of `nodes` said that the store is in `format` from then on.
fn moved_to(format: u32, nodes: &[&Node]) -> bool {
    let said = format!("(format {format}: an older kithd does not read it)");
    nodes.iter().any(|node| node.console().contains(&said))
}

/// Where a node keeps its store.
fn store_of(node: &Node) -> PathBuf {
    node.dir.join("state").join("raft")
}

/// All that the store of `node` (stopped) holds: each file with its bytes, and of the log, a redb database,
/// each key of each table with its value. (Not the log's own bytes: to open the database is to write in it
/// where its free pages are, and every kithd opens it to read which format it is.)
fn held_by_store(node: &Node) -> BTreeMap<String, Vec<u8>> {
    use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle};
    let (mut held, mut tables) = (BTreeMap::new(), BTreeSet::new());
    for file in std::fs::read_dir(store_of(node)).unwrap() {
        let path = file.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name != "log.redb" {
            held.insert(name, std::fs::read(path).unwrap());
            continue;
        }
        // (Read only: what looks must not write either. It fails on a file that was not closed whole.)
        let log = redb::ReadOnlyDatabase::open(&path).unwrap().begin_read().unwrap();
        tables.extend(log.list_tables().unwrap().map(|table| table.name().to_string()));
        for row in log
            .open_table(TableDefinition::<u64, &[u8]>::new("log"))
            .unwrap()
            .iter()
            .unwrap()
        {
            let (index, entry) = row.unwrap();
            held.insert(format!("log {}", index.value()), entry.value().to_vec());
        }
        for row in log
            .open_table(TableDefinition::<&str, &[u8]>::new("meta"))
            .unwrap()
            .iter()
            .unwrap()
        {
            let (key, value) = row.unwrap();
            held.insert(format!("meta {}", key.value()), value.value().to_vec());
        }
    }
    assert!(
        tables.iter().eq(["log", "meta"]),
        "other tables than this knows: {tables:?}"
    );
    held
}

/// A short certificate for alpha, beta and gamma, as a kithd that knows them makes it.
fn short_certificates(nodes: [&Node; 3]) {
    for (node, name) in nodes.into_iter().zip(["alpha", "beta", "gamma"]) {
        wait_minutes("a short certificate each", || {
            let (_, said, _) = node.kith(&["node", "status"]);
            said.contains(&format!("certificate of {name} ends in 14 days"))
        });
    }
}

/// (T-1413) A cluster of an older kithd, brought to this one node by node while writes go on: each serves
/// and writes beside the others throughout. While one node is still on the older one, a node that was updated
/// can go back to it. After the last, the store is in this kithd's format: the older one refuses it at once
/// and changes nothing, and this one goes on from it with nothing lost. And (T-0731) nobody has a short
/// certificate while one of them knows none.
///
/// ci/e2e.py builds the older one and names it (KITH_OLDER_KITHD, and in KITH_OLDER_FORMAT the last store
/// format it reads).
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn an_older_kithd_stands_beside_newer_ones_through_an_upgrade_and_back() {
    require_e2e();
    let Some(older) = std::env::var_os("KITH_OLDER_KITHD").map(PathBuf::from) else {
        return eprintln!("skipped: KITH_OLDER_KITHD names no kithd to stand beside this one");
    };
    let reads = std::env::var("KITH_OLDER_FORMAT").expect("KITH_OLDER_FORMAT: the last store format the older reads");
    let reads: u32 = reads.parse().unwrap();
    run_from_here_on(Some(&older));
    let (mut alpha, mut beta, mut gamma, ..) = three_with_admin("mixed");
    written_everywhere("all-older", &beta, &[&alpha, &beta, &gamma]);
    // Theirs are of ten years and begin in 1975: older by far than the sixteen days after which this kithd
    // counts one as ended (as all are in a cluster that was there before it).
    for node in [&alpha, &beta, &gamma] {
        let mut read = Command::new("openssl");
        read.args(["x509", "-noout", "-startdate", "-in"])
            .arg(node.dir.join("state/pki/node.crt"));
        let begins = String::from_utf8(read.output().unwrap().stdout).unwrap();
        assert!(begins.contains("1975"), "{begins}");
    }
    // As in a cluster that has run for a while: the store as far on as the older kithd takes it.
    wait_minutes("the older kithd's last store format", || {
        moved_to(reads, &[&alpha, &beta, &gamma])
    });
    let said = |node: &Node| node.kith(&["node", "status"]).1;
    let writer = Writer::start(&[&alpha, &beta, &gamma]);

    run_from_here_on(None);
    start_again(&mut beta, "beta");
    writer.goes_on("beside one newer node");
    // (Through an older one first: beta may lead, and be current again in a moment only.)
    written_everywhere("one-newer", &alpha, &[&alpha, &beta, &gamma]);
    written_everywhere("one-newer-too", &beta, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    // The node that makes the certificates away, a newer one and an older one left.
    alpha.stop();
    written_everywhere("no-issuer", &gamma, &[&beta, &gamma]);
    written_everywhere("no-issuer-too", &beta, &[&beta, &gamma]);
    all_answer(&[&beta, &gamma]);
    start_again(&mut beta, "beta");
    written_everywhere("no-issuer-again", &gamma, &[&beta, &gamma]);
    all_answer(&[&beta, &gamma]);
    run_from_here_on(Some(&older));
    start_again(&mut alpha, "alpha");
    run_from_here_on(None);
    start_again(&mut gamma, "gamma");
    writer.goes_on("beside two newer nodes");
    written_everywhere("two-newer", &gamma, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    // alpha makes the certificates, and its kithd knows no short ones: ten years, and who it waits for.
    let waits = "for ten years for now: node alpha runs a kithd that knows no short ones";
    wait_for("beta to say whom the certificates wait for", || {
        said(&beta).contains(waits)
    });
    assert!(!said(&beta).contains("beta ends in 14 days"), "{}", said(&beta));

    // alpha is on the older one still: beta, which was updated, can go back to it, and come again.
    run_from_here_on(Some(&older));
    start_again(&mut beta, "beta");
    writer.goes_on("with an updated node gone back");
    written_everywhere("back-in-the-middle", &beta, &[&alpha, &beta, &gamma]);
    written_everywhere("back-in-the-middle-too", &gamma, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    run_from_here_on(None);
    start_again(&mut beta, "beta");
    written_everywhere("two-newer-again", &beta, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    assert!(
        reads == kith_store::FORMAT || !moved_to(reads + 1, &[&alpha, &beta, &gamma]),
        "the store moved on while alpha could not read it"
    );

    start_again(&mut alpha, "alpha");
    writer.goes_on("with every node updated");
    written_everywhere("all-newer", &alpha, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    short_certificates([&alpha, &beta, &gamma]);
    wait_minutes("this kithd's store format", || {
        moved_to(kith_store::FORMAT, &[&alpha, &beta, &gamma])
    });

    if reads == kith_store::FORMAT {
        eprintln!("skipped: the older kithd reads this one's store format, so there is no refusal to see");
    } else {
        refused_and_unchanged(&mut beta, &older, reads);
        writer.goes_on("after the refusal");
        written_everywhere("after-the-refusal", &beta, &[&alpha, &beta, &gamma]);
        all_answer(&[&alpha, &beta, &gamma]);
    }
    writer.all_on(&[&alpha, &beta, &gamma]);
    for node in [&mut alpha, &mut beta, &mut gamma] {
        node.stop();
    }
}

/// `beta`, its store in this kithd's format, is started on the `older` kithd, which reads formats up to
/// `reads`: that one says so and nothing else, stops at once, and changes nothing the store holds. Then
/// beta is started on this kithd again.
fn refused_and_unchanged(beta: &mut Node, older: &Path, reads: u32) {
    // (The last format is said by the leader. beta has it once it has what was written after.)
    written_everywhere("last-format", beta, &[&*beta]);
    beta.stop();
    let (kept, console) = (held_by_store(beta), beta.console().len());
    let format = kith_store::FORMAT.to_string();
    assert_eq!(kept["meta format"], format.as_bytes());
    assert!(kept.keys().any(|key| key.starts_with("log ")), "{:?}", kept.keys());
    run_from_here_on(Some(older));
    let started = Instant::now();
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    let mut ended = None;
    while ended.is_none() && started.elapsed() < deadline_for(Duration::from_secs(5)) {
        std::thread::sleep(Duration::from_millis(20));
        ended = beta.child.try_wait().unwrap();
    }
    let last = beta.console()[console..].to_string();
    assert!(
        ended.is_some_and(|ended| !ended.success()),
        "the older kithd did not stop at once on a store it cannot read: {ended:?}\n{last}"
    );
    let why = format!(
        "kithd: {} is in format {format} and this kithd reads up to format {reads}: start the kithd that wrote it, or \
         a newer one\n",
        store_of(beta).join("log.redb").display()
    );
    assert_eq!(last, why);
    let now = held_by_store(beta);
    let changed: Vec<_> = kept
        .keys()
        .chain(now.keys())
        .filter(|key| kept.get(*key) != now.get(*key))
        .collect();
    assert!(
        changed.is_empty(),
        "the older kithd changed the store it refused: {changed:?}"
    );
    run_from_here_on(None);
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("beta to answer again", || beta.kith(&["get", "node"]).0 == 0);
}

/// (T-1413) After the last node of a cluster was updated, one goes back to a kithd that reads the same store
/// format: it serves and writes beside the others, and no write is lost. And (T-0731) where that one knows no
/// short certificates, they are made for ten years again. ci/e2e.py builds it, from the commit that brought
/// this store format, and names it (KITH_SAME_FORMAT_KITHD).
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_kithd_of_the_same_store_format_can_be_gone_back_to_after_the_upgrade() {
    require_e2e();
    let Some(older) = std::env::var_os("KITH_SAME_FORMAT_KITHD").map(PathBuf::from) else {
        return eprintln!("skipped: KITH_SAME_FORMAT_KITHD names no kithd to go back to");
    };
    run_from_here_on(Some(&older));
    let (mut alpha, mut beta, mut gamma, ..) = three_with_admin("same-format");
    let said = |node: &Node| node.kith(&["node", "status"]).1;
    let writer = Writer::start(&[&alpha, &beta, &gamma]);
    run_from_here_on(None);
    for (node, name) in [(&mut beta, "beta"), (&mut gamma, "gamma"), (&mut alpha, "alpha")] {
        start_again(node, name);
        writer.goes_on("through the upgrade");
    }
    written_everywhere("all-newer", &alpha, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    short_certificates([&alpha, &beta, &gamma]);
    wait_minutes("this kithd's store format", || {
        moved_to(kith_store::FORMAT, &[&alpha, &beta, &gamma])
    });

    // beta goes back.
    run_from_here_on(Some(&older));
    start_again(&mut beta, "beta");
    writer.goes_on("with a node gone back");
    written_everywhere("one-back", &beta, &[&alpha, &beta, &gamma]);
    written_everywhere("one-back-too", &alpha, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    // (A kithd that knows short certificates has these words in it.)
    let words = b"knows no short ones";
    let knows = std::fs::read(&older)
        .unwrap()
        .windows(words.len())
        .any(|at| at == words);
    if !knows {
        let waits = "for ten years for now: node beta runs a kithd that knows no short ones";
        wait_for("alpha to say that it makes them for ten years again", || {
            said(&alpha).contains(waits)
        });
    }
    // And with gamma, which has a short one and is started again, all three still go on.
    run_from_here_on(None);
    start_again(&mut gamma, "gamma");
    written_everywhere("at-the-end", &gamma, &[&alpha, &beta, &gamma]);
    all_answer(&[&alpha, &beta, &gamma]);
    writer.all_on(&[&alpha, &beta, &gamma]);
    for node in [&mut alpha, &mut beta, &mut gamma] {
        node.stop();
    }
}

/// The node's certificate on its disk made again by the cluster's CA (alpha's), over since `days` ago.
fn end_certificate(node: &Node, alpha: &Node, days: u64) {
    let at = |days: u64| {
        let asked = format!("{days} days ago");
        let out = Command::new("date")
            .args(["-u", "-d", &asked, "+%Y%m%d%H%M%SZ"])
            .output();
        String::from_utf8(out.unwrap().stdout).unwrap().trim().to_string()
    };
    let (of, ca) = (node.dir.join("state/pki"), alpha.dir.join("state/pki"));
    let made = Command::new("openssl")
        .arg("x509")
        .args(["-not_before", &at(days + 15), "-not_after", &at(days)])
        .arg("-in")
        .arg(of.join("node.crt"))
        .arg("-CA")
        .arg(ca.join("ca.crt"))
        .arg("-CAkey")
        .arg(ca.join("ca.key"))
        .arg("-out")
        .arg(of.join("ended.crt"))
        .output()
        .unwrap();
    assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    std::fs::rename(of.join("ended.crt"), of.join("node.crt")).unwrap();
}

/// (T-0731) A cluster that was off for weeks, all its nodes' certificates over, and the one node that makes
/// them gone: the two that are left elect a leader and take writes, and say what is wrong. When that node is
/// back, its own as old, each has a new one within minutes.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_cluster_off_past_its_certificates_goes_on_without_the_node_that_makes_them() {
    require_e2e();
    let (mut alpha, mut beta, mut gamma, ..) = three_with_admin("ended");
    written_everywhere("before", &beta, &[&alpha, &beta, &gamma]);
    for node in [&alpha, &beta, &gamma] {
        wait_minutes("each to have what it shows people", || {
            node.dir.join("state/pki/serve.crt").exists()
        });
    }
    for node in [&mut alpha, &mut beta, &mut gamma] {
        node.stop();
    }
    for node in [&beta, &gamma, &alpha] {
        end_certificate(node, &alpha, 21);
    }
    let again = |node: &mut Node, name: &str| node.child = Node::spawn(&node.dir, name, node.port, &[]);
    again(&mut beta, "beta");
    again(&mut gamma, "gamma");
    let said = |node: &Node| node.kith(&["node", "status"]);
    wait_for("the two that are left to elect one", || {
        let (beta, gamma) = (said(&beta).1, said(&gamma).1);
        let leads = |name: &str| {
            let line = format!("leader:    {name}\n");
            [&beta, &gamma].iter().all(|said| said.contains(&line))
        };
        leads("beta") || leads("gamma")
    });
    written_everywhere("weeks-later", &beta, &[&beta, &gamma]);
    written_everywhere("weeks-later-too", &gamma, &[&beta, &gamma]);
    // Who knows the CA alone (kubectl, a browser, `kith --server`) is still shown a certificate that is good.
    std::fs::copy(beta.dir.join("state/pki/ca.crt"), beta.dir.join("ca.pem")).unwrap();
    let person = Command::new("curl")
        .args(["-sS", "--max-time", "5", "--cacert"])
        .arg(beta.dir.join("ca.pem"))
        .args(["--resolve", &format!("kith:{}:127.0.0.1", beta.port)])
        .arg(format!("https://kith:{}/v1/ca", beta.port))
        .output()
        .unwrap();
    assert!(person.status.success(), "{}", String::from_utf8_lossy(&person.stderr));
    // And the way in once that is over too: the key its Node names, held to without a date (the guide's words).
    let print = beta.ok(&["get", "node/beta", "-o", "json"]);
    let print: serde_json::Value = serde_json::from_str(&print).unwrap();
    let print = print["status"]["certificate"].as_str().unwrap().to_string();
    let get_in = |print: &str| {
        let bytes: Vec<u8> = (0..print.len() / 2)
            .map(|n| u8::from_str_radix(&print[2 * n..2 * n + 2], 16).unwrap())
            .collect();
        let pin = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
        let mut curl = Command::new("curl");
        curl.args(["-sSk", "--max-time", "5", "--pinnedpubkey", &format!("sha256//{pin}")]);
        curl.arg(format!("https://{}/v1/ca", beta.address()));
        curl.output().unwrap().status.success()
    };
    assert!(get_in(&print), "the node is not known by its key");
    assert!(!get_in(&"ab".repeat(32)), "any key is taken for the node's");
    let (_, out, err) = said(&beta);
    assert!(out.contains("certificate of beta ended 21 days ago"), "{out}");
    assert!(err.contains("Who makes them: alpha."), "{err}");

    again(&mut alpha, "alpha");
    for (node, name) in [(&alpha, "alpha"), (&beta, "beta"), (&gamma, "gamma")] {
        wait_minutes("a new certificate each", || {
            said(node).1.contains(&format!("certificate of {name} ends in 14 days"))
        });
    }
    written_everywhere("all-back", &alpha, &[&alpha, &beta, &gamma]);
    let (_, _, err) = said(&beta);
    assert!(!err.contains("is not made again"), "{err}");
}

/// A raw HTTPS request with the node certificate kept in `dir`; returns the status code.
fn status_as_node(address: &str, dir: &Path, method: &str, path: &str) -> String {
    curl_as_node(address, dir, method, path).0
}

/// (The status curl says, and curl's own exit code: 0 for an answer, 28 for a timeout, 35 or 56 for a
/// TLS connection that was cut.)
fn curl_as_node(address: &str, dir: &Path, method: &str, path: &str) -> (String, i32) {
    let out = Command::new("curl")
        .args([
            "-sk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{exitcode}",
            "--max-time",
            "5",
            "-X",
            method,
        ])
        .arg("--cert")
        .arg(dir.join("node.crt"))
        .arg("--key")
        .arg(dir.join("node.key"))
        .arg(format!("https://{address}{path}"))
        .output()
        .unwrap();
    let said = String::from_utf8(out.stdout).unwrap();
    let (code, exit) = said.split_once(' ').unwrap_or_else(|| panic!("curl said {said:?}"));
    (code.to_string(), exit.trim().parse().unwrap())
}

/// Is the certificate in `dir` refused at the TLS handshake (a revoked one is, before a request is
/// read, so it has no status: curl says 000 and its connection fails with 35 or 56)? Not a timeout
/// (28), not a port that does not answer (7), not a status of the API (a 401 is the request's check).
fn refused_at_handshake(address: &str, dir: &Path, method: &str, path: &str) -> bool {
    let (code, exit) = curl_as_node(address, dir, method, path);
    code == "000" && [35, 56].contains(&exit)
}

/// `refused_at_handshake` for the API and for a node route, the two a taken certificate would try.
fn is_shut_out(address: &str, dir: &Path) -> bool {
    refused_at_handshake(address, dir, "GET", "/v1/resources")
        && refused_at_handshake(address, dir, "POST", "/v1/raft/write")
}

/// (Not behind KITH_E2E: it pulls nothing, and a test that is skipped proves nothing.)
#[test]
fn an_evicted_nodes_certificate_is_refused_at_once_and_stays_refused() {
    let test = "evicted";
    let mut alpha = Node::start(test, "alpha", &[]);
    let address = alpha.address();
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    // A join goes through the check: beta is sent the store, and writes through alpha.
    let token = alpha.ok(&["node", "token"]);
    let mut beta = Node::start(test, "beta", &["--join", &address, "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: shared }\nspec: { data: { a: b } }\n";
    std::fs::write(beta.dir.join("cm.yaml"), config).unwrap();
    beta.ok(&["apply", "-f", "cm.yaml"]);

    // The certificate beta was given, as whoever took the machine would have it.
    let taken = cluster_root().join(test).join("taken");
    let _ = std::fs::remove_dir_all(&taken);
    std::fs::create_dir_all(&taken).unwrap();
    for file in ["node.crt", "node.key"] {
        std::fs::copy(beta.dir.join("state/pki").join(file), taken.join(file)).unwrap();
    }
    let api = || status_as_node(&address, &taken, "GET", "/v1/resources");
    // (A node route: what is posted is not a write, and a member is told so.)
    let route = || status_as_node(&address, &taken, "POST", "/v1/raft/write");
    // (403, not 401: it is taken for the node it is, and a node has no right of its own on the API.)
    assert_eq!(api(), "403");
    assert!(!["401", "403"].contains(&route().as_str()), "{}", route());

    // Deleted: refused at the next handshake, with alpha never restarted (T-1014).
    alpha.ok(&["delete", "node/beta"]);
    assert!(
        is_shut_out(&address, &taken),
        "refused at the handshake: {:?} {:?}",
        curl_as_node(&address, &taken, "GET", "/v1/resources"),
        curl_as_node(&address, &taken, "POST", "/v1/raft/write")
    );
    beta.stop();
    // A Node of that name made by hand admits nobody: it never joined. (It names no key, so the
    // handshake cannot tell the certificate is revoked; the request is refused instead.)
    let node = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: beta }\nspec: {}\n";
    std::fs::write(alpha.dir.join("node.yaml"), node).unwrap();
    alpha.ok(&["apply", "-f", "node.yaml"]);
    assert_eq!((api(), route()), ("401".to_string(), "401".to_string()));
    alpha.ok(&["delete", "node/beta"]);

    // A node that joins under the name has a certificate of its own; the old one stays out.
    let token = alpha.ok(&["node", "token"]);
    let beta = Node::start(test, "beta", &["--join", &address, "--token", token.trim()]);
    // (All of it: the log it is sent has two nodes in it early on too, the first beta one of them.)
    alike(&[&alpha, &beta], "node/beta");
    assert_eq!(
        status_as_node(&address, &beta.dir.join("state/pki"), "GET", "/v1/resources"),
        "403"
    );
    assert!(
        is_shut_out(&address, &taken),
        "refused at the handshake: {:?} {:?}",
        curl_as_node(&address, &taken, "GET", "/v1/resources"),
        curl_as_node(&address, &taken, "POST", "/v1/raft/write")
    );
    assert!(beta.ok(&["get", "ConfigMap/shared"]).contains("shared"));
    // The new node refuses it too, by the store it was sent.
    assert!(
        is_shut_out(&beta.address(), &taken),
        "the new beta takes the old certificate in"
    );

    // For a cluster locked out of itself: a node started with the switch takes it again.
    alpha.stop();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &["--admit-deleted-nodes"]);
    wait_for("alpha to answer again", || alpha.kith(&["get", "node"]).0 == 0);
    // The switch is set before the node port is served: the first answer on it is the answer.
    // (curl says 000 while the port does not answer; a loaded host takes long to get there.)
    let mut said = String::new();
    wait_for("alpha's node port to answer", || {
        said = api();
        said != "000"
    });
    assert_eq!(
        said, "403",
        "the old certificate, at the first answer of a node started with --admit-deleted-nodes"
    );
}

/// The node the cluster started on, deleted and started again, does not put its Node back.
#[test]
fn deleted_first_node_is_not_made_again_by_its_restart() {
    let test = "deleted_first_node";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let taken = cluster_root().join(test).join("taken");
    let _ = std::fs::remove_dir_all(&taken);
    std::fs::create_dir_all(&taken).unwrap();
    for file in ["node.crt", "node.key"] {
        std::fs::copy(alpha.dir.join("state/pki").join(file), taken.join(file)).unwrap();
    }
    beta.ok(&["delete", "node/alpha"]);
    wait_for("alpha to be refused", || {
        refused_at_handshake(&beta.address(), &taken, "GET", "/v1/resources")
    });
    // beta takes a deleted node's certificate again (as for a cluster that locked itself out), so that
    // what alpha writes at its start could commit: only alpha's own guard keeps its Node out.
    beta.stop();
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &["--admit-deleted-nodes"]);
    wait_for("beta to answer again", || beta.kith(&["get", "node"]).0 == 0);
    alpha.stop();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("alpha to answer again", || alpha.kith(&["get", "node"]).0 == 0);
    // (Its registration ran at the start: given time, it would have put the Node back.)
    std::thread::sleep(Duration::from_secs(8));
    let names: Vec<_> = beta.nodes().into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["beta"]);
}

#[test]
fn cluster_threads_own_and_remove_their_state() {
    let start = || {
        std::thread::spawn(|| {
            let node = Node::start("same_name", "alpha", &[]);
            let dir = node.dir.clone();
            drop(node);
            // Tests can still examine a stopped node's store and console.
            assert!(dir.join("kithd.log").is_file());
            dir
        })
        .join()
        .unwrap()
    };
    let first = start();
    let second = start();
    assert_ne!(first, second);
    assert!(!first.exists() && !second.exists());
}

/// A node starts, and answers, in a folder whose path is longer than a Unix socket's address holds
/// (107 bytes): a lane's checks run under its worktree's target, and that path is longer still.
#[test]
fn a_node_starts_and_answers_under_a_path_longer_than_a_socket_holds() {
    let base = cluster_root();
    let padding = 160usize.saturating_sub(base.as_os_str().len() + "/alpha".len());
    let test = format!("a_node_starts_under_a_long_path_{}", "p".repeat(padding));
    let alpha = Node::start(&test, "alpha", &[]);
    assert!(alpha.dir.as_os_str().len() > 150, "{}", alpha.dir.display());
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    assert_eq!(alpha.nodes(), [("alpha".to_string(), alpha.address())]);
}

/// Whether a stopped node's store holds `text` anywhere: its snapshot or a log entry.
fn store_holds(node: &Node, text: &str) -> bool {
    let raft = node.dir.join("state/raft");
    let snapshot = std::fs::read_to_string(raft.join("snapshot.json")).unwrap_or_default();
    snapshot.contains(text) || log_entries(&raft.join("log.redb")).unwrap().contains(text)
}

/// The entries the Raft log in `file` gives back, as JSON.
fn log_entries(file: &Path) -> Result<String, String> {
    use kith_store::openraft::RaftLogReader;
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let mut log = kith_store::Log::open(file)?;
    let entries = runtime
        .block_on(log.try_get_log_entries(..))
        .map_err(|e| e.to_string())?;
    Ok(serde_json::to_string(&entries).unwrap())
}

/// The same of a running node, read from a copy of its log (kithd holds the file's lock):
/// `None` while the copy, taken in the middle of a write, does not read. A copy of a live
/// file can be torn, so a wait on this is retried and proves nothing alone: the proof is
/// [`store_holds`], read once the nodes have stopped.
fn running_log_entries(node: &Node) -> Option<String> {
    let copy = node.dir.join("log-copy.redb");
    let _ = std::fs::remove_file(&copy);
    std::fs::copy(node.dir.join("state/raft/log.redb"), &copy).ok()?;
    log_entries(&copy).ok()
}

/// All members advertise the format they can read. Both logs must contain a
/// mark for every upgrade from format 1, and both nodes must serve after restart.
#[test]
fn the_store_is_marked_once_every_member_reads_its_format() {
    let test = "mark";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    // Use the store's version mapping for every marker, with an independent
    // check of the wire name introduced by format 6.
    let complete = |log: &str| {
        let entries: Vec<serde_json::Value> = serde_json::from_str(log).unwrap();
        let mut marks = std::collections::BTreeMap::new();
        for entry in &entries {
            let command = &entry["payload"]["Normal"];
            if let Some(name) = command.as_str().filter(|name| name.starts_with("Mark")) {
                let mark = serde_json::from_value(command.clone()).unwrap();
                marks.insert(kith_store::came_in(&mark), name);
            }
        }
        marks.get(&6) == Some(&"MarkGuarded")
            && marks.get(&9) == Some(&"MarkRegistration")
            && marks.get(&10) == Some(&"MarkDrain")
            && marks.get(&11) == Some(&"MarkFields")
            && marks.keys().copied().eq(2..=kith_store::FORMAT)
    };
    let marked = |node: &Node| running_log_entries(node).is_some_and(|log| complete(&log));
    wait_for("both logs to hold the marks", || marked(&alpha) && marked(&beta));
    // Each answers Raft's calls with the format its kithd reads: what a leader waits to hear
    // from every member before it marks. (Asked as beta, of alpha, and the other way.)
    let says = |of: &Node, by: &Node| {
        let pki = by.dir.join("state/pki");
        let mut curl = Command::new("curl");
        curl.args(["-sk", "-D", "-", "-o", "/dev/null", "--max-time", "15"]);
        curl.arg("--cert").arg(pki.join("node.crt"));
        curl.arg("--key").arg(pki.join("node.key"));
        let asked = curl.arg(format!("https://{}/v1/raft/stands", of.address()));
        String::from_utf8_lossy(&asked.output().unwrap().stdout).to_ascii_lowercase()
    };
    for (of, by) in [(&alpha, &beta), (&beta, &alpha)] {
        let said = says(of, by);
        let header = format!("x-kith-store: {}", kith_store::FORMAT);
        assert!(said.lines().any(|line| line == header), "{said}");
    }
    // What is made now is of its entry in the log: both nodes answer, and agree.
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: after }\nspec: { data: { a: '1' } }\n";
    std::fs::write(alpha.dir.join("after.yaml"), config).unwrap();
    alpha.ok(&["apply", "-f", "after.yaml"]);
    wait_for("beta to have it", || beta.kith(&["get", "configmap/after"]).0 == 0);
    alpha.stop();
    beta.stop();
    for node in [&alpha, &beta] {
        let raft = node.dir.join("state/raft");
        assert!(
            complete(&log_entries(&raft.join("log.redb")).unwrap()),
            "{}",
            node.dir.display()
        );
        match std::fs::read(raft.join("snapshot.json")) {
            Ok(bytes) => {
                let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(snapshot["format"], kith_store::FORMAT);
            }
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
        }
    }
    // Started again on the marked state, each serves what it had.
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("both to answer again", || {
        [&alpha, &beta]
            .iter()
            .all(|node| node.kith(&["get", "configmap/after"]).0 == 0)
    });
}

/// The cluster's duress code typed at one disk: no control node keeps either key it held,
/// in its snapshot or its log, and `kith node unlock` has it hold a key again.
/// (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn forgotten_key_is_on_no_control_nodes_disk() {
    // (Short: the socket's path is under it, and a socket's path has 107 bytes at most.)
    let test = "forgot";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    let mut nodes = [alpha, beta, gamma];
    wait_for("three voters", || {
        nodes
            .iter()
            .all(|node| node.ok(&["node", "status"]).contains("voters:    alpha, beta, gamma"))
    });

    // Each node writes its own key, as its disk gives it: its id and wrapped key, and its
    // recovery key shown. A NodeKey applied by the admin is refused, so none is (T-1339).
    let (one, other) = ("a1".repeat(32), "b2".repeat(32));
    let (first, second, again) = ("5ea1ed01".repeat(8), "5ea1ed02".repeat(8), "5ea1ed03".repeat(8)); // pragma: allowlist secret
    own_key(&nodes.each_ref(), &nodes[1], "beta", &one, &first);
    own_key(&nodes.each_ref(), &nodes[2], "gamma", &other, &second);
    let pki = |node: &Node| node.dir.join("state/pki");
    let handed = |node: &Node, id: &str| {
        let body = format!("{{\"id\":\"{id}\"}}");
        ask_as_node(&node.address(), &pki(node), "POST", "/v1/unlock", Some(&body)).1
    };
    // (Each from its own store: alpha makes the code over the keys it holds, and beta takes it by those it does.)
    let alike_everywhere = || {
        for key in ["NodeKey/beta", "NodeKey/gamma"] {
            alike(&nodes.each_ref(), key);
        }
    };
    alike_everywhere();
    assert!(handed(&nodes[2], &other).contains(&second));
    assert!(handed(&nodes[1], &one).contains(&first) && handed(&nodes[1], &other).contains(&second));

    // The cluster's code, made by the admin over every key, and typed at beta: beta is wiped and
    // gamma forgotten.
    let printed = nodes[0].ok(&["node", "duress", "--all"]);
    alike_everywhere();
    let code = duress_key_of(&printed);
    let (status, said) = forget_signed(&nodes[1], &code, &one);
    assert_eq!(status, "200", "{said}");
    // Every control node snapshots the store as it is now.
    for node in &nodes {
        let snapshot = node.dir.join("state/raft/snapshot.json");
        wait_for("a snapshot with the keys forgotten", || {
            let held = std::fs::read_to_string(&snapshot).unwrap_or_default();
            held.contains("forgotten") && !held.contains(&first) && !held.contains(&second)
        });
        // And drops its log up to there (a leader once no node it sends to reads it still).
        wait_for("the log dropped up to the forget", || {
            running_log_entries(node).is_some_and(|log| !log.contains(&first) && !log.contains(&second))
        });
    }
    assert!(!handed(&nodes[2], &other).contains(&second));

    // gamma, opened with its recovery key, gives the cluster its key to hold again: as a new node.
    nodes[2].ok(&["node", "unlock", "gamma"]);
    own_key(&nodes.each_ref(), &nodes[2], "gamma", &other, &again);
    // (Every one of them, before they stop: each store is looked at below.)
    alike(&nodes.each_ref(), "NodeKey/gamma");
    assert!(nodes.iter().all(|node| handed(node, &other).contains(&again)));

    for node in &mut nodes {
        node.stop();
    }
    for node in &nodes {
        assert!(
            !store_holds(node, &first) && !store_holds(node, &second),
            "{}",
            node.dir.display()
        );
        assert!(store_holds(node, &again), "{}", node.dir.display());
        // And no file of its state holds them, whatever kithd keeps there (the imported
        // store was such a file once): each read whole, as bytes.
        // (But for the log's file: its entries were read above, and its freed pages keep
        // what they held until something writes over them, as SECURITY.md says.)
        let mut held = files_holding(&node.dir.join("state"), &[&first, &second]);
        held.retain(|file| !file.ends_with("raft/log.redb"));
        assert!(held.is_empty(), "a forgotten key is still in {held:?}");
        // (The walk reads what is there: the key the cluster holds again is found.)
        assert!(
            !files_holding(&node.dir.join("state"), &[&again]).is_empty(),
            "{}",
            node.dir.display()
        );
    }
}

/// The files under `dir` whose bytes hold one of `texts`.
fn files_holding(dir: &Path, texts: &[&str]) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.extend(files_holding(&path, texts));
        } else if let Ok(bytes) = std::fs::read(&path) {
            let holds = |text: &&str| bytes.windows(text.len()).any(|part| part == text.as_bytes());
            if texts.iter().any(holds) {
                found.push(path);
            }
        }
    }
    found
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn the_store_survives_its_leader() {
    require_e2e();
    let test = "raft";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    // With three nodes all three vote, and one of them leads.
    let status = |node: &Node| node.ok(&["node", "status"]);
    wait_for("three voters", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });
    // The nodes hear from each other, and the leader writes that down.
    let states = |node: &Node| {
        let nodes: serde_json::Value = serde_json::from_str(&node.ok(&["get", "node", "-o", "json"])).unwrap();
        let state = |node: &serde_json::Value| node["status"]["state"].as_str().unwrap_or("-").to_string();
        nodes.as_array().unwrap().iter().map(state).collect::<Vec<_>>()
    };
    wait_for("three ready nodes", || states(&gamma) == ["ready", "ready", "ready"]);

    // A change made through a node that does not lead is on every node.
    let config = |name: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ a: b }} }}\n"
        )
    };
    let [mut leader, one, other] = leader_first([alpha, beta, gamma]);
    std::fs::write(other.dir.join("before.yaml"), config("before")).unwrap();
    other.ok(&["apply", "-f", "before.yaml"]);
    assert!(other.ok(&["get", "ConfigMap/before"]).contains("before"));
    alike(&[&leader, &one, &other], "ConfigMap/before");

    // The leader dies without a word: the two that are left pick one of themselves and go on.
    let _ = Command::new("kill")
        .args(["-9", &leader.child.id().to_string()])
        .stderr(Stdio::null())
        .status();
    let _ = leader.child.wait();
    std::fs::write(one.dir.join("after.yaml"), config("after")).unwrap();
    wait_for("a change without the leader", || {
        one.kith(&["apply", "-f", "after.yaml"]).0 == 0
    });
    alike(&[&one, &other], "ConfigMap/after");
    let led = format!("leader:    {}\n", leader.name());
    assert!(!status(&one).contains(&led), "{}", status(&one));
    // Nobody hears from it any more: after ten seconds the new leader says so. (They are listed by name.)
    let without = ["alpha", "beta", "gamma"].map(|name| match name == leader.name() {
        true => "unreachable",
        false => "ready",
    });
    wait_for("the former leader to be called unreachable", || states(&one) == without);
    assert!(one.ok(&["get", "node"]).contains("unreachable"));

    // It comes back with what it had, and is sent what it missed.
    leader.child = Node::spawn(&leader.dir, &leader.name(), leader.port, &[]);
    wait_for("the former leader to catch up", || {
        leader.kith(&["get", "ConfigMap/after"]).0 == 0
    });
    assert!(leader.ok(&["get", "ConfigMap/before"]).contains("before"));
    assert_eq!(leader.nodes().len(), 3);
    wait_for("the former leader to be ready again", || {
        states(&leader) == ["ready", "ready", "ready"]
    });
}

/// A Package's big file, pushed at a node that does not lead, is a blob every node knows and most
/// voters hold when the push is answered: so when the leader dies without a word right then, the
/// next one renders the file's text, and never the name of the blob (T-1022).
/// (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn a_packages_big_file_outlives_the_leader() {
    let test = "spill";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    wait_for("three voters", || {
        [&alpha, &beta, &gamma].iter().all(|node| {
            let status = node.kith(&["node", "status"]).1;
            status.contains("voters:    alpha, beta, gamma")
        })
    });
    // (The format of kept files.)
    in_format(&[&alpha, &beta, &gamma], 11);

    let [mut leader, near, far] = leader_first([alpha, beta, gamma]);
    let package = far.dir.join("web");
    std::fs::create_dir_all(package.join("templates")).unwrap();
    std::fs::write(package.join("package.yaml"), "name: web\nversion: 1.0.0\n").unwrap();
    let text = format!(
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: rendered }}\nspec: {{ data: {{ a: '{}' }} }}\n",
        "x".repeat(70 << 10)
    );
    std::fs::write(package.join("templates/big.yaml"), &text).unwrap();
    far.ok(&["package", "push", "web"]);
    let holders = |nodes: &[&Node]| {
        let holds = |node: &&&Node| store_blob(node, text.as_bytes());
        nodes.iter().filter(holds).count()
    };
    let held = holders(&[&leader, &near, &far]);
    assert!(held >= 2, "{held} of 3 voters hold the file when the push is answered");

    let _ = Command::new("kill")
        .args(["-9", &leader.child.id().to_string()])
        .stderr(Stdio::null())
        .status();
    let _ = leader.child.wait();
    // (The one it was not pushed at may be the third, which has it from the next leader.)
    alike(&[&near, &far], "package/web-1.0.0");
    let named = near.ok(&["get", "package/web-1.0.0", "-o", "yaml"]);
    assert!(named.contains("this_text_is_kept_as_a_blob") && !named.contains("xxxxxxxx"));
    let release = "apiVersion: kith.dev/v1\nkind: Release\nmetadata: { name: r }\nspec: { package: { name: web } }\n";
    std::fs::write(near.dir.join("release.yaml"), release).unwrap();
    wait_for("a leader without the first", || {
        near.kith(&["apply", "-f", "release.yaml"]).0 == 0
    });
    wait_for("the file's text rendered", || {
        far.kith(&["get", "configmap/rendered", "-o", "yaml"])
            .1
            .contains(&"x".repeat(70 << 10))
    });
}

/// While one of three nodes is not updated yet, an updated one that leads keeps a Package's big file
/// as text, which the older one reads when it is back, and the new fields are in no store, whichever
/// node is asked and whichever leads. Once that one is updated too, the file is a blob and the fields
/// are taken.
#[ignore = "set KITHD_OLDER to a kithd whose newest format is 10"]
#[test]
fn an_older_node_holds_back_what_it_cannot_read() {
    let older = std::env::var("KITHD_OLDER").expect("KITHD_OLDER");
    let test = "older";
    let mut alpha = Node::start(test, "alpha", &["--kithd", &older]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    wait_for("three voters", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });
    let marked = |mark: &str| running_log_entries(&beta).is_some_and(|log| log.contains(mark));
    // (The format the older one reads.)
    in_format(&[&beta, &gamma], 10);
    // A Source with a new field, asked for at `node` as it is and with null for a value: what is said.
    let git = "\"git\":{\"url\":\"https://git.invalid/r\"";
    let ask_for = |node: &Node, spec: &str| {
        let head = "{\"apiVersion\":\"kith.dev/v1\",\"kind\":\"Source\",\"metadata\":{\"name\":\"s\"}";
        let mut curl = Command::new("curl");
        curl.current_dir(&node.dir).args(["--unix-socket", "kithd.sock"]);
        let body = format!("[{head},\"spec\":{{{spec}}}}}]");
        ask(curl, "POST", "http://kithd/v1/apply", &[], Some(&body))
    };
    let new = [
        format!("{git},\"signers\":[\"k\"]}}"),
        format!("{git}}},\"credentials\":null"),
    ];
    let in_no_store = |nodes: &[&Node], what: &str| {
        // (What was asked before this is in each store, if it was ever taken.)
        let after = format!("apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: {what} }}\nspec: {{}}\n");
        std::fs::write(beta.dir.join("after.yaml"), after).unwrap();
        beta.ok(&["apply", "-f", "after.yaml"]);
        for node in nodes {
            wait_for(what, || node.kith(&["get", &format!("namespace/{what}")]).0 == 0);
            assert_ne!(node.kith(&["get", "source/s"]).0, 0, "{what}: {}", node.dir.display());
        }
    };
    for spec in &new {
        for node in [&alpha, &beta] {
            let (code, said) = ask_for(node, spec);
            assert_ne!(code, "200", "an older leader: {said}");
        }
    }
    in_no_store(&[&alpha, &beta, &gamma], "older-leads");
    alpha.stop();
    wait_for("an updated leader", || {
        let said = status(&beta);
        said.contains("leader:    beta") || said.contains("leader:    gamma")
    });

    let text = "x".repeat(70 << 10);
    let package = beta.dir.join("web");
    std::fs::create_dir_all(package.join("templates")).unwrap();
    std::fs::write(package.join("NOTES"), &text).unwrap();
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: c }\nspec: { data: { a: b } }\n";
    std::fs::write(package.join("templates/c.yaml"), config).unwrap();
    let push = |version: &str| {
        std::fs::write(package.join("package.yaml"), format!("name: web\nversion: {version}\n")).unwrap();
        wait_for("the push", || {
            let (code, _, said) = beta.kith(&["package", "push", "web"]);
            if code != 0 {
                eprintln!("the push of {version}: {said}");
            }
            code == 0
        });
        beta.ok(&["get", &format!("package/web-{version}"), "-o", "yaml"])
    };
    let source = "apiVersion: kith.dev/v1\nkind: Source\nmetadata: { name: s }\nspec:\n  \
                  git: { url: 'https://git.invalid/r', verifySignedCommits: true, signers: [k] }\n";
    std::fs::write(beta.dir.join("source.yaml"), source).unwrap();
    assert!(push("1.0.0").contains(&text));
    let (code, _, said) = beta.kith(&["apply", "-f", "source.yaml"]);
    assert!(code != 0 && said.contains("after every node is updated"), "{said}");

    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &["--kithd", &older]);
    wait_for("the package's text on the older one", || {
        alpha
            .kith(&["get", "package/web-1.0.0", "-o", "yaml"])
            .1
            .contains(&text)
    });
    for spec in &new {
        for node in [&alpha, &beta] {
            let (code, said) = ask_for(node, spec);
            assert!(
                code != "200" && said.contains("after every node is updated"),
                "{code} {said}"
            );
        }
    }
    in_no_store(&[&alpha, &beta, &gamma], "older-follows");
    assert!(!marked("\"MarkFields\""));

    alpha.stop();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    // (The format of kept files: whichever leads keeps one as a blob only once it has applied that.)
    in_format(&[&alpha, &beta, &gamma], 11);
    let named = push("1.0.1");
    assert!(named.contains("this_text_is_kept_as_a_blob") && !named.contains(&text));
    beta.ok(&["apply", "-f", "source.yaml"]);
    wait_for("both on the one updated last", || {
        ["package/web-1.0.1", "source/s"]
            .iter()
            .all(|key| alpha.kith(&["get", key]).0 == 0)
    });
}

/// Is a file of exactly `bytes` among the blobs of `node`?
fn store_blob(node: &Node, bytes: &[u8]) -> bool {
    let mut dirs = vec![node.dir.join("state/blobs")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            match entry.path() {
                path if path.is_dir() => dirs.push(path),
                path if std::fs::read(&path).is_ok_and(|held| held == bytes) => return true,
                _ => {}
            }
        }
    }
    false
}

/// A forget of key `id` typed at `at`, signed with `code` (the cluster's duress code): the nonce
/// it gives, then the signature over `kith-forget <id> <nonce bytes>`. The answer to the second call.
fn forget_signed(at: &Node, code: &ring::signature::Ed25519KeyPair, id: &str) -> (String, String) {
    let pki = at.dir.join("state/pki");
    let ask = |body: String| ask_as_node(&at.address(), &pki, "POST", "/v1/forget", Some(&body));
    let (_, said) = ask(format!("{{\"id\":\"{id}\"}}"));
    let said: serde_json::Value = serde_json::from_str(&said).unwrap();
    let nonce = said["nonce"].as_str().unwrap();
    let bytes: Vec<u8> = (0..nonce.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&nonce[at..at + 2], 16).unwrap())
        .collect();
    let signed = code.sign(&[b"kith-forget ", id.as_bytes(), b" ", &bytes].concat());
    let signature: String = signed.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    ask(format!(
        "{{\"id\":\"{id}\",\"nonce\":\"{nonce}\",\"signature\":\"{signature}\"}}"
    ))
}

/// `body` written by `node` as itself to whichever of `voters` leads: which one that was, and what it said.
/// (One that does not lead, or does not know `node` yet, answers `null`, and the next is asked.)
fn written_by_itself<'a>(voters: &[&'a Node], node: &Node, body: &str) -> (&'a Node, String) {
    let pki = node.dir.join("state/pki");
    let mut found = None;
    wait_for("a leader to take a node's own write", || {
        found = voters.iter().find_map(|voter| {
            let (_, said) = ask_as_node(&voter.address(), &pki, "POST", "/v1/raft/write", Some(body));
            (!said.is_empty() && said != "null").then_some((*voter, said))
        });
        found.is_some()
    });
    found.unwrap()
}

/// `node`'s own NodeKey, `name`, as its disk gives it (its id and its wrapped key, and no more),
/// written by `node` itself to whichever of `voters` leads; then its recovery key shown, as the node says it.
/// Both writes are answered `Ok`, or the test stops here.
fn own_key(voters: &[&Node], node: &Node, name: &str, id: &str, wrapped: &str) {
    let apply = format!(
        "{{\"Apply\":{{\"resources\":[{{\"apiVersion\":\"kith.dev/v1\",\"kind\":\"NodeKey\",\"metadata\":{{\"name\":\"{name}\"}},\"spec\":{{\"id\":\"{id}\",\"wrapped\":\"{wrapped}\"}}}}],\"at\":0}}}}"
    );
    let (_, said) = written_by_itself(voters, node, &apply);
    assert!(said.contains("Ok"), "{name}'s own key was refused: {said}");
    let seen = format!("{{\"Status\":{{\"statuses\":[[\"NodeKey/{name}\",{{\"recoverySeen\":true}}]]}}}}");
    let (_, said) = written_by_itself(voters, node, &seen);
    assert!(said.contains("Ok"), "{name}'s recovery key was not said: {said}");
}

/// The duress key a code printed by `kith node duress` makes (crypt.rs `duress_key`: HKDF-SHA256
/// over the code's 16 bytes, with the salt `kith-lock duress` and the info `sign`).
fn duress_key_of(printed: &str) -> ring::signature::Ed25519KeyPair {
    let code = printed
        .split_whitespace()
        .find(|word| word.len() == 39 && word.matches('-').count() == 7)
        .expect("the printed duress code");
    let digits = code.replace('-', "");
    let bytes: Vec<u8> = (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect();
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"kith-lock duress").extract(&bytes);
    let mut seed = [0u8; 32];
    prk.expand(&[b"sign"], ring::hkdf::HKDF_SHA256)
        .unwrap()
        .fill(&mut seed)
        .unwrap();
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}

/// The leader's own-write deny list (`own_writes`) says so on the console when it refuses a
/// control node's write: no node of `nodes` said it. And a control check that it would say it:
/// `sender` (a control node) writes a Namespace as itself to whichever of them leads, which refuses it, and
/// whose console says so by `sender`'s name.
fn assert_no_own_write_refused(sender: &Node, nodes: &[&Node]) {
    for node in nodes {
        let said = node.console();
        assert!(
            !said.contains("refused a control node's own write"),
            "{}: {said}",
            node.dir.display()
        );
    }
    let forged = serde_json::json!({ "Apply": { "at": 0, "resources": [
        { "apiVersion": "kith.dev/v1", "kind": "Namespace", "metadata": { "name": "forged" }, "spec": {} }
    ] } });
    let (leader, said) = written_by_itself(nodes, sender, &forged.to_string());
    let refused = format!("refused a control node's own write: {}", sender.name());
    let console = leader.console();
    assert!(console.contains(&refused), "no `{refused}` after {said}: {console}");
}

/// What `kithd` writes for the Identity or Admin that asked, made at a node that does not
/// lead (T-0746): the follower passes each on to the leader as the caller's, never as its own
/// write, which the leader's deny list would refuse. `kith node lock`, `unlock`, `duress`,
/// `duress --all` and a forget typed at the follower land at the leader, and neither log says
/// a control node's own write was refused. (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn crypt_writes_at_a_follower() {
    use ring::signature::KeyPair;
    let test = "cryptfol";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to follow alpha", || {
        beta.kith(&["node", "status"]).1.contains("leader:    alpha") && beta.nodes().len() == 2
    });

    // beta's own NodeKey, as its disk gives it, and the recovery key shown: both written by beta
    // itself to the leader. A NodeKey applied by the admin is refused, so none is (T-1339).
    let id = "a1".repeat(32);
    own_key(&[&alpha], &beta, "beta", &id, &"5ea1ed01".repeat(8)); // pragma: allowlist secret

    // A NodeKey as `node` holds it, if it holds one: beta writes from its own copy (crypt's `set`
    // and `forget` read the local store), so each step waits for beta to have what the last made.
    let named_at = |node: &Node, name: &str| -> Option<serde_json::Value> {
        let (code, said, _) = node.kith(&["get", &format!("NodeKey/{name}"), "-o", "json"]);
        (code == 0).then(|| serde_json::from_str(&said).ok()).flatten()
    };
    let key_at = |node: &Node| named_at(node, "beta");
    let spec_at = |node: &Node| key_at(node).map(|key| key["spec"].clone());
    // The spec of beta's NodeKey, as the leader holds it.
    let held = || spec_at(&alpha).unwrap();
    let synced = || alike(&[&alpha, &beta], "NodeKey/beta");
    synced();
    assert_eq!(key_at(&beta).unwrap()["status"]["recoverySeen"], true);

    beta.ok(&["node", "lock", "beta"]);
    assert_eq!(held()["locked"], true);
    synced();
    beta.ok(&["node", "unlock", "beta"]);
    assert!(held().get("locked").is_none(), "{}", held());
    synced();
    let shown = beta.ok(&["node", "duress", "beta"]);
    assert!(shown.contains("A duress code for beta"), "{shown}");
    assert!(
        held()["duress"].as_str().is_some_and(|public| public.len() == 64),
        "{}",
        held()
    );
    synced();
    beta.ok(&["node", "duress", "beta", "--off"]);
    assert!(held().get("duress").is_none(), "{}", held());
    synced();

    // One code for the cluster: written to every NodeKey, and taken away again.
    let shown = beta.ok(&["node", "duress", "--all"]);
    assert!(shown.contains("A duress code for the whole cluster"), "{shown}");
    assert!(
        held()["duressAll"].as_str().is_some_and(|public| public.len() == 64),
        "{}",
        held()
    );
    synced();
    beta.ok(&["node", "duress", "--all", "--off"]);
    assert!(held().get("duressAll").is_none(), "{}", held());
    synced();

    // beta followed alpha throughout: it was a follower that wrote.
    assert!(beta.kith(&["node", "status"]).1.contains("leader:    alpha"));

    // A second node, gamma, writes its own key too. Then the cluster's code is made again, over
    // both keys, and typed at beta: beta's key is wiped and gamma's forgotten.
    // (Now all three vote, and any may come to lead: nothing below counts on alpha.)
    let token = alpha.ok(&["node", "token"]);
    let gamma = Node::start(test, "gamma", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("gamma to follow alpha", || gamma.nodes().len() == 3);
    let other = "b2".repeat(32);
    let all = [&alpha, &beta, &gamma];
    own_key(&all, &gamma, "gamma", &other, &"5ea1ed02".repeat(8)); // pragma: allowlist secret
    // (And that its recovery key was shown, which beta is asked about next: a write after the key's own.)
    alike(&all, "NodeKey/gamma");
    assert_eq!(named_at(&beta, "gamma").unwrap()["status"]["recoverySeen"], true);
    let shown = beta.ok(&["node", "duress", "--all"]);
    let code = duress_key_of(&shown);
    let public: String = code
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    synced();
    assert_eq!(held()["duressAll"], public.as_str());
    let (status, said) = forget_signed(&beta, &code, &id);
    assert_eq!(status, "200", "{said}");
    synced();
    assert!(held().get("wrapped").is_none() && held()["wiped"] == true, "{}", held());

    // Forgotten, gamma's key goes when asked to be unlocked: a Delete, at the leader, as the admin.
    alike(&all, "NodeKey/gamma");
    assert_eq!(named_at(&beta, "gamma").unwrap()["spec"]["forgotten"], true);
    beta.ok(&["node", "unlock", "gamma"]);
    alike(&all, "NodeKey/gamma");
    assert!(named_at(&alpha, "gamma").is_none(), "{:?}", named_at(&alpha, "gamma"));

    assert_no_own_write_refused(&beta, &all);
}

/// A CA node that does not lead still admits a node and gives out certificates: the token it
/// made lets a fourth node join, which the CA node writes to the log (as its own, a Node it
/// admits) through the leader, and `kith identity cert` makes an Identity as the admin there.
/// (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn join_when_the_ca_node_does_not_lead() {
    let test = "cafol";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str, at: &Node| {
        let token = at.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &at.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta", &alpha), join("gamma", &alpha));
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    wait_for("three voters", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });

    // alpha goes: another leads. alpha, back, follows it. The token it makes then, taken to alpha: delta
    // joins through a node that does not lead.
    let others = [&beta, &gamma];
    let again = |alpha: &Node| Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    let delta = while_it_follows(&mut alpha, &others, again, |alpha, time| {
        let name = format!("delta{time}");
        let delta = join(&name, alpha);
        wait_for("delta in every list", || {
            [alpha, &beta, &gamma, &delta]
                .iter()
                .all(|node| node.nodes().iter().any(|(listed, _)| *listed == name))
        });
        delta
    });
    // An Identity's certificate is made there too.
    while_it_follows(&mut alpha, &others, again, |alpha, time| {
        let name = format!("carol{time}");
        alpha.ok(&["identity", "cert", &name, "--out", "."]);
        assert!(alpha.dir.join(format!("{name}.crt")).exists());
        alike(&[alpha, &beta, &gamma], &format!("Identity/{name}"));
        assert_eq!(beta.kith(&["get", &format!("Identity/{name}")]).0, 0);
    });

    assert_no_own_write_refused(&alpha, &[&alpha, &beta, &gamma, &delta]);
}

/// Three disposable voters and the initial trusted admin, before enabling required signing.
fn three_with_admin(test: &str) -> (Node, Node, Node, String, String) {
    use ring::signature::KeyPair;
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str, at: &Node| {
        let token = at.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &at.address(), "--token", token.trim()])
    };
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let (beta, gamma) = (join("beta", &alpha), join("gamma", &alpha));
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    wait_for("three voters", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("all three to hold the admin key", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| node.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key))
    });
    (alpha, beta, gamma, id, key)
}

fn as_admin(node: &Node, id: &str, path: &str, nonce: u32, body: &str) -> (String, String) {
    let header = signed_by_admin(id, "*", "POST", path, body.as_bytes(), nonce);
    let mut curl = Command::new("curl");
    curl.current_dir(&node.dir).args(["--unix-socket", "kithd.sock"]);
    let body = (!body.is_empty()).then_some(body);
    ask(
        curl,
        "POST",
        &format!("http://kithd{path}"),
        &[("x-kith-signed", &header)],
        body,
    )
}

#[test]
fn signed_membership_changes_reach_every_replica() {
    let (alpha, beta, gamma, id, key) = three_with_admin("signed_voters");
    // This learner misses both signed decisions. It must catch up even after
    // a new leader discovers it has a shorter prefix than the other replicas.
    let token = alpha.ok(&["node", "token"]);
    let mut late = Node::start(
        "signed_voters",
        "delta",
        &["--join", &alpha.address(), "--token", token.trim()],
    );
    wait_for("the learner to receive the initial cluster", || {
        late.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });
    let nodes = [&alpha, &beta, &gamma];
    // The mark waits for *every* member. Keep the learner online through
    // that negotiation so a slow start cannot block the upgrade.
    in_format(&[&alpha, &beta, &gamma, &late], 7);
    late.stop();
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    let leader = ["alpha", "beta", "gamma"][leads_of(&nodes)];
    let change = |nonce, voters: &[&str]| {
        let body = serde_json::json!([{ "apiVersion":"kith.dev/v1", "kind":"Cluster", "metadata":{"name":"home"},
            "spec":{"adminKey":key, "signing":"required", "voters":voters} }])
        .to_string();
        let (code, _) = as_admin(&beta, &id, "/v1/apply", nonce, &body);
        assert_eq!(code, "200");
    };
    // Learners keep receiving the store. With three eligible candidates the normal
    // policy would immediately promote both again without the signed decision.
    change(1, &[leader]);
    wait_for("the one requested voter", || {
        nodes
            .iter()
            .all(|node| status(node).contains(&format!("voters:    {leader}\n")))
    });
    change(2, &["alpha", "beta", "gamma"]);
    wait_for("the three requested voters", || {
        nodes
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });
    let (mut former, one, two) = match leader {
        "alpha" => (alpha, beta, gamma),
        "beta" => (beta, alpha, gamma),
        _ => (gamma, alpha, beta),
    };
    former.stop();
    wait_for("the remaining voters to elect a different leader", || {
        let (left, right) = (status(&one), status(&two));
        ["alpha", "beta", "gamma"].iter().any(|&name| {
            let line = format!("leader:    {name}\n");
            name != leader && left.contains(&line) && right.contains(&line)
        })
    });
    // A leader announcement alone proves nothing. Commit through the new term.
    let body = serde_json::json!([{ "apiVersion":"kith.dev/v1", "kind":"Cluster", "metadata":{"name":"home","annotations":{"elected":"next-term"}},
        "spec":{"adminKey":key, "signing":"required", "voters":["alpha","beta","gamma"]} }])
    .to_string();
    assert_eq!(as_admin(&one, &id, "/v1/apply", 3, &body).0, "200");
    late.child = Node::spawn(&late.dir, "delta", late.port, &[]);
    former.child = Node::spawn(&former.dir, leader, former.port, &[]);
    wait_for(
        "all replicas, including the late learner, to receive the new write",
        || {
            [&one, &two, &former, &late].iter().all(|node| {
                node.kith(&["get", "cluster/home", "-o", "json"])
                    .1
                    .contains("next-term")
            })
        },
    );
}

/// A laptop with an Identity that has no Role, and the admin's signature: over the TLS port of a node
/// that does not lead, it turns signing on and deletes a third node (a taken one), at format 7. Every
/// other member holds both. (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn a_node_is_deleted_from_a_laptop_through_a_follower_under_required_signing() {
    let (alpha, beta, gamma, id, key) = three_with_admin("signed_laptop");
    let nodes = [("alpha", &alpha), ("beta", &beta), ("gamma", &gamma)];
    in_format(&[&alpha, &beta, &gamma], 7);
    // The CA is alpha's, and so is the certificate.
    let laptop = alpha.dir.join("laptop");
    std::fs::create_dir(&laptop).unwrap();
    alpha.ok(&["identity", "cert", "alice", "--out", "laptop"]);
    // (Not alpha: it holds the CA key.)
    let (through, taken) = match leads_of(&[&alpha, &beta, &gamma]) {
        1 => (&gamma, "beta"),
        _ => (&beta, "gamma"),
    };
    alike(&[&alpha, through], "identity/alice");
    let over_tls = |method: &str, path: &str, nonce: Option<u32>, body: Option<&str>| {
        let mut curl = Command::new("curl");
        curl.arg("--cert").arg(laptop.join("alice.crt"));
        curl.arg("--key").arg(laptop.join("alice.key"));
        let bytes = body.unwrap_or_default().as_bytes();
        let header = nonce.map(|nonce| signed_by_admin(&id, "*", method, path, bytes, nonce));
        let headers: Vec<(&str, &str)> = header.iter().map(|header| ("x-kith-signed", header.as_str())).collect();
        let url = format!("https://{}{path}", through.address());
        ask(curl, method, &url, &headers, body)
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = over_tls("POST", "/v1/apply", Some(1), Some(&required));
    assert_eq!(code, "200", "{said}");
    wait_for("the follower to require signatures", || {
        over_tls("GET", "/v1/signing", None, None).1.contains("\"required\"")
    });
    let path = format!("/v1/resources/Node/{taken}");
    let (code, said) = over_tls("DELETE", &path, None, None);
    assert_eq!(code, "403", "{said}");
    let (code, said) = over_tls("DELETE", &path, Some(2), None);
    assert_eq!(code, "200", "{said}");
    let (code, said) = over_tls("DELETE", &path, Some(2), None);
    assert!(code == "401" && said.contains("used already"), "{code} {said}");
    wait_for("the other two to hold no such node", || {
        nodes
            .iter()
            .filter(|(name, _)| *name != taken)
            .all(|(_, node)| node.nodes().len() == 2)
    });
}

/// Required signing at format 7 needs the public key in the signed body.
/// Earlier formats are exercised on fixed stores in access_sign and raft.
#[test]
fn a_certificate_with_a_key_from_a_ca_node_that_does_not_lead_reaches_every_member() {
    let (mut alpha, beta, gamma, id, key) = three_with_admin("cert_follower");
    in_format(&[&alpha, &beta, &gamma], 7);
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = as_admin(&beta, &id, "/v1/apply", 1, &required);
    assert_eq!(code, "200", "{said}");

    let public = |node: &Node, name: &str| -> Option<String> {
        let (code, out, _) = node.kith(&["get", &format!("identity/{name}"), "-o", "json"]);
        if code != 0 {
            return None;
        }
        let identity: serde_json::Value = serde_json::from_str(&out).unwrap();
        identity["spec"]["publicKey"].as_str().map(String::from)
    };
    // alpha goes; another leads; alpha, back, follows it, and is asked for the certificate then. (A signature is
    // good once: each time it is asked again has a nonce of its own.)
    let mut nonce = 1;
    let mut issue = |alpha: &mut Node, name: &str, body: &str| {
        let path = format!("/v1/identities/{name}/certificate");
        let again = |alpha: &Node| Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
        while_it_follows(alpha, &[&beta, &gamma], again, |alpha, _| {
            // (Whichever led may have the Cluster that asks for signatures before alpha does.)
            alike(&[alpha, &beta, &gamma], "cluster/home");
            nonce += 1;
            let (code, said) = as_admin(alpha, &id, &path, nonce, body);
            assert_eq!(code, "200", "certificate request for {name} failed");
            let reply: serde_json::Value = serde_json::from_str(&said).unwrap();
            assert!(reply["cert"].as_str().is_some_and(|s| !s.is_empty()));
            reply
        })
    };

    // The CA signs the supplied public key and returns no private key.
    let made = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let supplied = made.public_key_pem();
    let body = serde_json::json!({ "publicKey": supplied }).to_string();
    assert!(issue(&mut alpha, "dana", &body).get("key").is_none());
    wait_for("every member to hold dana's own key", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| public(node, "dana").as_deref() == Some(&supplied))
    });

    // The compatibility route must refuse the unsigned key before
    // generating it. The caller can supply its own key and try again.
    let path = "/v1/identities/erin/certificate";
    let (code, reason) = as_admin(&alpha, &id, path, 100, "");
    assert_eq!(code, "409", "the client must supply a key");
    assert!(reason.contains("public key"));
    assert!(
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| public(node, "erin").is_none())
    );
    let other = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .public_key_pem();
    let body = serde_json::json!({"publicKey":other}).to_string();
    assert!(issue(&mut alpha, "erin", &body).get("key").is_none());
    wait_for("every member to hold erin's supplied key", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| public(node, "erin").as_deref() == Some(&other))
    });
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_blob_put_on_one_node_is_held_by_two_and_read_through_any() {
    require_e2e();
    let test = "blob";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    let nodes = [&alpha, &beta, &gamma];
    wait_for("three nodes with addresses", || {
        nodes
            .iter()
            .all(|node| node.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 3)
    });

    // Not text, and long enough to come in more than one piece.
    let bytes: Vec<u8> = (0..300_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_be_bytes())
        .collect();
    std::fs::write(alpha.dir.join("in"), &bytes).unwrap();
    let name = alpha.ok(&["blob", "put", "in"]).trim().to_string();
    assert_eq!(name.len(), 62, "{name}");
    // The same bytes again, through another node: the same name, and still one Blob.
    std::fs::write(gamma.dir.join("in"), &bytes).unwrap();
    assert_eq!(gamma.ok(&["blob", "put", "in"]).trim(), name);

    // Two nodes hold it in the end, whichever it was put on, and say so.
    // (Said by every node: the one that holds none asks those that it knows to.)
    let has = |node: &Node| node.dir.join("state/blobs").join(&name).exists();
    let holders = |node: &Node| {
        let said = node.kith(&["get", "blob", &name, "-o", "json"]).1;
        let blob: serde_json::Value = serde_json::from_str(&said).unwrap_or_default();
        let blob = blob.as_array().map_or(blob.clone(), |found| found[0].clone());
        let nodes = blob["status"]["nodes"].as_array().cloned().unwrap_or_default();
        nodes
            .iter()
            .map(|node| node.as_str().unwrap().to_string())
            .collect::<BTreeSet<_>>()
    };
    wait_for("two nodes to hold the blob, and every node to say which", || {
        let hold: BTreeSet<String> = nodes.iter().filter(|node| has(node)).map(|node| node.name()).collect();
        hold.len() == 2 && nodes.iter().all(|node| holders(node) == hold)
    });
    for node in nodes {
        let named = node.name();
        // Read through every node: the one that holds none passes on another's.
        node.ok(&["blob", "get", &name, "-o", "out"]);
        assert!(std::fs::read(node.dir.join("out")).unwrap() == bytes, "through {named}");
    }

    // Knowing a blob's name is not having its bytes: a Blob for it in another namespace
    // cannot be applied, so nothing reads them through one.
    let stolen = format!(
        "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: other }}\n---\napiVersion: kith.dev/v1\nkind: Blob\nmetadata: {{ name: {name}, namespace: other }}\nspec: {{ size: 1 }}\n"
    );
    std::fs::write(beta.dir.join("stolen.yaml"), stolen).unwrap();
    let (code, _, err) = beta.kith(&["apply", "-f", "stolen.yaml"]);
    assert!(
        code != 0 && err.contains("a Blob is made by putting its bytes"),
        "{err}"
    );
    assert!(beta.kith(&["blob", "get", &name, "-n", "other"]).0 != 0);

    // Bytes on a node's disk that are not the blob's are never taken for it.
    let (code, _, err) = alpha.kith(&["blob", "get", &"0".repeat(62)]);
    assert!(code != 0 && err.contains("not found"), "{err}");
    let (code, _, err) = alpha.kith(&["blob", "get", "../../kithd.sock"]);
    assert!(code != 0, "{err}");
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_backup_of_a_volume_is_held_by_two_nodes_and_restored_through_another() {
    require_e2e();
    let test = "backup";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });

    // What is in the volume on beta before there is a Backup of it.
    let data = beta.dir.join("state/volumes/default/data/d");
    std::fs::create_dir_all(data.join("deep")).unwrap();
    std::fs::write(data.join("deep/file"), b"what must not be lost").unwrap();
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: beta, path: d }\n---\n\
                apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: often }\nspec: { volume: data, every: 1d, keep: 2 }\n";
    std::fs::write(alpha.dir.join("backup.yaml"), yaml).unwrap();
    alpha.ok(&["apply", "-f", "backup.yaml"]);

    // Beta makes it; the blob it is in is held by both nodes.
    let status = |node: &Node, kind: &str, name: &str| {
        let found: serde_json::Value = serde_json::from_str(&node.ok(&["get", kind, name, "-o", "json"])).unwrap();
        found.as_array().map_or(found.clone(), |found| found[0].clone())["status"].clone()
    };
    wait_for("the backup to be made", || {
        status(&alpha, "backup", "often")["backups"][0]["blob"].is_string()
    });
    let made = status(&alpha, "backup", "often")["backups"][0].clone();
    let blob = made["blob"].as_str().unwrap().to_string();
    wait_for("both nodes to hold the backup", || {
        status(&alpha, "blob", &blob)["nodes"]
            .as_array()
            .is_some_and(|nodes| nodes.len() == 2)
    });
    assert!(alpha.dir.join("state/blobs").join(&blob).exists());

    // Over what is there: refused. The volume lost and made again: restored, asked through alpha.
    let (code, _, err) = alpha.kith(&["backup", "restore", "often"]);
    assert!(code != 0 && err.contains("restored into an empty volume"), "{err}");
    std::fs::remove_dir_all(&data).unwrap();
    let said = alpha.ok(&["backup", "restore", "often", "--at", &made["at"].to_string()]);
    assert!(said.contains("is back in volume data on node beta"), "{said}");
    assert_eq!(std::fs::read(data.join("deep/file")).unwrap(), b"what must not be lost");
    let (code, _, err) = alpha.kith(&["backup", "restore", "often", "--at", "1"]);
    assert!(code != 0 && err.contains("no such backup"), "{err}");
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn volume_files_go_in_and_come_out_through_another_node() {
    require_e2e();
    let test = "volume-files";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: beta, path: d }\n---\n\
                apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: copy }\nspec: { node: alpha, path: c }\n";
    std::fs::write(alpha.dir.join("volume.yaml"), yaml).unwrap();
    alpha.ok(&["apply", "-f", "volume.yaml"]);
    // (Beta is asked about both by what follows: it has to have heard of them.)
    for volume in ["Volume/data", "Volume/copy"] {
        alike(&[&alpha, &beta], volume);
    }

    // A directory on alpha's machine, one file of it longer than anything is held in at once.
    let src = alpha.dir.join("src");
    let long: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
    std::fs::create_dir_all(src.join("deep")).unwrap();
    std::fs::write(src.join("deep/file"), b"what a guest kept").unwrap();
    std::fs::write(src.join("long"), &long).unwrap();
    std::os::unix::fs::symlink("/etc", src.join("out")).unwrap();
    let data = beta.dir.join("state/volumes/default/data/d");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("there"), b"before").unwrap();

    // In through alpha: on beta, beside what was there, less the link that points out.
    let (code, said, err) = alpha.kith(&["volume", "put", "data", "src"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(said.trim(), "2 files (3000017 bytes) are in volume data on node beta");
    assert!(
        err.contains("left out, a link that points out of the volume: out -> /etc"),
        "{err}"
    );
    assert_eq!(std::fs::read(data.join("deep/file")).unwrap(), b"what a guest kept");
    assert!(std::fs::read(data.join("long")).unwrap() == long);
    assert_eq!(std::fs::read(data.join("there")).unwrap(), b"before");
    assert!(std::fs::symlink_metadata(data.join("out")).is_err() && !data.join(".kith-put").exists());
    // One file goes in under its name.
    alpha.ok(&["volume", "put", "data", "src/deep/file"]);
    assert_eq!(std::fs::read(data.join("file")).unwrap(), b"what a guest kept");

    // Out through alpha, into a directory there.
    alpha.ok(&["volume", "get", "data", "back"]);
    let back = alpha.dir.join("back");
    assert_eq!(std::fs::read(back.join("deep/file")).unwrap(), b"what a guest kept");
    assert!(std::fs::read(back.join("long")).unwrap() == long);
    assert_eq!(std::fs::read(back.join("there")).unwrap(), b"before");

    // As a tar, out of one Volume and into another, with no tar program between.
    let kith = Path::new(env!("CARGO_BIN_EXE_kithd")).with_file_name("kith");
    let piped = format!("{0} volume get data - | {0} volume put copy -", kith.display());
    let piped = Command::new("sh")
        .args(["-c", &piped])
        .current_dir(&beta.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&piped.stdout);
    assert!(said.contains("are in volume copy on node alpha"), "{said} {piped:?}");
    assert!(std::fs::read(alpha.dir.join("state/volumes/default/copy/c/long")).unwrap() == long);

    // A stream that is refused at its first entry says why, though far more was to come.
    let evil = "import io, sys, tarfile\n\
                tar = tarfile.open(fileobj=sys.stdout.buffer, mode='w|')\n\
                for name, size in (('../evil', 1), ('long', 50_000_000)):\n\
                \x20   entry = tarfile.TarInfo(name)\n\
                \x20   entry.size = size\n\
                \x20   tar.addfile(entry, io.BytesIO(bytes(size)))\n\
                tar.close()\n";
    std::fs::write(alpha.dir.join("evil.py"), evil).unwrap();
    let piped = format!("python3 evil.py | {} volume put data -", kith.display());
    let piped = Command::new("sh")
        .args(["-c", &piped])
        .current_dir(&alpha.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&piped.stderr);
    assert!(
        !piped.status.success() && err.contains("../evil: a path that leaves the volume"),
        "{err}"
    );
    assert!(!data.join(".kith-put").exists() && !beta.dir.join("state/volumes/default/data/evil").exists());

    // What cannot be: said, and nothing done.
    let (code, _, err) = alpha.kith(&["volume", "put", "nope", "src"]);
    assert!(code != 0 && err.contains("Volume/default/nope"), "{err}");
    let (code, _, err) = alpha.kith(&["volume", "put", "data", "missing"]);
    assert!(code != 0 && err.contains("missing"), "{err}");
    std::fs::remove_file(data.join("there")).unwrap();
    std::fs::create_dir(data.join("long.d")).unwrap();
    std::fs::rename(src.join("long"), src.join("long.d")).unwrap();
    let (code, _, err) = alpha.kith(&["volume", "put", "data", "src"]);
    assert!(code != 0 && err.contains("long.d: a directory in the volume"), "{err}");
    assert!(!data.join(".kith-put").exists());
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn relays_reach_the_node_they_name() {
    require_e2e();
    let test = "relays";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: beta, path: d }\n";
    std::fs::write(alpha.dir.join("volume.yaml"), yaml).unwrap();
    alpha.ok(&["apply", "-f", "volume.yaml"]);
    // (Beta is asked about the Volume by alpha's relay: it has to have heard of it.)
    wait_for("beta to have the Volume", || beta.kith(&["get", "Volume/data"]).0 == 0);
    let src = alpha.dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("file"), b"for beta and no other").unwrap();
    let data = beta.dir.join("state/volumes/default/data/d");
    std::fs::create_dir_all(&data).unwrap();

    // The node the Volume is on gets what is sent to it, through alpha.
    alpha.ok(&["volume", "put", "data", "src"]);
    assert_eq!(std::fs::read(data.join("file")).unwrap(), b"for beta and no other");

    // Beta is gone, and another node of the cluster answers at its address: the CA signed it, and
    // it is not beta. What alpha relays for beta is not sent to it.
    let (port, token) = (beta.port, alpha.ok(&["node", "token"]));
    beta.stop();
    let gamma = Node::start_in(
        None,
        "127.0.0.1",
        port,
        test,
        "gamma",
        &["--join", &alpha.address(), "--token", token.trim()],
    );
    wait_for("gamma to be listed", || {
        alpha.nodes().iter().any(|(name, _)| name == "gamma")
    });
    for args in [
        &["volume", "put", "data", "src"][..],
        &["volume", "get", "data", "back"],
    ] {
        let (code, _, err) = alpha.kith(args);
        assert!(
            code != 0 && err.contains("node beta was called, and node gamma answered"),
            "{args:?}: {err}"
        );
    }
    assert!(std::fs::read_dir(alpha.dir.join("back")).is_ok_and(|mut back| back.next().is_none()));
    assert!(!gamma.dir.join("state/volumes/default/data").exists());
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn replicas_move_round_trip_syncs_the_latest_files() {
    require_e2e();
    let test = "volume-move";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("one voter", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });

    let data = |node: &Node| node.dir.join("state/volumes/default/data/d");
    let has = |node: &Node, text: &str| std::fs::read_to_string(data(node).join("file")).is_ok_and(|file| file == text);
    std::fs::create_dir_all(data(&alpha)).unwrap();
    let old = data(&alpha).with_file_name(".d.was-1");
    std::fs::create_dir(&old).unwrap();
    std::fs::write(data(&alpha).join("file"), "before").unwrap();
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: alpha, path: d, replicas: 2, sync: 1h, keepPrevious: 30d }\n";
    std::fs::write(alpha.dir.join("volume.yaml"), yaml).unwrap();
    alpha.ok(&["apply", "-f", "volume.yaml"]);
    wait_for("the first copy", || has(&beta, "before"));
    assert!(old.is_dir());
    std::fs::write(data(&alpha).join("file"), "out").unwrap();
    let hand = |node: &Node, to: &str| {
        let said = node.ok(&["volume", "move", "data", "--to", to, "--timeout", "60"]);
        assert!(said.contains(&format!("{to} is now primary")), "{said}");
    };
    hand(&alpha, "beta");
    assert!(has(&beta, "out"));
    wait_for("alpha to sync and expire only old copies", || !old.exists());
    std::fs::write(data(&beta).join("file"), "back").unwrap();
    // (Asked at beta now, which has to know that it is the primary.)
    alike(&[&alpha, &beta], "Volume/data");
    hand(&beta, "alpha");
    assert!(has(&alpha, "back"));
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_volumes_replica_has_its_files_and_takes_over_when_its_node_is_lost() {
    require_e2e();
    let test = "replica";
    let mut alpha = Node::start(test, "alpha", &["--lost-after", "3"]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        let args = ["--join", &alpha.address(), "--token", token.trim(), "--lost-after", "3"];
        Node::start(test, name, &args)
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    wait_for("three voters", || {
        beta.ok(&["node", "status"]).contains("voters:    alpha, beta, gamma")
    });

    let data = |node: &Node| node.dir.join("state/volumes/default/data/d");
    std::fs::create_dir_all(data(&alpha)).unwrap();
    std::fs::write(data(&alpha).join("file"), "first").unwrap();
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: alpha, path: d, replicas: 2, sync: 10s }\n";
    std::fs::write(beta.dir.join("volume.yaml"), yaml).unwrap();
    beta.ok(&["apply", "-f", "volume.yaml"]);

    // One of the other two is picked, and has the file; then what the file became.
    let status = |node: &Node| {
        let found: serde_json::Value =
            serde_json::from_str(&node.ok(&["get", "volume", "data", "-o", "json"])).unwrap();
        found.as_array().map_or(found.clone(), |found| found[0].clone())["status"].clone()
    };
    wait_for("a replica to be picked", || status(&beta)["replicas"][0].is_string());
    assert_eq!(status(&beta)["primary"], "alpha");
    let picked = status(&beta)["replicas"][0].as_str().unwrap().to_string();
    let (replica, other) = if picked == "beta" {
        (&beta, &gamma)
    } else {
        (&gamma, &beta)
    };
    let has = |node: &Node, text: &str| std::fs::read_to_string(data(node).join("file")).is_ok_and(|file| file == text);
    wait_for("the replica to have the file", || has(replica, "first"));
    std::fs::write(data(&alpha).join("file"), "second").unwrap();
    wait_for("the replica to have what the file became", || has(replica, "second"));
    assert!(!data(other).exists(), "a node that is no replica has no copy");

    // A restart can leave the previous copy beside the current one. The next
    // periodic sync must clean it up even when the primary has no new files.
    let old = data(replica).with_file_name(".d.old");
    wait_for("the second swap to finish", || matches!(old.try_exists(), Ok(false)));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(old.join("file"), "first").unwrap();
    wait_for("an unchanged sync to remove the old copy", || {
        matches!(old.try_exists(), Ok(false))
    });
    assert!(has(replica, "second"));

    // The volume's node is lost: the replica has the volume now, and the third node the copy.
    alpha.stop();
    wait_for("the replica to take over", || {
        other.kith(&["get", "node"]).0 == 0 && status(other)["primary"] == picked.as_str()
    });
    assert!(has(replica, "second"));
    let third = other.dir.file_name().unwrap().to_string_lossy().into_owned();
    wait_for("the third node to be the replica", || {
        status(other)["replicas"][0] == third.as_str()
    });
    wait_for("the third node to have the file", || has(other, "second"));
}

/// A worker (`spec.trust`, said by whoever made its join token) never votes however much of
/// the store it has, a control node made one stops, the CA key stays where the cluster was
/// started, and the last control node is not made a worker.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn ca_key_stays_with_the_control_nodes_and_a_worker_never_votes() {
    require_e2e();
    let test = "trust";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let address = alpha.address();
    let join = |alpha: &Node, name: &str, token: &[&str]| {
        let token = alpha.ok(&[&["node", "token"], token].concat());
        Node::start(test, name, &["--join", &address, "--token", token.trim()])
    };
    let beta = join(&alpha, "beta", &["--worker"]);
    let gamma = join(&alpha, "gamma", &["--worker"]);
    wait_for("the workers to have the store", || {
        beta.nodes().len() == 3 && gamma.nodes().len() == 3
    });
    let listed: serde_json::Value = serde_json::from_str(&alpha.ok(&["get", "node", "-o", "json"])).unwrap();
    let trusts: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["spec"]["trust"].clone())
        .collect();
    assert_eq!(
        serde_json::json!(trusts),
        serde_json::json!([null, "worker", "worker"]),
        "{listed}"
    );
    // Three nodes that have the store, and one voter: the workers only receive it.
    std::thread::sleep(Duration::from_secs(8));
    assert!(alpha.ok(&["node", "status"]).contains("voters:    alpha\n"));
    // Neither was handed the CA key, and neither can let a node in.
    for worker in [&beta, &gamma] {
        let mut kept = Vec::new();
        let mut dirs = vec![worker.dir.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                match entry.file_type().unwrap().is_dir() {
                    true => dirs.push(entry.path()),
                    false => kept.push(entry.file_name().to_string_lossy().into_owned()),
                }
            }
        }
        assert!(
            kept.contains(&"ca.crt".to_string()) && !kept.contains(&"ca.key".to_string()),
            "{kept:?}"
        );
        let (code, _, err) = worker.kith(&["node", "token"]);
        assert!(code != 0 && err.contains("the one the cluster was started on"), "{err}");
    }
    // The node that holds the CA key is not made a worker: it lets every other node in.
    let trust = |alpha: &Node, name: &str, trust: &str| {
        let node =
            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{ trust: {trust} }}\n");
        std::fs::write(alpha.dir.join("node.yaml"), node).unwrap();
        alpha.kith(&["apply", "-f", "node.yaml"])
    };
    let (code, _, err) = trust(&alpha, "alpha", "worker");
    assert!(code != 0 && err.contains("holds the cluster's CA key"), "{err}");
    // Two more control nodes: three voters, the workers left out.
    let delta = join(&alpha, "delta", &[]);
    let epsilon = join(&alpha, "epsilon", &[]);
    wait_for("three control nodes to vote", || {
        alpha
            .ok(&["node", "status"])
            .contains("voters:    alpha, delta, epsilon")
    });
    // Another node leads (alpha is gone for a moment), and is then made a worker: the others
    // stop following it at once, one of them leads, and it no longer votes.
    let said = |node: &Node, what: &str| {
        let (code, status, _) = node.kith(&["node", "status"]);
        let line = status.lines().find(|line| line.starts_with(what));
        line.filter(|_| code == 0)
            .map(|line| line[what.len()..].trim().to_string())
    };
    alpha.stop();
    let leader = ["delta", "epsilon"][leads_of(&[&delta, &epsilon])].to_string();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("alpha to answer again", || alpha.kith(&["get", "node"]).0 == 0);
    wait_for("the leader to be made a worker", || {
        trust(&alpha, &leader, "worker").0 == 0
    });
    wait_for("a control node to lead and the worker to stop voting", || {
        let leads = said(&alpha, "leader:").is_some_and(|now| now != leader && now != "none");
        leads && said(&alpha, "voters:").is_some_and(|voters| !voters.contains(&leader))
    });
    // A change still goes through, and the worker still has it.
    // (A kind a worker is sent whole: it runs from a view of the store now.)
    let config = "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: { name: after }\nspec: {}\n";
    std::fs::write(alpha.dir.join("ns.yaml"), config).unwrap();
    wait_for("a change to go through", || {
        alpha.kith(&["apply", "-f", "ns.yaml"]).0 == 0
    });
    let demoted = if leader == "delta" { &delta } else { &epsilon };
    wait_for("the worker to have the change", || {
        demoted.kith(&["get", "Namespace/after"]).0 == 0
    });
    // It was sent the whole store until it was made a worker: that copy is erased, and the
    // node that leads sends it no more of it.
    wait_for("the worker to run from a view", || {
        demoted.dir.join("state/view.json").exists() && !demoted.dir.join("state/raft/snapshot.json").exists()
    });
    wait_for("the store to be sent to control nodes only", || {
        let sent = |what: &str| said(&alpha, what).is_some_and(|nodes| nodes.contains(&leader));
        said(&alpha, "receiving:").is_some() && !sent("receiving:") && !sent("voters:")
    });
}

/// A raw HTTPS request with the node certificate kept in `dir`, and `body` as JSON if there
/// is one; returns the status code and what was answered.
fn ask_as_node(address: &str, dir: &Path, method: &str, path: &str, body: Option<&str>) -> (String, String) {
    ask_as_node_with(address, dir, method, path, &[], body)
}

/// The same, with `headers`.
fn ask_as_node_with(
    address: &str,
    dir: &Path,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (String, String) {
    let mut curl = Command::new("curl");
    curl.arg("--cert").arg(dir.join("node.crt"));
    curl.arg("--key").arg(dir.join("node.key"));
    ask(curl, method, &format!("https://{address}{path}"), headers, body)
}

#[test]
fn an_unanswered_request_reports_the_transport_error() {
    let mut curl = Command::new("curl");
    curl.args(["--disable", "--unix-socket", "/dev/null"]);
    let (code, _) = ask(curl, "GET", "http://kithd/", &[], None);
    assert_eq!(code, "000 (curl exit 7)");
}

/// `curl` (its own arguments given) asked `method url`; returns the status code and what was
/// answered. If there was no HTTP response, report why curl stopped (e.g. 28 for timeout).
fn ask(mut curl: Command, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> (String, String) {
    curl.args(["-sk", "-w", "\n%{http_code}", "--max-time", "15", "-X", method]);
    for (name, value) in headers {
        curl.arg("-H").arg(format!("{name}: {value}"));
    }
    if let Some(body) = body {
        curl.args(["-H", "content-type: application/json", "-d", body]);
    }
    let out = curl.arg(url).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let (said, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    let status = match (code, out.status.code()) {
        ("000", Some(exit)) => format!("000 (curl exit {exit})"),
        _ => code.to_string(),
    };
    (status, said.to_string())
}

/// The admin's `x-kith-signed` (the key of seed [7; 32]) over `method path body`, for the node
/// `target` of the cluster `id`, with nonce number `nonce` (docs/adr-taken-node.md).
fn signed_by_admin(id: &str, target: &str, method: &str, path: &str, body: &[u8], nonce: u32) -> String {
    use base64::Engine;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let (expires, nonce) = (now.as_secs() + 120, format!("{nonce:032x}"));
    let body = hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
    let who = "local socket";
    let message = format!("kith-signed-v1\n{id}\n{target}\n{method}\n{path}\n{body}\n{who}\n{expires}\n{nonce}\n");
    let sig = admin_key().sign(message.as_bytes());
    let sig = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
    format!("v1; who={who}; target={target}; expires={expires}; nonce={nonce}; sig={sig}")
}

fn admin_key() -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

/// `kith apply` turns signing on with the passphrase `kith admin key` was given, and kithd takes that
/// signature: no passphrase or another changes nothing, and no other change to the open cluster asks for one.
#[test]
fn kith_apply_turns_signing_on_with_the_admins_passphrase() {
    use std::io::Write;
    let alpha = Node::start("kith_turns_signing_on", "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    // (`setsid`: with no terminal to ask at, the passphrase is read from stdin.)
    let typed = |args: &[&str], passphrase: &str| {
        let mut kith = Command::new("setsid")
            .arg("--wait")
            .arg(Path::new(env!("CARGO_BIN_EXE_kithd")).with_file_name("kith"))
            .args(args)
            .current_dir(&alpha.dir)
            .env("KITH_SOCKET", "kithd.sock")
            .env_remove("KITH_STORE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // (One that asks for none may be gone before it is written.)
        let _ = kith.stdin.take().unwrap().write_all(passphrase.as_bytes());
        let out = kith.wait_with_output().unwrap();
        let said = [out.stdout, out.stderr].concat();
        (out.status.success(), String::from_utf8_lossy(&said).into_owned())
    };
    let file = |kind: &str, name: &str, spec: serde_json::Value| {
        let text = serde_json::json!({ "apiVersion": "kith.dev/v1", "kind": kind, "metadata": { "name": name }, "spec": spec });
        std::fs::write(alpha.dir.join("file.yaml"), text.to_string()).unwrap();
    };
    let apply = ["apply", "-f", "file.yaml"];
    let cluster = || -> serde_json::Value {
        let shown = alpha.ok(&["get", "cluster/home", "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&shown).unwrap()["spec"].take()
    };
    file("Cluster", "home", serde_json::json!({}));
    alpha.ok(&apply);
    let (done, said) = typed(&["admin", "key"], "correct horse\n");
    assert!(done, "{said}");
    let key = cluster()["adminKey"].as_str().expect("the key is set").to_string();
    // The same Cluster, and anything else, asks for nothing.
    file(
        "Cluster",
        "home",
        serde_json::json!({ "adminKey": key, "signing": "open" }),
    );
    let (done, said) = typed(&apply, "");
    assert!(done, "{said}");
    file("ConfigMap", "c", serde_json::json!({ "data": { "a": "b" } }));
    let (done, said) = typed(&apply, "");
    assert!(done, "{said}");

    file(
        "Cluster",
        "home",
        serde_json::json!({ "adminKey": key, "signing": "required" }),
    );
    for (passphrase, why) in [("", "no passphrase was given"), ("another\n", "is not the one")] {
        let (done, said) = typed(&apply, passphrase);
        assert!(!done && said.contains(why), "{said}");
        assert_eq!(cluster()["signing"], "open");
    }
    let (done, said) = typed(&apply, "correct horse\n");
    assert!(done, "{said}");
    assert_eq!(cluster()["signing"], "required");
    file("ConfigMap", "c", serde_json::json!({ "data": { "a": "c" } }));
    let (done, said) = typed(&apply, "");
    assert!(!done && said.contains("no passphrase was given"), "{said}");
    let (done, said) = typed(&apply, "correct horse\n");
    assert!(done, "{said}");
}

/// A machine that was taken, gamma, says it leads and gives beta three entries as committed and alpha one of its own
/// at the same place. The two cannot go on together. Beta says so in its log, by the name of the node that asks it,
/// takes nothing back of what it committed, and stays up; so too once it is started again. Reads still work.
#[test]
fn a_voter_that_was_told_another_story_says_so_and_starts_again() {
    let (alpha, mut beta, mut gamma, _, _) = three_with_admin("told_apart");
    // (The last: a mark still on its way is an entry that would come between.)
    in_format(&[&alpha, &beta, &gamma], kith_store::FORMAT);
    let taken = gamma.dir.join("state/pki");
    gamma.stop();
    let id = kith_store::node_id("gamma");
    let vote = |term: u64| serde_json::json!({ "leader_id": { "term": term, "node_id": id }, "committed": true });
    let at =
        |term: u64, index: u64| serde_json::json!({ "leader_id": { "term": term, "node_id": id }, "index": index });
    let append = |node: &Node,
                  term: u64,
                  prev: &serde_json::Value,
                  entries: Vec<serde_json::Value>,
                  commit: serde_json::Value| {
        let rpc =
            serde_json::json!({ "vote": vote(term), "prev_log_id": prev, "entries": entries, "leader_commit": commit });
        ask_as_node_with(
            &node.address(),
            &taken,
            "POST",
            "/v1/raft/append",
            &[],
            Some(&rpc.to_string()),
        )
    };
    let last = |node: &Node| -> Option<serde_json::Value> {
        let log = running_log_entries(node)?;
        let entries: Vec<serde_json::Value> = serde_json::from_str(&log).ok()?;
        Some(entries.last()?["log_id"].clone())
    };
    // (While gamma says that it leads, at a term of its own each time, nobody else writes: the two logs stand still.)
    let mut term = 1000;
    let mut told = false;
    wait_for("the two to stand at the same entry", || {
        term += 10;
        for node in [&alpha, &beta] {
            let (code, said) = append(node, term, &serde_json::Value::Null, vec![], serde_json::Value::Null);
            assert_eq!(code, "200", "{said}");
        }
        let (Some(a), Some(b)) = (last(&alpha), last(&beta)) else {
            return false;
        };
        if a != b {
            std::thread::sleep(Duration::from_secs(1));
            return false;
        }
        let index = a["index"].as_u64().unwrap();
        let blank = |term: u64, index: u64| serde_json::json!({ "log_id": at(term, index), "payload": "Blank" });
        let three = (1..=3).map(|n| blank(term, index + n)).collect();
        let (code, said) = append(&beta, term, &b, three, at(term, index + 3));
        if code != "200" || !said.contains("Success") {
            return false;
        }
        // (Of a term some way on: alpha may have called an election since it was last told who leads, and then
        // is at the next itself.)
        let (code, said) = append(
            &alpha,
            term + 9,
            &a,
            vec![blank(term + 9, index + 1)],
            serde_json::Value::Null,
        );
        told = code == "200" && said.contains("Success");
        assert!(told, "{code} {said}");
        true
    });
    assert!(told);
    let says = |node: &Node| {
        let console = node.console();
        let line = console
            .lines()
            .find(|line| line.contains("cannot go on together"))
            .map(String::from);
        line.is_some_and(|line| line.contains("from node alpha") && line.contains("docs/guide/cluster.md"))
    };
    wait_for("beta to say so", || says(&beta));
    // (A copy of the log of a node that runs may be torn: it is taken again until it reads.)
    let read = |node: &Node| {
        let mut found = None;
        wait_for("a copy of the log that reads", || {
            found = last(node);
            found.is_some()
        });
        found.unwrap()
    };
    let committed = read(&beta);
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: after }\nspec: { data: {} }\n";
    std::fs::write(alpha.dir.join("after.yaml"), config).unwrap();
    let (code, _, _) = alpha.kith(&["--timeout", "8", "apply", "-f", "after.yaml"]);
    assert_ne!(code, 0, "no change is taken: beta does not say that it holds it");
    for again in [false, true] {
        if again {
            beta.stop();
            std::fs::write(beta.dir.join("kithd.log"), "").unwrap();
            beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
            wait_for("beta to answer again", || beta.kith(&["get", "node"]).0 == 0);
            wait_for("beta to say so again", || says(&beta));
        }
        std::thread::sleep(Duration::from_secs(5));
        assert!(
            beta.child.try_wait().unwrap().is_none(),
            "beta stays up: {}",
            beta.console()
        );
        assert!(!beta.console().contains("panicked"), "{}", beta.console());
        assert_eq!(beta.kith(&["get", "node"]).0, 0, "reads still work");
        assert_eq!(read(&beta), committed, "what beta committed stays");
    }
}

/// Under the Cluster's `spec.signing: required` a node's word for who asked stands only with
/// their signature, made for the node it reaches (docs/adr-taken-node.md). The test plays a
/// taken beta with beta's certificate, and the admin with the key of seed [7; 32].
#[test]
fn signed_hops_alone_stand_once_signing_is_required() {
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_hop", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    // (The cluster's id, as a signer has it: the print of its CA, the token's third part.)
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let betas = beta.dir.join("state/pki");
    let logs = "/v1/logs/Workload/default/none?here=true";
    let hop = |headers: &[(&str, &str)]| ask_as_node_with(&alpha.address(), &betas, "GET", logs, headers, None);
    // Open: a node's word, as before.
    let (open, said) = hop(&[(by, "local socket")]);
    assert_ne!(open, "403", "{said}");

    // The admin's key is written unsigned once (trust on first use); then neither another key
    // nor `required` is, unsigned.
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster = |key: &str, more: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key}{more} }}\n"
        )
    };
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster(&key, "")).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    let other = "ab".repeat(32);
    for (key, more) in [(key.as_str(), ", signing: required"), (other.as_str(), "")] {
        let signing = if more.is_empty() { "open" } else { "required" };
        // (Of kithd itself: `kith apply` asks for the passphrase that signs it, and sends it signed.)
        let body = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
            "spec": { "adminKey": key, "signing": signing } }]);
        let mut curl = Command::new("curl");
        curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
        let (code, said) = ask(curl, "POST", "http://kithd/v1/apply", &[], Some(&body.to_string()));
        assert!(
            code != "200" && said.contains("changed only by a write the admin signed"),
            "{code} {said}"
        );
    }
    // Signed at the local socket, it is; and that signature is good once.
    let body = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let header = signed_by_admin(&id, "alpha", "POST", "/v1/apply", body.as_bytes(), 1);
    let local = || {
        let mut curl = Command::new("curl");
        curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
        ask(curl, "POST", "http://kithd/v1/apply", &[(signed, &header)], Some(&body))
    };
    let (code, said) = local();
    assert_eq!(code, "200", "{said}");
    let (code, said) = local();
    assert!(code == "401" && said.contains("used already"), "{code} {said}");

    // Now a node's word alone is refused, naming the node.
    let (code, said) = hop(&[(by, "local socket")]);
    assert!(
        code == "403" && said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );
    // A node asking for itself, naming no one, signs nothing yet (layers 2 and 3 hold what it
    // may write): pinned, so a later layer changes it on purpose.
    let (code, said) = hop(&[]);
    assert!(!said.contains("unsigned caller"), "{code} {said}");
    // With the admin's signature for alpha it stands, once.
    let header = signed_by_admin(&id, "alpha", "GET", logs, b"", 2);
    let (code, said) = hop(&[(by, "local socket"), (signed, &header)]);
    assert_eq!(code, open, "{said}");
    let (code, said) = hop(&[(by, "local socket"), (signed, &header)]);
    assert!(code == "403" && said.contains("used already"), "{code} {said}");
    // Signed for beta, for another cluster, over another request, or passed on for someone else:
    // refused.
    let zeros = "0".repeat(64);
    for (header, named, why) in [
        (
            signed_by_admin(&id, "beta", "GET", logs, b"", 3),
            "local socket",
            "signed for beta, not for alpha",
        ),
        (
            signed_by_admin(&zeros, "alpha", "GET", logs, b"", 4),
            "local socket",
            "not local socket's over this request",
        ),
        (
            signed_by_admin(&id, "alpha", "GET", "/v1/logs/Workload/default/other?here=true", b"", 5),
            "local socket",
            "not local socket's",
        ),
        (
            signed_by_admin(&id, "alpha", "GET", logs, b"", 6),
            "someone",
            "and passed on a signature by",
        ),
    ] {
        let (code, said) = hop(&[(by, named), (signed, &header)]);
        assert!(code == "403" && said.contains(why), "{why}: {code} {said}");
    }

    // A write passed on for an Identity, unsigned: refused where the log is led.
    let write = serde_json::json!({ "Apply": { "resources": [{ "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
        "metadata": { "name": "forged" }, "spec": { "data": { "a": "b" } } }], "at": 0 } });
    let write = write.to_string();
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "POST",
        "/v1/raft/write",
        &[(by, "someone")],
        Some(&write),
    );
    assert!(
        said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );

    // A local read still works. With required signing and no passphrase, the CLI
    // refuses the write before sending it. Detach from any developer terminal so
    // that the command sees EOF on stdin even when cargo test runs interactively.
    assert!(alpha.ok(&["get", "cluster/home"]).contains("home"));
    let kith = Path::new(env!("CARGO_BIN_EXE_kithd")).with_file_name("kith");
    let out = Command::new("setsid")
        .arg(kith)
        .args(["apply", "-f", "cluster.yaml"])
        .current_dir(&alpha.dir)
        .env("KITH_SOCKET", "kithd.sock")
        .env_remove("KITH_STORE")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        !out.status.success() && err.contains("no passphrase was given"),
        "{err}"
    );
}

/// A scan named for another node is passed on to it, and the answer is that node's: alpha asked
/// to scan on beta says the image is not on beta, which only beta can know, and nothing is
/// pulled. Under `signing: required` beta's word for a caller is refused unless the admin signed
/// it for alpha; signed, the scan reaches alpha and says the image is not on alpha.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_scan_named_for_another_node_is_passed_on_to_it() {
    use ring::signature::KeyPair;
    require_e2e();
    let (test, signed, by) = ("scan_hop", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });
    // (Beta refuses alpha's certificate until it has the store that names alpha.)
    wait_for("beta to have the store", || {
        beta.kith(&["get", "node"]).0 == 0 && beta.nodes().len() == 2
    });

    // Open: alpha has beta's address, so the scan is passed on, and the not-on-node answer is beta's.
    let (code, _, err) = alpha.kith(&["image", "scan", "registry.invalid/none:1", "--node", "beta"]);
    assert!(
        code != 0 && err.contains("registry.invalid/none:1 is not on node beta") && err.contains("nothing is pulled"),
        "{err}"
    );

    // Required, set as the signing test sets it: the admin's key is written unsigned once, then
    // `required` is signed at the local socket.
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    let body = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let header = signed_by_admin(&id, "alpha", "POST", "/v1/apply", body.as_bytes(), 1);
    let mut curl = Command::new("curl");
    curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
    let (code, said) = ask(curl, "POST", "http://kithd/v1/apply", &[(signed, &header)], Some(&body));
    assert_eq!(code, "200", "{said}");

    // Beta passes on a caller's word alone: refused, naming beta. With the admin's signature for
    // alpha it reaches alpha's scan, which says the image is not on alpha.
    let betas = beta.dir.join("state/pki");
    let scan = "/v1/scan/alpha?image=registry.invalid%2Fnone%3A1&here=true";
    let hop = |headers: &[(&str, &str)]| ask_as_node_with(&alpha.address(), &betas, "GET", scan, headers, None);
    let (code, said) = hop(&[(by, "local socket")]);
    assert!(
        code == "403" && said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );
    let header = signed_by_admin(&id, "alpha", "GET", scan, b"", 2);
    let (code, said) = hop(&[(by, "local socket"), (signed, &header)]);
    assert!(code == "422" && said.contains("is not on node alpha"), "{code} {said}");
}

/// A signed write made at a follower reaches the leader as the admin signed it: the follower
/// passes the request on as it came (its path, its body, its signature), and the leader checks
/// that signature over it. The follower refuses the same signature again; the leader refuses a
/// write a node passes on without one.
#[test]
fn a_signed_write_through_a_follower_is_taken_as_signed() {
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_relay", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // The admin's key is written unsigned once (trust on first use), at alpha.
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    // Beta verifies the signature against the key it holds, so wait until its store has the key.
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });

    // Signed at beta's local socket for the cluster, the change is taken by the leader alpha.
    let at_beta = |header: &str, body: &str| {
        let mut curl = Command::new("curl");
        curl.current_dir(&beta.dir).args(["--unix-socket", "kithd.sock"]);
        ask(curl, "POST", "http://kithd/v1/apply", &[(signed, header)], Some(body))
    };
    let body = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let header = signed_by_admin(&id, "*", "POST", "/v1/apply", body.as_bytes(), 1);
    let (code, said) = at_beta(&header, &body);
    assert_eq!(code, "200", "{said}");
    let held = alpha.ok(&["get", "cluster/home", "-o", "json"]);
    assert!(held.contains("\"signing\": \"required\""), "{held}");

    // Replayed at beta: refused there, as the signature was used already.
    let (code, said) = at_beta(&header, &body);
    assert!(code == "401" && said.contains("used already"), "{code} {said}");

    // A write beta passes on with no signature, for the local socket: refused where the leader is.
    let betas = beta.dir.join("state/pki");
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "POST",
        "/v1/apply",
        &[(by, "local socket")],
        Some(&body),
    );
    assert!(
        code == "403" && said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );

    // Another signed write, through beta, is taken too.
    let config =
        serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": { "name": "relayed" },
        "spec": { "data": { "a": "b" } } }])
        .to_string();
    let header = signed_by_admin(&id, "*", "POST", "/v1/apply", config.as_bytes(), 2);
    let (code, said) = at_beta(&header, &config);
    assert_eq!(code, "200", "{said}");
    assert!(alpha.ok(&["get", "configmap/relayed"]).contains("relayed"));
}

/// Under `spec.signing: required` at format 4 every node refuses a bare write that changes access:
/// a signed one made at the follower is relayed as it came, written Signed by the leader and
/// applied alike on both; the certificate route (at the leader, the CA's node) writes its Identity
/// Signed; an unsigned one, at either local socket or passed on by a node, is refused.
#[test]
fn signed_access_writes_are_applied_alike_and_bare_ones_are_refused_under_required() {
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_access", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });
    // Once format 7 is active every replica must be able to verify
    // the public key from the signed certificate request itself.
    in_format(&[&alpha, &beta], 7);

    let at = |node: &Node, method: &str, path: &str, target: &str, nonce: u32, body: &str| {
        let header = signed_by_admin(&id, target, method, path, body.as_bytes(), nonce);
        let mut curl = Command::new("curl");
        curl.current_dir(&node.dir).args(["--unix-socket", "kithd.sock"]);
        let body = (!body.is_empty()).then_some(body);
        ask(curl, method, &format!("http://kithd{path}"), &[(signed, &header)], body)
    };
    let bare_at = |node: &Node, body: &str| {
        let mut curl = Command::new("curl");
        curl.current_dir(&node.dir).args(["--unix-socket", "kithd.sock"]);
        ask(curl, "POST", "http://kithd/v1/apply", &[], Some(body))
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = at(&beta, "POST", "/v1/apply", "*", 1, &required);
    assert_eq!(code, "200", "{said}");

    // A signed Role, written at the follower: the leader and the follower both hold it.
    let role = |name: &str| {
        serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Role", "metadata": { "name": name },
            "spec": { "rules": [{ "kinds": ["ConfigMap"], "verbs": ["get"] }] } }])
        .to_string()
    };
    let (code, said) = at(&beta, "POST", "/v1/apply", "*", 2, &role("signed-role"));
    assert_eq!(code, "200", "{said}");
    for node in [&alpha, &beta] {
        wait_for("both to hold the signed Role", || {
            node.kith(&["get", "role/signed-role"]).0 == 0
        });
    }
    // Access resources left after an owner goes away are removed by a person.
    // A signed delete at a follower must remove the Role from both replicas.
    let (code, said) = at(&beta, "DELETE", "/v1/resources/Role/signed-role", "*", 4, "");
    assert_eq!(code, "200", "{said}");
    for node in [&alpha, &beta] {
        wait_for("the signed Role deletion to reach both nodes", || {
            let mut curl = Command::new("curl");
            curl.current_dir(&node.dir).args(["--unix-socket", "kithd.sock"]);
            ask(curl, "GET", "http://kithd/v1/resources/Role/signed-role", &[], None).0 == "404"
        });
    }
    // The proposing leader wrote the time with the signed entry.
    wait_for("the leader's log to hold the timed Signed entry", || {
        running_log_entries(&alpha).is_some_and(|log| log.contains("\"Signed\"") && log.contains("\"proposed_at\":"))
    });

    // Bare: at either local socket (no signature), and passed on by beta for the local socket.
    for node in [&alpha, &beta] {
        let (code, said) = bare_at(node, &role("bare-role"));
        assert!(
            code == "403" && said.contains("requires the admin's signature"),
            "{code} {said}"
        );
    }
    let betas = beta.dir.join("state/pki");
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "POST",
        "/v1/apply",
        &[(by, "local socket")],
        Some(&role("bare-role")),
    );
    assert!(
        code == "403" && said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );
    for node in [&alpha, &beta] {
        assert!(node.kith(&["get", "role/bare-role"]).0 != 0, "a bare Role was written");
    }

    // The certificate route at the leader writes the Identity Signed, and both hold its key.
    let path = "/v1/identities/carol/certificate";
    let public = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .public_key_pem();
    let body = serde_json::json!({"publicKey":public}).to_string();
    let (code, said) = at(&alpha, "POST", path, "alpha", 3, &body);
    assert_eq!(code, "200", "{said}");
    let reply: serde_json::Value = serde_json::from_str(&said).unwrap();
    assert!(reply.get("key").is_none());
    wait_for("both to hold carol's supplied key", || {
        [&alpha, &beta].iter().all(|node| {
            let (code, out, _) = node.kith(&["get", "identity/carol", "-o", "json"]);
            code == 0 && serde_json::from_str::<serde_json::Value>(&out).unwrap()["spec"]["publicKey"] == public
        })
    });
    wait_for("the leader's log to hold the certificate's Signed entry", || {
        running_log_entries(&alpha).is_some_and(|log| log.contains(path))
    });
    // Replayed, it is refused (its nonce was taken in the log).
    let (code, said) = at(&alpha, "POST", path, "alpha", 3, &body);
    assert!(code == "401" && said.contains("used already"), "{code} {said}");
}

/// A signed delete and a signed rollback made at a follower reach the leader as the admin signed
/// them, as an apply does: the follower passes each on as it came (its method, path and
/// signature). A delete a node passes on with no signature is refused where the leader is.
#[test]
fn signed_delete_and_rollback_through_a_follower_are_taken_as_signed() {
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_delete", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });

    // A signed request at beta's local socket, as the admin signed it.
    let at_beta = |method: &str, path: &str, nonce: u32, body: &str| {
        let header = signed_by_admin(&id, "*", method, path, body.as_bytes(), nonce);
        let mut curl = Command::new("curl");
        curl.current_dir(&beta.dir).args(["--unix-socket", "kithd.sock"]);
        let body = (!body.is_empty()).then_some(body);
        ask(curl, method, &format!("http://kithd{path}"), &[(signed, &header)], body)
    };
    let config = |name: &str, data: &str| {
        serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": { "name": name },
            "spec": { "data": { "a": data } } }])
        .to_string()
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = at_beta("POST", "/v1/apply", 1, &required);
    assert_eq!(code, "200", "{said}");
    assert!(
        alpha
            .ok(&["get", "cluster/home", "-o", "json"])
            .contains("\"signing\": \"required\"")
    );

    // Two revisions of `kept`, then a signed rollback to the first, made at beta.
    let (code, said) = at_beta("POST", "/v1/apply", 2, &config("kept", "one"));
    assert_eq!(code, "200", "{said}");
    let (code, said) = at_beta("POST", "/v1/apply", 3, &config("kept", "two"));
    assert_eq!(code, "200", "{said}");
    let (code, said) = at_beta("POST", "/v1/rollback/ConfigMap/default/kept?to=1", 4, "");
    assert_eq!(code, "200", "{said}");
    let kept = alpha.ok(&["get", "configmap/kept", "-o", "json"]);
    assert!(kept.contains("\"one\"") && !kept.contains("\"two\""), "{kept}");
    let audit = alpha.ok(&["audit", "--tail", "1000"]);
    assert!(
        audit
            .lines()
            .any(|line| line.contains("rollback") && line.contains("local socket via node beta")),
        "{audit}"
    );

    // A signed delete made at beta removes the ConfigMap at the leader.
    let (code, said) = at_beta("POST", "/v1/apply", 5, &config("gone", "bye"));
    assert_eq!(code, "200", "{said}");
    let (code, said) = at_beta("DELETE", "/v1/resources/ConfigMap/default/gone", 6, "");
    assert_eq!(code, "200", "{said}");
    assert!(
        alpha.kith(&["get", "configmap/gone"]).0 != 0,
        "the delete did not reach the leader"
    );
    // The leader took it as the admin's, passed on by beta: its audit names the signer via beta.
    let audit = alpha.ok(&["audit"]);
    assert!(
        audit
            .lines()
            .any(|line| line.contains("delete") && line.contains("local socket via node beta")),
        "{audit}"
    );

    // A delete beta passes on with no signature is refused where the leader is, and removes nothing.
    let betas = beta.dir.join("state/pki");
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "DELETE",
        "/v1/resources/ConfigMap/default/kept",
        &[(by, "local socket")],
        None,
    );
    assert!(
        code == "403" && said.contains("an unsigned caller passed on by node beta"),
        "{code} {said}"
    );
    assert!(alpha.ok(&["get", "configmap/kept"]).contains("kept"));
}

/// A signed rollback of a Release made at a follower reaches the leader as the admin signed it,
/// as a ConfigMap's does: the leader's audit names the signer via the follower, and the leader
/// does not take it as the follower's own write. A rollback signed for another query is refused
/// where the leader is, and changes nothing.
#[test]
fn signed_release_rollback_through_a_follower_is_taken_as_the_admins() {
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_release", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });

    // A signed request at beta's local socket, as the admin signed it.
    let at_beta = |method: &str, path: &str, nonce: u32, body: &str| {
        let header = signed_by_admin(&id, "*", method, path, body.as_bytes(), nonce);
        let mut curl = Command::new("curl");
        curl.current_dir(&beta.dir).args(["--unix-socket", "kithd.sock"]);
        let body = (!body.is_empty()).then_some(body);
        ask(curl, method, &format!("http://kithd{path}"), &[(signed, &header)], body)
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = at_beta("POST", "/v1/apply", 1, &required);
    assert_eq!(code, "200", "{said}");
    assert!(
        alpha
            .ok(&["get", "cluster/home", "-o", "json"])
            .contains("\"signing\": \"required\"")
    );

    // Two revisions of the Release `r`: the first names package `maps`, the second `other`.
    let release = |package: &str| {
        serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Release", "metadata": { "name": "r" },
            "spec": { "package": { "name": package } } }])
        .to_string()
    };
    let (code, said) = at_beta("POST", "/v1/apply", 2, &release("maps"));
    assert_eq!(code, "200", "{said}");
    let (code, said) = at_beta("POST", "/v1/apply", 3, &release("other"));
    assert_eq!(code, "200", "{said}");
    let before = alpha.ok(&["get", "release/r", "-o", "json"]);
    assert!(before.contains("other") && !before.contains("maps"), "{before}");

    // A rollback signed for `?to=1`, sent to `?to=2` by beta's certificate: refused where the
    // leader is, and the Release is still `other`.
    let betas = beta.dir.join("state/pki");
    let signed_for_one = signed_by_admin(&id, "alpha", "POST", "/v1/rollback/Release/default/r?to=1", b"", 4);
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "POST",
        "/v1/rollback/Release/default/r?to=2",
        &[(by, "local socket"), (signed, &signed_for_one)],
        None,
    );
    assert!(code == "403" && said.contains("not local socket's"), "{code} {said}");
    assert!(alpha.ok(&["get", "release/r", "-o", "json"]).contains("other"));

    // The admin's rollback to revision 1, made at beta: the leader takes it as the admin's. (A
    // Release is applied as it goes back, so its audit line is an apply's: the lines the rollback
    // adds at the leader are the ones checked.)
    let before = alpha.ok(&["audit", "--tail", "1000"]).lines().count();
    let (code, said) = at_beta("POST", "/v1/rollback/Release/default/r?to=1", 5, "");
    assert_eq!(code, "200", "{said}");
    let back = alpha.ok(&["get", "release/r", "-o", "json"]);
    assert!(back.contains("maps") && !back.contains("other"), "{back}");
    let audit = alpha.ok(&["audit", "--tail", "1000"]);
    assert!(
        audit
            .lines()
            .skip(before)
            .any(|line| line.contains("Release/default/r") && line.contains("local socket via node beta")),
        "the rollback is not in the leader's audit ({before} lines before): {audit}"
    );
}

/// A signed restore asked of a node that does not have the volume is passed on as it came, so the
/// node that has the volume checks the signature the admin made, over the path the admin signed,
/// and takes it as the admin's under `signing: required`. A restore whose path is not the one
/// signed is refused where the volume is, and restores nothing.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn signed_restore_through_another_node_is_taken_under_required_signing() {
    require_e2e();
    use ring::signature::KeyPair;
    let (test, signed, by) = ("signed_restore", "x-kith-signed", "x-kith-for");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two nodes with addresses", || {
        alpha.nodes().iter().filter(|(_, at)| !at.is_empty()).count() == 2
    });
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });

    // The volume and its backup are at alpha; beta does not have the volume.
    let data = alpha.dir.join("state/volumes/default/data/d");
    std::fs::create_dir_all(data.join("deep")).unwrap();
    std::fs::write(data.join("deep/file"), b"what must not be lost").unwrap();
    let yaml = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: data }\nspec: { node: alpha, path: d }\n---\n\
                apiVersion: kith.dev/v1\nkind: Backup\nmetadata: { name: often }\nspec: { volume: data, every: 1d, keep: 2 }\n";
    std::fs::write(alpha.dir.join("backup.yaml"), yaml).unwrap();
    alpha.ok(&["apply", "-f", "backup.yaml"]);
    let status = |node: &Node, kind: &str, name: &str| {
        let found: serde_json::Value = serde_json::from_str(&node.ok(&["get", kind, name, "-o", "json"])).unwrap();
        found.as_array().map_or(found.clone(), |found| found[0].clone())["status"].clone()
    };
    wait_for("the backup to be made", || {
        status(&alpha, "backup", "often")["backups"][0]["blob"].is_string()
    });
    let made = status(&alpha, "backup", "often")["backups"][0].clone();
    std::fs::remove_dir_all(&data).unwrap();

    // Required from here on: the signed Cluster is made at beta.
    let at_beta = |method: &str, path: &str, nonce: u32, body: &str| {
        let header = signed_by_admin(&id, "*", method, path, body.as_bytes(), nonce);
        let mut curl = Command::new("curl");
        curl.current_dir(&beta.dir).args(["--unix-socket", "kithd.sock"]);
        let body = (!body.is_empty()).then_some(body);
        ask(curl, method, &format!("http://kithd{path}"), &[(signed, &header)], body)
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = at_beta("POST", "/v1/apply", 1, &required);
    assert_eq!(code, "200", "{said}");
    assert!(
        alpha
            .ok(&["get", "cluster/home", "-o", "json"])
            .contains("\"signing\": \"required\"")
    );

    // A restore signed for another path than the one it is sent on, passed on by beta's certificate:
    // refused where the volume is, and nothing is restored.
    // The admin signs the latest backup's restore (no `?at=`); beta would add `?at=` to it, so the
    // path the admin signed is the one it must pass on.
    let betas = beta.dir.join("state/pki");
    let path = "/v1/backups/default/often/restore";
    let signed_other = signed_by_admin(&id, "*", "POST", path, b"", 2);
    let sent_other = format!("{path}?at={}", made["at"]);
    let (code, said) = ask_as_node_with(
        &alpha.address(),
        &betas,
        "POST",
        &sent_other,
        &[(by, "local socket"), (signed, &signed_other)],
        None,
    );
    assert!(code == "403" && said.contains("not local socket's"), "{code} {said}");
    assert!(!data.exists(), "a refused restore wrote the volume");

    // The restore the admin signed, made at beta: beta passes it on as it came, and the volume is back.
    let before = alpha.ok(&["audit", "--tail", "1000"]).lines().count();
    let (code, said) = at_beta("POST", path, 3, "");
    assert_eq!(code, "200", "{said}");
    assert_eq!(std::fs::read(data.join("deep/file")).unwrap(), b"what must not be lost");
    let audit = alpha.ok(&["audit", "--tail", "1000"]);
    assert!(
        audit
            .lines()
            .skip(before)
            .any(|line| line.contains("restore") && line.contains("local socket via node beta")),
        "the restore is not in the leader's audit ({before} lines before): {audit}"
    );
}

/// A signed change a follower would make on a route the leader does not check the signature of (a
/// drain, which applies a Node) is refused at the follower: it is not sent to the leader as the
/// node's own write, and nothing changes.
#[test]
fn a_signed_change_a_follower_cannot_pass_on_as_it_came_is_refused() {
    use ring::signature::KeyPair;
    let (test, signed) = ("signed_refuse", "x-kith-signed");
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("beta to hold the admin's key", || {
        beta.kith(&["get", "cluster/home", "-o", "json"]).1.contains(&key)
    });
    let at_beta = |method: &str, path: &str, nonce: u32, body: &str| {
        let header = signed_by_admin(&id, "*", method, path, body.as_bytes(), nonce);
        let mut curl = Command::new("curl");
        curl.current_dir(&beta.dir).args(["--unix-socket", "kithd.sock"]);
        let body = (!body.is_empty()).then_some(body);
        ask(curl, method, &format!("http://kithd{path}"), &[(signed, &header)], body)
    };
    let required = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let (code, said) = at_beta("POST", "/v1/apply", 1, &required);
    assert_eq!(code, "200", "{said}");

    // An older signature without a revision and creation entry is refused at beta.
    let (code, said) = at_beta("POST", "/v1/drain/beta?do=drain", 2, "");
    assert!(
        code == "403" && said.contains("Node revision and creation entry"),
        "{code} {said}"
    );
    let node = alpha.ok(&["get", "node/beta", "-o", "json"]);
    assert!(!node.contains("kith.dev/drain"), "{node}");
}

/// The status names the cluster (the id a signer salts its key with, the print of the CA the
/// join token carries) and says `open` until the Cluster says `signing: required`.
#[test]
fn the_status_names_the_cluster_and_whether_writes_must_be_signed() {
    use ring::signature::KeyPair;
    let alpha = Node::start("signed_status", "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let status = || {
        let mut curl = Command::new("curl");
        curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
        let (code, said) = ask(curl, "GET", "http://kithd/v1/cluster", &[], None);
        assert_eq!(code, "200", "{said}");
        serde_json::from_str::<serde_json::Value>(&said).unwrap()
    };
    let before = status();
    assert_eq!(before["clusterId"], id.as_str(), "{before}");
    assert_eq!(before["signing"], "open", "{before}");
    let format = before["storeFormat"].as_u64().expect("current store format");
    assert!((1..=u64::from(kith_store::FORMAT)).contains(&format));
    assert!(alpha.ok(&["node", "status"]).contains("store format: "));

    let key = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    assert_eq!(status()["signing"], "open");

    let body = serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "home" },
        "spec": { "adminKey": key, "signing": "required" } }])
    .to_string();
    let header = signed_by_admin(&id, "*", "POST", "/v1/apply", body.as_bytes(), 1);
    let mut curl = Command::new("curl");
    curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
    let (code, said) = ask(
        curl,
        "POST",
        "http://kithd/v1/apply",
        &[("x-kith-signed", header.as_str())],
        Some(&body),
    );
    assert_eq!(code, "200", "{said}");
    let after = status();
    assert_eq!(after["signing"], "required", "{after}");
    assert_eq!(after["clusterId"], id.as_str(), "{after}");
}

/// A Workload that runs as an Identity: the CA holder signs, for the worker it is placed on
/// alone, a certificate for a key it never saw; the API takes that for what the Identity's
/// Role allows, and refuses it the moment the store says otherwise. The test plays the
/// worker's part with its certificate: the container's image is one nobody serves, so the
/// worker asks for nothing itself (e2e.rs has a container that runs as an Identity).
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_workload_runs_as_an_identity() {
    require_e2e();
    let test = "runsas";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token", "--worker"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 2
    });
    let apply = |text: &str| {
        std::fs::write(alpha.dir.join("apply.yaml"), text).unwrap();
        alpha.ok(&["apply", "-f", "apply.yaml"]);
    };
    let identity = |namespace: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {{ name: gateway }}\n\
             spec: {{ workloads: [{{ namespace: {namespace}, names: [proxy] }}] }}\n"
        )
    };
    apply(&format!(
        "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: web }}\n---\n{}---\n\
         apiVersion: kith.dev/v1\nkind: Role\nmetadata: {{ name: services }}\n\
         spec: {{ rules: [{{ kinds: [Service], verbs: [get, list] }}] }}\n---\n\
         apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {{ name: gateway }}\n\
         spec: {{ role: services, subjects: [gateway] }}\n---\n\
         apiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{ name: token, namespace: web }} # pragma: allowlist secret\n\
         spec: {{ data: {{ a: b }} }}\n---\n\
         apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: proxy, namespace: web }}\nspec:\n  \
         identity: gateway\n  placement: {{ require: {{ kith.dev/trust: worker }} }}\n  template:\n    \
         containers: [{{ name: run, image: '127.0.0.1:1/none:1' }}]\n",
        identity("web")
    ));
    wait_for("proxy to be placed on the worker", || {
        let proxy = alpha.ok(&["get", "workload/proxy", "-n", "web", "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&proxy).unwrap()["status"]["nodes"]["0"] == "beta"
    });

    // The worker makes the key; the CA holder is sent its public half.
    let key = rcgen::KeyPair::generate().unwrap();
    let public = alpha.dir.join("public.der");
    std::fs::write(&public, rcgen::PublicKeyData::subject_public_key_info(&key)).unwrap();
    let ask = |node: &Path| {
        let mut curl = Command::new("curl");
        curl.args([
            "-sk",
            "-w",
            "\n%{http_code}",
            "--max-time",
            "15",
            "-X",
            "POST",
            "--data-binary",
        ]);
        curl.arg(format!("@{}", public.display()));
        curl.arg("--cert")
            .arg(node.join("node.crt"))
            .arg("--key")
            .arg(node.join("node.key"));
        let out = curl.arg(format!(
            "https://{}/v1/workload-certificate/web/proxy/0",
            alpha.address()
        ));
        let out = String::from_utf8_lossy(&out.output().unwrap().stdout).into_owned();
        let (said, code) = out.rsplit_once('\n').unwrap();
        (code.to_string(), said.to_string())
    };
    let (alphas, betas) = (alpha.dir.join("state/pki"), beta.dir.join("state/pki"));
    // Not for a node it is not placed on, whatever that node is.
    let (code, said) = ask(&alphas);
    assert!(
        code == "403" && said.contains("not placed on node alpha"),
        "{code} {said}"
    );
    // (Beta's own kithd asks as well, to start the pod: where it was first, this minute's is given.)
    let until = Instant::now() + Duration::from_secs(150);
    let (code, cert) = loop {
        let answer = ask(&betas);
        if answer.0 != "429" || Instant::now() > until {
            break answer;
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    assert_eq!(code, "200", "{cert}");
    let (code, said) = ask(&betas);
    assert_eq!(code, "429", "once a minute: {said}");

    // The pod's files: what its Identity's Role allows, and nothing else.
    let pod = alpha.dir.join("pod");
    std::fs::create_dir_all(&pod).unwrap();
    std::fs::write(pod.join("node.crt"), &cert).unwrap();
    std::fs::write(pod.join("node.key"), key.serialize_pem()).unwrap();
    let call = |path: &str| ask_as_node(&alpha.address(), &pod, "GET", path, None);
    let services = "/v1/resources?kind=Service";
    assert_eq!(call(services).0, "200", "{:?}", call(services));
    assert_eq!(call("/v1/resources/Secret/web/token").0, "403");
    // The Identity's word withdrawn (the Identity still there): refused; given back, good.
    apply(&identity("shop"));
    let (code, said) = call(services);
    assert!(
        code == "401" && said.contains("does not name namespace web"),
        "{code} {said}"
    );
    apply(&identity("web"));
    assert_eq!(call(services).0, "200");
    // A copy of the files taken before the Workload is deleted is refused after.
    alpha.ok(&["delete", "workload/proxy", "-n", "web"]);
    let (code, said) = call(services);
    assert!(
        code == "401" && said.contains("there is no Workload/web/proxy"),
        "{code} {said}"
    );
    // Each certificate made is written down.
    let audit = alpha.ok(&["audit"]);
    assert!(
        audit.contains("node beta") && audit.contains("Identity/gateway"),
        "{audit}"
    );
}

/// A Role of OSRelease that names `canary`: the Identity bound to it rolls a release to the
/// canary ring through the API (the operator owns the UpdatePlan `canary`, whose selector is
/// the ring: a plan rolls again when its OSRelease changes), and is refused, 403, any
/// UpdatePlan write and an OSRelease of another name: to apply, get or delete (a list shows
/// it the canary alone), the same for a name that is stored and one that is not.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn role_names_canary_only() {
    require_e2e();
    let alpha = Node::start("rolenames", "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let apply = |text: &str| {
        std::fs::write(alpha.dir.join("apply.yaml"), text).unwrap();
        alpha.ok(&["apply", "-f", "apply.yaml"]);
    };
    let release = |name: &str, version: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: OSRelease\nmetadata: {{ name: {name} }}\n\
             spec: {{ version: '{version}', image: 'http://127.0.0.1:1/{name}.kos' }}\n---\n"
        )
    };
    let plan = |name: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: UpdatePlan\nmetadata: {{ name: {name} }}\n\
             spec: {{ release: {name}, selector: {{ ring: canary }}, paused: true }}\n---\n"
        )
    };
    // Stored by the operator: a release and a plan of another name, and the plan of the canary
    // ring (its release is not there yet): none of them is the agent's to write.
    apply(&format!(
        "{}{}{}",
        release("stable", "1.0"),
        plan("stable"),
        plan("canary")
    ));
    std::fs::create_dir_all(alpha.dir.join("agent")).unwrap();
    alpha.ok(&["identity", "cert", "agent", "--out", "agent"]);
    for (from, to) in [("agent.crt", "node.crt"), ("agent.key", "node.key")] {
        std::fs::copy(alpha.dir.join("agent").join(from), alpha.dir.join("agent").join(to)).unwrap();
    }
    apply(
        "apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: canary-roller }\n\
         spec: { rules: [{ kinds: [OSRelease], verbs: [get, list, apply, delete], names: [canary] }] }\n---\n\
         apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: agent-canary-roller }\n\
         spec: { role: canary-roller, subjects: [agent] }\n",
    );
    let agent = alpha.dir.join("agent");
    let call = |method: &str, path: &str, body: Option<&str>| ask_as_node(&alpha.address(), &agent, method, path, body);
    let as_json = |text: &str| {
        let yaml = text.trim_end_matches("---\n").trim_end();
        let one = kith_api::Resource::from_source(yaml).unwrap().remove(0).unwrap();
        serde_json::to_string(&vec![one]).unwrap()
    };

    // The canary release: the agent writes it (and a plan of the same name is not its to write).
    let (code, said) = call("POST", "/v1/apply", Some(&as_json(&release("canary", "1.0"))));
    assert_eq!(code, "200", "{said}");
    assert_eq!(call("GET", "/v1/resources/OSRelease/canary", None).0, "200");
    // It cannot widen the ring: no UpdatePlan write at all, the canary's own plan included
    // (its selector is the operator's), and no read of one either.
    for name in ["canary", "stable", "ghost"] {
        let (code, said) = call("POST", "/v1/apply", Some(&as_json(&plan(name))));
        assert!(code == "403" && said.contains("may not apply"), "{name}: {code} {said}");
        let (code, said) = call("DELETE", &format!("/v1/resources/UpdatePlan/{name}"), None);
        assert_eq!(code, "403", "{name}: {said}");
    }
    assert_eq!(call("GET", "/v1/resources?kind=UpdatePlan", None).0, "403");
    // Any other release, stored or not, is the same refusal.
    for name in ["stable", "ghost"] {
        let (code, said) = call("POST", "/v1/apply", Some(&as_json(&release(name, "1.1"))));
        assert!(code == "403" && said.contains("may not apply"), "{name}: {code} {said}");
        assert_eq!(
            call("DELETE", &format!("/v1/resources/OSRelease/{name}"), None).0,
            "403"
        );
    }
    let refusals: Vec<(String, String)> = ["stable", "ghost"]
        .iter()
        .map(|name| {
            let (code, said) = call("GET", &format!("/v1/resources/OSRelease/{name}"), None);
            (code, said.replace(name, "NAME"))
        })
        .collect();
    assert_eq!(refusals[0].0, "403", "{refusals:?}");
    assert_eq!(refusals[0], refusals[1], "a stored name and one that is not read alike");
    assert_eq!(call("DELETE", "/v1/resources/Secret/default/canary", None).0, "403");
    // A list shows it the canary release and not the stable one.
    let (code, said) = call("GET", "/v1/resources?kind=OSRelease", None);
    assert_eq!(code, "200", "{said}");
    let listed: Vec<serde_json::Value> = serde_json::from_str(&said).unwrap();
    let listed: Vec<&str> = listed.iter().map(|r| r["metadata"]["name"].as_str().unwrap()).collect();
    assert_eq!(listed, ["canary"]);
    // What was refused is untouched: the operator's plans are as they were, the stable release is there.
    let kept = alpha.ok(&["get", "updateplan", "-o", "json"]);
    assert!(
        kept.contains("stable") && kept.contains("canary") && kept.contains("ring"),
        "{kept}"
    );
    assert!(alpha.ok(&["get", "osrelease", "-o", "json"]).contains("stable"));
    // And the plan rolls again when its release is changed: its status says which release it is
    // about (`of`, NAME@REVISION), and a new revision of the OSRelease is a new one.
    let of = || {
        let plan = alpha.ok(&["get", "updateplan/canary", "-o", "json"]);
        let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
        plan["status"]["of"].as_str().map(str::to_string)
    };
    wait_for("the canary plan to see its release", || {
        of().is_some_and(|of| of.starts_with("canary@"))
    });
    let first = of().unwrap();
    let (code, said) = call("POST", "/v1/apply", Some(&as_json(&release("canary", "1.1"))));
    assert_eq!(code, "200", "{said}");
    wait_for("the canary plan to roll the changed release", || {
        of().is_some_and(|of| of != first)
    });
}

/// A worker's own units are still said to run, and what is not a worker's to write is
/// refused on the route nodes write by, whatever its certificate is admitted to; the other
/// node routes hand it no blob nothing on it names and no Volume it is no replica of.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_worker_writes_only_what_it_says_of_itself() {
    require_e2e();
    use serde_json::json;
    let test = "wlist";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token", "--worker"]);
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 2
    });
    // What it says of itself goes through: its copy of a NodeWorkload runs and is said to.
    let name = unique("agent");
    let agent = "apiVersion: kith.dev/v1\nkind: NodeWorkload\nmetadata: { name: {name} }\nspec:\n  \
        template:\n    exec: [{ name: run, command: [sh, -c, 'echo up; exec sleep 300'] }]\n"
        .replace("{name}", &name);
    std::fs::write(alpha.dir.join("agent.yaml"), agent).unwrap();
    alpha.ok(&["apply", "-f", "agent.yaml"]);
    wait_for("the worker's copy to be said to run", || {
        let agent = alpha.ok(&["get", &format!("nodeworkload/{name}"), "-o", "json"]);
        let agent: serde_json::Value = serde_json::from_str(&agent).unwrap();
        let units = agent["status"]["containers"].as_array().cloned().unwrap_or_default();
        units
            .iter()
            .any(|unit| unit["node"] == "beta" && unit["state"] == "running")
    });
    let (alphas, betas) = (alpha.dir.join("state/pki"), beta.dir.join("state/pki"));
    // The route nodes write by, with the worker's certificate, for what is not its to write.
    let write = |command: serde_json::Value| {
        let body = command.to_string();
        let (code, said) = ask_as_node(&alpha.address(), &betas, "POST", "/v1/raft/write", Some(&body));
        format!("{code} {said}")
    };
    let forged = json!({ "apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": { "name": "forged" },
        "spec": { "data": { "a": "b" } } });
    for forged in [
        json!({ "Apply": { "resources": [forged], "at": 0 } }),
        json!({ "Delete": { "key": "Node/alpha" } }),
        json!({ "Patch": { "statuses": [["Node/alpha", { "address": "127.0.0.1:1" }]] } }),
        json!({ "Patch": { "statuses": [["Node/beta", { "certificate": "x" }]] } }),
        json!({ "Report": { "node": "alpha", "statuses": [["NodeWorkload/default/agent", null]] } }),
    ] {
        let said = write(forged.clone());
        assert!(
            said.contains("a worker writes only what it says of itself"),
            "{forged}: {said}"
        );
    }
    assert!(alpha.kith(&["get", "ConfigMap/forged"]).0 != 0);
    assert_eq!(alpha.nodes().len(), 2);
    // Through the worker's own API too: a change is asked of a control node.
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: here }\nspec: { data: { a: b } }\n";
    std::fs::write(beta.dir.join("cm.yaml"), config).unwrap();
    let (code, _, err) = beta.kith(&["apply", "-f", "cm.yaml"]);
    let why = "ConfigMap/default/here: it is not a worker's to apply: ask a control node";
    assert!(code != 0 && err.contains(why), "{err}");
    // A blob nothing on the worker names is not sent to it, and it is never made a holder.
    std::fs::write(alpha.dir.join("in"), b"bytes a worker has only heard the name of").unwrap();
    let name = alpha.ok(&["blob", "put", "in"]).trim().to_string();
    let copy = format!("/v1/blob-copy/{name}");
    assert_eq!(ask_as_node(&alpha.address(), &alphas, "GET", &copy, None).0, "200");
    let (code, said) = ask_as_node(&alpha.address(), &betas, "GET", &copy, None);
    assert!(
        code == "403" && said.contains("nothing on worker beta names"),
        "{code} {said}"
    );
    // (Three rounds of the blobs' loop: a node that should hold it would have it by now.)
    std::thread::sleep(Duration::from_secs(10));
    assert!(!beta.dir.join("state/blobs").join(&name).exists());
    // Nor a Volume it is no replica of.
    let (code, said) = ask_as_node(&alpha.address(), &betas, "GET", "/v1/volume-copy/default/data", None);
    assert!(code == "403" && said.contains("is no replica"), "{code} {said}");
    // The worker's refused writes are in the control node's audit log, by its name.
    let audit = alpha.ok(&["audit"]);
    assert!(
        audit.contains("beta") && audit.contains("a worker writes only"),
        "{audit}"
    );
}

/// Every file under `dir` that has `text` in it.
fn files_with(dir: &Path, text: impl AsRef<[u8]>) -> Vec<PathBuf> {
    let text = text.as_ref();
    let (mut found, mut dirs) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => dirs.push(path),
                Ok(kind) if kind.is_file() => {
                    let bytes = std::fs::read(&path).unwrap_or_default();
                    if bytes.windows(text.len()).any(|window| window == text) {
                        found.push(path);
                    }
                }
                _ => {}
            }
        }
    }
    found
}

/// A worker keeps a view of the store, not the store: the Secret of what is placed on it and
/// no other, on its disk and in what it answers; it lets go of that Secret when the Workload
/// leaves, comes back up from its view with no control node in reach, and follows another
/// control node when the one it followed is gone.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn worker_holds_no_secret_that_nothing_placed_on_it_names() {
    require_e2e();
    let test = "view";
    let (mine, other) = ("the-word-of-what-runs-on-the-worker", "the-word-of-what-runs-elsewhere");
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    // Whether a worker serves ingress (and is sent the hosts' certificates) is its token's
    // maker's to say, never the node's: one that says so with a plain worker's token is not let in.
    let token = alpha.ok(&["node", "token", "--worker"]);
    let (address, token) = (alpha.address(), token.trim());
    let args = [
        "--name",
        "refused",
        "--join",
        &address,
        "--token",
        token,
        "--ingress",
        "--mesh",
    ];
    // (With nothing an earlier run left: a node with a certificate does not join again.)
    let refused = alpha.dir.with_file_name("refused");
    let _ = std::fs::remove_dir_all(&refused);
    let said = kithd_fails(&refused, &args);
    assert!(said.contains("kith node token --worker --ingress"), "{said}");
    assert_eq!(alpha.nodes().len(), 1, "a node that was refused is no Node");
    let apply = |node: &Node, text: &str| {
        std::fs::write(node.dir.join("apply.yaml"), text).unwrap();
        node.ok(&["apply", "-f", "apply.yaml"]);
    };
    let workload = |name: &str, trust: &str| {
        format!(
            "apiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{ name: {name} }}\nspec: {{ data: {{ word: {} }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name} }}\nspec:\n  \
             placement: {{ require: {{ kith.dev/trust: {trust} }} }}\n  template:\n    exec:\n      \
             - name: run\n        command: [sh, -c, 'echo said $WORD; exec sleep 300']\n        \
             env: [{{ name: WORD, secret: {{ name: {name}, key: word }} }}]\n",
            if name == "mine" { mine } else { other }
        )
    };
    // Both Secrets are in the store before the worker joins: it is never sent the store.
    apply(&alpha, &workload("other", "control"));
    apply(&alpha, &workload("mine", "worker"));
    let token = alpha.ok(&["node", "token", "--worker"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("the worker to have its view", || beta.nodes().len() == 2);
    // Its Node says so, the store is not sent to it, and it says whom it follows.
    let node: serde_json::Value = serde_json::from_str(&alpha.ok(&["get", "node/beta", "-o", "json"])).unwrap();
    assert_eq!(node["status"]["view"], true, "{node}");
    let status = alpha.ok(&["node", "status"]);
    assert!(status.contains("receiving: \n"), "{status}");
    let status = beta.ok(&["node", "status"]);
    let follows = "a worker: its view of the store is at change";
    assert!(
        status.contains(follows) && status.contains(&alpha.address()),
        "{status}"
    );

    // What is placed on it runs with its Secret, and its output is read through a control node.
    wait_for("the worker's unit to say its word", || {
        alpha.kith(&["logs", "workload/mine"]).1.contains(mine)
    });
    wait_for("the other to run on the control node", || {
        alpha.kith(&["logs", "workload/other"]).1.contains(other)
    });
    // The Secret of what runs elsewhere is nowhere on the worker, and it does not answer with it.
    assert_eq!(files_with(&beta.dir, other), Vec::<PathBuf>::new());
    assert!(files_with(&beta.dir, mine).contains(&beta.dir.join("state/view.json")));
    assert_eq!(beta.kith(&["get", "secret/mine"]).0, 0);
    let (code, _, err) = beta.kith(&["get", "secret/other"]);
    assert!(code != 0 && err.contains("not found"), "{err}");
    // Nothing of Raft's is its to take, and it sends no view itself.
    let alphas = alpha.dir.join("state/pki");
    let (code, said) = ask_as_node(&beta.address(), &alphas, "POST", "/v1/raft/vote", Some("{}"));
    assert!(code == "403" && said.contains("takes no part in it"), "{code} {said}");
    let (code, said) = ask_as_node(&beta.address(), &alphas, "GET", "/v1/view", None);
    assert!(
        code == "403" && said.contains("ask a control node for a view"),
        "{code} {said}"
    );
    // A control node is sent no view, and a person is answered by a control node.
    let (code, said) = ask_as_node(&alpha.address(), &alphas, "GET", "/v1/view", None);
    assert!(code == "403" && said.contains("it keeps the store"), "{code} {said}");
    std::fs::create_dir_all(alpha.dir.join("alice")).unwrap();
    alpha.ok(&["identity", "cert", "alice", "--out", "alice"]);
    for (from, to) in [("alice.crt", "node.crt"), ("alice.key", "node.key")] {
        std::fs::copy(alpha.dir.join("alice").join(from), alpha.dir.join("alice").join(to)).unwrap();
    }
    let alice = alpha.dir.join("alice");
    let (code, said) = ask_as_node(&beta.address(), &alice, "GET", "/v1/resources/Node", None);
    let why = format!(
        "answers no one by their rights: ask a control node ({})",
        alpha.address()
    );
    assert!(code == "403" && said.contains(&why), "{code} {said}");

    // The Workload leaves the worker: its Secret is taken back, off the worker's disk too.
    alpha.ok(&["delete", "workload/mine"]);
    wait_for("the worker to let go of the Secret", || {
        beta.kith(&["get", "secret/mine"]).0 != 0 && files_with(&beta.dir.join("state"), mine).is_empty()
    });

    // With no control node in reach it comes back up from its view.
    beta.stop();
    alpha.stop();
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("the worker to answer from its view", || {
        beta.kith(&["get", "node"]).0 == 0 && beta.nodes().len() == 2
    });
    assert_eq!(files_with(&beta.dir.join("state"), other), Vec::<PathBuf>::new());
    // The control node is back, and two more join: the worker hears of them. (Two, as one left of two has no
    // majority: it serves a view for a few seconds more and then no longer, and a worker that asks late gets none.)
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("alpha to answer again", || alpha.kith(&["get", "node"]).0 == 0);
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (gamma, delta) = (join("gamma"), join("delta"));
    wait_for("the worker to hear of the new control nodes", || {
        beta.nodes().len() == 4
    });
    wait_for("all three control nodes to vote", || {
        let votes = |node: &Node| {
            node.kith(&["node", "status"])
                .1
                .contains("voters:    alpha, delta, gamma")
        };
        [&alpha, &gamma, &delta].into_iter().all(votes)
    });
    // The one it follows goes away: it follows another.
    let mut control = [alpha, gamma, delta];
    let follows = |control: &[Node]| {
        let status = beta.kith(&["node", "status"]).1;
        control.iter().position(|node| status.contains(&node.address()))
    };
    let mut first = None;
    wait_for("the worker to follow a control node", || {
        first = follows(&control);
        first.is_some()
    });
    let first = first.unwrap();
    control[first].stop();
    wait_for("the worker to follow another control node", || {
        follows(&control).is_some_and(|now| now != first)
    });
    assert_eq!(files_with(&beta.dir.join("state"), other), Vec::<PathBuf>::new());
}

/// A helper process, killed when the test is over.
struct Stop(Child);

impl Drop for Stop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A worker that serves ingress runs from a view too: it is sent the certificate (and key) of
/// each host the cluster exposes and the ACME account's thumbprint, and no other Secret it is
/// not placed on; a control node with `--acme` orders for it, and it serves HTTPS with what was
/// ordered. It writes no Secret and orders nothing; a plain worker is sent no host's
/// certificate and may not start serving ingress. (In a network namespace of its own, where
/// it may listen on ports 80 and 443.)
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn ingress_worker_is_sent_its_hosts_certificates_and_no_other_secret() {
    require_e2e();
    let name = "ingress_worker_is_sent_its_hosts_certificates_and_no_other_secret";
    if !inside::here(name) {
        if !inside::can(&["-Urn"]) {
            return eprintln!("skipped: no unprivileged user namespaces here (unshare -Urn)");
        }
        return inside::again(&["-Urn"], "ip link set lo up", name);
    }
    use serde_json::json;
    let test = "ingress";
    // A certificate authority of our own (never a real one): every host is 127.0.0.1 to it,
    // where the ingress worker answers its challenges on port 80.
    let authority = cluster_root().join(test).join("authority");
    let _ = std::fs::remove_dir_all(&authority);
    std::fs::create_dir_all(&authority).unwrap();
    std::fs::write(authority.join("fake_acme.py"), include_str!("fake_acme.py")).unwrap();
    let port = free_port().to_string();
    let fake = Command::new("python3")
        .args(["fake_acme.py", "127.0.0.1", &port, "."])
        .current_dir(&authority)
        .spawn()
        .unwrap();
    let _fake = Stop(fake);
    wait_for("the authority to listen", || authority.join("ca.pem").exists());
    let directory = format!("http://127.0.0.1:{port}/directory");
    let alpha = Node::start(test, "alpha", &["--acme", &directory]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let apply = |node: &Node, text: &str| {
        std::fs::write(node.dir.join("apply.yaml"), text).unwrap();
        node.ok(&["apply", "-f", "apply.yaml"]);
    };
    // A Secret nothing places, a certificate kept by hand for a host nothing exposes, and a
    // Service exposed at a host, through the nodes that serve ingress. (Not on port 80: each node
    // listens on the Service's address too, and here they share one network namespace, where
    // another node's listener would keep the edge's ingress from port 80 of every address.)
    let (unplaced, gone) = ("the-word-nothing-places", "the-key-of-a-host-nothing-exposes");
    apply(
        &alpha,
        &format!(
            "apiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{ name: unplaced }}\nspec: {{ data: {{ word: {unplaced} }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{ name: tls-gone.example.test }}\n\
             spec: {{ data: {{ tls.crt: none, tls.key: {gone} }} }}\n---\n\
             apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: shop }}\nspec:\n  selector: {{ app: shop }}\n  \
             ports: [{{ port: 8080, targetPort: 8080 }}]\n  expose: {{ host: shop.example.test, via: edge }}\n"
        ),
    );
    // A plain worker, and a worker whose token says it serves ingress.
    let token = alpha.ok(&["node", "token", "--worker"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    let token = alpha.ok(&["node", "token", "--worker", "--ingress"]);
    let mesh = free_port().to_string();
    let join = ["--join", &alpha.address(), "--token", token.trim()];
    let serve = ["--ingress", "--mesh", &mesh, "--mesh-interface", "kith-edge"];
    let edge = Node::start(test, "edge", &[&join[..], &serve[..]].concat());
    wait_for("both workers to have their views", || {
        beta.nodes().len() == 3 && edge.nodes().len() == 3
    });
    let node: serde_json::Value = serde_json::from_str(&alpha.ok(&["get", "node/edge", "-o", "json"])).unwrap();
    assert_eq!(
        (&node["spec"]["ingress"], &node["status"]["view"]),
        (&json!(true), &json!(true)),
        "{node}"
    );

    // Alpha (which serves no ingress itself) orders the certificate, and the edge serves it.
    let tls = || {
        let service = alpha.ok(&["get", "service/shop", "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&service).unwrap()["status"]["tls"].clone()
    };
    wait_for("a certificate for the edge's host", || tls()["state"] == "ready");
    wait_for("the certificate to reach the edge's view", || {
        edge.kith(&["get", "secret/tls-shop.example.test"]).0 == 0
    });
    let ca = authority.join("ca.pem");
    // (No replica behind the Service: the handshake, with the authority's certificate, is enough.)
    let handshake = |host: &str| {
        let said = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                "127.0.0.1:443",
                "-servername",
                host,
                "-verify_hostname",
                host,
            ])
            .arg("-CAfile")
            .arg(&ca)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        // (Said only where the server showed a certificate that the authority signed for it.)
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        said.contains(&format!("Verified peername: {host}\n")) && said.contains("Verify return code: 0 (ok)")
    };
    wait_for("the edge to serve HTTPS for the host", || {
        handshake("shop.example.test")
    });
    assert!(!handshake("gone.example.test"), "a host nothing exposes is served");
    let ordered = Command::new("curl")
        .args(["-s", &format!("http://127.0.0.1:{port}/orders")])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(ordered.stdout).unwrap(), "1");

    // What the edge's view holds: the host's certificate, the thumbprint, no other Secret.
    let secrets = || -> Vec<String> {
        let view = std::fs::read_to_string(edge.dir.join("state/view.json")).unwrap();
        let view: serde_json::Value = serde_json::from_str(&view).unwrap();
        let all = view["resources"].as_array().unwrap().iter();
        all.filter(|resource| resource["kind"] == "Secret")
            .map(|secret| {
                let metadata = &secret["metadata"];
                format!(
                    "{}/{}",
                    metadata["namespace"].as_str().unwrap_or("default"),
                    metadata["name"].as_str().unwrap()
                )
            })
            .collect()
    };
    // (On its disk a moment after it is answered with.)
    wait_for("the view on the edge's disk to have the certificate", || {
        !secrets().is_empty()
    });
    assert_eq!(secrets(), ["default/tls-shop.example.test"]);
    assert_eq!(edge.kith(&["get", "configmap/acme", "-n", "kith-system"]).0, 0);
    let secret = |name: &str, namespace: &str| {
        let got = alpha.ok(&["get", &format!("secret/{name}"), "-n", namespace, "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&got).unwrap()["spec"]["data"].clone()
    };
    let account = secret("acme-account", "kith-system")["key"]
        .as_str()
        .unwrap()
        .to_string();
    let key = secret("tls-shop.example.test", "default")["tls.key"]
        .as_str()
        .unwrap()
        .to_string();
    let key = key.lines().nth(1).unwrap().to_string();
    for (node, text) in [
        (&edge, &account),
        (&edge, &unplaced.to_string()),
        (&edge, &gone.to_string()),
    ] {
        assert_eq!(files_with(&node.dir, text), Vec::<PathBuf>::new(), "{text}");
    }
    assert!(files_with(&edge.dir, &key).contains(&edge.dir.join("state/view.json")));
    let (code, _, err) = edge.kith(&["get", "secret/acme-account", "-n", "kith-system"]);
    assert!(code != 0 && err.contains("not found"), "{err}");
    // The plain worker has no host's certificate.
    assert_eq!(files_with(&beta.dir, &key), Vec::<PathBuf>::new());
    assert_eq!(files_with(&beta.dir, &account), Vec::<PathBuf>::new());

    // With its own certificate the edge writes no Secret and says no certificate was ordered.
    let edges = edge.dir.join("state/pki");
    let write = |command: serde_json::Value| {
        let (code, said) = ask_as_node(
            &alpha.address(),
            &edges,
            "POST",
            "/v1/raft/write",
            Some(&command.to_string()),
        );
        format!("{code} {said}")
    };
    let forged = json!({ "apiVersion": "kith.dev/v1", "kind": "Secret",
        "metadata": { "name": "tls-shop.example.test" }, "spec": { "data": { "tls.crt": "c", "tls.key": "k" } } });
    for forged in [
        json!({ "Apply": { "resources": [forged], "at": 0 } }),
        json!({ "Patch": { "statuses": [["Service/default/shop", { "tls": { "state": "ready" } }]] } }),
    ] {
        let said = write(forged.clone());
        assert!(
            said.contains("a worker writes only what it says of itself"),
            "{forged}: {said}"
        );
    }

    // The plain worker may not start serving ingress: it would be sent no host's certificate.
    beta.stop();
    let args = ["--name", "beta", "--ingress", "--mesh", &free_port().to_string()];
    let said = kithd_fails(&beta.dir, &args);
    assert!(said.contains("kith node token --worker --ingress"), "{said}");
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_node_that_is_down_is_not_made_a_voter() {
    require_e2e();
    let test = "down";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    // beta joins and is gone before there is a third node; then gamma joins.
    let mut beta = join("beta");
    wait_for("beta to have the store", || beta.nodes().len() == 2);
    beta.stop();
    let gamma = join("gamma");
    wait_for("gamma to have the store", || gamma.nodes().len() == 3);
    // Three nodes, but voting with beta would leave alpha unable to agree with anyone
    // should gamma go too: alpha goes on alone, and changes still go through.
    std::thread::sleep(Duration::from_secs(8));
    assert!(alpha.ok(&["node", "status"]).contains("voters:    alpha\n"));
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: still }\nspec: { data: { a: b } }\n";
    std::fs::write(gamma.dir.join("cm.yaml"), config).unwrap();
    gamma.ok(&["apply", "-f", "cm.yaml"]);

    // beta is back: now all three vote, and beta has what it missed.
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("three voters", || {
        alpha.ok(&["node", "status"]).contains("voters:    alpha, beta, gamma")
    });
    wait_for("beta to catch up", || beta.kith(&["get", "ConfigMap/still"]).0 == 0);
}

/// A node that was away while another joined is led by that one when it is back: it has not
/// heard of it, asks the voters it last knew, and is told it stands. (A kithd from before the
/// asking took any node it had not heard of, and passes this too: it keeps the asking from
/// shutting a joiner out. That a deleted node is refused is
/// `vouched_lets_in_a_joiner_and_not_a_deleted_node`, in cluster.rs, against voters made up.)
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn away_during_a_join_catches_up_from_the_joiner() {
    require_e2e();
    let test = "away";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |alpha: &Node, name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let said = |node: &Node, what: &str| {
        let (code, status, _) = node.kith(&["node", "status"]);
        let line = status.lines().find(|line| line.starts_with(what));
        line.filter(|_| code == 0)
            .map(|line| line[what.len()..].trim().to_string())
    };
    let (mut beta, mut epsilon) = (join(&alpha, "beta"), join(&alpha, "epsilon"));
    wait_for("three voters", || {
        said(&alpha, "voters:").as_deref() == Some("alpha, beta, epsilon")
    });
    // gamma knows alpha, beta and epsilon as voters, and goes away.
    let mut gamma = join(&alpha, "gamma");
    wait_for("gamma to have the store", || gamma.nodes().len() == 4);
    gamma.stop();
    let (state, away) = (gamma.dir.join("state"), gamma.dir.join("away"));
    let copied = Command::new("cp").arg("-a").arg(&state).arg(&away).status().unwrap();
    assert!(copied.success());
    // Meanwhile delta joins and epsilon is deleted: delta votes in its place.
    let delta = join(&alpha, "delta");
    alpha.ok(&["delete", "node/epsilon"]);
    epsilon.stop();
    wait_for("delta to vote", || {
        said(&alpha, "voters:").as_deref() == Some("alpha, beta, delta")
    });
    let again = |node: &mut Node| {
        node.child = Node::spawn(&node.dir, &node.name(), node.port, &[]);
        wait_for("it to answer again", || node.kith(&["get", "node"]).0 == 0);
    };
    for attempt in 0.. {
        // Until delta leads, and it is not left to chance which of them wins: with beta away a change is made, which
        // alpha and delta have then; and with alpha away beta, which lacks it, can win no election, but delta.
        for round in 0.. {
            assert!(round < 5, "delta led each time, and lost the lead again");
            beta.stop();
            let change = format!(
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{ name: ahead-{attempt}-{round} }}\nspec: {{ data: {{}} }}\n"
            );
            std::fs::write(alpha.dir.join("ahead.yaml"), change).unwrap();
            wait_for("a change without beta", || {
                alpha.kith(&["apply", "-f", "ahead.yaml"]).0 == 0
            });
            alpha.stop();
            again(&mut beta);
            assert_eq!(leads_of(&[&delta, &beta]), 0, "beta leads, whose log is behind");
            again(&mut alpha);
            leads_of(&[&alpha, &beta, &delta]);
            // A leader stopped and started again leads its old term a moment, and gamma, on
            // an older one still, would take what it sends: alpha and beta start afresh.
            for node in [&mut alpha, &mut beta] {
                node.stop();
                again(node);
            }
            if leads_of(&[&alpha, &beta, &delta]) == 2 {
                break;
            }
        }
        // gamma is back as it went away: it is sent the store by delta, which it has not heard
        // of, and follows it.
        let _ = std::fs::remove_dir_all(&state);
        let copied = Command::new("cp").arg("-a").arg(&away).arg(&state).status().unwrap();
        assert!(copied.success());
        gamma.child = Node::spawn(&gamma.dir, "gamma", gamma.port, &[]);
        // Had another led a moment (a loaded machine misses heartbeats), gamma could take the
        // store from it and prove nothing: that try is let go and gamma starts over. (Another
        // leads for an election's timeout at least, a second or more: the voters are asked often.)
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut led = None;
        while led.is_none() {
            assert!(Instant::now() < deadline, "gamma never caught up from delta");
            std::thread::sleep(Duration::from_millis(50));
            let another = |node: &Node| said(node, "leader:").is_some_and(|it| it != "delta" && it != "none");
            if [&delta, &alpha, &beta].into_iter().any(another) {
                led = Some(false);
            } else if said(&gamma, "leader:").as_deref() == Some("delta") {
                let names: Vec<_> = gamma.nodes().into_iter().map(|(name, _)| name).collect();
                let caught_up = names.contains(&"delta".to_string()) && !names.contains(&"epsilon".to_string());
                led = caught_up.then_some(true);
            }
        }
        if led == Some(true) {
            break;
        }
        assert!(attempt < 5, "another kept leading gamma");
        gamma.stop();
    }
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn workloads_move_off_a_lost_node() {
    require_e2e();
    let test = "failover";
    // Lost is lost after ten seconds without a word, whatever smaller number is given.
    let quick = ["--lost-after", "1"];
    let alpha = Node::start(test, "alpha", &quick);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        let args = ["--join", &alpha.address(), "--token", token.trim(), quick[0], quick[1]];
        Node::start(test, name, &args)
    };
    let (beta, mut gamma) = (join("beta"), join("gamma"));
    // (A node gets replicas once the leader has heard what it has.)
    wait_for("three ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 3
    });

    let name = unique("web");
    let web =
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: {name} }\nspec:\n  replicas: 3\n  template:\n    \
        exec: [{ name: run, command: [sh, -c, 'echo up; exec sleep 300'] }]\n"
            .replace("{name}", &name);
    std::fs::write(beta.dir.join("web.yaml"), web).unwrap();
    beta.ok(&["apply", "-f", "web.yaml"]);
    // (Asked at alpha from here on, which may not be the one that leads.)
    alike(&[&beta, &alpha], &format!("workload/{name}"));
    let status = |node: &Node| -> serde_json::Value {
        let web = node.ok(&["get", &format!("workload/{name}"), "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&web).unwrap()["status"].take()
    };
    // Where the replicas are, and which nodes say they run one.
    let bound = |status: &serde_json::Value| {
        let nodes = status["nodes"].as_object().cloned().unwrap_or_default();
        let mut nodes: Vec<String> = nodes.values().map(|node| node.as_str().unwrap().to_string()).collect();
        nodes.sort();
        nodes
    };
    let running = |status: &serde_json::Value| {
        let units = status["containers"].as_array().cloned().unwrap_or_default();
        let mut nodes: Vec<String> = units
            .iter()
            .map(|unit| unit["node"].as_str().unwrap().to_string())
            .collect();
        nodes.sort();
        nodes
    };

    // One replica on each node, each run by the node it is bound to, all in one status.
    wait_for("three ready replicas", || status(&alpha)["ready"] == 3);
    let spread = status(&alpha);
    assert_eq!(bound(&spread), ["alpha", "beta", "gamma"], "{spread}");
    assert_eq!(running(&spread), ["alpha", "beta", "gamma"], "{spread}");
    assert!(alpha.ok(&["get", "workload"]).contains("3/3 ready"));
    // The output of every replica can be read from any node.
    for replica in ["0", "1", "2"] {
        wait_for("the replica's output", || {
            alpha
                .kith(&["logs", &format!("workload/{name}"), "--replica", replica])
                .1
                .contains("up")
        });
    }

    // gamma goes: once it is lost, its replica is started on a node that is left.
    gamma.stop();
    wait_for("the replica to move", || {
        let now = status(&alpha);
        let gamma = "gamma".to_string();
        !bound(&now).contains(&gamma) && !running(&now).contains(&gamma) && now["ready"] == 3
    });
    let moved = status(&alpha);
    assert_eq!(bound(&moved).len(), 3, "{moved}");

    // gamma comes back and runs nothing of it: its replica has a home.
    gamma.child = Node::spawn(&gamma.dir, "gamma", gamma.port, &quick);
    // (By alpha's word: what gamma has of itself is from before it went.)
    wait_for("gamma to be ready again", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 3
    });
    assert_eq!(bound(&status(&alpha)), bound(&moved));
    assert_eq!(status(&alpha)["ready"], 3);
    // (What gamma reads is its own copy, which catches up.)
    wait_for("gamma to have caught up", || status(&gamma) == status(&alpha));
}

/// The recipe of docs/guide/workloads.md for a workload that outlives its node (a replicated
/// home Volume, its key in a Secret, long commands as Jobs), run on three kithds: the node that
/// has the Volume is lost, and the Workload that mounts it comes up
/// on the node whose copy takes over, with the files as of the last sync and the Secret in its
/// env, within the lost-after and one reconcile (the scheduler's pass, every 5 s) of the loss.
/// (Behind KITH_E2E, as it starts three kithds. Nothing is pulled: the container has an image
/// that never is, so it only says where the Workload is placed; the exec unit beside it is
/// what runs, and writes the key it was given where the test reads it.)
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn session_survives_its_node() {
    require_e2e();
    // (Lost is lost after ten seconds without a word, whatever smaller number is given.)
    const LOST_AFTER: u64 = 10;
    const RECONCILE: u64 = 5;
    let test = "session";
    // (Its unit runs on this host: a name of its own, so two runs of these tests do not meet.)
    let name = unique("session");
    let workload = format!("workload/{name}");
    let lost_after = LOST_AFTER.to_string();
    let quick = ["--lost-after", lost_after.as_str()];
    let mut alpha = Node::start(test, "alpha", &quick);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        let args = ["--join", &alpha.address(), "--token", token.trim(), quick[0], quick[1]];
        Node::start(test, name, &args)
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    wait_for("three ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 3
    });

    // The home: files on alpha before the Volume is made, as the volume test does.
    let home = |node: &Node| node.dir.join("state/volumes/default/home/home");
    std::fs::create_dir_all(home(&alpha)).unwrap();
    std::fs::write(home(&alpha).join("notes"), "first").unwrap();
    // Where each node's unit says what key it was started with.
    let seen = alpha.dir.parent().unwrap().join("seen");
    std::fs::create_dir_all(&seen).unwrap();
    let key = "s3cr3t-session-key";
    let recipe = format!(
        "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {{ name: home }}\nspec: {{ node: alpha, path: home, replicas: 2, sync: 10s }}\n---\n\
         apiVersion: kith.dev/v1\nkind: Secret\nmetadata: {{ name: session-key }}\nspec: {{ data: {{ SESSION_KEY: {key} }} }}\n---\n\
         apiVersion: kith.dev/v1\nkind: Workload\nmetadata: {{ name: {name} }}\nspec:\n  replicas: 1\n  template:\n    \
           containers: [{{ name: home, image: img, volumeMounts: [{{ volume: home, path: /home/dev }}] }}]\n    \
           exec:\n      - name: run\n        command: [sh, -c, 'echo \"$SESSION_KEY\" > {seen}/$NODE; exec sleep 300']\n        \
           env: [{{ name: SESSION_KEY, secret: {{ name: session-key, key: SESSION_KEY }} }}, {{ name: NODE, field: node }}]\n",
        seen = seen.display()
    );
    std::fs::write(beta.dir.join("recipe.yaml"), recipe).unwrap();
    beta.ok(&["apply", "-f", "recipe.yaml"]);

    // (Null while the node cannot answer: after the loss the store may be between leaders.)
    let status = |node: &Node, key: &str| -> serde_json::Value {
        let out = node.kith(&["get", key, "-o", "json"]).1;
        let found: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        found.as_array().map_or(found.clone(), |found| found[0].clone())["status"].clone()
    };
    let bound = |node: &Node, key: &str| status(node, key)["nodes"]["0"].as_str().map(str::to_string);
    let said = |node: &str| {
        std::fs::read_to_string(seen.join(node))
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    // It starts where the Volume is, with the Secret in its env.
    wait_for("the session to run on alpha with its key", || said("alpha") == key);
    // (What beta reads is its own copy of the store, which catches up.)
    wait_for("the Workload to be placed on alpha", || {
        bound(&beta, &workload).as_deref() == Some("alpha")
    });
    wait_for("a copy to be picked", || {
        status(&beta, "volume/home")["replicas"][0].is_string()
    });
    let picked = status(&beta, "volume/home")["replicas"][0]
        .as_str()
        .unwrap()
        .to_string();
    let replica = if picked == "beta" { &beta } else { &gamma };
    let has =
        |node: &Node, text: &str| std::fs::read_to_string(home(node).join("notes")).is_ok_and(|file| file == text);
    wait_for("the copy to have the first file", || has(replica, "first"));
    std::fs::write(home(&alpha).join("notes"), "second").unwrap();
    wait_for("the copy to have the file as it became", || has(replica, "second"));

    // alpha is lost: within the lost-after and one reconcile the Workload is on the node whose
    // copy took over, which has the last-synced file, and the unit there has its key.
    alpha.stop();
    let lost_at = Instant::now();
    // The silence, a Raft election if alpha led, the pass that moves the Volume and the pass that
    // places the Workload (two reconciles), and slack.
    let by = deadline_for(Duration::from_secs(LOST_AFTER + 2 * RECONCILE + 15));
    while bound(replica, &workload).as_deref() != Some(picked.as_str()) {
        assert!(
            lost_at.elapsed() < by,
            "the Workload is not on {picked} {:?} after its node was lost: {}",
            lost_at.elapsed(),
            status(replica, &workload)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(status(replica, "volume/home")["primary"], picked.as_str());
    assert!(has(replica, "second"), "the new primary has the last-synced file");
    while said(&picked) != key {
        assert!(
            lost_at.elapsed() < by,
            "the unit on {picked} has not got the key {:?} after the loss",
            lost_at.elapsed()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!("session up on {picked} {:?} after its node was lost", lost_at.elapsed());
}

/// The same recipe under a planned drain of the node that has the Volume: the copy is brought up
/// to date and handed the Volume, and the Workload starts on that node with every file written
/// before the drain (not only those of the last sync), in seconds and not a lost-after.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn session_moves_on_a_drain_with_nothing_lost() {
    require_e2e();
    let test = "session-drain";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (beta, gamma) = (join("beta"), join("gamma"));
    wait_for("three ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 3
    });
    let home = |node: &Node| node.dir.join("state/volumes/default/home/home");
    std::fs::create_dir_all(home(&alpha)).unwrap();
    std::fs::write(home(&alpha).join("notes"), "first").unwrap();
    let recipe = "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: { name: home }\nspec: { node: alpha, path: home, replicas: 2, sync: 10s }\n---\n\
         apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: session }\nspec:\n  replicas: 1\n  template:\n    \
           containers: [{ name: home, image: img, volumeMounts: [{ volume: home, path: /home/dev }] }]\n";
    std::fs::write(beta.dir.join("recipe.yaml"), recipe).unwrap();
    beta.ok(&["apply", "-f", "recipe.yaml"]);
    let status = |node: &Node, key: &str| -> serde_json::Value {
        let found: serde_json::Value = serde_json::from_str(&node.ok(&["get", key, "-o", "json"])).unwrap();
        found.as_array().map_or(found.clone(), |found| found[0].clone())["status"].clone()
    };
    wait_for("the session to be placed on alpha", || {
        status(&beta, "workload/session")["nodes"]["0"] == "alpha"
    });
    wait_for("a copy to be picked", || {
        status(&beta, "volume/home")["replicas"][0].is_string()
    });
    let picked = status(&beta, "volume/home")["replicas"][0]
        .as_str()
        .unwrap()
        .to_string();
    let replica = if picked == "beta" { &beta } else { &gamma };
    let has = |text: &str| std::fs::read_to_string(home(replica).join("notes")).is_ok_and(|file| file == text);
    wait_for("the copy to have the first file", || has("first"));

    // Written after that sync, and the drain at once: the handover syncs first.
    std::fs::write(home(&alpha).join("notes"), "second").unwrap();
    let drained_at = Instant::now();
    alpha.ok(&["node", "drain", "alpha"]);
    wait_for("the Workload to be placed on the copy's node", || {
        status(replica, "workload/session")["nodes"]["0"] == picked.as_str()
    });
    assert_eq!(status(replica, "volume/home")["primary"], picked.as_str());
    assert!(has("second"), "the copy was current when it took the Volume");
    // (No bound of its own: wait_for's, 30 s scaled, is far under the default --lost-after of 300 s.)
    eprintln!("session handed to {picked} {:?} after the drain", drained_at.elapsed());
    alpha.stop();
}

/// (Not behind KITH_E2E: it pulls nothing.)
#[test]
fn a_node_says_what_it_serves_and_a_start_without_the_flag_takes_it_off() {
    let test = "serves";
    let dns = free_port();
    let mut alpha = Node::start(test, "alpha", &["--dns", &format!("127.0.0.1:{dns}")]);
    let said = format!("serves dns {dns}");
    wait_for("alpha to say it answers DNS", || {
        alpha.kith(&["get", "node"]).1.contains(&said)
    });
    alpha.stop();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("alpha, started without --dns, to take it off", || {
        let (code, nodes, _) = alpha.kith(&["get", "node"]);
        code == 0 && nodes.contains("ready at") && !nodes.contains("serves")
    });
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_drain_moves_what_can_move_and_undrain_lets_a_replica_back() {
    require_e2e();
    let test = "drain";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    // (Kept alive to the end: a Node stops its kithd when it is dropped.)
    let _beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("two ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 2
    });
    let status = |key: &str| -> serde_json::Value {
        let text = alpha.ok(&["get", key, "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&text).unwrap()["status"].take()
    };
    let drained = |node: &str| alpha.ok(&["get", &format!("node/{node}"), "-o", "json"]);

    // web (an exec Workload) runs on one node; a Volume made on that node, and db which mounts
    // it, are pinned there.
    let name = unique("web");
    let web =
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: {name} }\nspec:\n  replicas: 1\n  template:\n    \
        exec: [{ name: run, command: [sh, -c, 'echo up; exec sleep 300'] }]\n"
            .replace("{name}", &name);
    std::fs::write(alpha.dir.join("web.yaml"), &web).unwrap();
    alpha.ok(&["apply", "-f", "web.yaml"]);
    wait_for("web to run", || status(&format!("workload/{name}"))["ready"] == 1);
    let home = status(&format!("workload/{name}"))["nodes"]["0"]
        .as_str()
        .unwrap()
        .to_string();
    let away = if home == "alpha" { "beta" } else { "alpha" };
    let volume = format!(
        "apiVersion: kith.dev/v1\nkind: Volume\nmetadata: {{ name: data }}\nspec: {{ node: {home}, path: d }}\n"
    );
    std::fs::write(alpha.dir.join("volume.yaml"), volume).unwrap();
    alpha.ok(&["apply", "-f", "volume.yaml"]);
    let db = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: db }\nspec:\n  replicas: 1\n  template:\n    \
        containers: [{ name: run, image: img, volumeMounts: [{ volume: data, path: /data }] }]\n";
    std::fs::write(alpha.dir.join("db.yaml"), db).unwrap();
    alpha.ok(&["apply", "-f", "db.yaml"]);
    wait_for("db to be placed where its Volume is", || {
        status("workload/db")["nodes"]["0"] == home.as_str()
    });

    // The dry run says what would happen, and changes nothing.
    let (code, said, _) = alpha.kith(&["node", "drain", home.as_str(), "--dry-run"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains(&format!("{name}#0 moves to {away}")), "{said}");
    assert!(said.contains(&format!("db#0 stays on {home}: Volume ")), "{said}");
    assert!(
        said.contains("waits for the node: pinned by its Volume or Device"),
        "{said}"
    );
    assert_eq!(status(&format!("workload/{name}"))["nodes"]["0"], home.as_str());
    assert!(!drained(&home).contains("kith.dev/drain"));

    // The drain: web moves to the other node, and db stays with its Volume.
    alpha.ok(&["node", "drain", home.as_str()]);
    assert!(drained(&home).contains("kith.dev/drain"));
    wait_for("web to move off the drained node", || {
        status(&format!("workload/{name}"))["nodes"]["0"] == away
    });
    wait_for("web to run on the other node", || {
        status(&format!("workload/{name}"))["ready"] == 1
    });
    assert_eq!(status("workload/db")["nodes"]["0"], home.as_str());

    // Undrain takes the drain off, and a replica placed after that may go back there.
    alpha.ok(&["node", "undrain", home.as_str()]);
    assert!(!drained(&home).contains("kith.dev/drain"));
    std::fs::write(alpha.dir.join("web.yaml"), web.replace("replicas: 1", "replicas: 2")).unwrap();
    alpha.ok(&["apply", "-f", "web.yaml"]);
    wait_for("a web replica placed on the node again", || {
        status(&format!("workload/{name}"))["nodes"]
            .as_object()
            .is_some_and(|nodes| nodes.values().any(|node| node.as_str() == Some(home.as_str())))
    });
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn node_workload_runs_on_every_matching_node() {
    require_e2e();
    // (A short name: a socket's path has to fit in 107 bytes.)
    let test = "everynode";
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let join = |name: &str| {
        let token = alpha.ok(&["node", "token"]);
        Node::start(test, name, &["--join", &alpha.address(), "--token", token.trim()])
    };
    let (_beta, gamma) = (join("beta"), join("gamma"));
    wait_for("three ready nodes", || {
        alpha.kith(&["get", "node"]).1.matches("ready at").count() == 3
    });
    // Give a node labels: fetch it, change it, apply it.
    let label = |name: &str, labels: serde_json::Value| {
        let node = alpha.ok(&["get", &format!("node/{name}"), "-o", "json"]);
        let mut node: serde_json::Value = serde_json::from_str(&node).unwrap();
        node["metadata"]["labels"] = labels;
        std::fs::write(alpha.dir.join("node.json"), node.to_string()).unwrap();
        alpha.ok(&["apply", "-f", "node.json"]);
    };
    label("beta", serde_json::json!({ "role": "edge" }));
    label("gamma", serde_json::json!({ "role": "edge" }));

    let name = unique("agent");
    let agent = "apiVersion: kith.dev/v1\nkind: NodeWorkload\nmetadata: { name: {name} }\nspec:\n  \
        selector: { role: edge }\n  template:\n    exec: [{ name: run, command: [sh, -c, 'echo up; exec sleep 300'] }]\n".replace("{name}", &name);
    std::fs::write(gamma.dir.join("agent.yaml"), agent).unwrap();
    gamma.ok(&["apply", "-f", "agent.yaml"]);
    // (Asked at alpha from here on, which may not be the one that leads.)
    alike(&[&gamma, &alpha], &format!("nodeworkload/{name}"));
    let status = || -> serde_json::Value {
        let agent = alpha.ok(&["get", &format!("nodeworkload/{name}"), "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&agent).unwrap()["status"].take()
    };
    // The nodes that bind a copy, and the nodes that say they run one.
    let names = |nodes: Vec<&serde_json::Value>| {
        let mut nodes: Vec<String> = nodes
            .iter()
            .map(|node| node.as_str().unwrap_or_default().to_string())
            .collect();
        nodes.sort();
        nodes
    };
    let bound = |status: &serde_json::Value| {
        names(
            status["nodes"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(_, n)| n)
                .collect(),
        )
    };
    let running = |status: &serde_json::Value| {
        names(
            status["containers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|u| &u["node"])
                .collect(),
        )
    };

    // One copy on each node that matches, run by that node, and none on alpha.
    wait_for("two ready copies", || status()["ready"] == 2);
    let both = status();
    assert_eq!(bound(&both), ["beta", "gamma"], "{both}");
    assert_eq!(running(&both), ["beta", "gamma"], "{both}");
    assert_eq!(both["replicas"], 2);
    assert!(alpha.ok(&["get", "nodeworkload"]).contains("2/2 ready"));
    for replica in ["0", "1"] {
        wait_for("the copy's output", || {
            alpha
                .kith(&["logs", &format!("nodeworkload/{name}"), "--replica", replica])
                .1
                .contains("up")
        });
    }

    // beta loses its label: its copy stops, gamma's goes on.
    label("beta", serde_json::json!({}));
    wait_for("beta's copy to stop", || {
        let now = status();
        bound(&now) == ["gamma"] && running(&now) == ["gamma"] && now["ready"] == 1
    });
    // alpha gets the label: it takes up a copy.
    label("alpha", serde_json::json!({ "role": "edge" }));
    wait_for("alpha's copy", || {
        let now = status();
        bound(&now) == ["alpha", "gamma"] && running(&now) == ["alpha", "gamma"] && now["ready"] == 2
    });
}

/// `node` says of its peer `other` on the mesh what `so` looks for. (It looks at its peers every few seconds, and says
/// what it saw then: not what the change that just came through the tunnel shows already.)
fn meshed(node: &Node, other: &str, so: impl Fn(&str) -> bool) {
    let start = format!("mesh:      {other} at fd");
    wait_for(&format!("{} to say how it reaches {other}", node.name()), || {
        let status = node.kith(&["node", "status"]).1;
        status.lines().any(|line| line.starts_with(&start) && so(line))
    });
}

/// A node that joins as one that roams (a laptop): the cluster is told its mesh key as it
/// joins and writes it down at its mesh address, it is told who to call, and the store then
/// comes to it over the mesh, not at the address it happened to join from.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn roaming_node_is_sent_the_store_over_the_mesh() {
    require_e2e();
    let name = "roaming_node_is_sent_the_store_over_the_mesh";
    if !inside::here(name) {
        if !inside::can(&["-Urn"]) {
            return eprintln!("skipped: no unprivileged user namespaces here (unshare -Urn)");
        }
        return inside::again(&["-Urn"], "ip link set lo up", name);
    }
    let ports = (free_port().to_string(), free_port().to_string());
    let alpha = Node::start(
        "roaming",
        "alpha",
        &["--mesh", &ports.0, "--mesh-interface", "kith-alpha"],
    );
    lists_itself(&alpha);
    // (Nobody on the mesh yet, nobody to call: said, not left to time out.)
    wait_for("alpha to be on the mesh", || {
        alpha.ok(&["get", "node/alpha", "-o", "json"]).contains("\"mesh\"")
    });
    // (The issuer takes a node that roams from then on.)
    in_format(&[&alpha], 9);
    let token = alpha.ok(&["node", "token"]);
    let join = ["--join", &alpha.address(), "--token", token.trim(), "--roaming"];
    let mesh = ["--mesh", &ports.1, "--mesh-interface", "kith-roam"];
    let args = [&join[..], &mesh[..]].concat();
    let laptop = Node::start_in(None, "[::]", free_port(), "roaming", "laptop", &args);

    // It has the store: sent to its mesh address, which is where its Node says it is.
    wait_for("the laptop to be sent the store", || {
        laptop.kith(&["get", "node"]).0 == 0 && laptop.nodes().len() == 2
    });
    let node: serde_json::Value = serde_json::from_str(&alpha.ok(&["get", "node/laptop", "-o", "json"])).unwrap();
    assert_eq!(node["spec"]["roaming"], true, "{node}");
    let address = node["status"]["address"].as_str().unwrap();
    assert!(
        address.starts_with("[fd") && address.ends_with(&format!("]:{}", laptop.port)),
        "{address}"
    );
    meshed(&alpha, "laptop", |line| line.ends_with(", direct"));
    // And goes on having it: a change made on alpha arrives.
    let made = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: seen }\nspec: { data: { a: b } }\n";
    std::fs::write(alpha.dir.join("seen.yaml"), made).unwrap();
    alpha.ok(&["apply", "-f", "seen.yaml"]);
    wait_for("the change to reach the laptop", || {
        laptop.kith(&["get", "configmap/seen"]).0 == 0
    });
    // It does not vote, though it has all of the store.
    let cluster = alpha.ok(&["node", "status"]);
    assert!(
        !cluster
            .lines()
            .any(|line| line.starts_with("voters") && line.contains("laptop")),
        "{cluster}"
    );
    // A node that comes with the laptop's mesh key is refused: two with one key would
    // both be cut off.
    let twin = cluster_root().join("roaming").join("twin");
    let _ = std::fs::remove_dir_all(&twin);
    std::fs::create_dir_all(twin.join("state/pki")).unwrap();
    let key = "state/pki/mesh.key";
    std::fs::copy(laptop.dir.join(key), twin.join(key)).unwrap();
    let mesh = ["--mesh", &free_port().to_string(), "--mesh-interface", "kith-twin"];
    let args = [&join[..], &mesh[..]].concat();
    let mut child = Node::spawn_in(None, "[::]", &twin, "twin", free_port(), &args);
    assert!(
        !child.wait().unwrap().success(),
        "a second node with the laptop's key joined"
    );
    assert_ne!(alpha.kith(&["get", "node/twin"]).0, 0);
}

/// A node that joined over the LAN (no mesh in its join) and has the mesh on, serving on every
/// address: once it says its key the leader records it at its mesh address (its LAN one kept
/// beside), and the store goes on coming to it, now over the mesh.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn mesh_address_of_a_lan_joined_node() {
    // (Straight to stderr: the test harness keeps what eprintln! says of a test that passes.)
    let skip = |why: &str| {
        use std::io::Write;
        drop(writeln!(
            std::io::stderr(),
            "SKIP mesh_address_of_a_lan_joined_node: {why}"
        ));
    };
    require_e2e();
    let name = "mesh_address_of_a_lan_joined_node";
    if !inside::here(name) {
        if !inside::can(&["-Urn"]) {
            return skip("no unprivileged user namespaces here (unshare -Urn)");
        }
        // (10.9.0.1 is the LAN here: the root part will not call a peer at a loopback address.)
        let setup = "ip link set lo up && ip addr add 10.9.0.1/32 dev lo";
        return inside::again(&["-Urn"], setup, name);
    }
    let ports = (free_port().to_string(), free_port().to_string());
    let mesh = ["--mesh", &ports.0, "--mesh-interface", "kith-alpha"];
    let alpha = Node::start_in(None, "10.9.0.1", free_port(), "mesh-lan", "alpha", &mesh);
    lists_itself(&alpha);
    let token = alpha.ok(&["node", "token"]);
    // (No --roaming: it joins as a LAN node, calling alpha on its LAN address.)
    let join = ["--join", &alpha.address(), "--token", token.trim()];
    let mesh = ["--mesh", &ports.1, "--mesh-interface", "kith-beta"];
    let beta = Node::start_in(None, "[::]", free_port(), "mesh-lan", "beta", &[join, mesh].concat());
    let node =
        || -> serde_json::Value { serde_json::from_str(&alpha.ok(&["get", "node/beta", "-o", "json"])).unwrap() };
    let lan = format!("10.9.0.1:{}", beta.port);
    // (Its address then; where beta said its mesh key before this is asked, the one it keeps beside that.)
    let joined = node()["status"].clone();
    assert!(
        joined["address"] == lan.as_str() || joined["lan"] == lan.as_str(),
        "it joined over the LAN: {joined}"
    );
    wait_for("beta to be recorded at its mesh address", || {
        node()["status"]["address"]
            .as_str()
            .is_some_and(|at| at.starts_with("[fd"))
    });
    let node = node();
    let at = node["status"]["address"].as_str().unwrap();
    assert!(at.ends_with(&format!("]:{}", beta.port)), "{at}");
    assert_eq!(node["status"]["lan"], lan.as_str(), "{node}");
    assert_eq!(node["status"]["mesh"]["api"], true, "{node}");
    // The store comes to it there: a change made on alpha arrives, and the mesh stays up.
    let made = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: over-mesh }\nspec: { data: { a: b } }\n";
    std::fs::write(alpha.dir.join("over-mesh.yaml"), made).unwrap();
    alpha.ok(&["apply", "-f", "over-mesh.yaml"]);
    wait_for("the change to reach beta", || {
        beta.kith(&["get", "configmap/over-mesh"]).0 == 0
    });
    meshed(&alpha, "beta", |line| line.contains(", handshake "));
}

/// Each node has its own network namespace. The mesh refuses loopback endpoints.
/// Both peers must shake hands and remove only their own interface when stopping.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn nodes_mesh() {
    if !in_rig("nodes_mesh") {
        return;
    }
    let rig = Rig::new(&[("alpha", false), ("beta", false)]);
    let alpha = rig.start(
        "mesh",
        "alpha",
        None,
        &["--mesh", "51820", "--mesh-interface", "kith-alpha"],
    );
    lists_itself(&alpha);
    let mesh = ["--mesh", "51820", "--mesh-interface", "kith-beta"];
    let mut beta = rig.start("mesh", "beta", Some(&alpha), &mesh);

    let shook = |node: &Node, other: &str| {
        let status = node.ok(&["node", "status"]);
        let line = status
            .lines()
            .find(|line| line.starts_with(&format!("mesh:      {other} at fd")));
        line.is_some_and(|line| line.contains(", handshake ") && !line.contains("edge node"))
    };
    wait_for("the two to shake hands", || {
        shook(&alpha, "beta") && shook(&beta, "alpha")
    });
    // Each Node says where it is on the mesh, and nothing of its private key.
    let nodes = alpha.ok(&["get", "node", "-o", "json"]);
    let nodes: serde_json::Value = serde_json::from_str(&nodes).unwrap();
    let key = std::fs::read_to_string(beta.dir.join("state/pki/mesh.key")).unwrap();
    assert!(key.len() == 64 && !nodes.to_string().contains(&key));
    assert!(
        nodes[1]["status"]["mesh"]["address"]
            .as_str()
            .unwrap()
            .starts_with("fd")
    );

    // Stopping beta removes its own interface while alpha keeps running.
    let there = |node: &str| {
        Command::new("ip")
            .args(["-n", node, "link", "show", &format!("kith-{node}")])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(there("beta") && there("alpha"));
    beta.stop();
    assert!(!there("beta") && there("alpha"));
}

/// A node rotates its mesh key (`spec.mesh.rotate` on its Node, T-1017): it makes a new key
/// beside the old, publishes the new public key as `next`, and its peer installs it as a peer
/// of its own at once. The node switches its interface to the new key only when the peer has
/// said so, and writes the new key over the old only once the two have shaken hands on it. Then
/// the cluster's Node says the new key, the peer has it and not the old, and the key file is the
/// new one (0600). (Runs in the rig's namespaces, a node in each, as the mesh does not call a
/// peer at a loopback address; the failures, where the old key stays, are `mesh.rs`'s own tests.)
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn mesh_key_rotates() {
    use base64::Engine;
    use std::os::unix::fs::PermissionsExt;
    if !in_rig("mesh_key_rotates") {
        return;
    }
    // `wg` is how the kernel is asked what a node's interface is: the test is of what it holds.
    let wg = |node: &str, args: &[&str]| -> Option<String> {
        let out = Command::new("ip")
            .args(["netns", "exec", node, "wg"])
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    if Command::new("wg").arg("--version").output().is_err() {
        return eprintln!("skipped: no wg to ask the kernel with");
    }
    let rig = Rig::new(&[("alpha", false), ("beta", false)]);
    let base64 = |hex: &str| {
        let bytes: Vec<u8> = (0..hex.len() / 2)
            .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
            .collect();
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let test = "meshrotate";
    let alpha = rig.start(
        test,
        "alpha",
        None,
        &["--mesh", "51820", "--mesh-interface", "kith-alpha"],
    );
    lists_itself(&alpha);
    let mesh = ["--mesh", "51820", "--mesh-interface", "kith-beta"];
    let mut beta = rig.start(test, "beta", Some(&alpha), &mesh);
    let said = |name: &str| -> serde_json::Value {
        let node = alpha.ok(&["get", &format!("node/{name}"), "-o", "json"]);
        serde_json::from_str::<serde_json::Value>(&node).unwrap()
    };
    let peers = || wg("alpha", &["show", "kith-alpha", "peers"]).unwrap_or_default();
    let shook = |node: &Node, other: &str| {
        let status = node.ok(&["node", "status"]);
        let line = status
            .lines()
            .find(|line| line.starts_with(&format!("mesh:      {other} at fd")));
        line.is_some_and(|line| line.contains(", handshake ") && !line.contains("edge node"))
    };
    wait_for("the two to shake hands", || {
        shook(&alpha, "beta") && shook(&beta, "alpha")
    });
    let old = said("beta")["status"]["mesh"]["key"].as_str().unwrap().to_string();
    let file = beta.dir.join("state/pki/mesh.key");
    let old_private = std::fs::read_to_string(&file).unwrap();
    assert!(peers().contains(&base64(&old)), "alpha does not have beta's key");

    // Rotate: the Node's spec says so (fetched, changed, applied).
    let mut node = said("beta");
    node["spec"]["mesh"] = serde_json::json!({ "rotate": "first" });
    std::fs::write(alpha.dir.join("node.json"), node.to_string()).unwrap();
    alpha.ok(&["apply", "-f", "node.json"]);
    // (A handshake is asked for by the keepalive, every 25 seconds: more than a minute is waited.)
    let deadline = Instant::now() + deadline_for(Duration::from_secs(150));
    let new = loop {
        let mesh = said("beta")["status"]["mesh"].clone();
        if mesh["rotated"] == "first" {
            break mesh["key"].as_str().unwrap().to_string();
        }
        assert!(Instant::now() < deadline, "beta did not finish rotating: {mesh}");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_ne!(new, old, "the key said is still the old one");
    assert!(said("beta")["status"]["mesh"]["next"].is_null(), "{}", said("beta"));

    // The file is the new key, whole and for the node alone, and nothing is left beside it.
    let private = std::fs::read_to_string(&file).unwrap();
    assert!(
        private.len() == 64 && private != old_private,
        "the key file was not replaced"
    );
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    for left in ["mesh.next", "mesh.new"] {
        assert!(
            !beta.dir.join("state/pki").join(left).exists(),
            "{left} was left behind"
        );
    }
    // The interface runs on it, and the cluster has its public key, and never the private one.
    let held = wg("beta", &["show", "kith-beta", "public-key"]).unwrap();
    assert_eq!(held.trim(), base64(&new));
    assert!(!alpha.ok(&["get", "node", "-o", "json"]).contains(&private));
    // The peer holds the new key and not the old (which it takes away once it has read that beta is done), and has
    // shaken hands on it.
    wait_for("alpha to hold beta's new key and not the old", || {
        let at_alpha = peers();
        at_alpha.contains(&base64(&new)) && !at_alpha.contains(&base64(&old))
    });
    wait_for("alpha to have shaken hands on the new key", || {
        let shaken = wg("alpha", &["show", "kith-alpha", "latest-handshakes"]).unwrap_or_default();
        let line = shaken.lines().find(|line| line.starts_with(&base64(&new)));
        line.is_some_and(|line| line.split_whitespace().nth(1).is_some_and(|at| at != "0"))
    });
    wait_for("the two to be reaching each other", || {
        shook(&alpha, "beta") && shook(&beta, "alpha")
    });
    // Said once, it is done once: beta goes on with the key it has.
    std::thread::sleep(Duration::from_secs(12));
    assert_eq!(said("beta")["status"]["mesh"]["key"], new.as_str());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), private);
    beta.stop();
}

// The rig: a network namespace for each node, and the namespace the test itself runs in
// as the router between them. Node N is on a link of its own (`r<N>` on the router's side,
// `e0` on its), which `cut` and `heal` take down and up. A node is public (10.0.N.2) or
// behind a NAT (192.168.N.2): out of the NAT everything leaves as 10.0.0.N, in through it
// only TCP to the node's API port, as with a router that forwards one port. Nothing here
// needs root: `unshare -Urnm`, and `ip`, `iptables` and `nsenter` in what it makes.
// Run by hand: `KITH_E2E=1 cargo test -p kithd --test cluster rig_`.
const RIG_PORT: u16 = 7443;

/// Run a command, given as words, and say what it said if it fails.
fn sh(command: &str) {
    let words: Vec<&str> = command.split_whitespace().collect();
    let out = Command::new(words[0]).args(&words[1..]).output().unwrap();
    assert!(
        out.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run this test again in new user, network and mount namespaces, where it may make
/// interfaces and namespaces; true in that second run. False when that was it, or
/// the test is skipped (the reason is on stderr).
fn in_rig(test: &str) -> bool {
    require_e2e();
    if inside::here(test) {
        return true;
    }
    if !inside::can(&["-Urnm"]) {
        eprintln!("skipped: no unprivileged user namespaces here (unshare -Urnm)");
        return false;
    }
    for tool in ["ip", "iptables", "nsenter"] {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipped: no {tool}");
            return false;
        }
    }
    // (A tmpfs on /run: `ip netns add` writes there.)
    let setup = "mount -t tmpfs none /run && ip link set lo up";
    inside::again(&["-Urnm"], setup, test);
    false
}

struct Rig {
    /// The nodes in order, and whether each is behind a NAT.
    nodes: Vec<(String, bool)>,
}

impl Rig {
    fn new(nodes: &[(&str, bool)]) -> Rig {
        sh("sysctl -qw net.ipv4.ip_forward=1");
        for (n, (name, nat)) in (1..).zip(nodes) {
            let net = if *nat {
                format!("192.168.{n}")
            } else {
                format!("10.0.{n}")
            };
            sh(&format!("ip netns add {name}"));
            sh(&format!("ip -n {name} link set lo up"));
            sh(&format!("ip link add r{n} type veth peer name e0 netns {name}"));
            sh(&format!("ip addr add {net}.1/24 dev r{n}"));
            sh(&format!("ip link set r{n} up"));
            sh(&format!("ip -n {name} addr add {net}.2/24 dev e0"));
            sh(&format!("ip -n {name} link set e0 up"));
            sh(&format!("ip -n {name} route add default via {net}.1"));
            if !nat {
                continue;
            }
            let public = format!("10.0.0.{n}");
            sh(&format!("ip addr add {public}/32 dev lo"));
            sh(&format!(
                "iptables -t nat -A POSTROUTING -s {net}.0/24 ! -o r{n} -j SNAT --to-source {public}"
            ));
            let dnat = format!("-d {public} -p tcp --dport {RIG_PORT} -j DNAT --to-destination {net}.2");
            sh(&format!("iptables -t nat -A PREROUTING {dnat}"));
            // Nothing else goes in, not even from a neighbour that knows the private address.
            sh(&format!(
                "iptables -A FORWARD -o r{n} -m conntrack --ctstate NEW -m conntrack ! --ctstate DNAT -j DROP"
            ));
        }
        let nodes = nodes.iter().map(|(name, nat)| (name.to_string(), *nat));
        Rig { nodes: nodes.collect() }
    }

    fn number(&self, name: &str) -> usize {
        1 + self.nodes.iter().position(|(node, _)| node == name).unwrap()
    }

    /// The address a node listens on, in its namespace, and the one others reach it at.
    fn addresses(&self, name: &str) -> (String, String) {
        let n = self.number(name);
        match self.nodes[n - 1].1 {
            true => (format!("192.168.{n}.2"), format!("10.0.0.{n}")),
            false => (format!("10.0.{n}.2"), format!("10.0.{n}.2")),
        }
    }

    /// Start the node `name` in its namespace; with `join`, in the cluster of that node.
    fn start(&self, test: &str, name: &str, join: Option<&Node>, args: &[&str]) -> Node {
        let (host, public) = self.addresses(name);
        let advertise = format!("{public}:{RIG_PORT}");
        let mut all = vec!["--advertise", &advertise];
        let token = join.map(|node| node.ok(&["node", "token"]));
        let join = join.map(|node| node.address());
        if let (Some(join), Some(token)) = (&join, &token) {
            all.extend(["--join", join, "--token", token.trim()]);
        }
        all.extend(args);
        Node::start_in(Some(name), &host, RIG_PORT, test, name, &all)
    }

    fn cut(&self, name: &str) {
        sh(&format!("ip link set r{} down", self.number(name)));
    }

    fn heal(&self, name: &str) {
        sh(&format!("ip link set r{} up", self.number(name)));
    }

    /// Latency on a node's link where the kernel has netem; says so where it has not.
    fn delay(&self, name: &str, ms: u32) {
        let link = format!("r{}", self.number(name));
        let tc = format!("tc qdisc add dev {link} root netem delay {ms}ms");
        let words: Vec<&str> = tc.split_whitespace().collect();
        let out = Command::new(words[0]).args(&words[1..]).output();
        if !out.is_ok_and(|out| out.status.success()) {
            eprintln!("skipped: no netem (`tc qdisc add ... netem` fails here), so no added latency");
        }
    }

    /// Whether `from` can reach this address (one ping).
    fn pings(&self, from: &str, address: &str) -> bool {
        let net = format!("--net=/run/netns/{from}");
        let ping = Command::new("nsenter")
            .args([&net, "ping", "-c1", "-W1", address])
            .output();
        ping.unwrap().status.success()
    }
}

/// Three nodes, one behind a NAT. The leader's link is cut: the others pick another leader
/// and go on, and when the link is back the old leader follows, with what it missed.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn rig_partition_moves_the_leader() {
    if !in_rig("rig_partition_moves_the_leader") {
        return;
    }
    // (A short test name: a socket's path may be 107 bytes, and the state sits deep in a worktree.)
    let test = "rig_cut";
    let rig = Rig::new(&[("alpha", false), ("beta", false), ("gamma", true)]);
    let alpha = rig.start(test, "alpha", None, &[]);
    lists_itself(&alpha);
    let beta = rig.start(test, "beta", Some(&alpha), &[]);
    let gamma = rig.start(test, "gamma", Some(&alpha), &[]);
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    wait_for("three voters", || {
        [&alpha, &beta, &gamma]
            .iter()
            .all(|node| status(node).contains("voters:    alpha, beta, gamma"))
    });
    // Latency where the kernel has netem; the rest runs with it.
    rig.delay("beta", 20);

    // The leader is cut off. The others agree on another and a change made through one of
    // them reaches the other; the former leader hears nothing.
    let [leader, one, other] = leader_first([alpha, beta, gamma]);
    let name = leader.name();
    let led = format!("leader:    {name}\n");
    rig.cut(&name);
    let config = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: after }\nspec: { data: { a: b } }\n";
    std::fs::write(one.dir.join("after.yaml"), config).unwrap();
    wait_for("a change without the leader", || {
        one.kith(&["apply", "-f", "after.yaml"]).0 == 0
    });
    alike(&[&one, &other], "ConfigMap/after");
    leads_of(&[&one, &other]);
    assert!(
        leader.kith(&["get", "ConfigMap/after"]).0 != 0,
        "{name} has a change made while it was cut off"
    );

    // The link is back: the former leader has the change, and no longer leads.
    rig.heal(&name);
    wait_for("the former leader to catch up", || {
        leader.kith(&["get", "ConfigMap/after"]).0 == 0
    });
    wait_for("the former leader to follow", || !status(&leader).contains(&led));
    let said = status(&leader);
    assert!(said.contains("voters:    alpha, beta, gamma"), "{said}");
}

/// A node behind a NAT, with no way in but its API port, joins and takes part in the mesh:
/// it dials out, shakes hands with both others, and they with it, though neither can
/// reach its mesh port or its private address.
///
/// Not covered: the relay through an edge node. A member silent for three minutes
/// (`QUIET` in mesh.rs, not a flag) is routed through an edge node, and a test of that would
/// wait three minutes; the choice of the relay has its unit tests in kith-mesh.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn rig_nat_node_joins_and_meshes() {
    if !in_rig("rig_nat_node_joins_and_meshes") {
        return;
    }
    let rig = Rig::new(&[("alpha", false), ("beta", false), ("gamma", true)]);
    let test = "rig_nat";
    let mesh = ["--mesh", "51820"];
    let alpha = rig.start(test, "alpha", None, &mesh);
    lists_itself(&alpha);
    let beta = rig.start(test, "beta", Some(&alpha), &mesh);
    let gamma = rig.start(test, "gamma", Some(&alpha), &mesh);
    let shook = |node: &Node, other: &str| {
        let status = node.kith(&["node", "status"]).1;
        let line = status
            .lines()
            .find(|line| line.starts_with(&format!("mesh:      {other} at fd")));
        line.is_some_and(|line| line.contains(", handshake ") && !line.contains("edge node"))
    };
    wait_for("gamma and the others to shake hands", || {
        shook(&gamma, "alpha") && shook(&gamma, "beta") && shook(&alpha, "gamma") && shook(&beta, "gamma")
    });
    // No private address reaches in from outside the NAT.
    assert!(!rig.pings("alpha", "192.168.3.2") && !rig.pings("beta", "192.168.3.2"));
    assert!(rig.pings("gamma", "10.0.1.2"));
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn a_roaming_join_uses_signed_registration_when_the_issuer_follows() {
    if !in_rig("a_roaming_join_uses_signed_registration_when_the_issuer_follows") {
        return;
    }
    let test = "roaming-follower";
    let rig = Rig::new(&[("alpha", false), ("beta", false), ("gamma", false), ("laptop", true)]);
    let mesh = ["--mesh", "51820"];
    let mut alpha = rig.start(test, "alpha", None, &mesh);
    lists_itself(&alpha);
    let beta = rig.start(test, "beta", Some(&alpha), &mesh);
    let gamma = rig.start(test, "gamma", Some(&alpha), &mesh);
    let status = |node: &Node| node.kith(&["node", "status"]).1;
    wait_for("three voting mesh nodes at format nine", || {
        [&alpha, &beta, &gamma].into_iter().all(|node| {
            status(node).contains("voters:    alpha, beta, gamma")
                && node.kith(&["get", "node", "-o", "json"]).1.matches(r#""mesh""#).count() >= 3
        })
    });
    in_format(&[&alpha, &beta, &gamma], 9);
    let public = format!("{}:{RIG_PORT}", rig.addresses("alpha").1);
    let again = |alpha: &Node| {
        let args = ["--advertise", &public, "--mesh", "51820"];
        Node::spawn_in(Some("alpha"), &alpha.host, &alpha.dir, "alpha", alpha.port, &args)
    };
    // (The issuer is a follower from before to after.)
    while_it_follows(&mut alpha, &[&beta, &gamma], again, |alpha, time| {
        let name = format!("laptop{time}");
        let token = alpha.ok(&["node", "token"]);
        let laptop = Node::start_in(
            Some("laptop"),
            "[::]",
            RIG_PORT + 1,
            test,
            &name,
            &[
                "--join",
                &alpha.address(),
                "--token",
                token.trim(),
                "--mesh",
                "51820",
                "--roaming",
            ],
        );
        wait_for("the signed registration and store on all four replicas", || {
            [alpha, &beta, &gamma, &laptop].into_iter().all(|node| {
                node.kith(&["get", &format!("node/{name}")]).0 == 0
                    && running_log_entries(node).is_some_and(|text| {
                        let log: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
                        log.iter().any(|e| {
                            e["payload"]["Normal"]["Signed"]["command"]["Register"]["node"]["metadata"]["name"]
                                == name.as_str()
                        })
                    })
            })
        });
    });
}

/// A laptop behind a NAT, with nothing let in to it: it joins as a node that roams, is sent
/// the store through the tunnel it opened, and still is after it moves (another address
/// behind the NAT, another one in front of it).
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn roaming_laptop_behind_nat_keeps_the_store_when_it_moves() {
    if !in_rig("roaming_laptop_behind_nat_keeps_the_store_when_it_moves") {
        return;
    }
    let rig = Rig::new(&[("alpha", false), ("laptop", true)]);
    let test = "roaming_nat";
    let alpha = rig.start(test, "alpha", None, &["--mesh", "51820"]);
    lists_itself(&alpha);
    wait_for("alpha to be on the mesh", || {
        alpha.ok(&["get", "node/alpha", "-o", "json"]).contains("\"mesh\"")
    });
    // (The issuer takes a node that roams from then on.)
    in_format(&[&alpha], 9);
    let token = alpha.ok(&["node", "token"]);
    // (Not the port the rig lets in to a node behind its NAT: nothing reaches this one.)
    let args = [
        "--join",
        &alpha.address(),
        "--token",
        token.trim(),
        "--mesh",
        "51820",
        "--roaming",
    ];
    let laptop = Node::start_in(Some("laptop"), "[::]", RIG_PORT + 1, test, "laptop", &args);
    wait_for("the laptop to be sent the store", || {
        laptop.kith(&["get", "node"]).0 == 0 && laptop.nodes().len() == 2
    });
    let address = &alpha.nodes()[1].1;
    assert!(address.starts_with("[fd"), "{address}");

    // It moves: its own address changes, and so does the one the world sees it at.
    sh("ip -n laptop addr add 192.168.2.7/24 dev e0");
    sh("ip -n laptop addr del 192.168.2.2/24 dev e0");
    sh("ip -n laptop route replace default via 192.168.2.1");
    sh("ip addr add 10.0.0.9/32 dev lo");
    sh("iptables -t nat -R POSTROUTING 1 -s 192.168.2.0/24 ! -o r2 -j SNAT --to-source 10.0.0.9");
    let made = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: later }\nspec: { data: { a: b } }\n";
    std::fs::write(alpha.dir.join("later.yaml"), made).unwrap();
    alpha.ok(&["apply", "-f", "later.yaml"]);
    wait_for("a change made after the move to reach the laptop", || {
        laptop.kith(&["get", "configmap/later"]).0 == 0
    });
    meshed(&alpha, "laptop", |line| line.ends_with(", direct"));
}

#[test]
fn a_joined_node_publishes_an_explicit_address_after_restart() {
    moved_listener("joined-advertise", false);
}

#[test]
fn a_voter_reports_a_new_address_without_a_leader_or_its_old_listener() {
    moved_listener("voter-advertise", true);
}

fn moved_listener(test: &str, voter: bool) {
    let alpha = Node::start(test, "alpha", &[]);
    wait_for("first node to lead", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let mut beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    // With only two control nodes, beta is a learner until a third joins.
    wait_for("beta to apply its registration", || {
        beta.kith(&["get", "node/beta"]).0 == 0 && beta.nodes().len() == 2
    });
    let _gamma = voter.then(|| {
        let token = alpha.ok(&["node", "token"]);
        let gamma = Node::start(test, "gamma", &["--join", &alpha.address(), "--token", token.trim()]);
        wait_for("three voters", || {
            [&alpha, &beta, &gamma].iter().all(|node| {
                node.kith(&["node", "status"])
                    .1
                    .contains("voters:    alpha, beta, gamma")
            })
        });
        gamma
    });
    // Choose the port before shutdown so the two cannot coincide.
    // No AppendEntries can reach beta until somebody learns its new port.
    let port = free_port();
    beta.stop();
    beta.port = port;
    let advertised = beta.address();
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &["--advertise", &advertised]);
    wait_for("both replicas to see beta's advertised address", || {
        [&alpha, &beta].into_iter().all(|node| {
            node.kith(&["get", "node"]).0 == 0
                && node
                    .nodes()
                    .iter()
                    .any(|(name, address)| name == "beta" && address == &advertised)
        })
    });
    let body = "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {name: published}\nspec: {data: {a: b}}\n";
    std::fs::write(alpha.dir.join("check.yaml"), body).unwrap();
    alpha.ok(&["apply", "-f", "check.yaml"]);
    wait_for("replication through the new address", || {
        beta.kith(&["get", "configmap/published"]).0 == 0
    });
}

/// Even with a voter out for repair, the two that restart are a
/// majority and must still answer reads and apply ordinary writes.
#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn returning_voters_can_retire_a_dead_peer_and_keep_serving_both_survivors() {
    recover_pair("held_voters", Some(&["alpha", "beta", "gamma"]), Via::Leader);
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn returning_voters_can_use_applied_membership_without_a_list() {
    recover_pair("held_members", None, Via::Leader);
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn returning_voters_can_use_applied_membership_with_an_empty_list() {
    recover_pair("held_empty", Some(&[]), Via::Laptop);
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn returning_voters_can_relay_a_signed_removal_through_a_follower() {
    recover_pair("held_follower", Some(&["alpha", "beta", "gamma"]), Via::Follower);
}

enum Via {
    Leader,
    Follower,
    Laptop,
}

fn recover_pair(test: &str, listed: Option<&[&str]>, via: Via) {
    let relay = !matches!(via, Via::Leader);
    let remote = matches!(via, Via::Laptop);
    require_e2e();
    let (mut alpha, mut beta, mut gamma, id, key) = three_with_admin(test);
    let status = |node: &Node| node.kith(&["node", "status"]);
    let current = |node: &Node| {
        let (rc, _, err) = status(node);
        rc == 0 && !err.contains("not current")
    };
    // (The access history's.)
    in_format(&[&alpha, &beta, &gamma], 7);
    let cluster = |voters: &[&str]| {
        serde_json::json!([{"apiVersion":"kith.dev/v1","kind":"Cluster",
        "metadata":{"name":"home"}, "spec":{"adminKey":key, "signing":"required", "voters":voters}}])
    };
    let apply = |n: &Node, nonce, body: serde_json::Value| as_admin(n, &id, "/v1/apply", nonce, &body.to_string()).0;
    let laptop = alpha.dir.join("laptop");
    if remote {
        std::fs::create_dir(&laptop).unwrap();
        alpha.ok(&["identity", "cert", "alice", "--out", "laptop"]);
        wait_for("the laptop identity on each replica", || {
            [&alpha, &beta, &gamma]
                .iter()
                .all(|n| n.kith(&["get", "identity/alice", "-o", "json"]).1.contains("publicKey"))
        });
    }
    let mut initial = cluster(listed.unwrap_or_default());
    if listed.is_none() {
        initial[0]["spec"].as_object_mut().unwrap().remove("voters");
    }
    assert_eq!(apply(&alpha, 1, initial), "200");
    let pins = |node: &Node| node.dir.join("state/continuity.json");
    wait_for("all voters to confirm the access history", || {
        [&alpha, &beta, &gamma].iter().all(|n| pins(n).is_file() && current(n))
    });
    // With exactly the same membership and endpoints, successful comparison
    // must still repair a file that exists but could not be read on startup.
    let repair = !relay && listed.is_some_and(|members| !members.is_empty());
    if repair {
        let saved = std::fs::read(pins(&beta)).unwrap();
        beta.stop();
        std::fs::write(pins(&beta), b"broken").unwrap();
        beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
        wait_for("the restarted voter to confirm unchanged pins", || current(&beta));
        assert_eq!(std::fs::read(pins(&beta)).unwrap(), saved);
    }
    let reported = |from: &Node, who: &str| {
        let (rc, out, _) = from.kith(&["get", "node", "-o", "json"]);
        if rc != 0 {
            return None;
        }
        let nodes: serde_json::Value = serde_json::from_str(&out).ok()?;
        nodes.as_array()?.iter().find(|n| n["metadata"]["name"] == who)?["status"]["accessUnconfirmed"].as_bool()
    };
    gamma.stop();
    beta.stop();
    alpha.stop();
    // Reconstruct one replica's missing pins from the applied membership.
    std::fs::remove_file(pins(&alpha)).unwrap();
    if repair {
        std::fs::write(pins(&beta), b"broken").unwrap();
    }
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    beta.child = Node::spawn(&beta.dir, "beta", beta.port, &[]);
    wait_for("both survivors to elect a leader", || {
        [&alpha, &beta].iter().all(|n| {
            let line = status(n).1;
            line.contains("leader:    alpha") || line.contains("leader:    beta")
        })
    });
    for (i, node) in [&alpha, &beta].into_iter().enumerate() {
        let (rc, read, _) = node.kith(&["get", "cluster/home", "-o", "json"]);
        assert_eq!(rc, 0, "a surviving voter must keep serving reads");
        assert!(read.contains("required"));
        let name = format!("survivor-{i}");
        let ordinary = serde_json::json!([{"apiVersion":"kith.dev/v1", "kind":"ConfigMap",
            "metadata":{"name":name}, "spec":{"data":{"key":"live"}}}]);
        assert_eq!(apply(node, 11 + i as u32, ordinary), "200");
        wait_for("both survivors to read each ordinary write", || {
            [&alpha, &beta].iter().all(|n| {
                n.kith(&["get", &format!("configmap/{name}"), "-o", "json"])
                    .1
                    .contains("live")
            })
        });
    }
    wait_for("both survivors to report the missing voter", || {
        [&alpha, &beta].iter().all(|node| {
            let (rc, _, why) = status(node);
            rc == 0 && why.contains("not current") && why.contains("gamma")
        })
    });
    wait_for("both machines to see the other voter's warning", || {
        reported(&alpha, "beta") == Some(true) && reported(&beta, "alpha") == Some(true)
    });
    if repair {
        assert_eq!(
            std::fs::read(pins(&beta)).unwrap(),
            b"broken",
            "no repair without agreement"
        );
    }
    let leader = if status(&alpha).1.contains("leader:    alpha") {
        &alpha
    } else {
        &beta
    };
    let via = if relay {
        if std::ptr::eq(leader, &alpha) { &beta } else { &alpha }
    } else {
        leader
    };
    let remaining = cluster(&["alpha", "beta"]);
    if remote {
        // The same TLS Identity and admin signature a laptop supplies.
        // Neither survivor needs a shell or local console approval.
        let request = |method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>| {
            let mut curl = Command::new("curl");
            curl.arg("--cert").arg(laptop.join("alice.crt"));
            curl.arg("--key").arg(laptop.join("alice.key"));
            ask(curl, method, &format!("https://{}{path}", via.address()), headers, body)
        };
        let (code, said) = request("GET", "/v1/signing", &[], None);
        assert_eq!(code, "200");
        let status: serde_json::Value = serde_json::from_str(&said).unwrap();
        assert_eq!(status["current"], false);
        assert_eq!(status["signing"], "required");
        let body = remaining.to_string();
        let path = "/v1/apply";
        let (code, _) = request("POST", path, &[], Some(&body));
        assert_eq!(code, "403");
        let header = signed_by_admin(&id, "*", "POST", path, body.as_bytes(), 4);
        assert_eq!(
            request("POST", path, &[("x-kith-signed", &header)], Some(&body)).0,
            "200"
        );
    } else {
        assert_eq!(apply(via, 4, remaining), "200");
    }
    wait_for("both survivors to confirm the reduced list", || {
        [&alpha, &beta]
            .iter()
            .all(|node| current(node) && status(node).1.lines().any(|line| line == "voters:    alpha, beta"))
    });
    wait_for("each machine to see the other voter clear its warning", || {
        reported(&alpha, "beta") == Some(false) && reported(&beta, "alpha") == Some(false)
    });
    let mut after = cluster(&["alpha", "beta"]);
    after[0]["metadata"]["annotations"] = serde_json::json!({"checked":"after"});
    assert_eq!(apply(leader, 5, after), "200");
    wait_for("an ordinary signed write after the return", || {
        [&alpha, &beta]
            .iter()
            .all(|n| n.kith(&["get", "cluster/home", "-o", "json"]).1.contains("checked"))
    });
}

#[cfg_attr(not(kith_e2e), ignore = "set KITH_E2E=1")]
#[test]
fn voters_stay_available_when_only_the_leader_was_lost() {
    require_e2e();
    let (alpha, beta, gamma, id, key) = three_with_admin("online_majority");
    let signing = serde_json::json!([{ "apiVersion":"kith.dev/v1","kind":"Cluster","metadata":{"name":"home"},
        "spec":{"adminKey":key,"signing":"required","voters":["alpha","beta","gamma"]} }])
    .to_string();
    assert_eq!(as_admin(&alpha, &id, "/v1/apply", 1, &signing).0, "200");
    let status = |node: &Node| node.kith(&["node", "status"]);
    wait_for("all three to compare before losing the leader", || {
        [&alpha, &beta, &gamma].iter().all(|n| {
            let (rc, _, err) = status(n);
            n.dir.join("state/continuity.json").is_file() && rc == 0 && !err.contains("not current")
        })
    });
    let [mut leader, one, other] = leader_first([alpha, beta, gamma]);
    leader.child.kill().unwrap();
    leader.child.wait().unwrap();
    // (The surviving pair elects another.)
    leads_of(&[&one, &other]);
    wait_for("both online voters to serve without the former leader", || {
        [&one, &other].iter().all(|n| {
            let (rc, _, err) = status(n);
            rc == 0 && !err.contains("not current")
        })
    });
    for (i, node) in [&one, &other].into_iter().enumerate() {
        let name = format!("online-{i}");
        let body=serde_json::json!([{"apiVersion":"kith.dev/v1","kind":"ConfigMap","metadata":{"name":name},"spec":{"data":{"tick":"one"}}}]).to_string();
        assert_eq!(as_admin(node, &id, "/v1/apply", 2 + i as u32, &body).0, "200");
        wait_for("both survivors to show the new write", || {
            [&one, &other]
                .iter()
                .all(|n| n.kith(&["get", &format!("configmap/{name}")]).0 == 0)
        });
    }
}

/// The admin signs the operation only. The Node it affects is the one in
/// each replica's own store. Runs on three local nodes and pulls no images.
#[test]
fn signed_drain_and_undrain_through_a_follower_survive_a_restart() {
    signed_drain_through_a_follower("signed_drain", false);
}

#[test]
fn signed_drain_from_a_laptop_through_a_follower_survives_a_restart() {
    signed_drain_through_a_follower("signed_drain_tls", true);
}

fn signed_drain_through_a_follower(test: &str, remote: bool) {
    let (alpha, beta, gamma, id, key) = three_with_admin(test);
    // (The signed drain's.)
    in_format(&[&alpha, &beta, &gamma], 10);
    let laptop = alpha.dir.join("laptop");
    if remote {
        std::fs::create_dir(&laptop).unwrap();
        alpha.ok(&["identity", "cert", "alice", "--out", "laptop"]);
        alike(&[&alpha, &beta, &gamma], "identity/alice");
    }
    // Asked of one that follows, and it is the third that is drained and started again.
    let [leader, mut through, mut third] = leader_first([alpha, beta, gamma]);
    let drained = third.name();
    let required = serde_json::json!([{ "apiVersion":"kith.dev/v1","kind":"Cluster","metadata":{"name":"home"},
        "spec":{"adminKey":key,"signing":"required"} }])
    .to_string();
    assert_eq!(as_admin(&leader, &id, "/v1/apply", 1, &required).0, "200");
    alike(&[&leader, &through], "cluster/home");
    let shows = |node: &Node, so: bool| {
        let (rc, out, _) = node.kith(&["get", &format!("node/{drained}"), "-o", "json"]);
        rc == 0 && out.contains("kith.dev/drain") == so
    };
    let observe = |through: &Node, step: &str| {
        let mut curl = Command::new("curl");
        curl.current_dir(&through.dir).args(["--unix-socket", "kithd.sock"]);
        let url = format!("http://kithd/v1/drain/{drained}?for={step}");
        let (code, said) = ask(curl, "GET", &url, &[], None);
        assert_eq!(code, "200");
        let seen: serde_json::Value = serde_json::from_str(&said).unwrap();
        let version = &seen["version"];
        format!(
            "/v1/drain/{drained}?do={step}&revision={}&born={}",
            version["revision"], version["born"]
        )
    };
    // (Each with a nonce of its own: a signature is good once.)
    let nonce = std::cell::Cell::new(1);
    let change = |through: &Node, path: &str| {
        nonce.set(nonce.get() + 1);
        if !remote {
            return as_admin(through, &id, path, nonce.get(), "").0;
        }
        let mut curl = Command::new("curl");
        curl.arg("--cert").arg(laptop.join("alice.crt"));
        curl.arg("--key").arg(laptop.join("alice.key"));
        let url = format!("https://{}{path}", through.address());
        let header = signed_by_admin(&id, "*", "POST", path, b"", nonce.get());
        ask(curl, "POST", &url, &[("x-kith-signed", &header)], None).0
    };
    let again = |node: &Node| Node::spawn(&node.dir, &node.name(), node.port, &[]);
    let drain = while_it_follows(&mut through, &[&leader, &third], again, |through, time| {
        if time > 0 {
            assert_eq!(change(through, &observe(through, "undrain")), "200");
        }
        let drain = observe(through, "drain");
        assert_eq!(change(through, &drain), "200");
        drain
    });
    wait_for("every member to apply the signed drain", || {
        [&leader, &through, &third].iter().all(|n| shows(n, true))
    });
    third.stop();
    third.child = again(&third);
    wait_for("the restarted member to show the drain", || shows(&third, true));
    assert_eq!(change(&through, &drain), "409");
    let undrain = observe(&through, "undrain");
    assert_eq!(change(&through, &undrain), "200");
    wait_for("every member to remove the drain", || {
        [&leader, &through, &third].iter().all(|n| shows(n, false))
    });
    assert_eq!(change(&through, &drain), "409");
    assert_eq!(change(&through, &undrain), "409");
    assert!([&leader, &through, &third].iter().all(|n| shows(n, false)));
}

/// The signing key never has to be sent to the voter, nor does the restore
/// key. Exercise the same TLS route the admin uses on a shell-less machine.
#[test]
fn store_copy_three_voters_under_required_signing() {
    use std::os::unix::fs::PermissionsExt;
    let (a, b, c, id, key) = three_with_admin("store_copy");
    let voters = [("alpha", &a), ("beta", &b), ("gamma", &c)];
    let laptop = a.dir.join("laptop");
    std::fs::create_dir(&laptop).unwrap();
    a.ok(&["identity", "cert", "alice", "--out", "laptop"]);
    let daemon = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kithd"));
        cmd.current_dir(&laptop).env("TMPDIR", &laptop);
        cmd
    };
    let generated = daemon().args(["store-key", "private"]).output().unwrap();
    assert!(generated.status.success());
    let recipient = String::from_utf8(generated.stdout).unwrap().trim().to_owned();
    let inspect = |name: &str, digest: &str| {
        let out = daemon()
            .args(["verify-store", name, "--key", "private", "--sha256", digest])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let summary = String::from_utf8(out.stdout).unwrap();
        assert!(summary.contains("3 voters") && summary.contains("committed through"));
    };
    let body = serde_json::to_string(&recipient).unwrap();
    let download = |node: &Node, path: &str, nonce: Option<u32>| {
        let mut curl = Command::new("curl");
        curl.current_dir(&laptop).args([
            "--cert",
            "alice.crt",
            "--key",
            "alice.key",
            "--output",
            "answer",
            "--noproxy",
            "*",
        ]);
        let header = nonce.map(|n| signed_by_admin(&id, "*", "POST", path, body.as_bytes(), n));
        let headers = header.as_deref().map(|s| [("x-kith-signed", s)]);
        ask(
            curl,
            "POST",
            &format!("https://{}{path}", node.address()),
            headers.as_ref().map_or(&[][..], |h| h.as_slice()),
            Some(&body),
        )
        .0
    };
    // On an open cluster the local admin can ask unsigned. A laptop still needs both credentials.
    assert_eq!(download(&a, "/v1/store/backup/alpha", None), "403");
    assert_eq!(download(&a, "/v1/store/backup/alpha", Some(99)), "200");
    let local = a.ok(&[
        "store",
        "backup",
        "--node",
        "alpha",
        "--recipient",
        &recipient,
        "--output",
        "local",
    ]);
    let local_path = a.dir.join("local");
    assert_eq!(
        std::fs::metadata(&local_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    inspect(local_path.to_str().unwrap(), local.trim());
    assert_eq!(
        a.kith(&[
            "store",
            "backup",
            "--node",
            "alpha",
            "--recipient",
            &recipient,
            "--output",
            "local"
        ])
        .0,
        2
    );
    let cluster = serde_json::json!([{ "apiVersion":"kith.dev/v1","kind":"Cluster","metadata":{"name":"home"},
        "spec":{"adminKey":key,"signing":"required"}}])
    .to_string();
    assert_eq!(as_admin(&a, &id, "/v1/apply", 41, &cluster).0, "200");
    wait_for("all voters require signatures and know the laptop", || {
        voters.iter().all(|(_, node)| {
            node.kith(&["get", "cluster/home", "-o", "json"]).1.contains("required")
                && node
                    .kith(&["get", "identity/alice", "-o", "json"])
                    .1
                    .contains("publicKey")
        })
    });
    let public: Vec<_> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&recipient[i..i + 2], 16).unwrap())
        .collect();
    let fingerprint = ring::digest::digest(&ring::digest::SHA256, &public).as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    for (i, (name, node)) in voters.into_iter().enumerate() {
        let path = format!("/v1/store/backup/{name}");
        assert_eq!(download(node, &path, None), "403");
        assert_eq!(download(node, &path, Some(100 + i as u32)), "200");
        let response = std::fs::read(laptop.join("answer")).unwrap();
        let (line, bytes) = response.split_at(65);
        let digest = std::str::from_utf8(&line[..64]).unwrap();
        assert_eq!(line[64], b'\n');
        std::fs::write(laptop.join(name), bytes).unwrap();
        inspect(name, digest);
        let audit = std::fs::read_to_string(node.dir.join("state/audit.log")).unwrap();
        let seen = |ok: bool| {
            audit
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .any(|v| {
                    v["verb"] == "store-backup"
                        && v["ok"] == ok
                        && (!ok || (v["what"][2] == digest && v["what"][3] == fingerprint))
                })
        };
        assert!(seen(false) && seen(true));
        assert!(!audit.contains(&recipient));
    }
    assert_eq!(as_admin(&a, &id, "/v1/store/backup/beta", 105, &body).0, "403");
    assert!(
        !std::fs::read_dir(&laptop).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"kith-restore-"))
    );
}

/// `kithd store-key NAME` in `dir`: the public key of a recipient made up here.
fn recipient_in(dir: &Path, name: &str) -> String {
    let made = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(dir)
        .args(["store-key", name])
        .output()
        .unwrap();
    assert!(made.status.success());
    String::from_utf8(made.stdout).unwrap().trim().to_owned()
}

/// A copy of the CA asked at `node`'s own socket, of the node the path names, with `header` (none: unsigned):
/// the status, and what came (a sealed copy is no text).
fn ca_copy(node: &Node, path: &str, header: Option<&str>, body: &str) -> (String, Vec<u8>) {
    let mut curl = Command::new("curl");
    curl.current_dir(&node.dir)
        .args(["--unix-socket", "kithd.sock", "--output", "answer"]);
    let _ = std::fs::remove_file(node.dir.join("answer"));
    let headers: Vec<_> = header.map(|header| ("x-kith-signed", header)).into_iter().collect();
    let (code, _) = ask(curl, "POST", &format!("http://kithd{path}"), &headers, Some(body));
    (code, std::fs::read(node.dir.join("answer")).unwrap_or_default())
}

/// Saves what came as `dir`/`name`, without the digest before it: that digest.
fn save_copy(dir: &Path, name: &str, came: &[u8]) -> String {
    let (line, sealed) = came.split_at(65);
    std::fs::write(dir.join(name), sealed).unwrap();
    String::from_utf8(line[..64].to_vec()).unwrap()
}

/// `kithd verify-ca` of `dir`/`name`, as a copy of the CA of the cluster `id`, with the key in the file `key`:
/// whether it holds, and what it says.
fn verify_ca(dir: &Path, name: &str, key: &str, digest: &str, id: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kithd"))
        .current_dir(dir)
        .args(["verify-ca", name, "--key", key, "--sha256", digest, "--cluster", id])
        .output()
        .unwrap();
    let said = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    (out.status.success(), said)
}

/// The copy of the CA is given by the node that holds it alone, which need not lead, on the admin's signature
/// alone, and every node keeps a record that outlives the Cluster.
#[test]
fn a_ca_copy_is_given_by_its_holder_alone_and_recorded_on_every_node() {
    let (mut alpha, mut beta, mut gamma, id, key) = three_with_admin("ca_copy");
    let status = |node: &Node| -> serde_json::Value {
        let out = Command::new("curl")
            .current_dir(&node.dir)
            .args(["-s", "--unix-socket", "kithd.sock", "http://kithd/v1/cluster"])
            .output()
            .unwrap();
        serde_json::from_slice(&out.stdout).unwrap_or_default()
    };
    wait_for("the format of the record", || {
        status(&alpha)["storeFormat"].as_u64() >= Some(11)
    });
    // The holder follows: another node leads once it was away.
    alpha.stop();
    wait_for("another leader", || {
        status(&beta)["leader"].as_str().is_some_and(|name| name != "alpha")
    });
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("alpha to follow it", || {
        status(&alpha)["leader"].as_str().is_some_and(|name| name != "alpha")
    });

    let recipient = recipient_in(&alpha.dir, "recovery");
    let body = serde_json::to_string(&recipient).unwrap();
    let path = "/v1/ca/backup/alpha";
    let sign = |target: &str, path: &str, nonce| signed_by_admin(&id, target, "POST", path, body.as_bytes(), nonce);
    let refused = |node: &Node, path: &str, header: Option<&str>, body: &str, code: &str, why: &str| {
        let (got, said) = ca_copy(node, path, header, body);
        let said = String::from_utf8_lossy(&said);
        assert!(got == code && said.contains(why), "{path}: {got} {said}");
    };
    let copies = |node: &Node| status(node)["caCopies"].as_array().map_or(9, Vec::len);

    let alone = "on the admin's signature alone";
    refused(&alpha, path, None, &body, "403", alone);
    refused(
        &beta,
        path,
        Some(&sign("*", path, 900)),
        &body,
        "409",
        "node alpha holds the CA",
    );
    let of_beta = "/v1/ca/backup/beta";
    refused(
        &beta,
        of_beta,
        Some(&sign("*", of_beta, 901)),
        &body,
        "409",
        "node alpha holds the CA",
    );
    refused(
        &alpha,
        of_beta,
        Some(&sign("*", of_beta, 902)),
        &body,
        "409",
        "asked for the CA of beta",
    );
    refused(
        &alpha,
        path,
        Some(&sign("alpha", path, 903)),
        &body,
        "403",
        "signed for every node",
    );
    // Another recipient than the one signed for, another cluster's signature, and no key at all.
    let mallory = serde_json::to_string(&recipient_in(&alpha.dir, "mallory")).unwrap();
    refused(&alpha, path, Some(&sign("*", path, 904)), &mallory, "403", alone);
    let foreign = signed_by_admin(&"0".repeat(64), "*", "POST", path, body.as_bytes(), 905);
    refused(&alpha, path, Some(&foreign), &body, "403", alone);
    let none = serde_json::to_string(&"0".repeat(64)).unwrap();
    let header = signed_by_admin(&id, "*", "POST", path, none.as_bytes(), 906);
    refused(&alpha, path, Some(&header), &none, "400", "recipient public key");
    assert_eq!(
        [&alpha, &beta, &gamma].map(copies),
        [0; 3],
        "a refusal leaves no record"
    );
    assert!(beta.ok(&["node", "status"]).contains("CA copies: none"));

    let header = sign("*", path, 910);
    let (code, came) = ca_copy(&alpha, path, Some(&header), &body);
    assert_eq!(code, "200", "{}", String::from_utf8_lossy(&came));
    let digest = save_copy(&alpha.dir, "ca.copy", &came);
    let (good, said) = verify_ca(&alpha.dir, "ca.copy", "recovery", &digest, &id);
    assert!(good && said.contains(&id) && said.contains("from alpha"), "{said}");
    assert!(!verify_ca(&alpha.dir, "ca.copy", "mallory", &digest, &id).0);
    assert!(!verify_ca(&alpha.dir, "ca.copy", "recovery", &digest, &"0".repeat(64)).0);
    // The same request again is not another copy.
    refused(&alpha, path, Some(&header), &body, "403", alone);

    let nodes = [&alpha, &beta, &gamma];
    wait_for("each node's record of the copy", || {
        nodes
            .iter()
            .all(|node| copies(node) == 1 && node.console().matches("may have left node alpha").count() == 1)
    });
    for node in nodes {
        let said = node.ok(&["node", "status"]);
        assert!(said.contains("CA copies: 1") && said.contains(&digest), "{said}");
        assert!(said.contains(&format!("signed by admin key {}", &key[..16])), "{said}");
        let audit = std::fs::read_to_string(node.dir.join("state/audit.log")).unwrap();
        assert!(audit.contains("\"ca-copy\"") && audit.contains(&digest), "{audit}");
        assert!(
            node.ok(&["get", "cluster"])
                .contains("a copy of the CA's key may have left")
        );
    }

    // A status that somebody writes in the Cluster does not show, and the Cluster deleted takes nothing with it.
    let shown: serde_json::Value = serde_json::from_str(&beta.ok(&["get", "cluster/home", "-o", "json"])).unwrap();
    let shown = shown.get(0).unwrap_or(&shown);
    assert_eq!(shown["status"]["caCopies"][0]["digest"], digest, "{shown}");
    let gone = "/v1/resources/Cluster/home";
    let header = signed_by_admin(&id, "*", "DELETE", gone, b"", 920);
    let mut curl = Command::new("curl");
    curl.current_dir(&alpha.dir).args(["--unix-socket", "kithd.sock"]);
    let deleted = ask(
        curl,
        "DELETE",
        &format!("http://kithd{gone}"),
        &[("x-kith-signed", &header)],
        None,
    );
    assert_eq!(deleted.0, "200", "{}", deleted.1);
    refused(
        &alpha,
        path,
        Some(&sign("*", path, 921)),
        &body,
        "403",
        "kith admin key",
    );
    assert_eq!(nodes.map(copies), [1; 3]);

    // No majority to record it: no copy.
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    beta.stop();
    gamma.stop();
    let (code, came) = ca_copy(&alpha, path, Some(&sign("*", path, 930)), &body);
    let said = String::from_utf8_lossy(&came);
    assert!(code == "503" && said.contains("no copy was given"), "{code} {said}");

    // The key is on alpha's disk where it always was, and nowhere else: no log, audit, store or answer has it.
    let pki = alpha.dir.join("state/pki");
    let pem = std::fs::read_to_string(pki.join("ca.key")).unwrap();
    let secret = pem.lines().nth(1).unwrap();
    let test = alpha.dir.parent().unwrap();
    assert_eq!(files_with(test, secret), [pki.join("ca.key")]);
    // Nor its raw bytes: a PKCS#8 key has them after `INTEGER 1, OCTET STRING of 32`.
    use base64::Engine;
    let der: String = pem.lines().filter(|line| !line.starts_with('-')).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(der).unwrap();
    let at = der
        .windows(5)
        .position(|part| part == [2, 1, 1, 4, 32])
        .expect("a P-256 key")
        + 5;
    assert_eq!(files_with(test, &der[at..at + 32]), Vec::<PathBuf>::new());
}

/// The admin's signature is not enough where the node's own policy, which no API reaches, has `ca-copy` off.
#[test]
fn a_hardened_node_gives_a_ca_copy_only_where_its_policy_names_it() {
    use ring::signature::KeyPair;
    let policy = |words: &'static str| ["--node-policy", words];
    let mut alpha = Node::start("ca_copy_policy", "alpha", &policy("hardened"));
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let token = alpha.ok(&["node", "token"]);
    let id = token.trim().split('.').nth(2).unwrap().to_string();
    let key: String = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), &cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    wait_for("the format of the record", || {
        alpha.ok(&["node", "status"]).contains("store format: 11")
    });
    let recipient = recipient_in(&alpha.dir, "recovery");
    let body = serde_json::to_string(&recipient).unwrap();
    let path = "/v1/ca/backup/alpha";
    let sign = |nonce| signed_by_admin(&id, "*", "POST", path, body.as_bytes(), nonce);
    let (code, said) = ca_copy(&alpha, path, Some(&sign(1)), &body);
    let said = String::from_utf8_lossy(&said);
    assert!(code == "403" && said.contains("--node-policy ca-copy"), "{code} {said}");
    assert!(alpha.ok(&["node", "status"]).contains("CA copies: none"));

    // A second Cluster's key signs too, and both are named.
    assert_eq!(
        as_admin(&alpha, &id, "/v1/apply", 2, &serde_json::to_string(&[serde_json::json!({
            "apiVersion": "kith.dev/v1", "kind": "Cluster", "metadata": { "name": "second" }, "spec": { "adminKey": "cd".repeat(32) },
        })]).unwrap()).0,
        "200"
    );
    let (_, _, said) = alpha.kith(&["node", "status"]);
    assert!(
        said.contains("2 Clusters have an admin key") && said.contains("second (cdcdcdcdcdcdcdcd)"),
        "{said}"
    );
    assert!(alpha.ok(&["get", "cluster"]).contains("2 admin keys: home"));

    alpha.stop();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &policy("hardened,ca-copy"));
    wait_for("alpha to serve again", || {
        alpha.kith(&["node", "status"]).1.contains("leader:    alpha")
    });
    let (code, came) = ca_copy(&alpha, path, Some(&sign(3)), &body);
    assert_eq!(code, "200", "{}", String::from_utf8_lossy(&came));
    let digest = save_copy(&alpha.dir, "ca.copy", &came);
    assert!(verify_ca(&alpha.dir, "ca.copy", "recovery", &digest, &id).0);
}

/// The rehearsal, with made-up keys: the node that held the CA has lost it, and has it back from the copy alone.
/// The cluster is the same one: its id, and so the admin's key, the certificates it gave out, the signed entries
/// of its log, its local roots, and a node can join.
#[test]
fn a_ca_copy_brings_back_the_ca_of_the_same_cluster() {
    use ring::signature::KeyPair;
    let test = "ca_copy_back";
    let mut alpha = Node::start(test, "alpha", &[]);
    wait_for("alpha to list itself", || {
        alpha.kith(&["get", "node"]).0 == 0 && alpha.nodes().len() == 1
    });
    let id = alpha
        .ok(&["node", "token"])
        .trim()
        .split('.')
        .nth(2)
        .unwrap()
        .to_string();
    let key: String = admin_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let cluster =
        format!("apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: {{ name: home }}\nspec: {{ adminKey: {key} }}\n");
    std::fs::write(alpha.dir.join("cluster.yaml"), cluster).unwrap();
    alpha.ok(&["apply", "-f", "cluster.yaml"]);
    std::fs::create_dir(alpha.dir.join("alice")).unwrap();
    alpha.ok(&["identity", "cert", "alice", "--out", "alice"]);
    wait_for("the format of the record", || {
        alpha.ok(&["node", "status"]).contains("store format: 11")
    });
    let map = |name: &str| {
        serde_json::json!([{ "apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": { "name": name }, "spec": { "data": { "a": "b" } } }])
            .to_string()
    };
    assert_eq!(as_admin(&alpha, &id, "/v1/apply", 1, &map("before")).0, "200");
    let roots = [alpha.ok(&["ca", "export"]), alpha.ok(&["ca", "export", "--mdns"])];
    let recipient = recipient_in(&alpha.dir, "recovery");
    let body = serde_json::to_string(&recipient).unwrap();
    let path = "/v1/ca/backup/alpha";
    let header = signed_by_admin(&id, "*", "POST", path, body.as_bytes(), 2);
    let (code, came) = ca_copy(&alpha, path, Some(&header), &body);
    assert_eq!(code, "200", "{}", String::from_utf8_lossy(&came));
    let digest = save_copy(&alpha.dir, "ca.copy", &came);
    let (good, said) = verify_ca(&alpha.dir, "ca.copy", "recovery", &digest, &id);
    assert!(good && said.contains("inside: ca.key, lan.key, lan-ca.key"), "{said}");
    alpha.stop();

    // A new directory: the store and the node's own identity of the old one, and of the CA what the copy has.
    let (old, new) = (alpha.dir.join("state"), alpha.dir.join("restored"));
    let pki = new.join("pki");
    std::fs::create_dir_all(&pki).unwrap();
    let copied = Command::new("cp")
        .arg("-r")
        .arg(old.join("raft"))
        .arg(&new)
        .status()
        .unwrap();
    assert!(copied.success());
    for file in ["name", "node.key", "node.crt"] {
        std::fs::copy(old.join("pki").join(file), pki.join(file)).unwrap();
    }
    let secret: [u8; 32] = std::fs::read(alpha.dir.join("recovery")).unwrap().try_into().unwrap();
    let clear = crypto_box::SecretKey::from_bytes(secret).unseal(&came[65..]).unwrap();
    let clear = String::from_utf8(clear).unwrap();
    let mut rest = clear
        .strip_prefix(&format!("kith ca 1\n{id}\nalpha\n"))
        .expect("the format");
    while let Some((line, after)) = rest.split_once('\n') {
        let (name, length) = line.split_once(' ').unwrap();
        let (text, after) = after.split_at(length.parse().unwrap());
        assert_eq!(
            text,
            std::fs::read_to_string(old.join("pki").join(name)).unwrap(),
            "{name}"
        );
        std::fs::write(pki.join(name), text).unwrap();
        rest = after;
    }
    std::fs::rename(&old, alpha.dir.join("lost")).unwrap();
    std::fs::rename(&new, &old).unwrap();

    let said_before = alpha.console().len();
    alpha.child = Node::spawn(&alpha.dir, "alpha", alpha.port, &[]);
    wait_for("the restored node to serve", || {
        alpha.kith(&["node", "status"]).1.contains("leader:    alpha")
    });
    let status = alpha.ok(&["node", "status"]);
    assert!(status.contains("CA copies: 1") && status.contains(&digest), "{status}");
    assert!(alpha.ok(&["get", "configmap/before"]).contains("before"));
    // The same passphrase's key, over a certificate the old CA gave: both hold.
    let mut curl = Command::new("curl");
    curl.current_dir(alpha.dir.join("alice"))
        .args(["--cert", "alice.crt", "--key", "alice.key"]);
    let body = map("after");
    let header = signed_by_admin(&id, "*", "POST", "/v1/apply", body.as_bytes(), 3);
    let url = format!("https://{}/v1/apply", alpha.address());
    let (code, said) = ask(curl, "POST", &url, &[("x-kith-signed", &header)], Some(&body));
    assert_eq!(code, "200", "{said}");
    assert_eq!(
        [alpha.ok(&["ca", "export"]), alpha.ok(&["ca", "export", "--mdns"])],
        roots
    );
    let token = alpha.ok(&["node", "token"]);
    assert_eq!(token.trim().split('.').nth(2), Some(id.as_str()));
    let beta = Node::start(test, "beta", &["--join", &alpha.address(), "--token", token.trim()]);
    wait_for("beta to join and have the store", || {
        beta.kith(&["get", "configmap/after"]).0 == 0 && beta.nodes().len() == 2
    });
    assert!(beta.ok(&["node", "status"]).contains("CA copies: 1"));
    let console = alpha.console();
    assert!(!console[said_before..].contains("refused: a signed entry"), "{console}");
}

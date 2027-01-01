//! Docker's containers as kith resources (T-1258): `docker run -d`, `ps`, `inspect`, `stop`, `start`,
//! `restart`, `kill`, `rm` and `wait` against them. A container is a Workload, or a Job when its
//! restart policy is `no` or `on-failure`, in namespace `docker`, labelled `kith.dev/docker=NAME`.
//! A created container is a Workload at zero replicas until it starts; a stopped one stays one.
//! Nothing here reads or writes kithd directly: the store is the seam (the CLI implements it).

use super::stream::{Carrier, Event, Input, Kind, LogFrom, Session, Writer};
use super::{Clocked, Reply, broken, container_id, hung_up, json_reply, message, sha256_hex};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use super::stream::LogChunk;

pub const NAMESPACE: &str = "docker";
pub const LABEL: &str = "kith.dev/docker";

/// The resources a container is made of, as their JSON documents (`apiVersion`, `kind`,
/// `metadata`, `spec`, `status`). `key` is "Kind/namespace/name".
pub trait Store: Send + Sync {
    /// A second Docker bridge can share a file store. Hold its separate lock for
    /// the whole mutation, including checks, any writes and rollback.
    fn mutation_lock(&self) -> std::io::Result<Option<std::fs::File>> {
        Ok(None)
    }

    /// The document at `key`, status included, or None.
    fn get(&self, key: &str) -> Result<Option<Value>, String>;
    /// Every document of `kind` in `namespace`.
    fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String>;
    /// Create the document, or replace the one with its key (its metadata and spec).
    fn apply(&self, doc: Value) -> Result<(), String>;
    /// Remove the document at `key`, if there is one.
    fn delete(&self, key: &str) -> Result<(), String>;
    /// The node a Volume made from a container is kept on (`kith docker serve --node`), or None.
    fn node(&self) -> Option<String> {
        None
    }
    /// What the container at `key` (its first unit, its first copy) wrote to stdout, or to stderr,
    /// from `from`: at most a chunk of it; empty when nothing more is written yet.
    fn logs(&self, key: &str, stderr: bool, from: LogFrom) -> Result<LogChunk, String> {
        let _ = (key, stderr, from);
        Err("this store keeps no logs".into())
    }
    /// Run `command` in the pod `pod`, with a terminal when `tty`, and with stdin when `stdin`.
    fn exec(&self, pod: &str, command: &[String], tty: bool, stdin: bool) -> Result<Session, String> {
        let _ = (pod, command, tty, stdin);
        Err("this store cannot run a command in a container".into())
    }
}

/// An exec the client made and may start, and what became of it.
struct Exec {
    container: String,
    pod: String,
    command: Vec<String>,
    tty: bool,
    stdin: bool,
    started: bool,
    exit: Option<i64>,
    /// A window size told before the command was running.
    size: Option<(u16, u16)>,
    /// The way to the running command, for the window.
    input: Option<mpsc::Sender<Input>>,
    /// The order it was created in: the oldest that never started is the first to go.
    made: u64,
}

/// The execs a front remembers at most (the ones that ended go first).
const MAX_EXECS: usize = 1024;

/// The container calls, answered from a store.
pub struct Containers {
    store: Box<dyn Store>,
    /// One change at a time (create, start, stop, remove): a name is checked and then taken.
    lock: Mutex<()>,
    execs: Mutex<HashMap<String, Exec>>,
    /// Recent deferred pulls by reference ID. The image list still describes only containers.
    pulls: Mutex<std::collections::VecDeque<String>>,
    made: AtomicU64,
}

impl Containers {
    pub fn new(store: Box<dyn Store>) -> Containers {
        Containers {
            store,
            lock: Mutex::new(()),
            execs: Mutex::new(HashMap::new()),
            pulls: Mutex::default(),
            made: AtomicU64::new(0),
        }
    }

    /// The reply to a container call, or None when the call is not one (the caller says 501).
    /// `gone` says whether the client has hung up: a `wait` stops looking when it has.
    pub(crate) fn route(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        gone: &mut dyn FnMut() -> bool,
    ) -> Option<Reply> {
        let kin = images::route(self, method, path, query)
            .or_else(|| volumes::route(self, method, path, query, body))
            .or_else(|| networks::route(self, method, path, query, body));
        if let Some(answer) = kin {
            return Some(answer.unwrap_or_else(|failed| failed));
        }
        let parts: Vec<&str> = path.split('/').collect();
        let answer = match (method, parts.as_slice()) {
            ("POST", ["", "containers", "create"]) => self.create(query, body),
            ("GET", ["", "containers", "json"]) => self.list(query),
            ("GET", ["", "containers", id, "json"]) => self.inspect(id),
            ("POST", ["", "containers", id, "wait"]) => self.wait(id, query, gone),
            // (Nothing here has a terminal of its own to resize: the main process runs without one.)
            ("POST", ["", "containers", id, "resize"]) => self.find(id).map(|_| empty(200)),
            ("POST", ["", "containers", id, "exec"]) => self.exec_create(id, body),
            ("POST", ["", "exec", id, "resize"]) => self.exec_resize(id, query),
            ("GET", ["", "exec", id, "json"]) => self.exec_inspect(id),
            ("POST", ["", "containers", id, action @ ("start" | "stop" | "restart" | "kill")]) => {
                self.act(id, action, query)
            }
            ("DELETE", ["", "containers", id]) => self.remove(id, query),
            _ => return None,
        };
        Some(answer.unwrap_or_else(|failed| failed))
    }

    /// The calls that answer with a stream (`logs`, `attach`, an exec's `start`) and so write to the
    /// connection themselves: None when the call is not one. `Ok` says the stream was written and
    /// the connection is done; `Err` is a reply to send in its place (nothing was written yet).
    pub(crate) fn stream(
        &self,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
        reader: &mut BufReader<Clocked>,
    ) -> Option<Result<(), Reply>> {
        let parts: Vec<&str> = path.split('/').collect();
        Some(match (method, parts.as_slice()) {
            ("GET", ["", "containers", id, "logs"]) => self.logs(id, query, reader),
            ("POST", ["", "containers", id, "attach"]) => self.attach(id, query, reader),
            ("POST", ["", "exec", id, "start"]) => self.exec_start(id, body, reader),
            // (The one `wait` that answers its head first: the client waits for the head before it starts the container.)
            ("POST", ["", "containers", id, "wait"]) if param(query, "condition") == Some("next-exit") => {
                self.wait_next(id, reader)
            }
            _ => return None,
        })
    }

    fn lock(&self) -> Result<(Option<std::fs::File>, MutexGuard<'_, ()>), Reply> {
        let held = self.lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let file = self.store.mutation_lock().map_err(|err| {
            if err.kind() == std::io::ErrorKind::WouldBlock {
                message(409, "kith: another Docker request is changing this store, try again")
            } else {
                store_failed(format!("locking the Docker store: {err}"))
            }
        })?;
        // Tuple fields drop in order. Close the file before waking the next local
        // request, or its try_lock can mistake this bridge for a competing one.
        Ok((file, held))
    }

    fn execs(&self) -> MutexGuard<'_, HashMap<String, Exec>> {
        self.execs.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get(&self, key: &str) -> Result<Option<Value>, Reply> {
        self.store.get(key).map_err(store_failed)
    }

    /// Apply `doc`. Its status and revision belong to the store, so neither is sent.
    fn put(&self, mut doc: Value) -> Result<(), String> {
        if let Some(object) = doc.as_object_mut() {
            object.remove("status");
        }
        if let Some(metadata) = doc["metadata"].as_object_mut() {
            metadata.remove("revision");
        }
        self.store.apply(doc)
    }

    /// Every container: the Workloads and Jobs of namespace `docker` that carry their own name as label.
    fn records(&self) -> Result<Vec<Value>, Reply> {
        let mut found = Vec::new();
        for kind in ["Workload", "Job"] {
            for doc in self.store.list(kind, NAMESPACE).map_err(store_failed)? {
                if ours(&doc).is_some() {
                    found.push(doc);
                }
            }
        }
        Ok(found)
    }

    /// The container named `id`, or whose ID starts with `id` (hex, and only one of them). A name
    /// is two single-key reads; only an ID prefix lists. Where both a Job and a Workload of that name
    /// are ours (a crash in the middle of a conversion), the Job is the one found: it is the one made
    /// last when a container starts, and the one `halt` takes away last.
    fn find(&self, id: &str) -> Result<Value, Reply> {
        for kind in ["Job", "Workload"] {
            if let Some(doc) = self.get(&key(kind, id))?.filter(|doc| ours(doc) == Some(id)) {
                return Ok(doc);
            }
        }
        let all = self.records()?;
        if let Some(doc) = all.iter().find(|doc| ours(doc) == Some(id)) {
            return Ok(doc.clone());
        }
        let hex = !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit());
        let matching: Vec<&Value> = all
            .iter()
            .filter(|doc| hex && ours(doc).is_some_and(|name| container_id(NAMESPACE, name).starts_with(id)))
            .collect();
        match matching.as_slice() {
            [doc] => Ok((*doc).clone()),
            [] => Err(message(404, format!("No such container: {id}"))),
            _ => Err(message(409, format!("multiple containers start with {id}"))),
        }
    }

    /// `POST /containers/create`: a Workload at zero replicas, labelled with its name.
    fn create(&self, query: &str, body: &[u8]) -> Out {
        let config: Value = if body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(body).map_err(|e| message(400, format!("kith: the create body is not JSON: {e}")))?
        };
        if config["Image"].as_str().unwrap_or("").is_empty() {
            return Err(message(400, "config.Image cannot be empty in the create config"));
        }
        let name = match param(query, "name") {
            Some(name) => {
                check_name("container", name, name)?;
                name.to_string()
            }
            None => generated_name(),
        };
        let host = &config["HostConfig"];
        refuse_host(host)?;
        refuse_streams(&config)?;
        refuse_config(&config)?;
        if set(&config["Volumes"]) {
            return Err(message(
                400,
                "kith: anonymous volumes are refused: name the volume in a bind, NAME:PATH",
            ));
        }
        let restart = restart_of(host)?;
        let retries = host["RestartPolicy"]["MaximumRetryCount"].as_u64().unwrap_or(0);
        let _held = self.lock()?;
        for kind in ["Workload", "Job"] {
            if self.get(&key(kind, &name))?.is_some() {
                return Err(message(
                    409,
                    format!("Conflict. The container name \"/{name}\" is already in use"),
                ));
            }
        }
        // What the create makes, in order; a failure takes back what it made (the Workload, a
        // Service, the Volumes it made), so no half of a container is left.
        let mut made = Vec::new();
        if let Err(failed) = self.make(&config, &name, restart, retries, &mut made) {
            for at in &made {
                let _ = self.store.delete(at);
            }
            return Err(failed);
        }
        Ok(json_reply(
            201,
            json!({"Id": container_id(NAMESPACE, &name), "Warnings": []}).to_string(),
        ))
    }

    /// What a create makes, in order: the Workload at zero replicas, then its Service when it
    /// publishes ports. Each key goes in `made` before it is written, so a failure takes it back.
    fn make(
        &self,
        config: &Value,
        name: &str,
        restart: &str,
        retries: u64,
        made: &mut Vec<String>,
    ) -> Result<(), Reply> {
        // A Service that is not the container's is not written over (put would replace it, and a
        // rollback would delete it).
        let service = service_of(config, name)?;
        if service.is_some() && self.get(&key("Service", name))?.is_some_and(|doc| ours(&doc).is_none()) {
            return Err(message(
                409,
                format!("kith: a Service named {name} is not the container's: it is kept"),
            ));
        }
        let mut container = container_of(config, name)?;
        let mut own = vec![
            (ANN_STATE, "created".to_string()),
            (ANN_RESTART, restart.to_string()),
            (ANN_RETRIES, retries.to_string()),
            (ANN_CREATED, now().to_string()),
        ];
        let named_network = self.join_networks(config, &mut own)?;
        let mounts = self.bind_mounts(&config["HostConfig"]["Binds"], made)?;
        if !mounts.is_empty() {
            container["volumeMounts"] = Value::Array(mounts);
            // The spelling of the Docker volume name cannot be recovered from the kith key.
            own.push((ANN_BINDS, config["HostConfig"]["Binds"].to_string()));
        }
        if config["Tty"].as_bool() == Some(true) {
            own.push((ANN_TTY, "1".to_string()));
        }
        let mut labels = labels_of(config, LABEL, name);
        images::label_reference(config, &mut labels);
        // The Volumes this container mounts, read before the template takes the container.
        let mounted: Vec<String> = container["volumeMounts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|mount| mount["volume"].as_str().map(str::to_string))
            .collect();
        let mut template = template(container, "always");
        if named_network {
            template["pod"] = json!(true);
        }
        let doc = resource(
            "Workload",
            name,
            labels,
            annotations(&own),
            json!({"replicas": 0, "template": template}),
        );
        made.push(key("Workload", name));
        self.put(doc).map_err(|e| message(400, e))?;
        if let Some(service) = service {
            made.push(key("Service", name));
            self.put(service).map_err(|e| message(400, e))?;
        }
        // A Volume removed between its check and this write is gone before the Workload is
        // there: the create takes back what it made, so no container mounts a Volume that is not.
        for volume in &mounted {
            if self.get(&key("Volume", volume))?.is_none() {
                return Err(message(
                    409,
                    format!("kith: volume {volume} was removed while the container was made"),
                ));
            }
        }
        Ok(())
    }

    /// `GET /containers/json`: the running ones, or all with `all=1`.
    fn list(&self, query: &str) -> Out {
        let filter = ListFilter::parse(query)?;
        let all = flag(query, "all");
        // `-l` and `-n N`: the newest N containers, stopped or not, newest first (`limit` 0 or less
        // is no limit). Without one, the running ones (or all with `all`).
        let limit = match param(query, "limit") {
            None => 0,
            Some(limit) => limit
                .parse::<i64>()
                .map_err(|_| message(400, format!("kith: limit {limit} is not a number")))?,
        };
        let mut found: Vec<Value> = self
            .records()?
            .into_iter()
            .filter(|doc| filter.matches(name_of(doc), &doc["metadata"]["labels"]))
            .collect();
        if limit > 0 {
            found.sort_by_key(|doc| std::cmp::Reverse(created(doc)));
            found.truncate(limit as usize);
        } else {
            found.retain(|doc| all || state(doc).running);
        }
        let items: Vec<Value> = found.iter().map(list_item).collect();
        Ok(json_reply(200, Value::Array(items).to_string()))
    }

    /// `GET /containers/{id}/json`.
    fn inspect(&self, id: &str) -> Out {
        let doc = self.find(id)?;
        Ok(json_reply(200, inspect_json(&doc).to_string()))
    }

    /// `POST /containers/{id}/wait`: blocks until the container is not running, as Docker's does.
    fn wait(&self, id: &str, query: &str, gone: &mut dyn FnMut() -> bool) -> Out {
        if param(query, "condition") == Some("removed") {
            return Err(message(
                501,
                "kith: waiting for a container to be removed is not supported",
            ));
        }
        let name = name_of(&self.find(id)?).to_string();
        let code = self.exit_of(&name, None, gone)?;
        Ok(json_reply(200, wait_json(code)))
    }

    /// The code `name` stops with: once it is not running, and, with `after`, has been started since
    /// that many starts. A container removed meanwhile stopped with 137 (removed with force).
    fn exit_of(&self, name: &str, after: Option<u64>, gone: &mut dyn FnMut() -> bool) -> Result<i64, Reply> {
        // (A read that fails is tried again, as `follow` tries: kithd restarting or dropping one
        // request is no reason to end a wait of an hour. Reads failing in a row end it.)
        let mut failures = 0;
        loop {
            if gone() {
                return Err(message(499, "kith: the client hung up"));
            }
            let doc = match self.find(name) {
                Ok(doc) => {
                    failures = 0;
                    doc
                }
                Err(not_found) if not_found.status == 404 => return Ok(137),
                Err(other) => {
                    failures += 1;
                    if failures >= EXIT_READ_FAILURES {
                        return Err(other);
                    }
                    std::thread::sleep(WAIT_POLL);
                    continue;
                }
            };
            let st = state(&doc);
            if !st.running && after.is_none_or(|n| starts(&doc) > n) {
                return Ok(st.exit);
            }
            std::thread::sleep(WAIT_POLL);
        }
    }

    /// `start`, `stop`, `restart` and `kill`. 304 when there was nothing to do.
    fn act(&self, id: &str, action: &str, query: &str) -> Out {
        let _held = self.lock()?;
        let doc = self.find(id)?;
        let name = name_of(&doc).to_string();
        let changed = match action {
            "start" => self.start(doc)?,
            "stop" => self.halt(&doc, 143)?,
            "kill" => {
                if !state(&doc).running {
                    return Err(message(409, format!("Container {name} is not running")));
                }
                // (Before anything is written: a signal that does not stop is refused, not taken as one.)
                let code = signal_exit(query)?;
                self.halt(&doc, code)?
            }
            // (The route passes only these four actions: this is restart.)
            _ => {
                self.halt(&doc, 143)?;
                self.start(self.find(&name)?)?
            }
        };
        Ok(empty(if changed { 204 } else { 304 }))
    }

    /// `DELETE /containers/{id}`: a running container goes only with `force=1`.
    fn remove(&self, id: &str, query: &str) -> Out {
        let _held = self.lock()?;
        let doc = self.find(id)?;
        let name = name_of(&doc).to_string();
        if state(&doc).running {
            if !flag(query, "force") {
                return Err(message(
                    409,
                    format!(
                        "You cannot remove a running container {name}. Stop the container before attempting removal or force remove"
                    ),
                ));
            }
            self.halt(&doc, 137)?;
        }
        // (All kinds: after a crash in a conversion, both may be ours, and neither is left behind.)
        for kind in ["Job", "Workload", "Service"] {
            let at = key(kind, &name);
            if self.get(&at)?.is_some_and(|doc| ours(&doc).is_some()) {
                self.store.delete(&at).map_err(store_failed)?;
            }
        }
        if let Some(image) = doc["spec"]["template"]["containers"][0]["image"].as_str() {
            self.forget_pull(image);
        }
        Ok(empty(204))
    }

    /// Start a container: a Workload goes to one replica; a parked Job is made; a finished Job runs
    /// again. False: it was running already.
    fn start(&self, doc: Value) -> Result<bool, Reply> {
        if state(&doc).running {
            return Ok(false);
        }
        let mut doc = doc;
        let count = (starts(&doc) + 1).to_string();
        if doc["kind"] == "Job" {
            // (The start is the new Job's alone: the Workload parked while it is replaced keeps the count
            // it had, so nothing reads the container as started before the new Job is there.)
            let from = doc.clone();
            set_annotation(&mut doc, ANN_STARTS, &count);
            self.restart_job(&from, doc)?;
            return Ok(true);
        }
        set_annotation(&mut doc, ANN_STARTS, &count);
        if is_job(annotation(&doc, ANN_RESTART)) {
            self.convert("Workload", job_from(&doc))?;
        } else {
            doc["spec"]["replicas"] = json!(1);
            unset_annotation(&mut doc, ANN_STATE);
            self.put(doc).map_err(store_failed)?;
        }
        Ok(true)
    }

    /// A finished Job runs again. An apply keeps a Job's old status, so the Job has to go and be made
    /// anew; the stopped Workload is made first and taken away last, so every step leaves a
    /// container, and a failure says which one is left.
    fn restart_job(&self, from: &Value, doc: Value) -> Result<(), Reply> {
        let name = name_of(from).to_string();
        let (job_key, parked_key) = (key("Job", &name), key("Workload", &name));
        let failed = |e: String, left: &str| {
            message(
                500,
                format!("kith: restarting {name} failed ({e}); it is left as {left}"),
            )
        };
        self.not_foreign(&parked_key)?;
        self.put(parked(from)).map_err(|e| failed(e, &job_key))?;
        // (Whatever is at the Job's key now must still be ours: it is read again before it goes.)
        self.not_foreign(&job_key)?;
        let both = format!("{job_key} and {parked_key}");
        self.store.delete(&job_key).map_err(|e| failed(e, &both))?;
        self.put(doc).map_err(|e| failed(e, &parked_key))?;
        self.store
            .delete(&parked_key)
            .map_err(|e| failed(e, &format!("{job_key}, running, with {parked_key} left over")))
    }

    /// Stop a running container with `exit` as its code. A Workload goes to zero replicas; a Job is
    /// taken away and parked as a Workload, so it stays listed and can start again. False: it was
    /// not running.
    fn halt(&self, doc: &Value, exit: i64) -> Result<bool, Reply> {
        if !state(doc).running {
            return Ok(false);
        }
        let mut doc = doc.clone();
        let job = doc["kind"] == "Job";
        if job {
            doc = parked(&doc);
        }
        doc["spec"]["replicas"] = json!(0);
        set_annotation(&mut doc, ANN_EXIT, &exit.to_string());
        if job {
            self.convert("Job", doc)?;
        } else {
            self.put(doc).map_err(store_failed)?;
        }
        Ok(true)
    }

    /// 409 when a resource that is not this front's is at `key`; absent or ours is fine. Every write
    /// that may land on a key the caller did not just read goes through this.
    fn not_foreign(&self, key: &str) -> Result<(), Reply> {
        if self.get(key)?.is_some_and(|there| ours(&there).is_none()) {
            return Err(message(
                409,
                format!("Conflict. {key} is not a container of this front: it is left as it is"),
            ));
        }
        Ok(())
    }

    /// Make `new` (a container of the other kind than the one at `old_kind`) and then take the old
    /// one away, so a failure in between leaves a container, not none. A resource at the new key that
    /// is not this front's is never written over (409).
    fn convert(&self, old_kind: &str, new: Value) -> Result<(), Reply> {
        let name = name_of(&new).to_string();
        let new_key = key(new["kind"].as_str().unwrap_or(""), &name);
        self.not_foreign(&new_key)?;
        self.put(new).map_err(store_failed)?;
        let old_key = key(old_kind, &name);
        if let Err(e) = self.store.delete(&old_key) {
            // A delete that went through with its reply lost leaves the old one gone: the new one
            // stays. Still there: the new one goes back. Unknown: both stay, and the error says so.
            match self.store.get(&old_key) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    let _ = self.store.delete(&new_key);
                    return Err(store_failed(e));
                }
                Err(read) => {
                    return Err(store_failed(format!(
                        "{e}; reading {old_key} then failed too ({read}): both are left"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// What a call answers: its reply, or the reply that says why not.
type Out = Result<Reply, Reply>;

mod images;
mod live;
mod networks;
mod volumes;

fn wait_json(code: i64) -> String {
    json!({"StatusCode": code, "Error": null}).to_string()
}

/// The annotations a container keeps for itself: its state while created, the code it stopped with,
/// when it was created (Unix seconds), its restart policy and its retries.
const ANN_STATE: &str = "kith.dev/docker-state";
const ANN_EXIT: &str = "kith.dev/docker-exit";
const ANN_CREATED: &str = "kith.dev/docker-created";
const ANN_RESTART: &str = "kith.dev/docker-restart";
const ANN_RETRIES: &str = "kith.dev/docker-retries";
/// How many times it was started (a `wait` for the next exit counts from the number it found), and
/// whether it was made with a terminal (`1`): what its streams look like to `docker logs`.
const ANN_STARTS: &str = "kith.dev/docker-starts";
const ANN_BINDS: &str = "kith.dev/docker-binds";
const ANN_TTY: &str = "kith.dev/docker-tty";
/// How often `wait` looks again.
const WAIT_POLL: Duration = Duration::from_millis(200);
/// Reads of a container's state that may fail in a row before a wait gives up (as `follow` does).
const EXIT_READ_FAILURES: u32 = 20;
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

fn store_failed(e: String) -> Reply {
    message(500, e)
}

fn empty(status: u16) -> Reply {
    Reply {
        status,
        content_type: "text/plain; charset=utf-8",
        body: Vec::new(),
    }
}

fn key(kind: &str, name: &str) -> String {
    format!("{kind}/{NAMESPACE}/{name}")
}

fn name_of(doc: &Value) -> &str {
    doc["metadata"]["name"].as_str().unwrap_or("")
}

/// The name of a container this front made: its label says so. Anything else is not one.
fn ours(doc: &Value) -> Option<&str> {
    let name = doc["metadata"]["name"].as_str()?;
    (doc["metadata"]["labels"][LABEL].as_str() == Some(name)).then_some(name)
}

fn annotation<'a>(doc: &'a Value, key: &str) -> &'a str {
    doc["metadata"]["annotations"][key].as_str().unwrap_or("")
}

fn set_annotation(doc: &mut Value, key: &str, value: &str) {
    doc["metadata"]["annotations"][key] = json!(value);
}

fn unset_annotation(doc: &mut Value, key: &str) {
    if let Some(annotations) = doc["metadata"]["annotations"].as_object_mut() {
        annotations.remove(key);
    }
}

fn annotations(pairs: &[(&str, String)]) -> Value {
    Value::Object(pairs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
}

fn resource(kind: &str, name: &str, labels: Value, annotations: Value, spec: Value) -> Value {
    json!({
        "apiVersion": "kith.dev/v1",
        "kind": kind,
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels, "annotations": annotations},
        "spec": spec,
    })
}

fn template(container: Value, restart_policy: &str) -> Value {
    json!({"containers": [container], "restartPolicy": restart_policy})
}

/// Docker sends either lists of values or objects whose enabled keys are the values.
#[derive(Default)]
struct ListFilter {
    labels: Vec<String>,
    names: Vec<String>,
}

impl ListFilter {
    fn parse(query: &str) -> Result<Self, Reply> {
        let Some(raw) = param(query, "filters").filter(|s| !s.is_empty()) else {
            return Ok(Self::default());
        };
        let invalid = || message(400, "kith: expected Docker name or label filters");
        let text = images::unescape(&raw.replace('+', " "));
        let filters = serde_json::from_str::<Value>(&text).map_err(|_| invalid())?;
        let mut filter = Self::default();
        for (key, values) in filters.as_object().ok_or_else(invalid)? {
            let selected = match key.as_str() {
                "label" => &mut filter.labels,
                "name" => &mut filter.names,
                _ => return Err(message(501, format!("kith: unsupported filter {key}"))),
            };
            match values {
                Value::Array(list) => {
                    for value in list {
                        selected.push(value.as_str().ok_or_else(invalid)?.to_owned());
                    }
                }
                Value::Object(map) => {
                    for (value, on) in map {
                        if on.as_bool().ok_or_else(invalid)? {
                            selected.push(value.clone());
                        }
                    }
                }
                _ => return Err(invalid()),
            }
        }
        Ok(filter)
    }

    fn matches(&self, name: &str, labels: &Value) -> bool {
        if !self.names.is_empty() && !self.names.iter().any(|part| name.contains(part)) {
            return false;
        }
        self.labels.iter().all(|test| match test.split_once('=') {
            Some((key, value)) => labels[key].as_str() == Some(value),
            None => labels.get(test).is_some(),
        })
    }
}

/// Keep the label which identifies the kith resource under the bridge's control.
fn labels_of(config: &Value, label: &str, name: &str) -> Value {
    let mut labels: Map<String, Value> = config["Labels"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), json!(v))))
        .collect();
    labels.insert(label.to_string(), json!(name));
    Value::Object(labels)
}

/// `no` and `on-failure` run as Jobs once started; the rest as Workloads.
fn is_job(restart: &str) -> bool {
    matches!(restart, "no" | "on-failure")
}

/// The restart policy of a Job's template, as kith names it.
fn job_policy(restart: &str) -> &'static str {
    match restart {
        "no" => "never",
        "on-failure" => "onFailure",
        _ => "always",
    }
}

fn restart_of(host: &Value) -> Result<&'static str, Reply> {
    match host["RestartPolicy"]["Name"].as_str().unwrap_or("") {
        "" | "no" => Ok("no"),
        "always" => Ok("always"),
        "unless-stopped" => Ok("unless-stopped"),
        "on-failure" => Ok("on-failure"),
        other => Err(message(
            400,
            format!("kith: restart policy {other} is not known: no, always, unless-stopped or on-failure"),
        )),
    }
}

/// The Workload a Job becomes when stopped, or when it is created: no replicas, its template kept.
fn parked(job: &Value) -> Value {
    let mut template = job["spec"]["template"].clone();
    template["restartPolicy"] = json!("always");
    let mut doc = job.clone();
    doc["kind"] = json!("Workload");
    doc["spec"] = json!({"replicas": 0, "template": template});
    // (The code the Job last ended with, which a Job's status holds and a Workload's annotation does.)
    set_annotation(&mut doc, ANN_EXIT, &state(job).exit.to_string());
    doc
}

/// The Job a parked Workload becomes when it starts: its template under the policy its restart
/// names, with the retries it was created with.
fn job_from(parked: &Value) -> Value {
    let restart = annotation(parked, ANN_RESTART);
    let mut template = parked["spec"]["template"].clone();
    template["restartPolicy"] = json!(job_policy(restart));
    let retries: u32 = annotation(parked, ANN_RETRIES).parse().unwrap_or(0);
    let mut spec = json!({"template": template});
    // A run with no restart policy is reported at its first failure: kithd's default would run it
    // three more times, so it is written as 0 retries.
    if restart == "no" {
        spec["retries"] = json!(0);
    } else if retries > 0 {
        spec["retries"] = json!(retries);
    }
    let mut doc = parked.clone();
    doc["kind"] = json!("Job");
    doc["spec"] = spec;
    unset_annotation(&mut doc, ANN_STATE);
    doc
}

/// The code `kill` stops with, for the signals that stop a container, as a shell reports them
/// (128 and the number): KILL (the default), TERM, INT and QUIT, with or without `SIG`, or by number.
/// Any other signal (HUP and USR1 reload a service, and kithd has no signal call) is refused with
/// 501, naming it: the container keeps running, and the caller is not told it stopped.
fn signal_exit(query: &str) -> Result<i64, Reply> {
    let named = param(query, "signal")
        .filter(|signal| !signal.is_empty())
        .unwrap_or("KILL");
    let upper = named.to_ascii_uppercase();
    let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
    match bare {
        "KILL" | "9" => Ok(137),
        "TERM" | "15" => Ok(143),
        "INT" | "2" => Ok(130),
        "QUIT" | "3" => Ok(131),
        _ => Err(message(
            501,
            format!("kith: kill with signal {named} is not supported: only KILL, TERM, INT and QUIT stop a container"),
        )),
    }
}

/// Where a container is: created and never started, running, or exited with its code.
struct State {
    status: &'static str,
    running: bool,
    exit: i64,
}

/// The code a failed Job ended with: a unit's `exitCode` when kithd reports units, else the one its
/// message names. kithd clears a finished Job's `containers` and keeps the code in `message` as
/// `run 0, main: exited with code 3` (crates/kithd/src/controller.rs). Mirrors `job_code` in
/// crates/kith-cli/src/launch.rs, which kith-docker cannot share; 1 when neither names one.
fn failed_code(status: &Value) -> i64 {
    let from_units = status["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|u| u["exitCode"].as_i64());
    from_units
        .or_else(|| {
            let (_, tail) = status["message"].as_str()?.split_once("exited with code ")?;
            let digits: String = tail
                .chars()
                .enumerate()
                .take_while(|(i, c)| c.is_ascii_digit() || (*i == 0 && *c == '-'))
                .map(|(_, c)| c)
                .collect();
            digits.parse().ok()
        })
        .unwrap_or(1)
}

fn state(doc: &Value) -> State {
    let exited = |exit| State {
        status: "exited",
        running: false,
        exit,
    };
    if doc["kind"] == "Job" {
        return match doc["status"]["state"].as_str() {
            Some("succeeded") => exited(0),
            Some("failed") => exited(failed_code(&doc["status"])),
            _ => State {
                status: "running",
                running: true,
                exit: 0,
            },
        };
    }
    if doc["spec"]["replicas"].as_u64().unwrap_or(1) > 0 {
        // The status says what the units are doing: every one waiting to start again or exited is
        // a restart in progress, which Docker counts as running too. (No status yet: just started.)
        let units = doc["status"]["containers"].as_array().filter(|u| !u.is_empty());
        let restarting = units.is_some_and(|u| {
            u.iter()
                .all(|u| matches!(u["state"].as_str(), Some("waiting" | "exited")))
        });
        return State {
            status: if restarting { "restarting" } else { "running" },
            running: true,
            exit: 0,
        };
    }
    if annotation(doc, ANN_STATE) == "created" {
        return State {
            status: "created",
            running: false,
            exit: 0,
        };
    }
    exited(annotation(doc, ANN_EXIT).parse().unwrap_or(0))
}

fn created(doc: &Value) -> i64 {
    annotation(doc, ANN_CREATED).parse().unwrap_or(0)
}

fn starts(doc: &Value) -> u64 {
    annotation(doc, ANN_STARTS).parse().unwrap_or(0)
}

fn retries(doc: &Value) -> u64 {
    annotation(doc, ANN_RETRIES).parse().unwrap_or(0)
}

/// The command as Docker lists it: the entrypoint, then the arguments.
fn argv(container: &Value) -> Vec<String> {
    container["command"]
        .as_array()
        .into_iter()
        .chain(container["args"].as_array())
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn list_item(doc: &Value) -> Value {
    let st = state(doc);
    let name = name_of(doc);
    let c = &doc["spec"]["template"]["containers"][0];
    let status = match st.status {
        "running" => "Up".to_string(),
        "restarting" => "Restarting".to_string(),
        "exited" => format!("Exited ({})", st.exit),
        _ => "Created".to_string(),
    };
    json!({
        "Id": container_id(NAMESPACE, name),
        "Names": [format!("/{name}")],
        "Image": c["image"],
        "ImageID": "",
        "Command": argv(c).join(" "),
        "Created": created(doc),
        "Ports": [],
        "Labels": doc["metadata"]["labels"],
        "State": st.status,
        "Status": status,
        "HostConfig": {"NetworkMode": networks::mode(doc)},
        "NetworkSettings": {"Networks": networks::settings(doc)},
        "Mounts": volumes::mounts_json(doc),
    })
}

fn inspect_json(doc: &Value) -> Value {
    let st = state(doc);
    let name = name_of(doc);
    let c = &doc["spec"]["template"]["containers"][0];
    let mut words = argv(c);
    let path = if words.is_empty() {
        String::new()
    } else {
        words.remove(0)
    };
    let started = if st.running {
        rfc3339(created(doc))
    } else {
        ZERO_TIME.to_string()
    };
    let env: Vec<String> = c["env"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            format!(
                "{}={}",
                e["name"].as_str().unwrap_or(""),
                e["value"].as_str().unwrap_or("")
            )
        })
        .collect();
    json!({
        "Id": container_id(NAMESPACE, name),
        "Created": rfc3339(created(doc)),
        "Path": path,
        "Args": words,
        "State": {
            "Status": st.status,
            "Running": st.running,
            "Paused": false,
            "Restarting": st.status == "restarting",
            "OOMKilled": false,
            "Dead": false,
            "Pid": 0,
            "ExitCode": st.exit,
            "Error": "",
            "StartedAt": started,
            "FinishedAt": ZERO_TIME,
        },
        "Image": c["image"],
        "Name": format!("/{name}"),
        "RestartCount": 0,
        "Config": {
            "Image": c["image"],
            "Cmd": c["args"],
            "Entrypoint": c["command"],
            "Env": env,
            "WorkingDir": c["workingDir"],
            "User": c["runAsUser"].as_u64().map(|u| u.to_string()).unwrap_or_default(),
            "Labels": doc["metadata"]["labels"],
            "Tty": annotation(doc, ANN_TTY) == "1",
            "OpenStdin": false,
            "AttachStdout": false,
            "AttachStderr": false,
        },
        "HostConfig": {
            "RestartPolicy": {"Name": annotation(doc, ANN_RESTART), "MaximumRetryCount": retries(doc)},
            "Privileged": false,
            "NetworkMode": networks::mode(doc),
            "Binds": volumes::binds(doc),
            "PortBindings": {},
        },
        "Mounts": volumes::mounts_json(doc),
        "NetworkSettings": {"Networks": networks::settings(doc)},
    })
}

/// The container a create body asks for, as kith's container: the entrypoint is `command`, the
/// command is `args`; environment and working directory as given; the user must be a number.
fn container_of(config: &Value, name: &str) -> Result<Value, Reply> {
    let mut c = Map::new();
    c.insert("name".into(), json!(name));
    c.insert("image".into(), config["Image"].clone());
    let entrypoint = string_list(&config["Entrypoint"], "Entrypoint")?;
    let command = string_list(&config["Cmd"], "Cmd")?;
    // `--entrypoint ""` arrives as [""], which Docker reads as "no entrypoint": the Cmd is then the
    // program itself, with no args (an args-only spec would bring the image's entrypoint back).
    if entrypoint.len() == 1 && entrypoint[0].is_empty() {
        if command.is_empty() {
            return Err(message(
                400,
                "kith: --entrypoint \"\" needs a command: the program to run",
            ));
        }
        c.insert("command".into(), json!(command));
    } else {
        if !entrypoint.is_empty() {
            c.insert("command".into(), json!(entrypoint));
        }
        if !command.is_empty() {
            c.insert("args".into(), json!(command));
        }
    }
    let env = env_of(&config["Env"])?;
    if !env.is_empty() {
        c.insert("env".into(), Value::Array(env));
    }
    if let Some(dir) = config["WorkingDir"].as_str().filter(|d| !d.is_empty()) {
        c.insert("workingDir".into(), json!(dir));
    }
    if let Some(user) = config["User"].as_str().filter(|u| !u.is_empty()) {
        let uid = user.split(':').next().unwrap_or("");
        let uid: u32 = uid
            .parse()
            .map_err(|_| message(400, format!("kith: user {user} must be a number, uid or uid:gid")))?;
        c.insert("runAsUser".into(), json!(uid));
    }
    let drop: Vec<String> = string_list(&config["HostConfig"]["CapDrop"], "CapDrop")?
        .into_iter()
        .map(|cap| {
            if cap.eq_ignore_ascii_case("all") {
                "all".to_string()
            } else {
                cap.to_ascii_uppercase()
            }
        })
        .collect();
    if !drop.is_empty() {
        c.insert("dropCapabilities".into(), json!(drop));
    }
    Ok(Value::Object(c))
}

/// The Service a create's `PortBindings` make: each published port a port of one Service that
/// selects the container by its name label. None when no port is published.
fn service_of(config: &Value, name: &str) -> Result<Option<Value>, Reply> {
    let mut ports = Vec::new();
    for (container_port, bindings) in config["HostConfig"]["PortBindings"].as_object().into_iter().flatten() {
        let (number, proto) = container_port
            .split_once('/')
            .unwrap_or((container_port.as_str(), "tcp"));
        let target: u16 = number
            .parse()
            .map_err(|_| message(400, format!("kith: port {container_port} is not a port number")))?;
        let protocol = match proto {
            "tcp" | "udp" => proto,
            other => {
                return Err(message(
                    501,
                    format!("kith: port protocol {other} is not supported yet: tcp and udp are"),
                ));
            }
        };
        for binding in bindings.as_array().into_iter().flatten() {
            let ip = match binding.get("HostIp") {
                None => "",
                Some(Value::String(ip)) => ip.as_str(),
                Some(_) => return Err(message(400, "kith: HostIp must be a string")),
            };
            if !matches!(ip, "" | "0.0.0.0") {
                return Err(message(
                    501,
                    format!(
                        "kith: a published port on the address {ip} is not supported yet: publish it on every address"
                    ),
                ));
            }
            let port: u16 = binding["HostPort"].as_str().unwrap_or("").parse().map_err(|_| {
                message(
                    501,
                    "kith: -p needs a host port, HOST:PORT: a port picked at random is not supported yet",
                )
            })?;
            ports.push(json!({"port": port, "targetPort": target, "protocol": protocol}));
        }
    }
    if ports.is_empty() {
        return Ok(None);
    }
    Ok(Some(resource(
        "Service",
        name,
        json!({LABEL: name}),
        annotations(&[]),
        json!({"selector": {LABEL: name}, "ports": ports}),
    )))
}

fn string_list(v: &Value, field: &str) -> Result<Vec<String>, Reply> {
    let refused = || message(400, format!("kith: {field} must be a list of strings"));
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(refused))
            .collect(),
        _ => Err(refused()),
    }
}

fn env_of(v: &Value) -> Result<Vec<Value>, Reply> {
    string_list(v, "Env")?
        .iter()
        .map(|entry| -> Result<Value, Reply> {
            let (name, value) = entry
                .split_once('=')
                .ok_or_else(|| message(400, format!("kith: env {entry} needs a value: NAME=VALUE")))?;
            Ok(json!({"name": name, "value": value}))
        })
        .collect()
}

/// The longest container name: a Workload's units are NAME-0, and a kith name is at most 63.
const MAX_NAME: usize = 61;

/// A container's name is a kith name: lowercase letters, digits, `-` and `.` (Docker's names, made
/// stricter: no capitals or `_`), at most MAX_NAME characters, starting and ending with a letter or digit.
fn check_name(kind: &str, original: &str, name: &str) -> Result<(), Reply> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.ends_with(|c: char| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(message(
            400,
            format!(
                "kith: invalid {kind} name ({original}): use lowercase letters, digits, - and ., starting and ending with a letter or digit, at most {MAX_NAME} characters"
            ),
        ))
    }
}

/// A name for a container created without one, as Docker makes one.
fn generated_name() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let (n, p) = (nanos.to_le_bytes(), std::process::id().to_le_bytes());
    format!("c-{}", &sha256_hex(&[&n[..], &p[..]])[..12])
}

/// A field that is set: true, a non-zero number, or a non-empty string, list or object.
fn set(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// What would let the container change the node or see more of it than kith gives it. Refused (400),
/// or not made yet (501).
fn refuse_host(host: &Value) -> Result<(), Reply> {
    for field in [
        "Privileged",
        "CapAdd",
        "SecurityOpt",
        "Devices",
        "DeviceRequests",
        "Sysctls",
        "Mounts",
        "GroupAdd",
        "VolumeDriver",
    ] {
        if set(&host[field]) {
            return Err(message(
                400,
                format!("kith: HostConfig.{field} is refused: it changes what the container may do on the node"),
            ));
        }
    }
    for field in ["PidMode", "IpcMode", "UsernsMode", "UTSMode", "CgroupnsMode"] {
        let mode = host[field].as_str().unwrap_or("");
        if !matches!(mode, "" | "default" | "private") {
            return Err(message(
                400,
                format!("kith: HostConfig.{field} is {mode}: refused, it shares the node's namespace"),
            ));
        }
    }
    let network = host["NetworkMode"].as_str().unwrap_or("");
    if network == "host" || network.starts_with("container:") {
        return Err(message(
            400,
            format!("kith: NetworkMode {network} is refused: it shares the node's network"),
        ));
    }
    if host.get("PublishAllPorts").is_some_and(|value| !value.is_boolean()) {
        return Err(message(400, "kith: HostConfig.PublishAllPorts must be a boolean"));
    }
    if host["PublishAllPorts"].as_bool() == Some(true) {
        return Err(message(
            400,
            "kith: HostConfig.PublishAllPorts is refused: it publishes every exposed port; name the ports with -p HOST:PORT",
        ));
    }
    let not_yet = [
        "Ulimits",
        "Tmpfs",
        "VolumesFrom",
        "ReadonlyRootfs",
        "Runtime",
        // Fields the mapping would otherwise drop without a word.
        "Dns",
        "DnsSearch",
        "DnsOptions",
        "ExtraHosts",
        "Links",
        "Init",
        "OomKillDisable",
        "CpusetCpus",
        "CpusetMems",
        "StorageOpt",
        "Isolation",
        "Cgroup",
    ]
    .iter()
    .any(|f| set(&host[*f]))
        || host["AutoRemove"].as_bool() == Some(true)
        || host["LogConfig"]["Type"]
            .as_str()
            .is_some_and(|t| !t.is_empty() && t != "json-file")
        || [
            "Memory",
            "MemorySwap",
            "MemoryReservation",
            "NanoCpus",
            "CpuShares",
            "CpuQuota",
            "CpuPeriod",
            "PidsLimit",
            "ShmSize",
            "BlkioWeight",
        ]
        .iter()
        .any(|f| host[*f].as_i64().is_some_and(|n| n > 0));
    if not_yet {
        return Err(message(
            501,
            "kith: ulimits, --rm, resource limits, DNS settings, extra hosts, links, init, log drivers, tmpfs, read-only roots and runtimes are not supported yet",
        ));
    }
    Ok(())
}

/// Create-body fields outside HostConfig that the mapping has no place for: refused, not dropped.
fn refuse_config(config: &Value) -> Result<(), Reply> {
    // `docker run -p` sends an ExposedPorts entry with each PortBindings entry; an exposed port
    // nothing publishes is not something kith can keep, so it is refused.
    let unpublished = config["ExposedPorts"]
        .as_object()
        .into_iter()
        .flatten()
        .any(|(port, _)| !set(&config["HostConfig"]["PortBindings"][port]));
    let ignored = unpublished
        || [
            "Hostname",
            "Domainname",
            "Healthcheck",
            "StopSignal",
            "Shell",
            "MacAddress",
        ]
        .iter()
        .any(|f| set(&config[*f]))
        || config["NetworkDisabled"].as_bool() == Some(true)
        || config["StopTimeout"].as_i64().is_some_and(|n| n > 0);
    if ignored {
        return Err(message(
            501,
            "kith: a hostname, exposed ports, a health check, a stop signal or timeout and a MAC address are not supported yet",
        ));
    }
    Ok(())
}

/// Output to the client is fine (`docker run`, `docker logs`); stdin to the container's main process
/// is not: kithd starts it with its input closed, and has no way to attach to one that runs.
fn refuse_streams(config: &Value) -> Result<(), Reply> {
    if ["AttachStdin", "OpenStdin"].iter().any(|f| set(&config[*f])) {
        return Err(message(
            501,
            "kith: stdin to a container's main process is not supported (kithd starts it with no input and cannot attach to it): leave out -i, or give a command its input with docker exec -i",
        ));
    }
    Ok(())
}

/// A query parameter's value (`key=value` among `&`s); a key with no `=` has none.
fn param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v))
}

/// A flag parameter: `1` or `true`.
fn flag(query: &str, key: &str) -> bool {
    matches!(param(query, key), Some("1" | "true"))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `secs` since the epoch as an RFC 3339 UTC time.
fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400) + 719_468;
    let rem = secs.rem_euclid(86_400);
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, atomic::AtomicBool};

    /// The store the tests look at: documents by "Kind/namespace/name".
    #[derive(Default, Clone)]
    struct MemStore(Arc<Mutex<BTreeMap<String, Value>>>);

    fn key_of(doc: &Value) -> String {
        format!(
            "{}/{}/{}",
            doc["kind"].as_str().unwrap_or(""),
            doc["metadata"]["namespace"].as_str().unwrap_or(""),
            doc["metadata"]["name"].as_str().unwrap_or("")
        )
    }

    impl Store for MemStore {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            let prefix = format!("{kind}/{namespace}/");
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(_, v)| v.clone())
                .collect())
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            self.0.lock().unwrap().insert(key_of(&doc), doc);
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
        fn node(&self) -> Option<String> {
            Some("node-a".into())
        }
    }

    /// A store that refuses the operations it is told to ("apply Job/docker/once", "delete
    /// Workload/docker/once") and logs the ones it took, in order.
    struct Failing {
        mem: MemStore,
        refuse: &'static [&'static str],
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Failing {
        fn refused(&self, op: &str, key: &str) -> Result<(), String> {
            let line = format!("{op} {key}");
            if self.refuse.contains(&line.as_str()) {
                return Err(format!("refused: {line}"));
            }
            self.log.lock().unwrap().push(line);
            Ok(())
        }
    }

    impl Store for Failing {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            self.mem.get(key)
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            self.mem.list(kind, namespace)
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            self.refused("apply", &key_of(&doc))?;
            self.mem.apply(doc)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            self.refused("delete", key)?;
            self.mem.delete(key)
        }
        fn node(&self) -> Option<String> {
            self.mem.node()
        }
    }

    fn failing(refuse: &'static [&'static str]) -> (MemStore, Arc<Mutex<Vec<String>>>, Containers) {
        let (mem, log) = (MemStore::default(), Arc::new(Mutex::new(Vec::new())));
        let store = Failing {
            mem: mem.clone(),
            refuse,
            log: log.clone(),
        };
        (mem, log, Containers::new(Box::new(store)))
    }

    /// One call as `docker` makes it: the status, and the body as JSON (Null when there is none).
    fn call(c: &Containers, method: &str, target: &str, body: &str) -> (u16, Value) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let reply = c
            .route(method, path, query, body.as_bytes(), &mut || false)
            .expect("the front answers this call");
        let json = if reply.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&reply.body).unwrap_or(Value::Null)
        };
        (reply.status, json)
    }

    fn fixture() -> (MemStore, Containers) {
        let mem = MemStore::default();
        let c = Containers::new(Box::new(mem.clone()));
        (mem, c)
    }

    const WEB: &str = r#"{"Image":"alpine","Cmd":["sleep","1"],"Labels":{"team":"a"},"HostConfig":{"RestartPolicy":{"Name":"always"}}}"#;

    #[test]
    fn a_create_body_is_a_workload_labelled_with_its_labels_kept() {
        let (mem, c) = fixture();
        let (status, reply) = call(&c, "POST", "/containers/create?name=web", WEB);
        assert_eq!(status, 201);
        assert_eq!(reply["Id"], json!(container_id(NAMESPACE, "web")));
        let w = mem.get("Workload/docker/web").unwrap().expect("a Workload named web");
        assert_eq!(w["metadata"]["labels"][LABEL], "web");
        assert_eq!(w["metadata"]["labels"]["team"], "a");
        assert_eq!(w["spec"]["replicas"], 0, "created, not started");
        assert_eq!(w["spec"]["template"]["containers"][0]["image"], "alpine");
        assert_eq!(w["spec"]["template"]["containers"][0]["args"], json!(["sleep", "1"]));
        assert_eq!(w["spec"]["template"]["restartPolicy"], "always");
    }

    #[test]
    fn restart_no_and_on_failure_run_as_jobs_once_started() {
        let (mem, c) = fixture();
        call(
            &c,
            "POST",
            "/containers/create?name=once",
            r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#,
        );
        assert!(
            mem.get("Job/docker/once").unwrap().is_none(),
            "a created container is not a Job yet"
        );
        assert_eq!(call(&c, "POST", "/containers/once/start", "").0, 204);
        let j = mem.get("Job/docker/once").unwrap().expect("a Job named once");
        assert_eq!(j["metadata"]["labels"][LABEL], "once");
        assert_eq!(j["spec"]["template"]["restartPolicy"], "never");
        assert_eq!(
            j["spec"]["retries"], 0,
            "run once: kithd's default of 3 would run it again"
        );
        assert!(
            mem.get("Workload/docker/once").unwrap().is_none(),
            "the parked Workload is gone"
        );

        call(
            &c,
            "POST",
            "/containers/create?name=retry",
            r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"on-failure","MaximumRetryCount":3}}}"#,
        );
        call(&c, "POST", "/containers/retry/start", "");
        let r = mem.get("Job/docker/retry").unwrap().expect("a Job named retry");
        assert_eq!(r["spec"]["template"]["restartPolicy"], "onFailure");
        assert_eq!(r["spec"]["retries"], 3);

        assert_eq!(call(&c, "POST", "/containers/retry/stop", "").0, 204);
        assert!(
            mem.get("Job/docker/retry").unwrap().is_none(),
            "a stopped Job is taken away"
        );
        let (_, inspect) = call(&c, "GET", "/containers/retry/json", "");
        assert_eq!(inspect["State"]["Status"], "exited");
        assert_eq!(inspect["State"]["ExitCode"], 143);
    }

    #[test]
    fn a_kind_change_never_writes_over_a_resource_that_is_not_ours() {
        let (mem, c) = fixture();
        call(
            &c,
            "POST",
            "/containers/create?name=once",
            r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#,
        );
        // Someone else's Job of that name (no kith.dev/docker label).
        let theirs = json!({"kind":"Job","metadata":{"name":"once","namespace":"docker"},"spec":{}});
        mem.apply(theirs.clone()).unwrap();
        let (status, reply) = call(&c, "POST", "/containers/once/start", "");
        assert_eq!(status, 409, "{reply}");
        assert_eq!(
            mem.get("Job/docker/once").unwrap(),
            Some(theirs),
            "their Job is as it was"
        );
        assert!(
            mem.get("Workload/docker/once").unwrap().is_some(),
            "the container is kept, not lost"
        );
    }

    #[test]
    fn a_name_fits_a_workloads_unit_names() {
        let (_mem, c) = fixture();
        let ok = "a".repeat(MAX_NAME);
        let (status, _) = call(&c, "POST", &format!("/containers/create?name={ok}"), WEB);
        assert_eq!(status, 201);
        let long = "a".repeat(MAX_NAME + 1);
        let (status, reply) = call(&c, "POST", &format!("/containers/create?name={long}"), WEB);
        assert_eq!(status, 400, "{reply}");
        assert!(reply["message"].as_str().unwrap().contains("at most 61"), "{reply}");
    }

    #[test]
    fn volumes_tmpfs_read_only_roots_and_runtimes_are_refused_not_dropped() {
        let (mem, c) = fixture();
        for body in [
            r#"{"Image":"alpine","HostConfig":{"Tmpfs":{"/tmp":""}}}"#,
            r#"{"Image":"alpine","HostConfig":{"VolumesFrom":["other"]}}"#,
            r#"{"Image":"alpine","HostConfig":{"ReadonlyRootfs":true}}"#,
            r#"{"Image":"alpine","HostConfig":{"Runtime":"runsc"}}"#,
        ] {
            let (status, reply) = call(&c, "POST", "/containers/create?name=x", body);
            assert_eq!(status, 501, "{body}: {reply}");
        }
        assert!(mem.0.lock().unwrap().is_empty(), "nothing was made");
    }

    #[test]
    fn fields_the_mapping_would_drop_are_refused_with_a_501() {
        let (mem, c) = fixture();
        for body in [
            r#"{"Image":"alpine","HostConfig":{"Dns":["1.1.1.1"]}}"#,
            r#"{"Image":"alpine","HostConfig":{"ExtraHosts":["a:1.2.3.4"]}}"#,
            r#"{"Image":"alpine","HostConfig":{"PidsLimit":10}}"#,
            r#"{"Image":"alpine","HostConfig":{"MemorySwap":1000}}"#,
            r#"{"Image":"alpine","HostConfig":{"LogConfig":{"Type":"syslog"}}}"#,
            r#"{"Image":"alpine","Hostname":"box"}"#,
            r#"{"Image":"alpine","ExposedPorts":{"80/tcp":{}}}"#,
            r#"{"Image":"alpine","Healthcheck":{"Test":["CMD","true"]}}"#,
            r#"{"Image":"alpine","StopSignal":"SIGINT"}"#,
        ] {
            let (status, reply) = call(&c, "POST", "/containers/create?name=x", body);
            assert_eq!(status, 501, "{body}: {reply}");
        }
        // What the docker CLI sends when nothing was asked for is not refused.
        let plain = r#"{"Image":"alpine","Hostname":"","ExposedPorts":null,"HostConfig":{"Dns":[],"MemorySwap":0,"PidsLimit":null,"LogConfig":{"Type":"","Config":{}},"Init":null}}"#;
        assert_eq!(call(&c, "POST", "/containers/create?name=x", plain).0, 201);
        assert_eq!(mem.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_finished_job_that_cannot_be_made_again_stays_a_stopped_container() {
        let (mem, _log, c) = failing(&["apply Job/docker/once"]);
        mem.apply(finished_job("once", 3)).unwrap();
        let (status, reply) = call(&c, "POST", "/containers/once/start", "");
        assert_eq!(status, 500);
        let said = reply["message"].as_str().unwrap();
        assert!(
            said.contains("Workload/docker/once"),
            "the error says what is left: {said}"
        );
        let (_, inspect) = call(&c, "GET", "/containers/once/json", "");
        assert_eq!(inspect["State"]["Status"], "exited", "the container is kept");
        assert_eq!(
            inspect["State"]["ExitCode"], 3,
            "with the code the Job had finished with"
        );
    }

    /// A finished Job of the front's, as a store keeps it.
    fn finished_job(name: &str, exit: i64) -> Value {
        json!({"apiVersion": "kith.dev/v1", "kind": "Job",
            "metadata": {"name": name, "namespace": "docker", "labels": {LABEL: name}},
            "spec": {"template": {"containers": [{"name": name, "image": "alpine"}], "restartPolicy": "never"}},
            "status": {"state": if exit == 0 { "succeeded" } else { "failed" }, "containers": [],
                "message": format!("run 0, {name}: exited with code {exit}")}})
    }

    #[test]
    fn a_job_restart_makes_the_stopped_workload_first_and_takes_it_away_last() {
        let (mem, log, c) = failing(&[]);
        mem.apply(finished_job("once", 0)).unwrap();
        assert_eq!(call(&c, "POST", "/containers/once/start", "").0, 204);
        assert_eq!(
            *log.lock().unwrap(),
            [
                "apply Workload/docker/once",
                "delete Job/docker/once",
                "apply Job/docker/once",
                "delete Workload/docker/once"
            ],
            "there is a container at every step"
        );
        assert!(mem.get("Workload/docker/once").unwrap().is_none());
        assert!(mem.get("Job/docker/once").unwrap().is_some());
    }

    #[test]
    fn a_job_restart_that_fails_at_any_step_keeps_the_container_and_names_where() {
        for (refused, left) in [
            ("apply Workload/docker/once", "Job/docker/once"),
            ("delete Job/docker/once", "Job/docker/once"),
            ("apply Job/docker/once", "Workload/docker/once"),
            ("delete Workload/docker/once", "Job/docker/once"),
        ] {
            let refuse: &'static [&'static str] = Box::leak(Box::new([refused]));
            let (mem, _log, c) = failing(refuse);
            mem.apply(finished_job("once", 0)).unwrap();
            let (status, reply) = call(&c, "POST", "/containers/once/start", "");
            assert_eq!(status, 500, "{refused}: {reply}");
            let said = reply["message"].as_str().unwrap();
            assert!(said.contains(refused), "{refused}: the error names the step: {said}");
            assert!(said.contains(left), "{refused}: the error names what is left: {said}");
            assert!(
                mem.get(left).unwrap().is_some(),
                "{refused}: {left} is still there: {:?}",
                mem.0.lock().unwrap().keys().collect::<Vec<_>>()
            );
            assert_eq!(call(&c, "GET", "/containers/once/json", "").0, 200, "{refused}");
        }
    }

    #[test]
    fn a_job_that_is_no_longer_ours_at_the_restart_is_not_deleted() {
        let (mem, c) = fixture();
        mem.apply(finished_job("once", 0)).unwrap();
        let mut theirs = finished_job("once", 0);
        theirs["metadata"]["labels"] = json!({});
        // The doc `start` was handed is ours; by the time it deletes, the Job at the key is not.
        let doc = mem.get("Job/docker/once").unwrap().unwrap();
        mem.apply(theirs.clone()).unwrap();
        let _held = c.lock().unwrap();
        let reply = c.start(doc).unwrap_err();
        assert_eq!(reply.status, 409);
        assert_eq!(
            mem.get("Job/docker/once").unwrap(),
            Some(theirs),
            "their Job is as it was"
        );
    }

    #[test]
    fn both_a_workload_and_a_job_of_ours_read_as_the_job_and_go_together() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=once", r#"{"Image":"alpine"}"#);
        // A crash between the two writes of a conversion leaves both.
        mem.apply(finished_job("once", 5)).unwrap();
        let (_, inspect) = call(&c, "GET", "/containers/once/json", "");
        assert_eq!(inspect["State"]["ExitCode"], 5, "the Job is the one that is read");
        assert_eq!(call(&c, "DELETE", "/containers/once", "").0, 204);
        assert!(mem.get("Job/docker/once").unwrap().is_none());
        assert!(mem.get("Workload/docker/once").unwrap().is_none());
        assert_eq!(call(&c, "GET", "/containers/once/json", "").0, 404);
    }

    #[test]
    fn a_wait_on_a_container_that_is_removed_meanwhile_answers_as_a_kill() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let mut polls = 0;
        let reply = c
            .route("POST", "/containers/web/wait", "", b"", &mut || {
                polls += 1;
                if polls == 2 {
                    mem.delete("Workload/docker/web").unwrap();
                }
                false
            })
            .expect("answered");
        assert_eq!(reply.status, 200);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body, json!({"StatusCode": 137, "Error": null}));
        // (Before the wait starts, a container that is not there is Docker's 404.)
        assert_eq!(call(&c, "POST", "/containers/web/wait", "").0, 404);
    }

    #[test]
    fn a_foreign_workload_survives_a_failing_job_restart_untouched() {
        let (mem, _log, c) = failing(&["apply Job/docker/once"]);
        let job = finished_job("once", 0);
        mem.apply(job.clone()).unwrap();
        let theirs = json!({"apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": {"name": "once", "namespace": "docker"},
            "spec": {"template": {"containers": [{"name": "once", "image": "nginx"}]}}});
        mem.apply(theirs.clone()).unwrap();
        let (status, reply) = call(&c, "POST", "/containers/once/start", "");
        assert_eq!(status, 409, "{reply}");
        assert_eq!(
            mem.get("Workload/docker/once").unwrap(),
            Some(theirs),
            "their Workload is as it was"
        );
        assert_eq!(
            mem.get("Job/docker/once").unwrap(),
            Some(job),
            "the store was left alone"
        );
    }

    #[test]
    fn a_wait_stops_when_the_client_has_hung_up() {
        let (_mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let mut polls = 0;
        let reply = c
            .route("POST", "/containers/web/wait", "", b"", &mut || {
                polls += 1;
                polls > 2
            })
            .expect("answered");
        assert_eq!(reply.status, 499);
        assert!(polls > 2, "it asked the client again and again");
    }

    #[test]
    fn a_workload_whose_units_are_all_waiting_or_exited_is_restarting() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let mut w = mem.get("Workload/docker/web").unwrap().unwrap();
        w["status"] = json!({"replicas":1,"containers":[{"name":"web-0","state":"running"}]});
        mem.apply(w.clone()).unwrap();
        let (_, inspect) = call(&c, "GET", "/containers/web/json", "");
        assert_eq!(inspect["State"]["Status"], "running");
        w["status"] = json!({"replicas":1,"containers":[{"name":"web-0","state":"waiting"}]});
        mem.apply(w).unwrap();
        let (_, inspect) = call(&c, "GET", "/containers/web/json", "");
        assert_eq!(inspect["State"]["Status"], "restarting");
        assert_eq!(inspect["State"]["Restarting"], true);
    }

    #[test]
    fn start_and_stop_move_replicas_and_keep_the_exit_code() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        assert_eq!(call(&c, "POST", "/containers/web/start", "").0, 204);
        let w = mem.get("Workload/docker/web").unwrap().unwrap();
        assert_eq!(w["spec"]["replicas"], 1);
        assert_eq!(call(&c, "POST", "/containers/web/start", "").0, 304, "already running");
        assert_eq!(call(&c, "POST", "/containers/web/stop", "").0, 204);
        let w = mem.get("Workload/docker/web").unwrap().unwrap();
        assert_eq!(w["spec"]["replicas"], 0);
        assert_eq!(w["metadata"]["annotations"]["kith.dev/docker-exit"], "143");
        assert_eq!(call(&c, "POST", "/containers/web/stop", "").0, 304, "already stopped");
        let (_, inspect) = call(&c, "GET", "/containers/web/json", "");
        assert_eq!(inspect["State"]["Status"], "exited");
        assert_eq!(inspect["State"]["Running"], false);
        assert_eq!(inspect["State"]["ExitCode"], 143);
        let (status, waited) = call(&c, "POST", "/containers/web/wait", "");
        assert_eq!(status, 200);
        assert_eq!(waited, json!({"StatusCode": 143, "Error": null}));
    }

    #[test]
    fn list_and_inspect_answer_in_docker_shape() {
        let (_mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        call(&c, "POST", "/containers/create?name=idle", r#"{"Image":"alpine"}"#);
        let (status, running) = call(&c, "GET", "/containers/json", "");
        assert_eq!(status, 200);
        assert_eq!(
            running.as_array().unwrap().len(),
            1,
            "without all, only the running ones"
        );
        assert_eq!(running[0]["Names"], json!(["/web"]));
        assert_eq!(running[0]["State"], "running");
        assert_eq!(running[0]["Image"], "alpine");
        assert_eq!(running[0]["Id"].as_str().unwrap().len(), 64);
        let (_, all) = call(&c, "GET", "/containers/json?all=1", "");
        assert_eq!(all.as_array().unwrap().len(), 2);
        let idle = all
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["Names"] == json!(["/idle"]))
            .unwrap();
        assert_eq!(idle["State"], "created");
        let (_, by_name) = call(&c, "GET", "/containers/web/json", "");
        assert_eq!(by_name["Name"], "/web");
        assert_eq!(by_name["State"]["Status"], "running");
        assert_eq!(by_name["State"]["Running"], true);
        assert_eq!(by_name["Config"]["Image"], "alpine");
        assert_eq!(by_name["Config"]["Labels"][LABEL], "web");
        assert_eq!(by_name["HostConfig"]["RestartPolicy"]["Name"], "always");
        let id = container_id(NAMESPACE, "web");
        let (_, by_id) = call(&c, "GET", &format!("/containers/{id}/json"), "");
        assert_eq!(by_id["Name"], "/web");
        let (_, by_prefix) = call(&c, "GET", &format!("/containers/{}/json", &id[..12]), "");
        assert_eq!(by_prefix["Name"], "/web");
    }

    #[test]
    fn bad_names_are_refused_in_docker_shape() {
        let (mem, c) = fixture();
        for name in ["Web", "web_1", "-web", &"a".repeat(64)] {
            let (status, reply) = call(&c, "POST", &format!("/containers/create?name={name}"), WEB);
            assert_eq!(status, 400, "name {name}");
            assert!(
                reply["message"].as_str().unwrap().contains("container name"),
                "name {name}"
            );
        }
        assert!(mem.list("Workload", NAMESPACE).unwrap().is_empty());
        let (status, reply) = call(&c, "POST", "/containers/create", WEB);
        assert_eq!(status, 201, "no name: docker makes one");
        assert_eq!(reply["Id"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn security_changing_host_config_fields_are_refused() {
        let (mem, c) = fixture();
        let cases = [
            r#"{"Privileged":true}"#,
            r#"{"CapAdd":["SYS_ADMIN"]}"#,
            r#"{"Binds":["/:/host"]}"#,
            r#"{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]}"#,
            r#"{"SecurityOpt":["seccomp=unconfined"]}"#,
            r#"{"PidMode":"host"}"#,
            r#"{"IpcMode":"host"}"#,
            r#"{"UsernsMode":"host"}"#,
            r#"{"NetworkMode":"host"}"#,
            r#"{"NetworkMode":"container:other"}"#,
            r#"{"Devices":[{"PathOnHost":"/dev/sda"}]}"#,
            r#"{"Sysctls":{"net.ipv4.ip_forward":"1"}}"#,
        ];
        for host_config in cases {
            let body = format!(r#"{{"Image":"alpine","HostConfig":{host_config}}}"#);
            let (status, reply) = call(&c, "POST", "/containers/create?name=web", &body);
            assert_eq!(status, 400, "{host_config}");
            assert!(reply["message"].is_string(), "{host_config}");
        }
        assert!(mem.list("Workload", NAMESPACE).unwrap().is_empty(), "nothing was made");
    }

    #[test]
    fn another_resource_in_the_docker_namespace_is_not_touched() {
        let (mem, c) = fixture();
        mem.apply(json!({"apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": {"name": "web", "namespace": "docker"},
            "spec": {"template": {"containers": [{"name": "web", "image": "nginx"}]}}}))
            .unwrap();
        let (status, reply) = call(&c, "POST", "/containers/create?name=web", WEB);
        assert_eq!(status, 409);
        assert!(reply["message"].is_string());
        assert_eq!(call(&c, "POST", "/containers/web/start", "").0, 404);
        assert_eq!(call(&c, "GET", "/containers/web/json", "").0, 404);
        assert_eq!(call(&c, "DELETE", "/containers/web", "").0, 404);
        let kept = mem.get("Workload/docker/web").unwrap().expect("still there");
        assert_eq!(kept["spec"]["template"]["containers"][0]["image"], "nginx");
        mem.apply(json!({"apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": {"name": "api", "namespace": "default"},
            "spec": {"template": {"containers": [{"name": "api", "image": "nginx"}]}}}))
            .unwrap();
        assert_eq!(
            call(&c, "POST", "/containers/create?name=api", WEB).0,
            201,
            "another namespace is not in the way"
        );
    }

    #[test]
    fn rm_refuses_a_running_container_unless_forced() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let (status, reply) = call(&c, "DELETE", "/containers/web", "");
        assert_eq!(status, 409);
        assert!(reply["message"].as_str().unwrap().contains("running"));
        assert_eq!(call(&c, "DELETE", "/containers/web?force=1", "").0, 204);
        assert!(mem.list("Workload", NAMESPACE).unwrap().is_empty());
    }

    #[test]
    fn a_finished_jobs_status_is_its_exit_code() {
        let (mem, c) = fixture();
        let job = |name: &str, status: Value| {
            json!({"apiVersion": "kith.dev/v1", "kind": "Job",
                "metadata": {"name": name, "namespace": "docker", "labels": {LABEL: name}},
                "spec": {"template": {"containers": [{"name": name, "image": "alpine"}], "restartPolicy": "never"}},
                "status": status})
        };
        mem.apply(job(
            "ok",
            json!({"state": "succeeded", "containers": [{"name": "ok", "exitCode": 0}]}),
        ))
        .unwrap();
        mem.apply(job(
            "bad",
            json!({"state": "failed", "containers": [], "message": "run 0, bad: exited with code 3"}),
        ))
        .unwrap();
        mem.apply(job("busy", json!({"state": "running", "containers": []})))
            .unwrap();
        let (_, ok) = call(&c, "GET", "/containers/ok/json", "");
        assert_eq!(
            (ok["State"]["Status"].as_str(), ok["State"]["ExitCode"].as_i64()),
            (Some("exited"), Some(0))
        );
        let (_, bad) = call(&c, "GET", "/containers/bad/json", "");
        assert_eq!(
            (bad["State"]["Status"].as_str(), bad["State"]["ExitCode"].as_i64()),
            (Some("exited"), Some(3))
        );
        let (_, busy) = call(&c, "GET", "/containers/busy/json", "");
        assert_eq!(busy["State"]["Status"], "running");
        assert_eq!(busy["State"]["Running"], true);
    }

    #[test]
    fn a_failed_job_reports_the_code_its_message_names() {
        // kithd clears a finished Job's containers and keeps the code in its message.
        let (mem, c) = fixture();
        let job = |name: &str, status: Value| {
            json!({"apiVersion": "kith.dev/v1", "kind": "Job",
                "metadata": {"name": name, "namespace": "docker", "labels": {LABEL: name}},
                "spec": {"template": {"containers": [{"name": name, "image": "alpine"}], "restartPolicy": "never"}},
                "status": status})
        };
        let failed = |message: &str| json!({"state": "failed", "containers": [], "message": message});
        mem.apply(job("bad", failed("run 0, bad: exited with code 3"))).unwrap();
        mem.apply(job("late", failed("not finished after 5 s"))).unwrap();
        let (_, bad) = call(&c, "GET", "/containers/bad/json", "");
        assert_eq!(bad["State"]["ExitCode"].as_i64(), Some(3));
        let (_, late) = call(&c, "GET", "/containers/late/json", "");
        assert_eq!(
            late["State"]["ExitCode"].as_i64(),
            Some(1),
            "no code named: 1, as before"
        );
    }

    #[test]
    fn calls_and_options_that_are_not_here_are_not_answered_here() {
        let (_mem, c) = fixture();
        // (The streams are answered by `stream`, not `route`.)
        assert!(c.route("GET", "/containers/web/logs", "", b"", &mut || false).is_none());
        assert!(
            c.route("POST", "/containers/web/attach", "", b"", &mut || false)
                .is_none()
        );
        assert!(
            c.route("GET", "/images/alpine/history", "", b"", &mut || false)
                .is_none()
        );
        let stdin = r#"{"Image":"alpine","AttachStdin":true,"OpenStdin":true,"HostConfig":{}}"#;
        let (status, reply) = call(&c, "POST", "/containers/create?name=web", stdin);
        assert_eq!(status, 501, "docker run -i: stdin to a main process is refused");
        assert!(reply["message"].as_str().unwrap().contains("docker exec -i"), "{reply}");
        let attached = r#"{"Image":"alpine","AttachStdout":true,"AttachStderr":true,"Tty":true,"HostConfig":{}}"#;
        let (status, _) = call(&c, "POST", "/containers/create?name=web", attached);
        assert_eq!(
            status, 201,
            "docker run without -d is a create that asks for the output"
        );
        let (_, reply) = call(&c, "GET", "/containers/web/json", "");
        assert_eq!(reply["Config"]["Tty"], true);
        let (status, _) = call(&c, "GET", "/containers/json?filters=%7B%7D", "");
        assert_eq!(status, 200, "an empty filter selects every running container");
    }

    /// What each exec was asked: the container, the command, and its stdin and tty flags.
    type Ran = Arc<Mutex<Vec<(String, Vec<String>, bool, bool)>>>;

    /// A store with logs and exec: what each of the two outputs holds, and the session the next exec gets.
    struct Live {
        mem: MemStore,
        out: Arc<Mutex<[Vec<u8>; 2]>>,
        session: Mutex<Option<Session>>,
        ran: Ran,
        /// Hold a replacement Job until the attach has seen its parked Workload.
        pause_job: Arc<AtomicBool>,
        /// How many log reads were made.
        reads: Arc<AtomicU64>,
    }

    impl Store for Live {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            let doc = self.mem.get(key)?;
            if key.starts_with("Workload/") && doc.is_some() {
                self.pause_job.store(false, Ordering::SeqCst);
            }
            Ok(doc)
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            self.mem.list(kind, namespace)
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            if doc["kind"] == "Job" {
                let until = Instant::now() + Duration::from_secs(10);
                while self.pause_job.load(Ordering::SeqCst) {
                    assert!(Instant::now() < until, "attach never observed the parked Workload");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            self.mem.apply(doc)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            self.mem.delete(key)
        }
        fn logs(&self, key: &str, stderr: bool, from: LogFrom) -> Result<LogChunk, String> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            // (kithd reads the logs of a resource that is there, by its kind: a Job is not its Workload.
            // And a Workload at no replicas has no replica 0 to read, as kithd's `log_of` says.)
            let Some(doc) = self.mem.get(key)? else {
                return Err(format!("{key} not found"));
            };
            if doc["kind"] == "Workload" && doc["spec"]["replicas"].as_u64() == Some(0) {
                return Err(format!("{key} has no replica 0"));
            }
            let all = self.out.lock().unwrap()[usize::from(stderr)].clone();
            let at = match from {
                LogFrom::Start => 0,
                LogFrom::Offset(n) => n as usize,
                LogFrom::Tail(n) => {
                    let lines: Vec<&[u8]> = all.split_inclusive(|b| *b == b'\n').collect();
                    all.len() - lines[lines.len().saturating_sub(n as usize)..].concat().len()
                }
            };
            Ok(LogChunk {
                data: all[at.min(all.len())..].to_vec(),
                next: all.len() as u64,
            })
        }
        fn exec(&self, pod: &str, command: &[String], tty: bool, stdin: bool) -> Result<Session, String> {
            self.ran
                .lock()
                .unwrap()
                .push((pod.to_string(), command.to_vec(), tty, stdin));
            self.session
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| "no session".to_string())
        }
    }

    struct Rig {
        mem: MemStore,
        c: Containers,
        out: Arc<Mutex<[Vec<u8>; 2]>>,
        ran: Ran,
        pause_job: Arc<AtomicBool>,
        reads: Arc<AtomicU64>,
    }

    /// Containers over a `Live` store; `session` is what the first exec is given.
    fn live(session: Option<Session>) -> Rig {
        let mem = MemStore::default();
        let (out, ran) = (
            Arc::new(Mutex::new([Vec::new(), Vec::new()])),
            Arc::new(Mutex::new(Vec::new())),
        );
        let (pause_job, reads) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
        let store = Live {
            mem: mem.clone(),
            out: out.clone(),
            session: Mutex::new(session),
            ran: ran.clone(),
            pause_job: pause_job.clone(),
            reads: reads.clone(),
        };
        Rig {
            mem,
            c: Containers::new(Box::new(store)),
            out,
            ran,
            pause_job,
            reads,
        }
    }

    /// A stream call as `docker` makes it: what the server wrote until it let go of the connection.
    fn streamed(c: &Containers, method: &str, target: &str, body: &str, sent: &[u8]) -> (Result<(), Reply>, Vec<u8>) {
        streamed_with(c, method, target, body, sent, false)
    }

    /// `streamed`; with `half_close` the client shuts its sending side at once and goes on reading (as `docker exec` without `-i` does).
    fn streamed_with(
        c: &Containers,
        method: &str,
        target: &str,
        body: &str,
        sent: &[u8],
        half_close: bool,
    ) -> (Result<(), Reply>, Vec<u8>) {
        use std::io::Write as _;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(sent).unwrap();
        if half_close {
            client.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let mut got = Vec::new();
        let result = std::thread::scope(|scope| {
            let call = scope.spawn(move || {
                let mut reader = BufReader::new(Clocked {
                    stream: server,
                    until: Instant::now() + Duration::from_secs(60),
                });
                c.stream(method, path, query, body.as_bytes(), &mut reader)
                    .expect("a stream call")
            });
            let result = call.join().unwrap();
            client.read_to_end(&mut got).unwrap();
            result
        });
        (result, got)
    }

    fn after_head(raw: &[u8]) -> &[u8] {
        let at = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
        &raw[at + 4..]
    }

    const RUNNING: &str = r#"{"Image":"alpine","Cmd":["sleep","1"],"HostConfig":{"RestartPolicy":{"Name":"always"}}}"#;

    fn running(rig: &Rig, name: &str, config: &str) {
        assert_eq!(
            call(&rig.c, "POST", &format!("/containers/create?name={name}"), config).0,
            201
        );
        assert_eq!(call(&rig.c, "POST", &format!("/containers/{name}/start"), "").0, 204);
    }

    #[test]
    fn logs_are_chunked_frames_of_what_each_output_holds() {
        let rig = live(None);
        running(&rig, "web", RUNNING);
        *rig.out.lock().unwrap() = [b"one\ntwo\n".to_vec(), b"oops\n".to_vec()];
        let (result, raw) = streamed(&rig.c, "GET", "/containers/web/logs?stdout=1&stderr=1", "", b"");
        result.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Transfer-Encoding: chunked"));
        assert!(raw.ends_with(b"0\r\n\r\n"), "the zero chunk ends it");
        assert_eq!(
            unframe(&dechunk(after_head(&raw))),
            [(1, "one\ntwo\n".to_string()), (2, "oops\n".to_string())]
        );
        // --tail 1 of stdout only.
        let (_, raw) = streamed(&rig.c, "GET", "/containers/web/logs?stdout=1&tail=1", "", b"");
        assert_eq!(unframe(&dechunk(after_head(&raw))), [(1, "two\n".to_string())]);
        // Neither output is a mistake; times and ranges are not kept.
        let (status, _) = streamed(&rig.c, "GET", "/containers/web/logs?timestamps=1&stdout=1", "", b"");
        assert_eq!(status.unwrap_err().status, 501);
        let (status, _) = streamed(&rig.c, "GET", "/containers/web/logs?since=5&stdout=1", "", b"");
        assert_eq!(status.unwrap_err().status, 501);
        let (status, _) = streamed(&rig.c, "GET", "/containers/web/logs", "", b"");
        assert_eq!(status.unwrap_err().status, 400);
        let (status, _) = streamed(&rig.c, "GET", "/containers/nope/logs?stdout=1", "", b"");
        assert_eq!(status.unwrap_err().status, 404);
    }

    #[test]
    fn a_followed_log_ends_when_the_container_does_and_has_its_last_words() {
        let rig = live(None);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/create?name=once",
                r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#
            )
            .0,
            201
        );
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        *rig.out.lock().unwrap() = [b"a\n".to_vec(), Vec::new()];
        let (mem, out) = (rig.mem.clone(), rig.out.clone());
        let ender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            out.lock().unwrap()[0].extend(b"b\n");
            let mut job = mem.get("Job/docker/once").unwrap().unwrap();
            job["status"] = json!({"state": "succeeded"});
            mem.apply(job).unwrap();
        });
        let (result, raw) = streamed(&rig.c, "GET", "/containers/once/logs?stdout=1&follow=1", "", b"");
        ender.join().unwrap();
        result.unwrap();
        let said: String = unframe(&dechunk(after_head(&raw)))
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        assert_eq!(said, "a\nb\n", "what it said when it stopped is not lost");
    }

    #[test]
    fn attach_waits_for_the_start_then_sends_only_what_is_written_after() {
        let rig = live(None);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/create?name=once",
                r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"no"}}}"#
            )
            .0,
            201
        );
        let (c, mem, out) = (&rig.c, rig.mem.clone(), rig.out.clone());
        let (_, raw) = std::thread::scope(|scope| {
            let starter = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                out.lock().unwrap()[0].extend(b"hello\n");
                std::thread::sleep(Duration::from_millis(400));
                let mut job = mem.get("Job/docker/once").unwrap().unwrap();
                job["status"] = json!({"state": "succeeded"});
                mem.apply(job).unwrap();
            });
            let got = streamed(c, "POST", "/containers/once/attach?stream=1&stdout=1&stderr=1", "", b"");
            starter.join().unwrap();
            got
        });
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.starts_with("HTTP/1.1 101 UPGRADED\r\n"), "{text}");
        assert!(text.contains("Upgrade: tcp"));
        assert_eq!(unframe(after_head(&raw)), [(1, "hello\n".to_string())]);
        // Stdin is refused, with the reason.
        let (refused, _) = streamed(c, "POST", "/containers/once/attach?stream=1&stdin=1&stdout=1", "", b"");
        let refused = refused.unwrap_err();
        assert_eq!(refused.status, 501);
        assert!(String::from_utf8_lossy(&refused.body).contains("docker exec -i"));
    }

    /// `docker start -a` on a stopped container attaches before it starts: the output of the run
    /// that follows is what it shows, not the nothing an exited container has.
    #[test]
    fn attach_to_an_exited_container_sends_what_the_next_run_writes() {
        let rig = live(None);
        let create = r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"no"}}}"#;
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=once", create).0, 201);
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        rig.out.lock().unwrap()[0].extend(b"first\n");
        let mut job = rig.mem.get("Job/docker/once").unwrap().unwrap();
        job["status"] = json!({"state": "succeeded"});
        rig.mem.apply(job).unwrap();
        let (c, mem, out) = (&rig.c, rig.mem.clone(), rig.out.clone());
        let (_, raw) = std::thread::scope(|scope| {
            let starter = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                out.lock().unwrap()[0].extend(b"again\n");
                std::thread::sleep(Duration::from_millis(400));
                let mut job = mem.get("Job/docker/once").unwrap().unwrap();
                job["status"] = json!({"state": "succeeded"});
                mem.apply(job).unwrap();
            });
            let got = streamed(c, "POST", "/containers/once/attach?stream=1&stdout=1&stderr=1", "", b"");
            starter.join().unwrap();
            got
        });
        assert_eq!(unframe(after_head(&raw)), [(1, "again\n".to_string())]);
    }

    /// An exec that is created and never started does not refuse the next one for good: the
    /// table makes room for it, as it does for one that ended.
    #[test]
    fn execs_that_never_started_do_not_refuse_the_next_exec_for_good() {
        let rig = live(None);
        running(&rig, "web", RUNNING);
        for n in 0..1024 {
            let (status, reply) = call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":["ls"]}"#);
            assert_eq!(status, 201, "exec {n}: {reply}");
        }
        let (status, reply) = call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":["ls"]}"#);
        assert_eq!(status, 201, "{reply}");
        assert_eq!(rig.c.execs().len(), 1024);
    }

    /// A detached exec is refused at its start, and its entry is let go with the refusal.
    #[test]
    fn exec_detach_leaves_no_entry_behind() {
        let rig = live(None);
        running(&rig, "web", RUNNING);
        let (_, reply) = call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":["ls"]}"#);
        let id = reply["Id"].as_str().unwrap().to_string();
        let (result, _) = streamed(&rig.c, "POST", &format!("/exec/{id}/start"), r#"{"Detach":true}"#, b"");
        assert_eq!(result.unwrap_err().status, 501);
        assert!(!rig.c.execs().contains_key(&id));
    }

    /// `restart always` keeps a container a Workload: after a stop, `start -a` sends the run that
    /// follows, and not the output of the runs before it (a Workload at no replicas has no log to read
    /// before the start, so the place is not kept there).
    #[test]
    fn attach_after_a_stop_with_restart_always_sends_only_the_next_run() {
        let rig = live(None);
        let create = r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"always"}}}"#;
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=once", create).0, 201);
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        rig.out.lock().unwrap()[0].extend(b"first\n");
        assert_eq!(call(&rig.c, "POST", "/containers/once/stop", "").0, 204);
        let (c, out) = (&rig.c, rig.out.clone());
        let (_, raw) = std::thread::scope(|scope| {
            let starter = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                std::thread::sleep(Duration::from_millis(400));
                out.lock().unwrap()[0].extend(b"again\n");
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/stop", "").0, 204);
            });
            let got = streamed(c, "POST", "/containers/once/attach?stream=1&stdout=1&stderr=1", "", b"");
            starter.join().unwrap();
            got
        });
        assert_eq!(unframe(after_head(&raw)), [(1, "again\n".to_string())]);
    }

    /// A client may restart the Job as soon as it receives 101. The old
    /// cursor must be ready then, and the parked Workload is not the start.
    #[test]
    fn attach_waiting_while_a_job_is_restarted_sends_the_new_run() {
        let rig = live(None);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/create?name=once",
                r#"{"Image":"alpine","AttachStdout":true}"#
            )
            .0,
            201
        );
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        rig.out.lock().unwrap()[0].extend(b"first\n");
        let mut job = rig.mem.get("Job/docker/once").unwrap().unwrap();
        job["status"] = json!({"state": "succeeded"});
        rig.mem.apply(job).unwrap();
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::io::BufRead as _;
        use std::os::fd::AsFd;

        rig.pause_job.store(true, Ordering::SeqCst);
        let (client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let c = &rig.c;
        std::thread::scope(|scope| {
            // Block the old log read. Even a fast client cannot have
            // received permission to restart yet.
            let held = rig.out.lock().unwrap();
            let attach = scope.spawn(move || {
                let mut reader = BufReader::new(Clocked {
                    stream: server,
                    until: Instant::now() + Duration::from_secs(60),
                });
                c.stream(
                    "POST",
                    "/containers/once/attach",
                    "stream=1&stdout=1&stderr=1",
                    b"",
                    &mut reader,
                )
                .unwrap()
                .unwrap();
            });
            let mut client = BufReader::new(client);
            let until = Instant::now() + Duration::from_secs(10);
            while rig.reads.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < until, "attach never tried the old log");
                std::thread::sleep(Duration::from_millis(1));
            }
            let early = poll(
                &mut [PollFd::new(client.get_ref().as_fd(), PollFlags::POLLIN)],
                PollTimeout::ZERO,
            )
            .unwrap();
            drop(held);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(client.read_line(&mut head).unwrap(), 0);
            }
            assert!(head.starts_with("HTTP/1.1 101"));
            assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
            rig.out.lock().unwrap()[0].extend(b"again\n");
            let mut job = rig.mem.get("Job/docker/once").unwrap().unwrap();
            job["status"] = json!({"state": "succeeded"});
            rig.mem.apply(job).unwrap();
            let mut raw = Vec::new();
            client.read_to_end(&mut raw).unwrap();
            attach.join().unwrap();
            assert_eq!(early, 0, "101 escaped before the old log cursor was established");
            assert_eq!(unframe(&raw), [(1, "again\n".to_string())]);
        });
    }

    /// `logs=1` with `stream=1` on a stopped container reads its log before the wait for the start:
    /// the backlog is sent when the attach comes, not when something starts.
    #[test]
    fn attach_with_logs_and_stream_reads_the_backlog_before_the_start() {
        let rig = live(None);
        let create = r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"no"}}}"#;
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=once", create).0, 201);
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        rig.out.lock().unwrap()[0].extend(b"first\n");
        let mut job = rig.mem.get("Job/docker/once").unwrap().unwrap();
        job["status"] = json!({"state": "succeeded"});
        rig.mem.apply(job).unwrap();
        let (c, mem, out, reads) = (&rig.c, rig.mem.clone(), rig.out.clone(), rig.reads.clone());
        let (read_before_start, (_, raw)) = std::thread::scope(|scope| {
            let starter = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                let read_before_start = reads.load(Ordering::SeqCst);
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                out.lock().unwrap()[0].extend(b"again\n");
                std::thread::sleep(Duration::from_millis(400));
                let mut job = mem.get("Job/docker/once").unwrap().unwrap();
                job["status"] = json!({"state": "succeeded"});
                mem.apply(job).unwrap();
                read_before_start
            });
            let got = streamed(
                c,
                "POST",
                "/containers/once/attach?logs=1&stream=1&stdout=1&stderr=1",
                "",
                b"",
            );
            (starter.join().unwrap(), got)
        });
        assert!(read_before_start > 0, "the log was not read until the start");
        let sent: String = unframe(after_head(&raw)).into_iter().map(|(_, text)| text).collect();
        assert_eq!(sent, "first\nagain\n");
    }

    /// `docker stop` parks a running Job as a Workload, and `docker start -a` makes it a Job again:
    /// the output of that run is in the Job's log, which is what the attach reads.
    #[test]
    fn attach_to_a_stopped_container_reads_the_job_its_start_makes() {
        let rig = live(None);
        let create = r#"{"Image":"alpine","AttachStdout":true}"#;
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=once", create).0, 201);
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        assert_eq!(call(&rig.c, "POST", "/containers/once/stop", "").0, 204);
        let (c, mem, out) = (&rig.c, rig.mem.clone(), rig.out.clone());
        let (_, raw) = std::thread::scope(|scope| {
            let starter = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                out.lock().unwrap()[0].extend(b"again\n");
                std::thread::sleep(Duration::from_millis(400));
                let mut job = mem.get("Job/docker/once").unwrap().unwrap();
                job["status"] = json!({"state": "succeeded"});
                mem.apply(job).unwrap();
            });
            let got = streamed(c, "POST", "/containers/once/attach?stream=1&stdout=1&stderr=1", "", b"");
            starter.join().unwrap();
            got
        });
        assert_eq!(unframe(after_head(&raw)), [(1, "again\n".to_string())]);
    }

    /// `logs=1` without `stream=1` sends what the container wrote and ends: it does not wait for a
    /// start (which only a `docker start -a` attach waits for, and that asks for `stream=1`).
    #[test]
    fn attach_with_logs_and_no_stream_sends_the_backlog_and_does_not_wait_for_a_start() {
        let rig = std::sync::Arc::new(live(None));
        let create = r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"no"}}}"#;
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=once", create).0, 201);
        assert_eq!(call(&rig.c, "POST", "/containers/once/start", "").0, 204);
        rig.out.lock().unwrap()[0].extend(b"first\n");
        let mut job = rig.mem.get("Job/docker/once").unwrap().unwrap();
        job["status"] = json!({"state": "succeeded"});
        rig.mem.apply(job).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let again = rig.clone();
        std::thread::spawn(move || {
            let (_, raw) = streamed(&again.c, "POST", "/containers/once/attach?logs=1&stdout=1", "", b"");
            let _ = tx.send(raw);
        });
        let raw = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the attach waited for a start instead of sending the log");
        assert_eq!(unframe(after_head(&raw)), [(1, "first\n".to_string())]);
    }

    /// A detached start of an exec that is already running is refused as a start of one is, and its
    /// entry stays: its exit code is still to be read.
    #[test]
    fn a_detached_start_of_a_running_exec_keeps_its_entry() {
        let rig = live(None);
        running(&rig, "web", RUNNING);
        let (_, reply) = call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":["ls"]}"#);
        let id = reply["Id"].as_str().unwrap().to_string();
        rig.c.execs().get_mut(&id).unwrap().started = true;
        let (result, _) = streamed(&rig.c, "POST", &format!("/exec/{id}/start"), r#"{"Detach":true}"#, b"");
        assert_eq!(result.unwrap_err().status, 409);
        assert!(rig.c.execs().contains_key(&id));
    }

    /// A container that writes nothing: its client, attached, goes away for good. The attach must end
    /// then, while the container still runs (a write would show it, and none comes).
    #[test]
    fn a_quiet_attach_ends_when_its_client_has_fully_hung_up() {
        use std::io::BufRead as _;
        let rig = live(None);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/create?name=quiet",
                r#"{"Image":"alpine","AttachStdout":true,"HostConfig":{"RestartPolicy":{"Name":"no"}}}"#
            )
            .0,
            201
        );
        let (c, mem) = (&rig.c, rig.mem.clone());
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        let (ended_tx, ended_rx) = std::sync::mpsc::channel();
        let ended = std::thread::scope(|scope| {
            let attach = scope.spawn(move || {
                let mut reader = BufReader::new(Clocked {
                    stream: server,
                    until: Instant::now() + Duration::from_secs(60),
                });
                let _ = c.stream(
                    "POST",
                    "/containers/quiet/attach",
                    "stream=1&stdout=1",
                    b"",
                    &mut reader,
                );
                let _ = ended_tx.send(());
            });
            // The upgrade's head comes first, before the container starts: the attach is the one under test.
            // It is read whole: a client that closes with unread bytes resets the connection, and that
            // is an error the attach sees, not the quiet close this test is about.
            let mut client = BufReader::new(client);
            client
                .get_ref()
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut first = String::new();
            client.read_line(&mut first).unwrap();
            assert!(
                first.starts_with("HTTP/1.1 101"),
                "the attach was refused, not upgraded: {first}"
            );
            let mut line = String::new();
            while client.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            assert_eq!(call(c, "POST", "/containers/quiet/start", "").0, 204);
            std::thread::sleep(Duration::from_millis(400));
            assert!(
                ended_rx.try_recv().is_err(),
                "the attach ended while its client was still there"
            );
            drop(client);
            let ended = ended_rx.recv_timeout(Duration::from_secs(10)).is_ok();
            if !ended {
                // (Let the attach go, so that the test ends and says what it saw.)
                let mut job = mem.get("Job/docker/quiet").unwrap().unwrap();
                job["status"] = json!({"state": "succeeded"});
                mem.apply(job).unwrap();
            }
            attach.join().unwrap();
            ended
        });
        assert!(
            ended,
            "the attach still waited on a container that writes nothing, its client gone"
        );
    }

    #[test]
    fn a_wait_for_the_next_exit_answers_its_head_at_once_and_the_code_after_the_start() {
        let rig = live(None);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/create?name=once",
                r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#
            )
            .0,
            201
        );
        let (c, mem) = (&rig.c, rig.mem.clone());
        let (result, raw) = std::thread::scope(|scope| {
            let ender = scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                assert_eq!(call(c, "POST", "/containers/once/start", "").0, 204);
                std::thread::sleep(Duration::from_millis(400));
                let mut job = mem.get("Job/docker/once").unwrap().unwrap();
                job["status"] =
                    json!({"state": "failed", "containers": [], "message": "run 0, once: exited with code 7"});
                mem.apply(job).unwrap();
            });
            let got = streamed(c, "POST", "/containers/once/wait?condition=next-exit", "", b"");
            ender.join().unwrap();
            got
        });
        result.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        let body: Value = serde_json::from_slice(after_head(&raw)).unwrap();
        assert_eq!(body["StatusCode"], 7);
    }

    #[test]
    fn an_exec_is_created_resized_started_and_inspected_with_its_code() {
        let (events, ev_in) = mpsc::channel();
        let (input, sent) = mpsc::channel();
        let rig = live(Some(Session { events: ev_in, input }));
        running(&rig, "web", RUNNING);
        let (status, reply) = call(
            &rig.c,
            "POST",
            "/containers/web/exec",
            r#"{"Cmd":["ls","/"],"AttachStdout":true,"AttachStderr":true}"#,
        );
        assert_eq!(status, 201, "{reply}");
        let id = reply["Id"].as_str().unwrap().to_string();
        assert_eq!(call(&rig.c, "POST", &format!("/exec/{id}/resize?h=24&w=80"), "").0, 200);
        let (_, before) = call(&rig.c, "GET", &format!("/exec/{id}/json"), "");
        assert_eq!(
            (before["Running"].clone(), before["ExitCode"].clone()),
            (json!(false), json!(0))
        );
        events.send(Event::Out(b"bin\n".to_vec())).unwrap();
        events.send(Event::Err(b"warn\n".to_vec())).unwrap();
        events.send(Event::Done(3)).unwrap();
        let (result, raw) = streamed(
            &rig.c,
            "POST",
            &format!("/exec/{id}/start"),
            r#"{"Detach":false,"Tty":false}"#,
            b"",
        );
        result.unwrap();
        assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 101 UPGRADED\r\n"));
        assert_eq!(
            unframe(after_head(&raw)),
            [(1, "bin\n".to_string()), (2, "warn\n".to_string())]
        );
        let (_, after) = call(&rig.c, "GET", &format!("/exec/{id}/json"), "");
        assert_eq!(
            (after["Running"].clone(), after["ExitCode"].clone()),
            (json!(false), json!(3))
        );
        assert_eq!(
            *rig.ran.lock().unwrap(),
            [(
                "web-0".to_string(),
                vec!["ls".to_string(), "/".to_string()],
                false,
                false
            )]
        );
        // The size asked for before the start went in with it, and the end of the session is told.
        let inputs: Vec<Input> = sent.try_iter().collect();
        assert!(matches!(inputs.first(), Some(Input::Resize(80, 24))));
        assert!(matches!(inputs.last(), Some(Input::Close)));
        // Started once.
        let (again, _) = streamed(&rig.c, "POST", &format!("/exec/{id}/start"), "{}", b"");
        assert_eq!(again.unwrap_err().status, 409);
    }

    #[test]
    fn an_exec_without_stdin_keeps_running_when_the_client_half_closes_at_once() {
        let (events, ev_in) = mpsc::channel();
        let (input, sent) = mpsc::channel();
        let rig = live(Some(Session { events: ev_in, input }));
        running(&rig, "web", RUNNING);
        let (_, reply) = call(
            &rig.c,
            "POST",
            "/containers/web/exec",
            r#"{"Cmd":["sh","-c","sleep 1; echo hi"],"AttachStdout":true}"#,
        );
        let id = reply["Id"].as_str().unwrap().to_string();
        let feed = std::thread::spawn(move || {
            // The command is still running: its end of input must not have been closed.
            std::thread::sleep(Duration::from_millis(400));
            let closed = sent.try_iter().any(|i| matches!(i, Input::Close));
            events.send(Event::Out(b"hi\n".to_vec())).unwrap();
            events.send(Event::Done(0)).unwrap();
            closed
        });
        let (result, raw) = streamed_with(&rig.c, "POST", &format!("/exec/{id}/start"), "{}", b"", true);
        assert!(
            !feed.join().unwrap(),
            "a half-close is not a hang-up: the command is not killed"
        );
        result.unwrap();
        assert_eq!(unframe(after_head(&raw)), [(1, "hi\n".to_string())]);
        let (_, after) = call(&rig.c, "GET", &format!("/exec/{id}/json"), "");
        assert_eq!(after["ExitCode"], json!(0));
    }

    #[test]
    fn an_exec_with_a_terminal_and_stdin_is_raw_and_passes_what_the_client_types() {
        let (events, ev_in) = mpsc::channel();
        let (input, sent) = mpsc::channel();
        let rig = live(Some(Session { events: ev_in, input }));
        running(&rig, "web", RUNNING);
        let (_, reply) = call(
            &rig.c,
            "POST",
            "/containers/web/exec",
            r#"{"Cmd":["sh"],"AttachStdin":true,"AttachStdout":true,"Tty":true}"#,
        );
        let id = reply["Id"].as_str().unwrap().to_string();
        events.send(Event::Out(b"$ ".to_vec())).unwrap();
        let feed = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            events.send(Event::Done(0)).unwrap();
        });
        let (result, raw) = streamed(&rig.c, "POST", &format!("/exec/{id}/start"), r#"{"Tty":true}"#, b"ls\n");
        feed.join().unwrap();
        result.unwrap();
        assert_eq!(after_head(&raw), b"$ ");
        assert!(String::from_utf8_lossy(&raw).contains("application/vnd.docker.raw-stream"));
        let typed: Vec<u8> = sent
            .try_iter()
            .filter_map(|i| if let Input::Data(d) = i { Some(d) } else { None })
            .flatten()
            .collect();
        assert_eq!(typed, b"ls\n");
        assert!(rig.ran.lock().unwrap()[0].2 && rig.ran.lock().unwrap()[0].3);
    }

    #[test]
    fn an_exec_that_cannot_be_made_says_why() {
        let rig = live(None);
        assert_eq!(
            call(&rig.c, "POST", "/containers/nope/exec", r#"{"Cmd":["ls"]}"#).0,
            404
        );
        assert_eq!(call(&rig.c, "POST", "/containers/create?name=idle", RUNNING).0, 201);
        let (status, _) = call(&rig.c, "POST", "/containers/idle/exec", r#"{"Cmd":["ls"]}"#);
        assert_eq!(status, 409, "not running");
        running(&rig, "web", RUNNING);
        assert_eq!(
            call(
                &rig.c,
                "POST",
                "/containers/web/exec",
                r#"{"Cmd":["ls"],"Env":["A=1"]}"#
            )
            .0,
            501
        );
        assert_eq!(call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":[]}"#).0, 400);
        assert_eq!(call(&rig.c, "GET", "/exec/nothing/json", "").0, 404);
        assert_eq!(call(&rig.c, "POST", "/exec/nothing/resize?h=1&w=1", "").0, 404);
        let (status, _) = call(&rig.c, "POST", "/containers/web/exec", r#"{"Cmd":["ls"]}"#);
        assert_eq!(status, 201);
        // No session to be had: the start says so and the exec can be started again.
        let id = {
            let execs = rig.c.execs();
            execs.keys().next().unwrap().clone()
        };
        let (result, _) = streamed(&rig.c, "POST", &format!("/exec/{id}/start"), "{}", b"");
        assert_eq!(result.unwrap_err().status, 500);
        assert!(!rig.c.execs()[&id].started);
    }

    /// The body of a chunked answer, put together.
    fn dechunk(mut body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let eol = body.windows(2).position(|w| w == b"\r\n").expect("a chunk size");
            let size = usize::from_str_radix(std::str::from_utf8(&body[..eol]).unwrap(), 16).unwrap();
            if size == 0 {
                return out;
            }
            out.extend(&body[eol + 2..eol + 2 + size]);
            body = &body[eol + 2 + size + 2..];
        }
    }

    /// Docker's 8-byte-header frames as (stream, text), the frames of one stream put together.
    fn unframe(mut bytes: &[u8]) -> Vec<(u8, String)> {
        let mut out: Vec<(u8, String)> = Vec::new();
        while !bytes.is_empty() {
            let size = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
            let text = String::from_utf8_lossy(&bytes[8..8 + size]).into_owned();
            match out.last_mut() {
                Some((kind, so_far)) if *kind == bytes[0] => so_far.push_str(&text),
                _ => out.push((bytes[0], text)),
            }
            bytes = &bytes[8 + size..];
        }
        out
    }

    /// Kith's view of the images, volumes and networks, and what a create makes of its Binds and
    /// PortBindings (T-1269): a red test until those are answered.
    #[test]
    fn images_are_the_ones_kith_resources_reference() {
        let (_, c) = fixture();
        assert_eq!(call(&c, "POST", "/containers/create?name=web", WEB).0, 201);
        let (status, list) = call(&c, "GET", "/images/json", "");
        assert_eq!(status, 200);
        assert_eq!(list[0]["RepoTags"], json!(["alpine:latest"]), "{list}");
        let (status, image) = call(&c, "GET", "/images/alpine/json", "");
        assert_eq!(status, 200, "{image}");
        assert_eq!(image["RepoTags"], json!(["alpine:latest"]));
        assert_eq!(call(&c, "GET", "/images/nothing/json", "").0, 404);
        let (status, pulled) = call(&c, "POST", "/images/create?fromImage=busybox&tag=1.36", "");
        assert_eq!(status, 200, "{pulled}");
        assert!(
            pulled
                .to_string()
                .contains("kith pulls the image on a node when a container starts"),
            "{pulled}"
        );
        let (status, refused) = call(&c, "DELETE", "/images/alpine", "");
        assert_eq!(status, 400, "{refused}");
        assert!(refused["message"].as_str().unwrap_or("").contains("kith:"), "{refused}");
    }

    #[test]
    fn volumes_are_kith_volumes_labelled_with_their_docker_name() {
        let (mem, c) = fixture();
        let (status, made) = call(&c, "POST", "/volumes/create", r#"{"Name":"my_data"}"#);
        assert_eq!(status, 201, "{made}");
        assert_eq!(made["Name"], json!("my_data"));
        assert_eq!(made["Mountpoint"], "");
        let doc = mem.get("Volume/docker/my--data").unwrap().expect("the kith Volume");
        assert_eq!(doc["spec"]["path"], "data");
        assert_eq!(doc["metadata"]["labels"][LABEL], json!("my_data"));
        assert_eq!(doc["spec"]["node"], json!("node-a"));
        assert_eq!(call(&c, "GET", "/volumes/my_data", "").0, 200);
        let (_, listed) = call(&c, "GET", "/volumes", "");
        assert_eq!(listed["Volumes"][0]["Name"], json!("my_data"), "{listed}");
        let run = r#"{"Image":"alpine","HostConfig":{"Binds":["my_data:/data:ro"]}}"#;
        assert_eq!(call(&c, "POST", "/containers/create?name=web", run).0, 201);
        let workload = mem.get("Workload/docker/web").unwrap().expect("the Workload");
        let mounts = &workload["spec"]["template"]["containers"][0]["volumeMounts"];
        assert_eq!(
            mounts,
            &json!([{"volume": "my--data", "path": "/data", "readOnly": true}])
        );
        let (status, busy) = call(&c, "DELETE", "/volumes/my_data", "");
        assert_eq!(status, 409, "{busy}");
        assert_eq!(call(&c, "DELETE", "/containers/web", "").0, 204);
        assert_eq!(call(&c, "DELETE", "/volumes/my_data", "").0, 204);
        assert!(mem.get("Volume/docker/my--data").unwrap().is_none());
    }

    #[test]
    fn absolute_volume_paths_are_refused_without_mutating_the_volume() {
        let (mem, c) = fixture();
        assert_eq!(call(&c, "POST", "/volumes/create", r#"{"Name":"old"}"#).0, 201);
        let key = "Volume/docker/old";
        let mut old = mem.get(key).unwrap().unwrap();
        old["spec"]["path"] = json!("/var/lib/kith/docker/old");
        mem.apply(old.clone()).unwrap();
        let run = r#"{"Image":"alpine","HostConfig":{"Binds":["old:/data"]}}"#;
        let (status, said) = call(&c, "POST", "/containers/create?name=web", run);
        assert_eq!(status, 409, "{said}");
        assert!(said.to_string().contains("relative"));
        assert_eq!(mem.get(key).unwrap(), Some(old));
        assert!(mem.get("Workload/docker/web").unwrap().is_none());
    }

    /// A store as kithd is at format 6: a Volume a Workload mounts is not deleted (the refusal says
    /// "is mounted by"). `race` runs once, at `on`: before a Workload is applied (`apply Workload`),
    /// or after a kind's list was answered (`list Workload`): another client's write landing in between.
    struct Racing {
        mem: MemStore,
        on: &'static str,
        race: Mutex<Option<Race>>,
    }

    /// What another client does at the race point.
    type Race = Box<dyn FnOnce(&MemStore) + Send>;

    impl Racing {
        fn new(mem: &MemStore, on: &'static str, race: impl FnOnce(&MemStore) + Send + 'static) -> Racing {
            Racing {
                mem: mem.clone(),
                on,
                race: Mutex::new(Some(Box::new(race))),
            }
        }

        fn between(&self, op: &str) {
            if op != self.on {
                return;
            }
            let race = self.race.lock().unwrap().take();
            if let Some(race) = race {
                race(&self.mem);
            }
        }
    }

    impl Store for Racing {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            self.mem.get(key)
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            let listed = self.mem.list(kind, namespace);
            self.between(&format!("list {kind}"));
            listed
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            self.between(&format!("apply {}", doc["kind"].as_str().unwrap_or("")));
            self.mem.apply(doc)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            if let Some(name) = key.strip_prefix("Volume/").and_then(|rest| rest.rsplit('/').next()) {
                let needle = format!("\"volume\":\"{name}\"");
                let users = ["Workload", "Job", "CronJob"]
                    .into_iter()
                    .flat_map(|kind| self.mem.list(kind, NAMESPACE).unwrap_or_default());
                if let Some(user) = users.into_iter().find(|doc| doc.to_string().contains(&needle)) {
                    return Err(format!("{key} is mounted by {}", key_of(&user)));
                }
            }
            self.mem.delete(key)
        }
        fn node(&self) -> Option<String> {
            Some("node-a".into())
        }
    }

    /// A create that finds its Volume and then loses it to a removal, before its Workload is
    /// written, makes no container: the Workload is taken back and the create says why (T-1752).
    #[test]
    fn a_create_whose_volume_goes_meanwhile_makes_no_container() {
        let mem = MemStore::default();
        let plain = Containers::new(Box::new(mem.clone()));
        assert_eq!(call(&plain, "POST", "/volumes/create", r#"{"Name":"data"}"#).0, 201);
        let gone = key("Volume", "data");
        let racing = Racing::new(&mem, "apply Workload", move |mem| {
            mem.0.lock().unwrap().remove(&gone);
        });
        let c = Containers::new(Box::new(racing));
        let run = r#"{"Image":"alpine","HostConfig":{"Binds":["data:/data"]}}"#;
        let (status, said) = call(&c, "POST", "/containers/create?name=web", run);
        assert_eq!(status, 409, "{said}");
        assert!(said.to_string().contains("data"), "{said}");
        assert!(
            mem.get("Workload/docker/web").unwrap().is_none(),
            "a mount without its Volume"
        );
    }

    /// A remove whose check finds nothing that mounts its Volume, and which a Workload that mounts
    /// it overtakes, is refused by the store: the Volume stays, and the remove says it is in use.
    #[test]
    fn a_remove_overtaken_by_a_mount_is_refused_by_the_store() {
        let mem = MemStore::default();
        let plain = Containers::new(Box::new(mem.clone()));
        assert_eq!(call(&plain, "POST", "/volumes/create", r#"{"Name":"data"}"#).0, 201);
        let mounting = json!({
            "kind": "Workload", "apiVersion": "kith.dev/v1",
            "metadata": {"name": "web", "namespace": NAMESPACE},
            "spec": {"template": {"containers": [{"volumeMounts": [{"volume": "data", "path": "/data"}]}]}},
        });
        let racing = Racing::new(&mem, "list Workload", move |mem| {
            mem.0.lock().unwrap().insert("Workload/docker/web".into(), mounting);
        });
        let c = Containers::new(Box::new(racing));
        let (status, said) = call(&c, "DELETE", "/volumes/data", "");
        assert_eq!(status, 409, "{said}");
        assert!(
            mem.get(&key("Volume", "data")).unwrap().is_some(),
            "the mounted Volume was removed"
        );
    }

    /// A signal that does not stop a container is refused, and the container keeps running (kithd
    /// has no signal call): a reload with HUP must not stop a service (the finding on kill).
    #[test]
    fn a_kill_by_a_signal_that_does_not_stop_is_refused_and_the_container_runs_on() {
        let (mem, c) = fixture();
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        for signal in ["HUP", "SIGUSR1", "10"] {
            let (status, said) = call(&c, "POST", &format!("/containers/web/kill?signal={signal}"), "");
            assert_eq!(status, 501, "{signal}: {said}");
            assert!(said.to_string().contains(signal), "{said}");
        }
        assert!(state(&mem.get("Workload/docker/web").unwrap().unwrap()).running);
        // The signals that stop a container still do, each with the code its shell gives.
        assert_eq!(call(&c, "POST", "/containers/web/kill?signal=SIGQUIT", "").0, 204);
        let stopped = mem.get("Workload/docker/web").unwrap().unwrap();
        assert_eq!(annotation(&stopped, ANN_EXIT), "131");
    }

    /// `ps -l` and `ps -n N` answer the newest containers, stopped ones too, not every one (the
    /// finding on limit).
    #[test]
    fn ps_with_a_limit_answers_the_newest_container_stopped_or_not() {
        let (mem, c) = fixture();
        for (rank, name) in ["a", "b", "c"].into_iter().enumerate() {
            assert_eq!(call(&c, "POST", &format!("/containers/create?name={name}"), WEB).0, 201);
            let mut doc = mem.get(&format!("Workload/docker/{name}")).unwrap().unwrap();
            set_annotation(&mut doc, ANN_CREATED, &(rank + 1).to_string());
            mem.apply(doc).unwrap();
        }
        call(&c, "POST", "/containers/a/start", "");
        let (status, listed) = call(&c, "GET", "/containers/json?limit=1", "");
        assert_eq!(status, 200);
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
        assert_eq!(listed[0]["Id"], json!(container_id(NAMESPACE, "c")), "{listed}");
        let (_, two) = call(&c, "GET", "/containers/json?limit=2", "");
        assert_eq!(two.as_array().map(Vec::len), Some(2), "{two}");
        // Without a limit, only the running ones, as before.
        let (_, running) = call(&c, "GET", "/containers/json", "");
        assert_eq!(running.as_array().map(Vec::len), Some(1), "{running}");
        assert_eq!(call(&c, "GET", "/containers/json?limit=x", "").0, 400);
    }

    /// A store whose next `fail` reads fail, as a kithd that restarts or drops one request does.
    struct Flaky {
        mem: MemStore,
        fail: Arc<Mutex<u32>>,
    }

    impl Store for Flaky {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            let mut fail = self.fail.lock().unwrap();
            if *fail > 0 {
                *fail -= 1;
                return Err("kithd restarted".into());
            }
            drop(fail);
            self.mem.get(key)
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            self.mem.list(kind, namespace)
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            self.mem.apply(doc)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            self.mem.delete(key)
        }
        fn node(&self) -> Option<String> {
            Some("node-a".into())
        }
    }

    /// A `docker wait` that loses one read to a restart answers the container's code, not the
    /// restart's error (the finding on exit_of): the wait goes on.
    #[test]
    fn a_wait_that_loses_one_read_still_answers_the_real_code() {
        let mem = MemStore::default();
        let fail = Arc::new(Mutex::new(0));
        let c = Containers::new(Box::new(Flaky {
            mem: mem.clone(),
            fail: fail.clone(),
        }));
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let stop = Containers::new(Box::new(mem.clone()));
        let mut polls = 0;
        let reply = c
            .route("POST", "/containers/web/wait", "", b"", &mut || {
                polls += 1;
                if polls == 1 {
                    *fail.lock().unwrap() = 1;
                }
                if polls == 2 {
                    call(&stop, "POST", "/containers/web/stop", "");
                }
                false
            })
            .expect("answered");
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!((reply.status, body), (200, json!({"StatusCode": 143, "Error": null})));
    }

    /// A wait whose reads keep failing gives up with the store's error, not a container's code (the
    /// streamed wait says it in a body with exit code 125: `live.rs`, not reachable from this test).
    #[test]
    fn a_wait_that_cannot_read_gives_up_with_the_store_error() {
        let mem = MemStore::default();
        let fail = Arc::new(Mutex::new(0));
        let c = Containers::new(Box::new(Flaky {
            mem: mem.clone(),
            fail: fail.clone(),
        }));
        call(&c, "POST", "/containers/create?name=web", WEB);
        call(&c, "POST", "/containers/web/start", "");
        let mut polls = 0;
        let reply = c
            .route("POST", "/containers/web/wait", "", b"", &mut || {
                polls += 1;
                if polls == 1 {
                    *fail.lock().unwrap() = 1_000;
                }
                false
            })
            .expect("answered");
        assert_eq!(reply.status, 500);
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        assert!(body.to_string().contains("kithd restarted"), "{body}");
    }

    #[test]
    fn signals_are_read_whatever_their_case() {
        assert_eq!(signal_exit("signal=term").ok(), Some(143));
        assert_eq!(signal_exit("signal=sigint").ok(), Some(130));
        assert_eq!(signal_exit("signal=Quit").ok(), Some(131));
        assert_eq!(signal_exit("").ok(), Some(137));
        assert!(signal_exit("signal=hup").is_err());
    }

    /// `--entrypoint ""` is an empty entrypoint: the command is the Cmd, with no args (the finding
    /// on the empty program name). Without a Cmd it is refused.
    #[test]
    fn an_empty_entrypoint_makes_the_cmd_the_command() {
        let (mem, c) = fixture();
        let run = r#"{"Image":"alpine","Entrypoint":[""],"Cmd":["sh"]}"#;
        assert_eq!(call(&c, "POST", "/containers/create?name=web", run).0, 201);
        let container = &mem.get("Workload/docker/web").unwrap().unwrap()["spec"]["template"]["containers"][0];
        assert_eq!(container["command"], json!(["sh"]), "{container}");
        assert!(container["args"].is_null(), "{container}");
        let bare = r#"{"Image":"alpine","Entrypoint":[""]}"#;
        assert_eq!(call(&c, "POST", "/containers/create?name=bare", bare).0, 400);
    }

    /// A stop whose delete of a Job went through, but whose reply was lost, keeps the container: the
    /// Job is gone and the parked Workload stays (the finding on convert). A delete that did not
    /// go through is rolled back, as before.
    #[test]
    fn a_stop_whose_delete_reply_is_lost_keeps_the_container() {
        struct LostReply(MemStore, Arc<Mutex<bool>>);
        impl Store for LostReply {
            fn get(&self, key: &str) -> Result<Option<Value>, String> {
                self.0.get(key)
            }
            fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
                self.0.list(kind, namespace)
            }
            fn apply(&self, doc: Value) -> Result<(), String> {
                self.0.apply(doc)
            }
            fn delete(&self, key: &str) -> Result<(), String> {
                let mut armed = self.1.lock().unwrap();
                if *armed && key.starts_with("Job/") {
                    *armed = false;
                    self.0.delete(key)?;
                    return Err("the reply was lost".into());
                }
                self.0.delete(key)
            }
            fn node(&self) -> Option<String> {
                Some("node-a".into())
            }
        }
        let mem = MemStore::default();
        let armed = Arc::new(Mutex::new(false));
        let c = Containers::new(Box::new(LostReply(mem.clone(), armed.clone())));
        let job = r#"{"Image":"alpine","HostConfig":{"RestartPolicy":{"Name":"no"}}}"#;
        assert_eq!(call(&c, "POST", "/containers/create?name=once", job).0, 201);
        assert_eq!(call(&c, "POST", "/containers/once/start", "").0, 204);
        *armed.lock().unwrap() = true;
        let (status, said) = call(&c, "POST", "/containers/once/stop", "");
        assert_eq!(status, 204, "{said}");
        assert!(mem.get("Job/docker/once").unwrap().is_none());
        assert_eq!(
            call(&c, "GET", "/containers/once/json", "").0,
            200,
            "the container is gone"
        );
    }

    /// A store with no node (kith docker serve without --node): the Volume names no node.
    struct NoNode(MemStore);

    impl Store for NoNode {
        fn get(&self, key: &str) -> Result<Option<Value>, String> {
            self.0.get(key)
        }
        fn list(&self, kind: &str, namespace: &str) -> Result<Vec<Value>, String> {
            self.0.list(kind, namespace)
        }
        fn apply(&self, doc: Value) -> Result<(), String> {
            self.0.apply(doc)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            self.0.delete(key)
        }
        fn node(&self) -> Option<String> {
            None
        }
    }

    #[test]
    fn a_volume_needs_the_node_serve_was_given() {
        // A kith Volume names its node (the schema requires it): with no --node there is none.
        let mem = MemStore::default();
        let c = Containers::new(Box::new(NoNode(mem.clone())));
        let (status, said) = call(&c, "POST", "/volumes/create", r#"{"Name":"data"}"#);
        assert_eq!(status, 400, "{said}");
        assert!(said.to_string().contains("--node"), "{said}");
        assert!(mem.get("Volume/docker/data").unwrap().is_none());
    }

    #[test]
    fn a_volume_driver_or_its_options_are_refused() {
        let (mem, c) = fixture();
        for body in [
            r#"{"Name":"h","Driver":"nfs"}"#,
            r#"{"Name":"h","DriverOpts":{"type":"none","o":"bind","device":"/etc"}}"#,
        ] {
            assert_eq!(call(&c, "POST", "/volumes/create", body).0, 400, "{body}");
        }
        assert!(mem.get("Volume/docker/h").unwrap().is_none());
        assert_eq!(
            call(&c, "POST", "/volumes/create", r#"{"Name":"h","Driver":"local"}"#).0,
            201
        );
    }

    #[test]
    fn a_volume_an_init_container_or_a_cronjob_mounts_is_not_removed() {
        let (mem, c) = fixture();
        assert_eq!(call(&c, "POST", "/volumes/create", r#"{"Name":"data"}"#).0, 201);
        let mount = json!([{"volume": "data", "path": "/data"}]);
        mem.apply(json!({
            "apiVersion": "kith.dev/v1", "kind": "Workload",
            "metadata": {"name": "w", "namespace": "docker"},
            "spec": {"template": {"containers": [], "initContainers": [{"name": "i", "volumeMounts": mount}]}}
        }))
        .unwrap();
        assert_eq!(call(&c, "DELETE", "/volumes/data", "").0, 409);
        mem.delete("Workload/docker/w").unwrap();
        mem.apply(json!({
            "apiVersion": "kith.dev/v1", "kind": "CronJob",
            "metadata": {"name": "nightly", "namespace": "docker"},
            "spec": {"job": {"template": {"containers": [{"name": "c", "volumeMounts": mount}]}}}
        }))
        .unwrap();
        assert_eq!(call(&c, "DELETE", "/volumes/data", "").0, 409);
        mem.delete("CronJob/docker/nightly").unwrap();
        assert_eq!(call(&c, "DELETE", "/volumes/data", "").0, 204);
    }

    #[test]
    fn an_internal_network_is_refused_and_a_clash_says_whose() {
        let (_, c) = fixture();
        assert_eq!(
            call(&c, "POST", "/networks/create", r#"{"Name":"inner","Internal":true}"#).0,
            400
        );
        assert_eq!(call(&c, "POST", "/networks/create", r#"{"Name":"a_b"}"#).0, 201);
        let (status, said) = call(&c, "POST", "/networks/create", r#"{"Name":"a--b"}"#);
        assert_eq!(status, 409);
        assert!(said.to_string().contains("a_b"), "{said}");
    }

    #[test]
    fn compose_inspects_short_names_after_an_expanded_pull() {
        let (_, c) = fixture();
        let url = "/images/create?fromImage=docker.io%2Flibrary%2Falpine&tag=3.20";
        assert_eq!(call(&c, "POST", url, "").0, 200);
        assert_eq!(call(&c, "GET", "/images/alpine:3.20/json", "").0, 200);
        assert_eq!(call(&c, "GET", "/images/registry.example/alpine:3.20/json", "").0, 404);
    }

    #[test]
    fn compose_inspects_deferred_pulls_before_creating_the_first_container() {
        let (_, c) = fixture();
        let path = "/images/registry.example:5000/app:1/json";
        assert_eq!(call(&c, "GET", path, "").0, 404);
        assert_eq!(
            call(
                &c,
                "POST",
                "/images/create?fromImage=registry.example%3A5000%2Fapp&tag=1",
                ""
            )
            .0,
            200
        );
        let (status, pending) = call(&c, "GET", path, "");
        assert_eq!(status, 200);
        assert_eq!(pending["RepoTags"][0], "registry.example:5000/app:1");
        assert_eq!(
            call(&c, "GET", "/images/json", "").1,
            json!([]),
            "no download or container yet"
        );
        assert_eq!(call(&c, "GET", "/images/registry.example:5000/app:2/json", "").0, 404);
        assert_eq!(
            call(
                &c,
                "POST",
                "/containers/create?name=web",
                r#"{"Image":"registry.example:5000/app:1"}"#
            )
            .0,
            201
        );
        assert_eq!(call(&c, "GET", path, "").1["Id"], pending["Id"]);
        assert_eq!(call(&c, "DELETE", "/containers/web", "").0, 204);
        assert_eq!(call(&c, "GET", path, "").0, 404);
    }

    #[test]
    fn compose_pull_reports_the_decoded_image_reference() {
        let (_, c) = fixture();
        let (_, said) = call(
            &c,
            "POST",
            "/images/create?fromImage=registry.example%3A5000%2Fapp&tag=1.0",
            "",
        );
        assert!(
            said["status"]
                .as_str()
                .unwrap()
                .starts_with("registry.example:5000/app:1.0:"),
            "{said}"
        );
        // A progress line is printed on a terminal.
        assert_eq!(call(&c, "POST", "/images/create?fromImage=web%1B&tag=1.0", "").0, 400);
    }

    #[test]
    fn a_pull_from_a_registry_with_a_port_keeps_its_tag() {
        let (_, c) = fixture();
        let (status, said) = call(&c, "POST", "/images/create?fromImage=localhost:5000/foo&tag=1.0", "");
        assert_eq!(status, 200);
        assert!(said.to_string().contains("localhost:5000/foo:1.0"), "{said}");
    }

    #[test]
    fn a_network_create_leaves_a_foreign_configmap_alone() {
        let (mem, c) = fixture();
        let foreign = json!({
            "apiVersion": "kith.dev/v1",
            "kind": "ConfigMap",
            "metadata": {"name": "front", "namespace": "docker"},
            "spec": {"data": {"keep": "me"}}
        });
        mem.apply(foreign).unwrap();
        assert_eq!(call(&c, "POST", "/networks/create", r#"{"Name":"front"}"#).0, 409);
        let doc = mem.get("ConfigMap/docker/front").unwrap().expect("the ConfigMap");
        assert_eq!(doc["spec"]["data"]["keep"], json!("me"), "{doc}");
        assert!(
            doc["metadata"]["labels"].get("kith.dev/docker-network").is_none(),
            "{doc}"
        );
    }

    #[test]
    fn compose_connect_does_not_change_a_live_containers_network_namespace() {
        let (_, c) = fixture();
        assert_eq!(call(&c, "POST", "/networks/create", r#"{"Name":"front"}"#).0, 201);
        assert_eq!(call(&c, "POST", "/containers/create?name=app", WEB).0, 201);
        assert_eq!(call(&c, "POST", "/containers/app/start", "").0, 204);
        let connect = || call(&c, "POST", "/networks/front/connect", r#"{"Container":"app"}"#).0;
        assert_eq!(connect(), 409, "must stop first to change to pod networking");
        assert_eq!(call(&c, "POST", "/containers/app/stop", "").0, 204);
        assert_eq!(connect(), 200);
        assert_eq!(c.find("app").unwrap()["spec"]["template"]["pod"], true);
    }

    #[test]
    fn compose_endpoints_follow_the_container_across_job_and_workload_changes() {
        let (_, c) = fixture();
        let create = |name| call(&c, "POST", "/networks/create", &json!({"Name":name}).to_string()).1;
        let front = create("garden_default");
        let back = create("garden_db");
        let body = json!({
            "Image":"alpine", "HostConfig":{"NetworkMode":"garden_default"},
            "NetworkingConfig":{"EndpointsConfig":{"garden_default":{
                "NetworkID":front["Id"], "Aliases":["garden-web-1","web"]
            }}}
        });
        let (code, created) = call(&c, "POST", "/containers/create?name=garden-web-1", &body.to_string());
        assert_eq!(code, 201, "{created}");
        let id = created["Id"].as_str().unwrap();
        assert_eq!(
            c.find(id).unwrap()["spec"]["template"]["pod"],
            true,
            "a separate pod is needed for DNS"
        );
        let network = format!("/networks/{}", back["Id"].as_str().unwrap());
        let args = json!({"Container":id,"EndpointConfig":{"Aliases":["reader"]}}).to_string();
        let join = format!("{network}/connect");
        assert_eq!(call(&c, "POST", &join, &args).0, 200);
        assert_eq!(call(&c, "POST", &join, &args).0, 409);
        for action in ["start", "stop"] {
            assert_eq!(call(&c, "POST", &format!("/containers/{id}/{action}"), "").0, 204);
            let (_, info) = call(&c, "GET", &format!("/containers/{id}/json"), "");
            let endpoints = &info["NetworkSettings"]["Networks"];
            assert_eq!(info["HostConfig"]["NetworkMode"], "garden_default");
            assert_eq!(endpoints["garden_default"]["Aliases"], json!(["garden-web-1", "web"]));
            assert_eq!(endpoints["garden_db"]["NetworkID"], back["Id"]);
            assert_eq!(endpoints["garden_db"]["Aliases"], json!(["reader"]));
            assert_eq!(
                call(&c, "GET", &network, "").1["Containers"][id]["Name"],
                "garden-web-1"
            );
            let (_, list) = call(&c, "GET", "/containers/json?all=1", "");
            assert_eq!(&list[0]["NetworkSettings"]["Networks"], endpoints);
            assert_eq!(call(&c, "DELETE", &network, "").0, 409);
        }
        assert_eq!(call(&c, "POST", "/networks/garden_db/disconnect", &args).0, 200);
        assert_eq!(call(&c, "DELETE", &network, "").0, 204);
        assert_eq!(call(&c, "DELETE", "/containers/garden-web-1", "").0, 204);
        assert_eq!(call(&c, "DELETE", "/networks/garden_default", "").0, 204);
    }

    #[test]
    fn compose_checks_network_names_ids_aliases_and_unsupported_endpoint_options_before_writing() {
        let (_, c) = fixture();
        assert_eq!(
            call(&c, "POST", "/networks/create", r#"{"Name":"garden_default"}"#).0,
            201
        );
        for (endpoint, expected) in [
            (json!({"Aliases":[false]}), 400),
            (json!({"NetworkID":"wrong"}), 400),
            (json!({"Aliases":["bad name"]}), 400),
            (json!({"IPAMConfig":{"IPv4Address":"fixed"}}), 501),
            (json!({"Links":["db:backend"]}), 501),
        ] {
            let config = json!({"Image":"alpine","NetworkingConfig":{"EndpointsConfig":{"garden_default":endpoint}}});
            assert_eq!(
                call(&c, "POST", "/containers/create?name=app", &config.to_string()).0,
                expected,
                "{endpoint}"
            );
        }
        let config = json!({"Image":"alpine","HostConfig":{"NetworkMode":"absent"}});
        assert_eq!(
            call(&c, "POST", "/containers/create?name=app", &config.to_string()).0,
            404
        );
        assert_eq!(call(&c, "GET", "/containers/app/json", "").0, 404);
    }

    #[test]
    fn networks_are_records_over_the_one_network() {
        let (_, c) = fixture();
        let (_, listed) = call(&c, "GET", "/networks", "");
        assert_eq!(listed[0]["Name"], json!("bridge"), "{listed}");
        assert_eq!(call(&c, "POST", "/networks/create", r#"{"Name":"front"}"#).0, 201);
        assert_eq!(call(&c, "POST", "/networks/create", r#"{"Name":"front"}"#).0, 409);
        let (_, listed) = call(&c, "GET", "/networks", "");
        assert!(listed.to_string().contains("\"front\""), "{listed}");
        assert_eq!(call(&c, "GET", "/networks/front", "").0, 200);
        assert_eq!(call(&c, "DELETE", "/networks/front", "").0, 204);
        assert_eq!(call(&c, "GET", "/networks/front", "").0, 404);
        assert_eq!(call(&c, "DELETE", "/networks/bridge", "").0, 403);
    }

    #[test]
    fn compose_filters_networks_by_the_docker_name_before_creating_one() {
        let (_, c) = fixture();
        // Compose 5.1.3 lists by name after inspecting a missing network.
        let query = "/networks?filters=%7B%22name%22%3A%5B%22garden_default%22%5D%7D";
        assert_eq!(call(&c, "GET", query, ""), (200, json!([])));
        let config = r#"{"Name":"garden_default","Labels":{"project":"garden"}}"#;
        assert_eq!(call(&c, "POST", "/networks/create", config).0, 201);
        assert_eq!(call(&c, "POST", "/volumes/create", config).0, 201);
        for path in [query, r#"/volumes?filters={"name":{"_default":true}}"#] {
            let (code, result) = call(&c, "GET", path, "");
            assert_eq!(code, 200, "{result}");
            let items = result.get("Volumes").unwrap_or(&result);
            assert_eq!(items[0]["Name"], "garden_default");
        }
        let (_, networks) = call(
            &c,
            "GET",
            r#"/networks?filters={"name":{"brid":true,"garden":false}}"#,
            "",
        );
        assert_eq!(networks.as_array().unwrap().len(), 1);
        assert_eq!(networks[0]["Name"], "bridge");
    }

    #[test]
    fn compose_filters_every_list_by_the_saved_labels() {
        let (_, c) = fixture();
        for project in ["one", "two"] {
            let labels = json!({"com.docker.compose.project":project, "note":"a+b & c=d"});
            let config = json!({"Name": project, "Labels": labels});
            assert_eq!(call(&c, "POST", "/networks/create", &config.to_string()).0, 201);
            assert_eq!(call(&c, "POST", "/volumes/create", &config.to_string()).0, 201);
            let path = format!("/containers/create?name={project}");
            let body = json!({"Image":"alpine", "Labels":labels});
            assert_eq!(call(&c, "POST", &path, &body.to_string()).0, 201);
        }
        for endpoint in ["/networks", "/volumes", "/containers/json"] {
            for filters in [
                r#"%7B%22label%22%3A%5B%22com.docker.compose.project%3Done%22%2C%22note%3Da%2Bb+%26+c%3Dd%22%5D%7D"#,
                r#"{"label":{"com.docker.compose.project=one":true,"note":true}}"#,
                r#"{"name":["missing","on"],"label":["note"]}"#,
                r#"{"name":["one","two"],"label":["com.docker.compose.project=one"]}"#,
            ] {
                let path = format!("{endpoint}?all=1&filters={filters}");
                let (code, result) = call(&c, "GET", &path, "");
                assert_eq!(code, 200, "{path}: {result}");
                let items = result.get("Volumes").unwrap_or(&result).as_array().unwrap();
                assert_eq!(items.len(), 1, "{path}: {items:?}");
                assert_eq!(items[0]["Labels"]["com.docker.compose.project"], "one");
            }
            for filters in [
                r#"{"label":["note","missing"]}"#,
                r#"{"name":["two"],"label":["com.docker.compose.project=one"]}"#,
            ] {
                let path = format!("{endpoint}?all=1&filters={filters}");
                let (code, result) = call(&c, "GET", &path, "");
                assert_eq!(code, 200, "{result}");
                assert_eq!(result.get("Volumes").unwrap_or(&result), &json!([]));
            }
            for (filters, expected) in [
                ("bad", 400),
                ("[]", 400),
                (r#"{"label":[1]}"#, 400),
                (r#"{"name":[1]}"#, 400),
                (r#"{"name":{"x":"true"}}"#, 400),
                (r#"{"other":["x"]}"#, 501),
            ] {
                let path = format!("{endpoint}?filters={filters}");
                assert_eq!(call(&c, "GET", &path, "").0, expected, "{path}");
            }
        }
        for path in ["/networks/one", "/volumes/one", "/containers/one/json"] {
            let (_, inspect) = call(&c, "GET", path, "");
            let labels = &inspect.get("Config").unwrap_or(&inspect)["Labels"];
            assert_eq!(labels["com.docker.compose.project"], "one", "{path}: {inspect}");
        }
    }

    #[test]
    fn docker_review_rejects_malformed_port_options_before_writing() {
        for value in [json!(127), json!(false), Value::Null, json!([]), json!({})] {
            let (mem, c) = fixture();
            let binding = json!({"HostIp": value, "HostPort": "8080"});
            let host = json!({"PortBindings": {"80/tcp": [binding]}});
            let body = json!({"Image":"alpine","HostConfig":host});
            let (code, reply) = call(&c, "POST", "/containers/create?name=web", &body.to_string());
            assert_eq!(code, 400, "{value}: {reply}");
            assert!(reply["message"].as_str().unwrap().contains("HostIp"));
            assert!(mem.0.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn docker_review_publish_all_ports_requires_a_boolean() {
        let (mem, c) = fixture();
        for value in [json!("true"), json!(1), Value::Null, json!([])] {
            let body = json!({"Image":"alpine", "HostConfig":{"PublishAllPorts":value}});
            let (code, reply) = call(&c, "POST", "/containers/create?name=web", &body.to_string());
            assert_eq!(code, 400, "{value}: {reply}");
            assert!(reply["message"].as_str().unwrap().contains("PublishAllPorts"));
            assert!(mem.0.lock().unwrap().is_empty());
        }
        let valid = json!({"Image":"alpine", "HostConfig":{
            "PublishAllPorts":false, "PortBindings":{"80/tcp":[{"HostPort":"8080"}]}
        }});
        assert_eq!(
            call(&c, "POST", "/containers/create?name=web", &valid.to_string()).0,
            201
        );
        assert!(mem.get("Service/docker/web").unwrap().is_some());
    }

    #[test]
    fn docker_review_names_the_resource_that_has_an_invalid_name() {
        let (mem, c) = fixture();
        for kind in ["volume", "network"] {
            for name in ["Data", "a_"] {
                let path = format!("/{kind}s/create");
                let (code, reply) = call(&c, "POST", &path, &json!({"Name":name}).to_string());
                assert_eq!(code, 400, "{reply}");
                let message = reply["message"].as_str().unwrap();
                assert!(
                    message.contains(&format!("invalid {kind} name")) && message.contains(name),
                    "{message}"
                );
            }
        }
        assert!(mem.0.lock().unwrap().is_empty());
    }

    #[test]
    fn port_bindings_become_a_service_and_a_failed_service_leaves_no_workload() {
        let body = r#"{"Image":"alpine","HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]}}}"#;
        let (mem, c) = fixture();
        assert_eq!(call(&c, "POST", "/containers/create?name=web", body).0, 201);
        let service = mem.get("Service/docker/web").unwrap().expect("the Service");
        assert_eq!(service["spec"]["selector"][LABEL], json!("web"));
        assert_eq!(service["spec"]["ports"][0]["port"], json!(8080));
        assert_eq!(service["spec"]["ports"][0]["targetPort"], json!(80));
        // Remove the container: its Service goes, a recreate under the same name works.
        assert_eq!(call(&c, "DELETE", "/containers/web", "").0, 204);
        assert!(mem.get("Service/docker/web").unwrap().is_none());
        assert_eq!(call(&c, "POST", "/containers/create?name=web", body).0, 201);

        let (mem, _, refusing) = failing(&["apply Service/docker/web"]);
        let (status, reply) = call(&refusing, "POST", "/containers/create?name=web", body);
        assert_eq!(status, 400, "{reply}");
        assert!(
            mem.get("Workload/docker/web").unwrap().is_none(),
            "no Workload is left behind"
        );
        assert!(mem.get("Service/docker/web").unwrap().is_none());
    }

    #[test]
    fn refusals_are_in_dockers_json_shape() {
        let (mem, c) = fixture();
        for body in [
            r#"{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/e"}]}}"#,
            r#"{"Image":"alpine","HostConfig":{"Binds":["/etc:/etc"]}}"#,
            r#"{"Image":"alpine","HostConfig":{"Binds":["/data"]}}"#,
            r#"{"Image":"alpine","Volumes":{"/data":{}}}"#,
            r#"{"Image":"alpine","HostConfig":{"NetworkMode":"host"}}"#,
            r#"{"Image":"alpine","HostConfig":{"PublishAllPorts":true}}"#,
        ] {
            let (status, reply) = call(&c, "POST", "/containers/create?name=x", body);
            assert_eq!(status, 400, "{body}: {reply}");
            assert!(
                reply["message"].as_str().is_some_and(|m| m.starts_with("kith:")),
                "{reply}"
            );
        }
        assert!(mem.0.lock().unwrap().is_empty(), "nothing was made");
    }

    #[test]
    fn a_service_that_is_not_the_containers_is_kept() {
        let (mem, c) = fixture();
        mem.apply(json!({"apiVersion": "kith.dev/v1", "kind": "Service",
            "metadata": {"name": "web", "namespace": "docker"}, "spec": {"ports": []}}))
            .unwrap();
        let published =
            r#"{"Image":"alpine","HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]}}}"#;
        let (status, reply) = call(&c, "POST", "/containers/create?name=web", published);
        assert_eq!(status, 409, "{reply}");
        assert!(mem.get("Workload/docker/web").unwrap().is_none(), "no Workload is left");
        assert!(
            mem.get("Service/docker/web").unwrap().unwrap()["spec"]["ports"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn times_are_rfc3339_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}

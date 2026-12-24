//! Images made in the cluster, and the registry that serves them.
//!
//! An `Image` names a Volume. When the Job it names, if any, has succeeded, the volume's node
//! packs its directory as a layer of an OCI image: the only one, or the one on top of those of
//! the Image it is `from`. The layer, the image's config and its manifest are kept as Blobs, which
//! other nodes hold too. Nothing runs to build: the steps of a build are the containers of an
//! ordinary Job that fill the volume.
//!
//! Every node serves the cluster's Images to itself, as a registry that can only be read:
//! `localhost:PORT/NAMESPACE/NAME:TAG` is the Image `NAME` of `NAMESPACE`, on any node.
//! "Itself" is kithd's own pull and nothing else on the node: an Image is a packed Volume,
//! and every process and container of the node can reach its loopback (see [`Door`]).
//
// ponytail: one layer an Image, and one under it is an Image of the namespace, not a registry's;
// made once for a spec and what is under it (a new tag is a new image: nodes keep a tag they have
// pulled); nothing is pushed with the registry protocol; the Blobs of an Image that is deleted are
// let go of by the leader ten minutes after nothing lists them (see [`released`]).

use crate::Shared;
use crate::blobs::Incoming;
use crate::volumes::Dir;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use kith_api::kinds::ImageSpec;
use kith_api::store::Store;
use kith_store::Command;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How often a node looks for an image to make.
const ROUND: Duration = Duration::from_secs(5);
const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// An image to make now.
#[derive(Debug)]
struct Job {
    key: String,
    namespace: String,
    dir: Dir,
    spec: ImageSpec,
    base: Option<Base>,
    /// What it is made of (the spec, the Job's run and the image under it), hashed.
    of: String,
    /// The Blobs of the image it was before.
    old: Vec<String>,
    failures: u32,
}

/// A status from before the spec changed says nothing about this run.
fn succeeded(job: &kith_api::Resource) -> Option<u64> {
    let revision = job.metadata.revision?;
    let status = job.status.as_ref()?;
    (status["observedRevision"] == revision && status["state"] == "succeeded").then_some(revision)
}

/// Only the leader reports missing inputs. The birth entry survives compaction
/// and changes even when a Job is deleted, recreated and completed between two
/// rounds at the same revision. A worker's view lacks this history.
fn waiting(store: &Store) -> Vec<(String, serde_json::Map<String, Value>)> {
    let mut statuses = Vec::new();
    for image in store.list(Some("Image")) {
        let namespace = image.metadata.namespace.as_deref().unwrap_or("default");
        let Some(volume) = image.spec["volume"].as_str() else {
            continue;
        };
        let volume = format!("Volume/{namespace}/{volume}");
        let job = image.spec["job"].as_str().map(|name| format!("Job/{namespace}/{name}"));
        let pending = job.as_ref().filter(|key| store.get(key).and_then(succeeded).is_none());
        let entry = job.as_ref().and_then(|key| store.born(key)).map(|(entry, _)| entry);
        let status = image.status.as_ref().unwrap_or(&Value::Null);
        let last = status["jobEntry"].as_u64();
        let mut fields = serde_json::Map::new();
        if entry != last {
            fields.insert("jobEntry".into(), json!(entry));
        }
        // A store without birth entries can still observe a Job waiting for its next run.
        if (pending.is_some() || last.is_some() && entry != last)
            && (!status["of"].is_null() || !status["tried"].is_null())
        {
            for key in ["of", "tried", "failures"] {
                fields.insert(key.into(), Value::Null);
            }
        }
        let reason = if store.get(&volume).is_none() {
            Some(format!("waiting for {volume}"))
        } else {
            // (An image that is made lists the layers under it: it needs the other no more.)
            let from = image.spec["from"].as_str();
            let gone = from.is_some_and(|from| store.get(&format!("Image/{namespace}/{from}")).is_none());
            let ran = job.as_ref().and_then(|key| succeeded(store.get(key)?)).unwrap_or(0);
            let made = status["of"].as_str().and_then(|of| of.split_once('-'));
            let done = gone && made.is_some_and(|(own, _)| own == made_of(&image.spec, ran));
            let from = (pending.is_none() && !done)
                .then(|| base_of(store, image).err())
                .flatten();
            pending.map(|key| format!("waiting for {key} to succeed")).or(from)
        };
        if let Some(reason) = reason {
            if status["message"] != reason || status["waiting"] != true {
                fields.insert("message".into(), reason.into());
                fields.insert("waiting".into(), true.into());
            }
        } else if status["waiting"] == true {
            fields.insert("waiting".into(), Value::Null);
            fields.insert("message".into(), Value::Null);
        }
        if !fields.is_empty() {
            statuses.push((image.key(), fields));
        }
    }
    statuses
}

/// What an Image is made of that is its own, hashed: the spec, and which run of the Job filled the volume.
fn made_of(spec: &Value, ran: u64) -> String {
    blake3::hash(format!("{spec}/{ran}").as_bytes()).to_hex()[..16].to_string()
}

/// How many Images may be under one another.
const DEEPEST: usize = 16;

/// The image under one being made (`from`), as its status has it.
#[derive(Clone, Debug, PartialEq)]
struct Base {
    /// The sha256 of its manifest, in hex.
    manifest: String,
    /// The Blob each of its pieces is, by its sha256.
    blobs: BTreeMap<String, String>,
}

/// What `image` is made on, if its spec says `from`; or what it waits for, or why it is not made.
fn base_of(store: &Store, image: &kith_api::Resource) -> Result<Option<Base>, String> {
    let Some(from) = image.spec["from"].as_str() else {
        return Ok(None);
    };
    let namespace = image.metadata.namespace.as_deref().unwrap_or("default");
    // (A worker may name only blobs it made in a status, and is sent no Image but those it runs.)
    let volume = image.spec["volume"].as_str().unwrap_or_default();
    let dir = crate::volumes::dir(store, namespace, volume);
    if dir.is_some_and(|dir| crate::access::is_worker(store, &dir.node)) {
        return Err("an Image `from` another is made on a control node: put its Volume on one".to_string());
    }
    let mut under = from.to_string();
    for _ in 0..DEEPEST {
        if under == image.metadata.name {
            return Err(format!("it is `from` {from}, which is made of this Image itself"));
        }
        let next = store.get(&format!("Image/{namespace}/{under}"));
        match next.and_then(|next| next.spec["from"].as_str()) {
            Some(next) => under = next.to_string(),
            None => {
                let key = format!("Image/{namespace}/{from}");
                let base = store.get(&key).ok_or_else(|| format!("waiting for {key}"))?;
                let made = || {
                    let status = base.status.as_ref()?;
                    let manifest = status["digest"].as_str()?.strip_prefix("sha256:")?.to_string();
                    let blobs = kith_yaml::from_value(&status["blobs"]).ok()?;
                    Some(Base { manifest, blobs })
                };
                return made().map(Some).ok_or_else(|| format!("waiting for {key} to be made"));
            }
        }
    }
    Err(format!(
        "more than {DEEPEST} Images are under it, or they go in a circle"
    ))
}

fn failure(job: &Job, why: &str, now: u64) -> Value {
    failed_fields(why, job.failures.saturating_add(1), now)
}

/// The status fields of an Image whose make failed `failures` times in a row.
pub(crate) fn failed_fields(why: &str, failures: u32, now: u64) -> Value {
    let wait = crate::replicas::retry_after(failures).as_secs();
    json!({"message": format!("{why} (retry in {wait} seconds)"), "tried": now, "failures": failures})
}

/// The Images of volumes on `me` that are to be made at `now`.
fn due(store: &Store, me: &str, now: u64) -> Vec<Job> {
    let job = |image: &kith_api::Resource| {
        let spec: ImageSpec = kith_yaml::from_value(&image.spec).ok()?;
        let namespace = image.metadata.namespace.clone().unwrap_or_else(|| "default".into());
        let dir = crate::volumes::dir(store, &namespace, &spec.volume).filter(|dir| dir.node == me)?;
        let status = image.status.as_ref().unwrap_or(&Value::Null);
        // The leader clears its waiting message before a worker can report a build failure.
        if status["waiting"] == true {
            return None;
        }
        let ran = match &spec.job {
            Some(job) => succeeded(store.get(&format!("Job/{namespace}/{job}"))?)?,
            None => 0,
        };
        let base = base_of(store, image).ok()?;
        let own = made_of(&image.spec, ran);
        // (And the image under it, by its manifest.)
        let of = match &base {
            Some(base) => format!("{own}-{}", base.manifest),
            None => own,
        };
        // (Made once, unless a Blob of it is gone: one let go of as unlisted in the instant between
        // a make that reused it and the status that lists it. Made again, it is put back.)
        let whole = status["blobs"].as_object().is_none_or(|blobs| {
            blobs
                .values()
                .filter_map(Value::as_str)
                .all(|blob| store.get(&format!("Blob/{namespace}/{blob}")).is_some())
        });
        let failures = u32::try_from(status["failures"].as_u64().unwrap_or(0)).unwrap_or(u32::MAX);
        let retry = status["tried"]
            .as_u64()
            .map(|tried| tried.saturating_add(crate::replicas::retry_after(failures).as_secs()));
        if status["of"] == of.as_str() && whole || retry.is_some_and(|at| now < at) {
            return None;
        }
        let old = status["blobs"].as_object().into_iter().flatten();
        let old = old.filter_map(|(_, blob)| Some(blob.as_str()?.to_string())).collect();
        Some(Job {
            key: image.key(),
            namespace,
            dir,
            spec,
            base,
            of,
            old,
            failures,
        })
    };
    store.list(Some("Image")).filter_map(job).collect()
}

/// A piece of an image in the blob store: its sha256 (hex), the blob it is, its size.
type Piece = (String, String, u64);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `bytes` kept as a blob.
fn keep(blobs: &Path, bytes: &[u8]) -> Result<Piece, String> {
    let mut incoming = Incoming::new(blobs).map_err(|e| format!("the blob store: {e}"))?;
    incoming.write(bytes).map_err(|e| format!("the blob store: {e}"))?;
    let (blob, size) = incoming.keep(None)?;
    Ok((hex(&Sha256::digest(bytes)), blob, size))
}

/// The manifest and the config of the image a new layer goes on.
struct Under {
    manifest: Value,
    config: Value,
}

/// `spec` as the config of a container: over the one of the image under it, as a Dockerfile's
/// `FROM` has it. What it says takes the place of what was there; a variable, that of its name
/// only; and an entrypoint of its own does away with the arguments of the old one.
fn run_config(spec: &ImageSpec, under: Option<&Value>) -> Value {
    let mut run = under
        .filter(|run| run.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let env = |entry: &str| entry.split('=').next().unwrap_or_default().to_string();
    let own: BTreeSet<String> = spec.env.iter().map(|entry| env(entry)).collect();
    let there = run["Env"].as_array().into_iter().flatten().filter_map(Value::as_str);
    let kept = there.filter(|entry| !own.contains(&env(entry))).map(String::from);
    run["Env"] = kept.chain(spec.env.iter().cloned()).collect::<Vec<_>>().into();
    if under.is_none() || !spec.entrypoint.is_empty() {
        run["Entrypoint"] = json!(spec.entrypoint);
        run["Cmd"] = json!(spec.cmd);
    } else if !spec.cmd.is_empty() {
        run["Cmd"] = json!(spec.cmd);
    }
    if let Some(dir) = &spec.working_dir {
        run["WorkingDir"] = dir.as_str().into();
    }
    run
}

/// The directory `dir` as an OCI image in the blob store at `blobs`: its layer (a plain
/// tar: its digest is its diff id), its config and its manifest. The layer goes on those of
/// the image `under` it, if there is one, which are not copied: they are Blobs already.
fn pack(dir: &Path, blobs: &Path, spec: &ImageSpec, under: Option<&Under>) -> Result<[Piece; 3], String> {
    let (blob, size) = crate::backups::archive(dir, blobs)?;
    let failed = |e: std::io::Error| format!("reading the layer: {e}");
    let mut file = std::fs::File::open(blobs.join(&blob)).map_err(failed)?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; 64 << 10];
    loop {
        match std::io::Read::read(&mut file, &mut chunk).map_err(failed)? {
            0 => break,
            n => hasher.update(&chunk[..n]),
        }
    }
    let layer = (hex(&hasher.finalize()), blob, size);
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let list = |value: &Value| {
        value
            .as_array()
            .cloned()
            .ok_or("the image under it is not one kith made")
    };
    let (mut layers, mut diffs) = match under {
        Some(under) => (
            list(&under.manifest["layers"])?,
            list(&under.config["rootfs"]["diff_ids"])?,
        ),
        None => (Vec::new(), Vec::new()),
    };
    let digest = format!("sha256:{}", layer.0);
    diffs.push(digest.as_str().into());
    layers.push(json!({ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest, "size": layer.2 }));
    let config = json!({
        "architecture": under.and_then(|under| under.config["architecture"].as_str()).unwrap_or(architecture),
        "os": "linux", "config": run_config(spec, under.map(|under| &under.config["config"])),
        "rootfs": { "type": "layers", "diff_ids": diffs },
    });
    let config = keep(blobs, config.to_string().as_bytes())?;
    let manifest = json!({
        "schemaVersion": 2, "mediaType": MANIFEST,
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", config.0), "size": config.2 },
        "layers": layers,
    });
    let manifest = keep(blobs, manifest.to_string().as_bytes())?;
    Ok([layer, config, manifest])
}

/// The Blobs of the layers of the image `under`, whose pieces are the Blobs `base` lists: with the
/// sha256 and the size of each, as a [`Piece`].
fn layers_of(under: &Under, base: &Base) -> Result<Vec<Piece>, String> {
    let layers = under.manifest["layers"].as_array().into_iter().flatten();
    let piece = |layer: &Value| {
        let sha = layer["digest"].as_str()?.strip_prefix("sha256:")?;
        Some((sha.to_string(), base.blobs.get(sha)?.clone(), layer["size"].as_u64()?))
    };
    let layers = layers.map(piece).collect::<Option<Vec<_>>>();
    layers.ok_or("the image under it does not say which Blob each of its layers is".to_string())
}

/// The manifest and the config of the image `base` of `namespace`, fetched if they are not here.
async fn under(shared: &Shared, namespace: &str, base: &Base) -> Result<Under, String> {
    let read = async |sha: &str| {
        let blob = base.blobs.get(sha).ok_or("the image under it lacks a piece")?;
        let file = crate::blobs::here(shared, &format!("Blob/{namespace}/{blob}")).await?;
        let text = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        serde_json::from_slice::<Value>(&text).map_err(|e| format!("the image under it: {e}"))
    };
    let manifest = read(&base.manifest).await?;
    let config = manifest["config"]["digest"].as_str().unwrap_or_default();
    let config = read(config.trim_start_matches("sha256:")).await?;
    Ok(Under { manifest, config })
}

/// Makes the image: its pieces in the blob store, a Blob for each, and the status that says so.
async fn make(shared: &Shared, state: &Path, job: &Job) -> Result<Value, String> {
    let from = crate::root_part::volume(state, &job.dir)?;
    let (blobs, spec) = (crate::blobs::dir(shared), job.spec.clone());
    let (under, below) = match &job.base {
        Some(base) => {
            let under = under(shared, &job.namespace, base).await?;
            let below = layers_of(&under, base)?;
            // (One that is gone is the other Image's to make again: a Blob written for it here would
            // be one with no bytes anywhere.)
            let gone = {
                let held = shared.store.lock().expect("a handler panicked holding the store");
                let there = |piece: &&Piece| {
                    let key = format!("Blob/{}/{}", job.namespace, piece.1);
                    held.store.get(&key).is_none()
                };
                below.iter().find(there).map(|piece| piece.1.clone())
            };
            if let Some(blob) = gone {
                return Err(format!("the Blob {blob} of the image under it is gone"));
            }
            (Some(under), below)
        }
        None => (None, Vec::new()),
    };
    let packed = tokio::task::spawn_blocking(move || pack(from.held(), &blobs, &spec, under.as_ref())).await;
    let packed = packed.map_err(|e| e.to_string())??;
    let digest = format!("sha256:{}", packed[2].0);
    // (The layers under it are this image's too: it lists them, so they stay when the other goes.)
    let pieces: Vec<Piece> = below.into_iter().chain(packed).collect();
    // (The same bytes as a Blob that is there: it is that Blob, whoever made it, with its copies
    // raised to what this Image asks where this node may raise it.)
    let refused = crate::blobs::write_wanted(shared, |store| {
        let mut wanted = Vec::new();
        for (_, blob, size) in &pieces {
            wanted.push(crate::blobs::wanted(
                store,
                job.dir.node.as_str(),
                &job.namespace,
                blob,
                *size,
                crate::blobs::IMAGE,
                job.spec.copies,
            )?);
        }
        Ok(wanted)
    })
    .await?;
    let named: serde_json::Map<String, Value> = pieces
        .iter()
        .map(|(sha, blob, _)| (sha.clone(), blob.as_str().into()))
        .collect();
    Ok(json!({
        "digest": digest, "size": pieces.iter().map(|piece| piece.2).sum::<u64>(),
        "blobs": named, "of": job.of, "message": crate::blobs::copies_message(&refused),"tried": null, "failures": null,
    }))
}

/// Lets go of the Blobs of the image `job` was before, but for those `kept`, those kith
/// did not make and those another Image or a Backup of the namespace has too. (When the
/// image's bytes are a backup's identical bytes, the Blob is made by whichever came first: one
/// a Backup lists is not deleted here, and once nothing lists it [`released`] lets go of it.)
async fn forget(shared: &Shared, job: &Job, kept: &Value) {
    let keeps = |blob: &str| {
        kept["blobs"]
            .as_object()
            .is_some_and(|blobs| blobs.values().any(|name| name == blob))
    };
    for blob in job.old.iter().filter(|blob| !keeps(blob)) {
        let key = format!("Blob/{}/{blob}", job.namespace);
        let ours = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let made = state
                .store
                .get(&key)
                .is_some_and(|blob| crate::blobs::made_by(blob, crate::blobs::IMAGE));
            made && !crate::backups::listed(&state.store, &job.namespace, &job.key, blob)
        };
        if ours && let Err(e) = shared.submit_node(Command::Delete { key: key.clone() }).await {
            eprintln!("kithd: image {}: {key} was not removed: {e}", job.key);
        }
    }
}

/// How long a Blob an Image made may be listed by no Image and no Backup before it is let go of.
/// (A running `make` puts its Blobs before it writes the status that lists them. If one is let
/// go of in that instant anyway, `due` makes the Image again: see there.)
const UNLISTED: Duration = Duration::from_secs(600);

/// The keys of the Blobs an Image made that no Image or Backup has listed for `UNLISTED`:
/// those of an Image that was deleted. `seen` is when each was first seen unlisted (a monotonic
/// clock: a step of the wall clock neither lets one go early nor holds it).
fn released(store: &Store, seen: &mut BTreeMap<String, Instant>, now: Instant) -> Vec<String> {
    let mut made = BTreeSet::new();
    let mut out = Vec::new();
    for blob in store
        .list(Some("Blob"))
        .filter(|b| crate::blobs::made_by(b, crate::blobs::IMAGE))
    {
        let namespace = blob.metadata.namespace.as_deref().unwrap_or("default");
        let key = blob.key();
        if crate::backups::listed(store, namespace, "", &blob.metadata.name) {
            seen.remove(&key);
        } else if now.saturating_duration_since(*seen.entry(key.clone()).or_insert(now)) >= UNLISTED {
            out.push(key.clone());
        }
        made.insert(key);
    }
    seen.retain(|key, _| made.contains(key));
    out
}

/// Makes the images that are due of the volumes on this node.
pub async fn run(shared: Arc<Shared>, state: PathBuf, mut stopping: watch::Receiver<bool>) {
    // When the leader first saw each Blob of an Image unlisted (kept by the leader only).
    let mut unlisted = BTreeMap::new();
    loop {
        tokio::select! {
            _ = stopping.changed() => return,
            () = tokio::time::sleep(ROUND) => {}
        }
        let now = kith_api::store::now();
        // One node lets go of the Blobs of deleted Images: the leader (blob gc does the files).
        if crate::dns::leads(&shared) {
            let (gone, statuses) = {
                let state = shared.store.lock().expect("a handler panicked holding the store");
                (
                    released(&state.store, &mut unlisted, Instant::now()),
                    waiting(&state.store),
                )
            };
            // (Planned from this node's view as the leader: put here, or left to the leader that is.)
            if !statuses.is_empty() {
                match shared.write_here(Command::Patch { statuses }).await {
                    Ok(_) => {}
                    Err(e) => eprintln!("kithd: waiting images: {e}"),
                }
            }
            for key in gone {
                match shared.submit_node_here(Command::Delete { key: key.clone() }).await {
                    Ok(true) | Err(kith_api::store::Error::NotFound(_)) => {}
                    // (This node leads no more: the next leader releases the rest.)
                    Ok(false) => break,
                    Err(e) => eprintln!("kithd: {key} of a deleted image was not removed: {e}"),
                }
            }
        } else {
            unlisted.clear();
        }
        let jobs = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            due(&state.store, shared.members.me(), now)
        };
        // ponytail: one at a time; a large volume holds up the next image.
        for job in jobs {
            // (What it replaced is let go of once its status that names the new blobs is written: a
            // refused or lost Patch leaves the old blobs listed and in place, as before.)
            let mut replaced = None;
            let fields = match make(&shared, &state, &job).await {
                Ok(made) => {
                    eprintln!(
                        "kithd: image {} made ({})",
                        job.key,
                        made["digest"].as_str().unwrap_or_default()
                    );
                    replaced = Some(made.clone());
                    made
                }
                Err(e) => {
                    eprintln!("kithd: image {} was not made: {e}", job.key);
                    failure(&job, &e, kith_api::store::now())
                }
            };
            let statuses = vec![(job.key.clone(), fields.as_object().expect("an object").clone())];
            let patch = shared.submit(Command::Patch { statuses });
            let let_go = async {
                if let Some(made) = &replaced {
                    forget(&shared, &job, made).await;
                }
            };
            if let Err(e) = after_patch(patch, let_go).await {
                eprintln!("kithd: image {}: its status was not written: {e}", job.key);
                // (Refused whole, as a worker's that names a blob another node made is: said
                // on it and tried again later, not made anew each round.)
                let failed = failure(&job, &e.to_string(), kith_api::store::now());
                let statuses = vec![(job.key.clone(), failed.as_object().expect("an object").clone())];
                drop(shared.submit(Command::Patch { statuses }).await);
            }
        }
    }
}

// ---- The registry ----

/// What a request to the registry asks for: (namespace, name, a manifest or a blob, which).
fn asked(path: &str) -> Option<(&str, &str, bool, &str)> {
    let mut parts = path.strip_prefix("/v2/")?.split('/');
    let (namespace, name, what, which) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let manifest = match what {
        "manifests" => true,
        "blobs" => false,
        _ => return None,
    };
    (parts.next().is_none() && !which.is_empty()).then_some((namespace, name, manifest, which))
}

/// The Blob (its key) and the sha256 of what `path` asks for, as the Images in `store` have it.
fn found(store: &Store, path: &str) -> Option<(String, String)> {
    let (namespace, name, manifest, which) = asked(path)?;
    let image = store.get(&format!("Image/{namespace}/{name}"))?;
    let status = image.status.as_ref()?;
    let spec: ImageSpec = kith_yaml::from_value(&image.spec).ok()?;
    let digest = status["digest"].as_str()?.strip_prefix("sha256:")?;
    let sha = match which.strip_prefix("sha256:") {
        Some(sha) if manifest => (sha == digest).then_some(sha)?,
        Some(sha) => sha,
        // (A tag: the manifest's, and only while the image is what the spec says.)
        None => (manifest && which == spec.tag()).then_some(digest)?,
    };
    let blob = status["blobs"][sha].as_str()?;
    Some((format!("Blob/{namespace}/{blob}"), sha.to_string()))
}

async fn answer(shared: Arc<Shared>, uri: Uri) -> Response {
    if uri.path() == "/v2/" || uri.path() == "/v2" {
        return ([(header::CONTENT_TYPE, "application/json")], "{}").into_response();
    }
    let unknown = || {
        let said = json!({ "errors": [{ "code": "MANIFEST_UNKNOWN", "message": "no Image of the cluster is that" }] });
        (StatusCode::NOT_FOUND, axum::Json(said)).into_response()
    };
    let known = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        found(&state.store, uri.path())
    };
    let Some((key, sha)) = known else { return unknown() };
    let file = match crate::blobs::here(&shared, &key).await {
        Ok(path) => std::fs::File::open(path),
        Err(e) => Err(std::io::Error::other(e)),
    };
    if let Err(e) = &file {
        eprintln!("kithd: registry: {key}: {e}");
    }
    piece(uri.path(), &sha, file)
}

/// The piece `sha` of an image as the registry sends it, asked for at `path`.
fn piece(path: &str, sha: &str, file: std::io::Result<std::fs::File>) -> Response {
    match file.and_then(|file| Ok((file.metadata()?.len(), file))) {
        Ok((size, file)) => {
            let kind = if path.contains("/manifests/") {
                MANIFEST
            } else {
                "application/octet-stream"
            };
            let head = [
                (header::CONTENT_LENGTH, size.to_string()),
                (header::CONTENT_TYPE, kind.to_string()),
                (
                    header::HeaderName::from_static("docker-content-digest"),
                    format!("sha256:{sha}"),
                ),
            ];
            (head, Body::from_stream(crate::blobs::chunks(file))).into_response()
        }
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    }
}

/// The registry's certificate (DER) and the server that shows it, or why there is neither.
type Tls = Result<(Vec<u8>, Arc<rustls::ServerConfig>), String>;

/// What stands between this node's registry and everything on the node that is not
/// kithd's own pull. Made anew for every start and written nowhere: a certificate only
/// that pull trusts (so nothing of a pull is read off the loopback, and whoever takes the
/// port in kithd's place is shown no password), and a password only it is given.
pub struct Door {
    pub local: kith_runtime::Local,
    /// Made when the registry is first asked, by the pull or by whoever connects: making
    /// a key at start cost a node that serves no Image half a megabyte of resident memory.
    tls: Arc<OnceLock<Tls>>,
    /// SHA-256 of the `authorization` a request must carry.
    wanted: [u8; 32],
    /// Why the registry's port is not this kithd's, where it could not be taken.
    shut: Arc<OnceLock<String>>,
}

impl Door {
    pub fn new(port: u16) -> Result<Door, String> {
        let mut secret = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
            .map_err(|_| "no random bytes from the system")?;
        let password = hex(&secret);
        let tls = Arc::new(OnceLock::new());
        let shut = Arc::new(OnceLock::<String>::new());
        let (made, why) = (tls.clone(), shut.clone());
        // (No port, no certificate: the pull stops here, with the reason, and asks no one.)
        let certificate = move || match why.get() {
            Some(why) => Err(why.clone()),
            None => Door::made(&made).clone().map(|(certificate, _)| certificate),
        };
        let said = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        Ok(Door {
            wanted: Sha256::digest(format!("Basic {said}")).into(),
            tls,
            shut,
            local: kith_runtime::Local {
                port,
                password,
                certificate: Arc::new(certificate),
            },
        })
    }

    /// Take the registry's port ([`bind`]). Where it cannot be taken, every pull of an own
    /// Image from now on is told why.
    pub fn bind(&self) -> std::io::Result<std::net::TcpListener> {
        let port = self.local.port;
        let taken = bind(port);
        if let Err(e) = &taken {
            let _ = self.shut.set(format!(
                "127.0.0.1:{port} could not be taken ({e}): this node serves no Image"
            ));
        }
        taken
    }

    fn made(tls: &OnceLock<Tls>) -> &Tls {
        tls.get_or_init(crate::pki::local_config)
    }

    /// What a request that does not carry this start's password is told; `None` lets it in.
    // Digests are compared, so how long that takes says nothing about the password.
    fn refusal(&self, headers: &HeaderMap) -> Option<Response> {
        let said = headers.get(header::AUTHORIZATION).map(|said| said.as_bytes());
        if <[u8; 32]>::from(Sha256::digest(said.unwrap_or_default())) == self.wanted {
            return None;
        }
        let why =
            json!({ "errors": [{ "code": "UNAUTHORIZED", "message": "this registry answers its node's kithd only" }] });
        // (Basic, and no token realm: there is nowhere else to send the password. And the
        // connection closes after it: nothing more is answered on one that was refused.)
        let ask = [
            (header::WWW_AUTHENTICATE, "Basic realm=\"kithd\""),
            (header::CONNECTION, "close"),
        ];
        Some((StatusCode::UNAUTHORIZED, ask, axum::Json(why)).into_response())
    }
}

/// The registry's connections, shaken or not, at a time (a slot is taken before a connection
/// is accepted and kept until it closes; kithd pulls a handful of layers at a time), and
/// the time a connection may move no byte, from its handshake's end, before it is closed
/// (while it is answering a request, that time does not run).
// ponytail: a process of the node can still take the registry's slots in turn (a few seconds
// each), or hold one on a request, and slow Image pulls: telling peers apart needs their identity,
// which SO_PEERCRED does not give on TCP. A limit per user, or a Unix socket, if that is seen.
const CONNECTIONS: usize = 64;
const IDLE: Duration = Duration::from_secs(5);
/// How long a TLS handshake may take (on the loopback it is milliseconds), and how long a
/// request's head may take to arrive whole (hyper's header read time; a head past 64 KiB is
/// refused by hyper, too).
const HANDSHAKE: Duration = Duration::from_secs(2);
const HEAD: Duration = Duration::from_secs(5);
/// How long a stopping registry waits for its open connections to finish their answers before
/// they are dropped.
const DRAIN: Duration = Duration::from_secs(3);

type Secured = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// The requests a connection is answering now. While one is, the connection's idle time does
/// not run: an answer may wait on a copy from another node far longer than the idle time.
#[derive(Clone, Default)]
struct Busy(Arc<std::sync::atomic::AtomicUsize>);

impl Busy {
    /// Counts a request as answered until the returned guard is dropped (a dropped handler too).
    fn answering(&self) -> Answering {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Answering(self.clone())
    }

    fn is_answering(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst) > 0
    }
}

struct Answering(Busy);

impl Drop for Answering {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A connection the registry serves: its TLS stream, which closes once no byte moves for
/// the idle time (`Idle`, counted from the handshake's end), and the slot it has held since
/// before it was accepted, given back when it closes.
struct Slotted {
    stream: crate::ingress::Idle<Secured>,
    busy: Busy,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl Slotted {
    /// While a request is answered, the idle time starts over at every poll of the stream.
    fn renew_if_answering(&mut self) {
        if self.busy.is_answering() {
            self.stream.renew();
        }
    }
}

impl tokio::io::AsyncRead for Slotted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.renew_if_answering();
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Slotted {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.renew_if_answering();
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.renew_if_answering();
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.renew_if_answering();
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The registry's connections, each once its handshake is done.
fn listen(
    tcp: tokio::net::TcpListener,
    tls: Arc<OnceLock<Tls>>,
    bound: usize,
    idle: Duration,
) -> tokio::sync::mpsc::Receiver<Slotted> {
    let (tx, ready) = tokio::sync::mpsc::channel(bound);
    let slots = Arc::new(tokio::sync::Semaphore::new(bound));
    tokio::spawn(async move {
        loop {
            // (Nobody serves any more: the port is given back, even with every slot taken.)
            let slot = tokio::select! {
                () = tx.closed() => return,
                slot = slots.clone().acquire_owned() => slot,
            };
            let Ok(slot) = slot else {
                return;
            };
            let accepted = tokio::select! {
                () = tx.closed() => return,
                accepted = tcp.accept() => accepted,
            };
            let Ok((stream, _)) = accepted else {
                // Out of file descriptors, most likely: let some close.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let (tls, tx) = (tls.clone(), tx.clone());
            tokio::spawn(async move {
                // (No certificate: nobody is let in, and the pull says why.)
                let Ok((_, tls)) = Door::made(&tls) else { return };
                let acceptor = tokio_rustls::TlsAcceptor::from(tls.clone());
                let shaken = tokio::time::timeout(HANDSHAKE, acceptor.accept(stream)).await;
                // (A connection that did not shake hands gives its slot back here.)
                if let Ok(Ok(stream)) = shaken {
                    let stream = Slotted {
                        stream: crate::ingress::Idle::new(stream, idle, None),
                        busy: Busy::default(),
                        _slot: slot,
                    };
                    let _ = tx.send(stream).await;
                }
            });
        }
    });
    ready
}

/// `app` on `tcp` behind the door: TLS, and the password before anything of a request
/// (its path, too) is looked at, whatever it asks for. Each connection is served by hyper
/// itself, so a request's head must arrive whole within `head`.
async fn behind(
    tcp: tokio::net::TcpListener,
    door: Arc<Door>,
    app: axum::Router,
    mut stopping: watch::Receiver<bool>,
    bound: usize,
    idle: Duration,
    head: Duration,
) {
    let mut accepted = listen(tcp, door.tls.clone(), bound, idle);
    let guard = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let door = door.clone();
        async move {
            match door.refusal(request.headers()) {
                Some(refused) => refused,
                None => {
                    // (A refused request is not answered, so it does not hold the idle time off.)
                    let busy = request.extensions().get::<Busy>();
                    debug_assert!(busy.is_some(), "a connection of the registry carries its Busy");
                    // ponytail: the answering mark ends when the handler returns, before a body
                    // has gone out. That holds while a body's bytes come without waiting (a blob
                    // is a file of this node by then, see `blobs::chunks`): the idle time then
                    // starts over as bytes move and runs out only on a client that stops reading.
                    // A body that waits on something else would need the mark carried in it.
                    let _answering = busy.map(|busy| busy.answering());
                    next.run(request).await
                }
            }
        }
    };
    let app = app.layer(axum::middleware::from_fn(guard));
    // ponytail: hyper's limits, a head within 64 KiB and within `head` of starting to read it;
    // no other request limit. A slow answer is not bounded here (the copy of a blob may take as long).
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(head)
        .max_buf_size(64 * 1024);
    let mut open = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = stopping.changed() => break,
            Some(stream) = accepted.recv() => {
                // (Each connection carries its own Busy, read by the guard.)
                let service = hyper_util::service::TowerToHyperService::new(
                    app.clone().layer(axum::Extension(stream.busy.clone())),
                );
                let http = http.clone();
                let mut stopped = stopping.clone();
                open.spawn(async move {
                    let connection = http.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                    let mut connection = std::pin::pin!(connection);
                    tokio::select! {
                        _ = connection.as_mut() => {}
                        // (Told to close once its answer, if any, is out: an idle one closes now.)
                        _ = async { let _ = stopped.wait_for(|stopped| *stopped).await; } => {
                            connection.as_mut().graceful_shutdown();
                            let _ = connection.await;
                        }
                    }
                });
            }
            // (Finished connections are let go as they finish, not kept until the end.)
            Some(_) = open.join_next(), if !open.is_empty() => {}
        }
    }
    // (Nothing more is accepted; what is open is answered out, for `DRAIN` at most.)
    drop(accepted);
    let drained = tokio::time::timeout(DRAIN, async { while open.join_next().await.is_some() {} }).await;
    if drained.is_err() {
        open.shutdown().await;
    }
}

/// Serves the cluster's Images on this node's loopback, to kithd's own pulls (no door:
/// not at all).
/// The registry's port, taken at kithd's start and before anything is started: a start from
/// one of the node's own Images asks this registry whatever its pull policy, and one asked
/// before [`serve`] runs waits in the kernel's queue where it would have been refused.
pub fn bind(port: u16) -> std::io::Result<std::net::TcpListener> {
    let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))?;
    tcp.set_nonblocking(true)?;
    Ok(tcp)
}

/// Serve the node's Images behind `door` on the port [`bind`] took. Where it could not be
/// taken, the door stays the runtime's (see main): a start from an own Image then fails
/// rather than ask whatever else has the port.
pub async fn serve(
    shared: Arc<Shared>,
    door: Option<(Arc<Door>, std::io::Result<std::net::TcpListener>)>,
    stopping: watch::Receiver<bool>,
) {
    let Some((door, tcp)) = door else { return };
    let port = door.local.port;
    let tcp = match tcp.and_then(tokio::net::TcpListener::from_std) {
        Ok(tcp) => tcp,
        Err(e) => return eprintln!("kithd: registry: 127.0.0.1:{port}: {e}: Images are not served on this node"),
    };
    // (`get` answers HEAD too, without the body.)
    let app = axum::Router::new().fallback(axum::routing::get(move |uri: Uri| answer(shared.clone(), uri)));
    behind(tcp, door, app, stopping, CONNECTIONS, IDLE, HEAD).await;
}

/// Runs `after` once `patch` is written, and not when it is refused: what `after` lets go of is
/// what the status `patch` writes no longer names.
async fn after_patch<T, E>(
    patch: impl std::future::Future<Output = Result<T, E>>,
    after: impl std::future::Future<Output = ()>,
) -> Result<T, E> {
    let done = patch.await?;
    after.await;
    Ok(done)
}

#[cfg(test)]
mod tests {
    // (These pull into this process, as a test of the images must.)
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use kith_api::Resource;

    #[tokio::test]
    async fn a_refused_image_patch_lets_go_of_nothing_it_replaced() {
        let let_go = std::cell::Cell::new(false);
        let refused: Result<(), &str> = after_patch(async { Err("refused") }, async { let_go.set(true) }).await;
        assert!(refused.is_err());
        assert!(
            !let_go.get(),
            "the blobs it replaced were let go of though its status was refused"
        );
        let accepted: Result<(), &str> = after_patch(async { Ok(()) }, async { let_go.set(true) }).await;
        assert!(accepted.is_ok() && let_go.get());
    }

    fn store(resources: Value) -> Store {
        let mut store = Store::default();
        let resources: Vec<Resource> = serde_json::from_value(resources).unwrap();
        // (An apply drops the status: it is written apart, as the controllers do.)
        let statuses: Vec<_> = resources.iter().map(|r| (r.key(), r.status.clone())).collect();
        store.apply_all(resources).unwrap();
        for (key, status) in statuses.into_iter().filter(|(_, status)| status.is_some()) {
            store.set_status(&key, status).unwrap();
        }
        store
    }

    fn blob(name: &str, by: &str) -> Value {
        json!({ "apiVersion": "kith.dev/v1", "kind": "Blob",
            "metadata": { "name": name, "namespace": "team", "annotations": { crate::blobs::MADE_BY: by } },
            "spec": { "size": 1 } })
    }

    fn lister(kind: &str, name: &str, status: Value) -> Value {
        json!({ "apiVersion": "kith.dev/v1", "kind": kind,
            "metadata": { "name": name, "namespace": "team" }, "spec": if kind == "Image" { json!({ "volume": "v" }) } else { json!({ "volume": "v", "every": "1h" }) },
            "status": status })
    }

    /// An Image's Blobs are let go of ten minutes after nothing lists them (it was deleted), and
    /// no sooner; a Blob another Image or a Backup lists, one a Backup made and one put by hand stay.
    #[test]
    fn images_released() {
        let all = |image: bool| {
            let mut all = vec![
                blob("gone", "image"),
                blob("shared", "image"),
                blob("backups", "backup"),
                blob("byhand", "other"),
                blob("backed", "image"),
                lister("Image", "other", json!({ "blobs": { "s": "shared" } })),
                lister("Backup", "daily", json!({ "backups": [{ "blob": "backed" }] })),
            ];
            if image {
                all.push(lister("Image", "app", json!({ "blobs": { "g": "gone" } })));
            }
            store(Value::Array(all))
        };
        let mut seen = BTreeMap::new();
        let t = Instant::now();
        let after = |secs: u64| t + Duration::from_secs(secs);
        // (The Image is there: its Blob is listed, and nothing is let go of however long.)
        assert!(released(&all(true), &mut seen, t).is_empty());
        assert!(released(&all(true), &mut seen, after(100_000)).is_empty());
        // (Deleted: the clock starts when it is first seen unlisted.)
        let gone = all(false);
        assert!(released(&gone, &mut seen, after(100_000)).is_empty());
        assert!(released(&gone, &mut seen, after(100_000) + UNLISTED - Duration::from_secs(1)).is_empty());
        assert_eq!(
            released(&gone, &mut seen, after(100_000) + UNLISTED),
            ["Blob/team/gone"]
        );
        // (Once it is gone from the store, nothing is remembered of it.)
        let none = store(Value::Array(vec![
            blob("shared", "image"),
            lister("Image", "other", json!({ "blobs": { "s": "shared" } })),
        ]));
        assert!(released(&none, &mut seen, after(200_000)).is_empty());
        assert!(seen.is_empty());
    }

    /// Listed again, a Blob's wait starts over: unlisted for 599 s, listed once, then unlisted
    /// again is not yet ten minutes. A Blob is judged by the listers of its own namespace.
    #[test]
    fn images_released_wait_starts_over_when_listed_and_is_by_namespace() {
        let listed = || {
            store(json!([
                blob("x", "image"),
                lister("Image", "app", json!({ "blobs": { "x": "x" } }))
            ]))
        };
        let unlisted = || store(json!([blob("x", "image")]));
        let (mut seen, t) = (BTreeMap::new(), Instant::now());
        let after = |secs: u64| t + Duration::from_secs(secs);
        assert!(released(&unlisted(), &mut seen, t).is_empty());
        assert!(released(&unlisted(), &mut seen, after(599)).is_empty());
        assert!(released(&listed(), &mut seen, after(600)).is_empty());
        assert!(released(&unlisted(), &mut seen, after(601)).is_empty());
        assert!(
            released(&unlisted(), &mut seen, after(1200)).is_empty(),
            "599 s since it was unlisted again"
        );
        assert_eq!(released(&unlisted(), &mut seen, after(1201)), ["Blob/team/x"]);
        // (The same name in another namespace: the lister of `team` does not keep `other`'s Blob.)
        let mut other = blob("x", "image");
        other["metadata"]["namespace"] = "other".into();
        let lister = lister("Image", "app", json!({ "blobs": { "x": "x" } }));
        let both = store(json!([blob("x", "image"), other, lister]));
        let mut seen = BTreeMap::new();
        assert!(released(&both, &mut seen, t).is_empty());
        assert_eq!(released(&both, &mut seen, after(600)), ["Blob/other/x"]);
    }

    fn sha_of(path: &Path) -> String {
        hex(&Sha256::digest(std::fs::read(path).unwrap()))
    }

    /// A directory becomes an image a registry can serve: the manifest names the config and
    /// the layer by what their bytes hash to, the config names the layer, and the layer is
    /// the directory.
    /// `app` behind a door of its own, on a port of this machine; the sender stops it.
    async fn opened(app: axum::Router) -> (Arc<Door>, watch::Sender<bool>) {
        bounded(app, CONNECTIONS, IDLE).await
    }

    /// `opened`, with the test's own bound and idle time.
    async fn bounded(app: axum::Router, bound: usize, idle: Duration) -> (Arc<Door>, watch::Sender<bool>) {
        bounded_head(app, bound, idle, HEAD).await
    }

    /// `bounded`, with the test's own head time too.
    async fn bounded_head(
        app: axum::Router,
        bound: usize,
        idle: Duration,
        head: Duration,
    ) -> (Arc<Door>, watch::Sender<bool>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let door = Arc::new(Door::new(tcp.local_addr().unwrap().port()).unwrap());
        let (stop, stopping) = watch::channel(false);
        tokio::spawn(behind(tcp, door.clone(), app, stopping, bound, idle, head));
        (door, stop)
    }

    /// A TLS connection to the registry on `port`, trusting `certificate`, its handshake done.
    async fn shaken(port: u16, certificate: Vec<u8>) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.into()).unwrap();
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        connector.connect(name, tcp).await.unwrap()
    }

    /// Twenty-four pieces of 1 KB, each 200 ms after the one before: the whole takes longer than
    /// the tests' idle time, and no gap between bytes is as long as it.
    fn trickled() -> axum::body::Body {
        let pieces = futures_util::stream::unfold(0u8, |n| async move {
            if n == 24 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some((Ok::<Vec<u8>, std::io::Error>(vec![b'#'; 1024]), n + 1))
        });
        axum::body::Body::from_stream(pieces)
    }

    /// Nothing is said to who does not carry this start's password, whatever is asked
    /// for and however: every path there is and those there are not, with no password,
    /// a wrong one, the right one under another name or as a token. And nothing at all
    /// to who does not speak TLS, or does not trust the certificate of this start.
    #[tokio::test]
    async fn the_registry_needs_the_nodes_password_whatever_is_asked() {
        let inside = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = opened(inside).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        assert!(
            door.tls.get().is_none(),
            "a key was made before anybody asked the registry"
        );
        let trusted = reqwest::Certificate::from_der(&(door.local.certificate)().unwrap()).unwrap();
        let client = reqwest::Client::builder().tls_certs_only([trusted]).build().unwrap();
        let sha = "a".repeat(64);
        for path in [
            "/v2/".to_string(),
            "/v2".into(),
            "/v2/team/hello/manifests/1".into(),
            format!("/v2/team/hello/manifests/sha256:{sha}"),
            format!("/v2/team/hello/blobs/sha256:{sha}"),
            "/v2/team/hello/tags/list".into(),
            "/v2/_catalog".into(),
            "/v2/team/hello/blobs/uploads/".into(),
            "/".into(),
            "/v1/apply".into(),
        ] {
            let url = format!("https://localhost:{port}{path}");
            for method in [reqwest::Method::GET, reqwest::Method::HEAD, reqwest::Method::POST] {
                let ask = || client.request(method.clone(), &url);
                let outside = [
                    ask(),
                    ask().basic_auth("kithd", Some("not-it")),
                    ask().basic_auth("kithd", None::<&str>),
                    ask().basic_auth("root", Some(&password)),
                    ask().bearer_auth(&password),
                    ask().header("authorization", &password),
                ];
                for (n, request) in outside.into_iter().enumerate() {
                    let said = request.send().await.unwrap();
                    assert_eq!(said.status(), 401, "{method} {path} (try {n})");
                    let how = said.headers()["www-authenticate"].to_str().unwrap().to_string();
                    assert!(how.starts_with("Basic "), "{how}");
                    assert!(!said.text().await.unwrap().contains("inside"), "{method} {path}");
                }
            }
            let said = client
                .get(&url)
                .basic_auth("kithd", Some(&password))
                .send()
                .await
                .unwrap();
            assert_eq!(
                (said.status().as_u16(), said.text().await.unwrap().as_str()),
                (200, "inside"),
                "{path}"
            );
        }
        // The password of another start (another door) opens nothing here.
        let other = Door::new(port).unwrap();
        let url = format!("https://127.0.0.1:{port}/v2/");
        let said = client.get(&url).basic_auth("kithd", Some(&other.local.password));
        assert_eq!(said.send().await.unwrap().status(), 401);
        // Without TLS there is no answer at all, with the password or without.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut plain = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        let request = format!("GET /v2/ HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n");
        plain.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), plain.read_to_end(&mut reply)).await;
        let reply = String::from_utf8_lossy(&reply);
        assert!(!reply.contains("HTTP/1.1") && !reply.contains("inside"), "{reply}");
        // And who trusts the usual authorities, or another start's certificate, hangs up.
        for roots in [
            None,
            Some(reqwest::Certificate::from_der(&(other.local.certificate)().unwrap()).unwrap()),
        ] {
            let builder = reqwest::Client::builder();
            let stranger = match roots {
                Some(root) => builder.tls_certs_only([root]),
                None => builder,
            };
            let asked = stranger.build().unwrap().get(&url).basic_auth("kithd", Some(&password));
            assert!(asked.send().await.is_err());
        }
    }

    /// kithd's own pull, given what the door was made with, gets the image by either name
    /// of the registry; a pull without it, with another password or trusting another
    /// certificate gets nothing.
    #[tokio::test]
    async fn the_registry_serves_kithds_own_pull_and_no_other() {
        let root = crate::scratch::Scratch::new("kith-registry");
        let (dir, blobs) = (root.join("volume"), root.join("blobs"));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/hello"), "#!/bin/sh\necho hello\n").unwrap();
        let spec: ImageSpec = serde_json::from_value(json!({ "volume": "out", "entrypoint": ["/bin/hello"] })).unwrap();
        let [layer, config, manifest] = pack(&dir, &blobs, &spec, None).unwrap();
        let at = |what: &str, which: &str| format!("/v2/team/hello/{what}/{which}");
        let files: std::collections::HashMap<String, (String, PathBuf)> = [
            (at("manifests", "1"), &manifest),
            (at("manifests", &format!("sha256:{}", manifest.0)), &manifest),
            (at("blobs", &format!("sha256:{}", config.0)), &config),
            (at("blobs", &format!("sha256:{}", layer.0)), &layer),
        ]
        .into_iter()
        .map(|(path, (sha, blob, _))| (path, (sha.clone(), blobs.join(blob))))
        .collect();
        let files = Arc::new(files);
        let serve = move |uri: Uri| {
            let files = files.clone();
            async move {
                match files.get(uri.path()) {
                    Some((sha, file)) => piece(uri.path(), sha, std::fs::File::open(file)),
                    None if uri.path() == "/v2/" => "{}".into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
        };
        let (door, _stop) = opened(axum::Router::new().fallback(axum::routing::get(serve))).await;
        let port = door.local.port;
        let store = |name: &str, local: Option<kith_runtime::Local>| {
            let mut store = kith_runtime::ImageStore::new(root.join(name)).unwrap();
            store.local = local;
            store
        };
        let always = kith_runtime::PullPolicy::Always;
        let own = store("own", Some(door.local.clone()));
        for name in ["localhost", "127.0.0.1"] {
            let image = own.pull(&format!("{name}:{port}/team/hello:1"), always).await.unwrap();
            assert_eq!(image.digest, format!("sha256:{}", manifest.0));
            assert_eq!(image.entrypoint, ["/bin/hello"]);
            let run = std::fs::read_to_string(image.rootfs.join("bin/hello")).unwrap();
            assert!(run.contains("echo hello"), "{run}");
        }
        let other = Door::new(port).unwrap().local;
        let wrong_password = kith_runtime::Local {
            password: other.password.clone(),
            ..door.local.clone()
        };
        let wrong_certificate = kith_runtime::Local {
            certificate: other.certificate.clone(),
            ..door.local.clone()
        };
        for (name, local) in [
            ("none", None),
            ("password", Some(wrong_password)),
            ("certificate", Some(wrong_certificate)),
            ("neither", Some(other)),
        ] {
            let stranger = store(name, local);
            let pulled = stranger.pull(&format!("localhost:{port}/team/hello:1"), always).await;
            assert!(pulled.is_err(), "a pull with {name} of the door's was served");
        }
    }

    /// The note of what a reference resolved to (the image index under `refs/`) carries its
    /// format; one of a newer format than this build reads is refused, not read as if it were
    /// its own, and one with no number is format 1 (T-0219).
    #[tokio::test]
    async fn state_file_format_image_index_newer_is_refused() {
        let root = crate::scratch::Scratch::new("kith-index-format");
        let store = kith_runtime::ImageStore::new(root.to_path_buf()).unwrap();
        let reference = "localhost:1/team/hello:1";
        let note = root.join("refs").join("localhost:1%2fteam%2fhello:1");
        std::fs::create_dir_all(note.parent().unwrap()).unwrap();
        let never = kith_runtime::PullPolicy::Never;
        // No number: format 1, read (the image it names is not here, so it is not an image).
        std::fs::write(&note, r#"{"digest":"sha256:00"}"#).unwrap();
        let why = store.pull(reference, never).await.unwrap_err().to_string();
        assert!(why.contains("is not here"), "{why}");
        let newer = kith_runtime::INDEX_FORMAT + 1;
        std::fs::write(&note, format!(r#"{{"format":{newer},"digest":"sha256:00"}}"#)).unwrap();
        let why = store.pull(reference, never).await.unwrap_err().to_string();
        let index = kith_runtime::INDEX_FORMAT;
        assert!(
            why.contains(&format!("format {newer}")) && why.contains(&format!("up to format {index}")),
            "{why}"
        );
    }

    /// Where something else has the registry's port, a start from an own Image says so: the
    /// port and why it could not be taken, not that a connection was refused or not trusted.
    #[tokio::test]
    async fn registry_port_taken() {
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = other.local_addr().unwrap().port();
        let door = Door::new(port).unwrap();
        let bind = door.bind().unwrap_err().to_string();
        let root = crate::scratch::Scratch::new("kith-port-taken");
        let mut store = kith_runtime::ImageStore::new(root.to_path_buf()).unwrap();
        store.local = Some(door.local.clone());
        let own = format!("localhost:{port}/team/hello:1");
        let pull = store.pull(&own, kith_runtime::PullPolicy::Always);
        // (Whoever has the port here never answers: a pull that asked it would wait.)
        let pull = tokio::time::timeout(Duration::from_secs(5), pull).await;
        let why = pull
            .expect("the pull asked whoever has the port")
            .unwrap_err()
            .to_string();
        assert!(
            why.contains(&format!("127.0.0.1:{port}")) && why.contains(&bind),
            "{why}"
        );
        assert!(
            door.tls.get().is_none(),
            "a key was made for a registry that is not served"
        );
    }

    /// The node's own registry is asked for an Image on every pull, as kithd's own store
    /// answers it: one deleted from the store is not started from the copy the node kept,
    /// and the pull says which Image it was. (The ask of an unchanged one is timed.)
    #[tokio::test]
    async fn cached_image_is_asked_for_again_after_it_is_deleted() {
        let root = crate::scratch::Scratch::new("kith-cached-image");
        let (dir, blobs) = (root.join("volume"), root.join("blobs"));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/hello"), "#!/bin/sh\necho hello\n").unwrap();
        let spec: ImageSpec = serde_json::from_value(json!({ "volume": "out", "entrypoint": ["/bin/hello"] })).unwrap();
        let [layer, config, manifest] = pack(&dir, &blobs, &spec, None).unwrap();
        let mut kept = store(json!([
            { "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "out" }, "spec": { "node": "n1", "path": "out" } },
            { "apiVersion": "kith.dev/v1", "kind": "Image", "metadata": { "name": "hello" },
              "spec": { "volume": "out", "tag": "1", "entrypoint": ["/bin/hello"] } },
        ]));
        // (What `make` records for a made Image: its manifest's digest, and the blob each piece is.)
        let names: serde_json::Map<String, Value> = [&layer, &config, &manifest]
            .into_iter()
            .map(|(sha, name, _)| (sha.clone(), json!(name)))
            .collect();
        let digest = format!("sha256:{}", manifest.0);
        kept.set_status("Image/default/hello", Some(json!({ "digest": digest, "blobs": names })))
            .unwrap();
        let state = Arc::new(std::sync::Mutex::new(kept));
        let serve = {
            let state = state.clone();
            move |uri: Uri| {
                let (state, blobs) = (state.clone(), blobs.clone());
                async move {
                    let known = found(&state.lock().unwrap(), uri.path());
                    match known {
                        Some((key, sha)) => {
                            let name = key.rsplit('/').next().unwrap_or_default();
                            piece(uri.path(), &sha, std::fs::File::open(blobs.join(name)))
                        }
                        None if uri.path() == "/v2/" => "{}".into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }
        };
        let (door, _stop) = opened(axum::Router::new().fallback(axum::routing::get(serve))).await;
        let mut own = kith_runtime::ImageStore::new(root.join("own")).unwrap();
        own.local = Some(door.local.clone());
        let reference = format!("localhost:{}/default/hello:1", door.local.port);
        let always = kith_runtime::PullPolicy::Always;
        let first = own
            .pull(&reference, kith_runtime::PullPolicy::IfNotPresent)
            .await
            .unwrap();
        assert_eq!(first.downloaded, 1, "the first pull did not fetch the Image's layer");
        let asking = std::time::Instant::now();
        let again = own.pull(&reference, always).await.unwrap();
        eprintln!(
            "kithd cached_image: an unchanged Image asked for in {} ms",
            asking.elapsed().as_millis()
        );
        assert_eq!(again.digest, digest);
        assert_eq!(again.downloaded, 0, "an unchanged Image's layer was downloaded again");
        // And the root part is not asked to unpack what is here.
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let hook = |_: String, _: String, _: Vec<std::fs::File>| -> kith_runtime::Unpacking {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Err("nothing to unpack".to_string()) })
        };
        own.pull_with(&reference, always, &[], &hook).await.unwrap();
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a cached Image was unpacked again"
        );
        state.lock().unwrap().delete("Image/default/hello").unwrap();
        for policy in [
            kith_runtime::PullPolicy::IfNotPresent,
            always,
            kith_runtime::PullPolicy::Never,
        ] {
            let reason = own.pull(&reference, policy).await.unwrap_err().to_string();
            assert!(reason.contains("default/hello:1"), "{policy:?}: {reason}");
            // The registry's refusal of the manifest it was asked for, not the store's copy.
            assert!(
                reason.contains("manifests/1"),
                "{policy:?}: the registry was not asked: {reason}"
            );
        }
    }

    /// Two connections that shake hands and say nothing hold the registry's bound; a third
    /// waits in the kernel's queue, and is served once the idle time has closed one of them.
    #[tokio::test]
    async fn registry_bounds_connections_shaken_or_not() {
        let idle = Duration::from_secs(5);
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded(app, 2, idle).await;
        let (port, certificate) = (door.local.port, (door.local.certificate)().unwrap());
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(shaken(port, certificate.clone()).await);
        }
        let third = tokio::spawn(shaken(port, certificate.clone()));
        use tokio::io::AsyncReadExt;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !third.is_finished(),
            "a third connection shook hands with the bound held"
        );
        let mut first = held.remove(0);
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(20), first.read(&mut byte)).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "no connection of the bound was closed: {closed:?}"
        );
        let served = tokio::time::timeout(Duration::from_secs(20), third).await;
        assert!(
            matches!(served, Ok(Ok(_))),
            "the third was not served once a slot was given back"
        );
    }

    /// No byte moves for the idle time after the handshake: the registry closes the connection.
    #[tokio::test]
    async fn registry_bounds_a_silent_connection_is_closed_after_the_idle_time() {
        let idle = Duration::from_millis(300);
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded(app, 2, idle).await;
        use tokio::io::AsyncReadExt;
        // (From before the handshake: the registry counts from its end, which it can see before this side does.)
        let began = std::time::Instant::now();
        let mut silent = shaken(door.local.port, (door.local.certificate)().unwrap()).await;
        let mut byte = [0u8; 1];
        let said = tokio::time::timeout(Duration::from_secs(10), silent.read(&mut byte)).await;
        assert!(
            matches!(said, Ok(Ok(0)) | Ok(Err(_))),
            "a silent connection was not closed: {said:?}"
        );
        assert!(
            began.elapsed() >= idle / 2,
            "a connection was closed before the idle time"
        );
    }

    /// A request the registry is answering is not cut by the idle time: a handler that takes
    /// longer than the idle time answers on the same connection, and once it has answered,
    /// the connection, idle again, is closed and gives its slot back (the bound is 1, so a
    /// second connection is served only after the first has gone).
    #[tokio::test]
    async fn registry_bounds_a_request_being_answered_is_not_cut_by_the_idle_time() {
        let idle = Duration::from_secs(2);
        let app = axum::Router::new().fallback(axum::routing::get(|uri: axum::http::Uri| async move {
            if uri.path().ends_with("/slow") {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            "inside"
        }));
        let (door, _stop) = bounded(app, 1, idle).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        let certificate = (door.local.certificate)().unwrap();
        use tokio::io::AsyncWriteExt;
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        let get =
            |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n");
        let mut first = shaken(port, certificate.clone()).await;
        first.write_all(get("/v2/team/slow").as_bytes()).await.unwrap();
        let said = tokio::time::timeout(Duration::from_secs(20), read_inside(&mut first)).await;
        assert!(
            matches!(&said, Ok(said) if said.ends_with(b"inside")),
            "an answer that took longer than the idle time was cut: {said:?}"
        );
        use tokio::io::AsyncReadExt;
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(10), first.read(&mut byte)).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "the answered connection was not closed once idle: {closed:?}"
        );
        let mut second = tokio::time::timeout(Duration::from_secs(20), shaken(port, certificate))
            .await
            .expect("the answered connection's slot was not given back");
        second.write_all(get("/v2/team/quick").as_bytes()).await.unwrap();
        let said = tokio::time::timeout(Duration::from_secs(20), read_inside(&mut second)).await;
        assert!(
            matches!(&said, Ok(said) if said.ends_with(b"inside")),
            "the second connection was not answered: {said:?}"
        );
    }

    /// Reads a kept-alive connection until the body `inside` of its answer has come.
    async fn read_inside(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut said = Vec::new();
        let mut piece = [0u8; 1024];
        while !said.ends_with(b"inside") {
            match tls.read(&mut piece).await {
                Ok(0) | Err(_) => break,
                Ok(n) => said.extend_from_slice(&piece[..n]),
            }
        }
        said
    }

    /// Bytes that keep moving, each within the idle time, keep a connection: a request sent
    /// a piece at a time and a body that comes a piece at a time, both longer than the idle time.
    #[tokio::test]
    async fn registry_bounds_steady_bytes_keep_a_connection() {
        let idle = Duration::from_secs(2);
        let app = axum::Router::new().fallback(axum::routing::get(|| async { trickled() }));
        let (door, _stop) = bounded_head(app, 2, idle, Duration::from_secs(30)).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tls = shaken(port, (door.local.certificate)().unwrap()).await;
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        let request = format!(
            "GET /v2/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Basic {basic}\r\n\r\n"
        );
        for piece in request.as_bytes().chunks(8) {
            tls.write_all(piece).await.unwrap();
            tls.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), tls.read_to_end(&mut reply)).await;
        assert!(
            reply.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        assert_eq!(reply.iter().filter(|&&b| b == b'#').count(), 24 * 1024);
    }

    /// kithd's pull keeps a connection pooled between its requests: one that is answered,
    /// then left past the idle time, is closed by the registry, and the next request
    /// (a GET, so safe to send again) is still answered on a new connection. A proxy in
    /// between counts the connections the client opens and sees the registry close the first.
    #[tokio::test]
    async fn registry_bounds_a_pull_waits_past_the_idle_time_and_pulls_again() {
        let idle = Duration::from_secs(2);
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded(app, 2, idle).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        let (opened_by_client, closed_by_registry) = (
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = proxy.local_addr().unwrap().port();
        let (counted, closed) = (opened_by_client.clone(), closed_by_registry.clone());
        tokio::spawn(async move {
            while let Ok((mut from_client, _)) = proxy.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let closed = closed.clone();
                tokio::spawn(async move {
                    if let Ok(mut to_registry) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut from_client, &mut to_registry).await;
                    }
                    closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
        });
        let trusted = reqwest::Certificate::from_der(&(door.local.certificate)().unwrap()).unwrap();
        let client = reqwest::Client::builder().tls_certs_only([trusted]).build().unwrap();
        let url = format!("https://localhost:{front}/v2/team/hello/manifests/1");
        let pull = || async {
            let said = client
                .get(&url)
                .basic_auth("kithd", Some(&password))
                .send()
                .await
                .unwrap();
            assert_eq!(said.status(), 200);
            assert_eq!(said.text().await.unwrap(), "inside");
        };
        pull().await;
        let began = std::time::Instant::now();
        while closed_by_registry.load(std::sync::atomic::Ordering::SeqCst) < 1
            && began.elapsed() < Duration::from_secs(10)
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            closed_by_registry.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the registry did not close the connection the first pull left idle"
        );
        pull().await;
        assert_eq!(
            opened_by_client.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the second pull did not open a connection of its own"
        );
    }

    /// A request head that is not complete within the head time closes its connection, which
    /// gives its slot back: a connection that drips a head one byte a second (the idle time
    /// is long, so it is not the idle time that closes it) is closed in about the head time,
    /// and the next connection, on a bound of 1, is then served.
    #[tokio::test]
    async fn registry_bounds_a_head_dripped_past_the_head_time_is_closed() {
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded_head(app, 1, Duration::from_secs(60), Duration::from_secs(2)).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        let certificate = (door.local.certificate)().unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut read, mut write) = tokio::io::split(shaken(port, certificate.clone()).await);
        write
            .write_all(b"GET /v2/team/quick HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let dripping = tokio::spawn(async move {
            for _ in 0..20 {
                if write.write_all(b"X-Drip: a").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let began = std::time::Instant::now();
        let mut byte = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(20), read.read(&mut byte)).await;
        dripping.abort();
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "a head dripped past the head time was not closed: {closed:?}"
        );
        assert!(
            (Duration::from_secs(1)..Duration::from_secs(5)).contains(&began.elapsed()),
            "the head was closed after {:?}, not about the head time",
            began.elapsed()
        );
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        let mut second = tokio::time::timeout(Duration::from_secs(10), shaken(port, certificate))
            .await
            .expect("the dripped connection's slot was not given back");
        second
            .write_all(
                format!("GET /v2/team/quick HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let said = tokio::time::timeout(Duration::from_secs(10), read_inside(&mut second)).await;
        assert!(
            matches!(&said, Ok(said) if said.ends_with(b"inside")),
            "the connection after the dripped head was not answered: {said:?}"
        );
    }

    /// An answer that refuses the password closes its connection: nothing more is said on it,
    /// so a client that sends a request without a password cannot keep the slot it holds.
    #[tokio::test]
    async fn registry_bounds_a_refused_request_closes_its_connection() {
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded(app, 2, Duration::from_secs(60)).await;
        let port = door.local.port;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tls = shaken(port, (door.local.certificate)().unwrap()).await;
        tls.write_all(b"GET /v2/team/quick HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut reply)).await;
        assert!(ended.is_ok(), "the connection of a refused request was left open");
        assert!(
            reply.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
    }

    /// The port is taken before the registry is served (kithd's start takes it before the
    /// controller's first pass): who asks in between waits and is answered, not refused.
    #[tokio::test]
    async fn asked_before_it_is_served_waits_and_is_answered() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tcp = bind(0).unwrap();
        let door = Arc::new(Door::new(tcp.local_addr().unwrap().port()).unwrap());
        let early = tokio::spawn(shaken(door.local.port, (door.local.certificate)().unwrap()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!early.is_finished(), "a handshake ended with nothing serving");
        let (_stop, stopping) = watch::channel(false);
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let tcp = tokio::net::TcpListener::from_std(tcp).unwrap();
        tokio::spawn(behind(tcp, door, app, stopping, 2, IDLE, HEAD));
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tls = tokio::time::timeout(Duration::from_secs(5), early)
            .await
            .unwrap()
            .unwrap();
        tls.write_all(b"GET /v2/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        tls.read_to_end(&mut reply).await.unwrap();
        assert!(
            reply.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
    }

    /// Stopping does not wait for an idle kept-alive connection: it is told to close (its answer
    /// is out already), so the registry stops in well under the idle time, which is a minute here.
    #[tokio::test]
    async fn registry_bounds_stopping_does_not_wait_for_an_idle_connection() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let door = Arc::new(Door::new(tcp.local_addr().unwrap().port()).unwrap());
        let (port, password) = (door.local.port, door.local.password.clone());
        let certificate = (door.local.certificate)().unwrap();
        let (stop, stopping) = watch::channel(false);
        let serving = tokio::spawn(behind(tcp, door, app, stopping, 2, Duration::from_secs(60), HEAD));
        use tokio::io::AsyncWriteExt;
        let mut kept = shaken(port, certificate).await;
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        kept.write_all(
            format!("GET /v2/team/quick HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let said = tokio::time::timeout(Duration::from_secs(10), read_inside(&mut kept)).await;
        assert!(
            matches!(&said, Ok(said) if said.ends_with(b"inside")),
            "the kept-alive connection was not answered: {said:?}"
        );
        let began = std::time::Instant::now();
        stop.send(true).unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(10), serving).await;
        assert!(matches!(stopped, Ok(Ok(()))), "stopping waited for the idle connection");
        // (Without the close, the drain would run to `DRAIN`, which is over this.)
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "stopping took {:?} with one idle connection",
            began.elapsed()
        );
    }

    /// A raw TCP connection that says nothing holds a slot for the handshake time only: the
    /// next connection, shaken, is served once that time has run out (the bound is 1).
    #[tokio::test]
    async fn registry_bounds_a_connection_that_says_nothing_gives_its_slot_back_after_the_handshake() {
        let app = axum::Router::new().fallback(axum::routing::get(|| async { "inside" }));
        let (door, _stop) = bounded(app, 1, Duration::from_secs(60)).await;
        let (port, password) = (door.local.port, door.local.password.clone());
        let certificate = (door.local.certificate)().unwrap();
        let _silent = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        use tokio::io::AsyncWriteExt;
        let mut next = tokio::time::timeout(Duration::from_secs(10), shaken(port, certificate))
            .await
            .expect("a connection that said nothing held its slot past the handshake time");
        let basic = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("kithd:{password}"));
        next.write_all(
            format!("GET /v2/team/quick HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let said = tokio::time::timeout(Duration::from_secs(10), read_inside(&mut next)).await;
        assert!(
            matches!(&said, Ok(said) if said.ends_with(b"inside")),
            "the connection after the silent one was not answered: {said:?}"
        );
    }

    /// An Image `from` another, the way a node makes it: the layers of the one under it, then its
    /// own; the config of the one under it with what it says itself; every Blob listed, so that the
    /// other can go. A new one under it makes it again.
    #[tokio::test]
    async fn an_image_from_another_is_its_layers_and_one_more() {
        let (shared, _dir) = crate::blobs::shared_with_blobs("image-from", &[]).await;
        shared.write_at(Command::MarkFields).await.unwrap();
        let state = shared.logs.parent().unwrap().to_path_buf();
        let me = shared.members.me().to_string();
        let resource = |kind: &str, name: &str, spec: Value| {
            json!({ "apiVersion": "kith.dev/v1", "kind": kind,
                    "metadata": { "name": name, "namespace": "default" }, "spec": spec })
        };
        let apply = |resources: Value| {
            let resources = serde_json::from_value(resources).unwrap();
            shared.submit(Command::Apply { resources, at: 1 })
        };
        let base = |arg: &str| {
            let spec = json!({ "volume": "base", "entrypoint": ["/bin/sh"], "cmd": [arg],
                               "env": ["A=base", "B=base"], "workingDir": "/srv" });
            resource("Image", "base", spec)
        };
        apply(json!([
            resource("Volume", "base", json!({ "node": me, "path": "base" })),
            resource("Volume", "top", json!({ "node": me, "path": "top" })),
            base("-l"),
            resource(
                "Image",
                "top",
                json!({ "volume": "top", "from": "base", "env": ["B=top", "C=top"] })
            ),
        ]))
        .await
        .unwrap();
        let blobs = crate::blobs::dir(&shared);
        for (name, file) in [("base", "sh"), ("top", "app")] {
            let volume = {
                let held = shared.store.lock().unwrap();
                crate::volumes::dir(&held.store, "default", name).unwrap()
            };
            let dir = crate::root_part::volume(&state, &volume).unwrap();
            std::fs::write(dir.held().join(file), file).unwrap();
        }
        // One round of `run`: what it made, by name.
        let round = async |now: u64| {
            let statuses = waiting(&shared.store.lock().unwrap().store);
            shared.submit(Command::Patch { statuses }).await.unwrap();
            let jobs = due(&shared.store.lock().unwrap().store, &me, now);
            let mut made = Vec::new();
            for job in jobs {
                let status = make(&shared, &state, &job).await.unwrap();
                let statuses = vec![(job.key.clone(), status.as_object().unwrap().clone())];
                shared.submit(Command::Patch { statuses }).await.unwrap();
                made.push(job.key);
            }
            made
        };
        let status = |name: &str| {
            let held = shared.store.lock().unwrap();
            let image = held.store.get(&format!("Image/default/{name}")).unwrap();
            image.status.clone().unwrap()
        };
        assert_eq!(round(100).await, ["Image/default/base"]);
        assert_eq!(status("top")["message"], "waiting for Image/default/base to be made");
        assert_eq!(round(101).await, ["Image/default/top"]);
        assert_eq!(round(102).await, Vec::<String>::new());
        let (under, top) = (status("base"), status("top"));
        let read = |status: &Value, digest: &Value| -> Value {
            let sha = digest.as_str().unwrap().trim_start_matches("sha256:");
            let blob = status["blobs"][sha].as_str().unwrap();
            serde_json::from_slice(&std::fs::read(blobs.join(blob)).unwrap()).unwrap()
        };
        let manifest = read(&top, &top["digest"]);
        let layers = manifest["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 2);
        assert_eq!(layers[0], read(&under, &under["digest"])["layers"][0]);
        for layer in layers {
            let sha = layer["digest"].as_str().unwrap().trim_start_matches("sha256:");
            assert!(top["blobs"][sha].is_string(), "{sha} is listed");
        }
        let config = read(&top, &manifest["config"]["digest"]);
        let diffs: Vec<&Value> = layers.iter().map(|layer| &layer["digest"]).collect();
        assert_eq!(config["rootfs"]["diff_ids"], json!(diffs));
        assert_eq!(
            config["config"],
            json!({ "Entrypoint": ["/bin/sh"], "Cmd": ["-l"], "WorkingDir": "/srv",
                    "Env": ["A=base", "B=top", "C=top"] })
        );
        // The one under it changed: both again, that one first.
        apply(json!([base("-c")])).await.unwrap();
        assert_eq!(round(200).await[0], "Image/default/base");
        round(201).await;
        assert_ne!(status("top")["digest"], top["digest"]);
        let manifest = read(&status("top"), &status("top")["digest"]);
        let config = read(&status("top"), &manifest["config"]["digest"]);
        assert_eq!(config["config"]["Cmd"], json!(["-c"]));
        // The one under it goes: this one is whole without it, and waits for nothing. Asked for
        // otherwise than it was made, it does.
        shared
            .submit_node(Command::Delete {
                key: "Image/default/base".into(),
            })
            .await
            .unwrap();
        assert_eq!(round(202).await, Vec::<String>::new());
        assert!(
            status("top")["message"].is_null() && status("top")["waiting"].is_null(),
            "{}",
            status("top")
        );
        let other = json!({ "volume": "top", "from": "base", "tag": "2" });
        apply(json!([resource("Image", "top", other)])).await.unwrap();
        round(203).await;
        assert_eq!(status("top")["message"], "waiting for Image/default/base");
        // An entrypoint of its own does away with the arguments of the other's.
        let own: ImageSpec = serde_json::from_value(json!({ "volume": "v", "entrypoint": ["/app"] })).unwrap();
        let run = run_config(&own, Some(&config["config"]));
        assert_eq!((&run["Entrypoint"], &run["Cmd"]), (&json!(["/app"]), &json!([])));
    }

    #[test]
    fn an_image_from_itself_or_on_a_worker_says_so_and_is_not_made() {
        let image = |name: &str, from: &str| {
            json!({ "apiVersion": "kith.dev/v1", "kind": "Image", "metadata": { "name": name, "namespace": "default" },
                    "spec": { "volume": "out", "from": from }, "status": { "digest": "sha256:aa", "blobs": {} } })
        };
        let mut store = store(json!([
            { "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "out" }, "spec": { "node": "n1", "path": "out" } },
            image("a", "b"), image("b", "a"), image("me", "me"), image("on-circle", "a"), image("none", "gone"),
        ]));
        let said = |store: &Store, name: &str| {
            let image = store.get(&format!("Image/default/{name}")).unwrap();
            base_of(store, image).unwrap_err()
        };
        for name in ["a", "b", "me"] {
            assert!(said(&store, name).contains("this Image itself"), "{name}");
        }
        assert!(said(&store, "on-circle").contains("in a circle"));
        assert_eq!(said(&store, "none"), "waiting for Image/default/gone");
        assert!(due(&store, "n1", 100).is_empty());
        let node = json!({ "apiVersion": "kith.dev/v1", "kind": "Node", "metadata": { "name": "n1" },
                           "spec": { "trust": "worker" } });
        store.apply_all(vec![serde_json::from_value(node).unwrap()]).unwrap();
        assert!(said(&store, "none").contains("on a control node"));
    }

    #[test]
    fn an_image_packed_from_a_directory_is_a_whole_oci_image() {
        let root = crate::scratch::Scratch::new("kith-image");
        let (dir, blobs) = (root.join("volume"), root.join("blobs"));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("bin/hello"), "#!/bin/sh\necho hello\n").unwrap();
        std::os::unix::fs::symlink("/etc/shadow", dir.join("link")).unwrap();
        let spec: ImageSpec = serde_json::from_value(json!({
            "volume": "out", "entrypoint": ["/bin/hello"], "env": ["A=b"], "workingDir": "/srv",
        }))
        .unwrap();
        let [layer, config, manifest] = pack(&dir, &blobs, &spec, None).unwrap();
        for (sha, blob, size) in [&layer, &config, &manifest] {
            let file = blobs.join(blob);
            assert_eq!((&sha_of(&file), std::fs::metadata(&file).unwrap().len()), (sha, *size));
        }
        let read =
            |piece: &Piece| -> Value { serde_json::from_slice(&std::fs::read(blobs.join(&piece.1)).unwrap()).unwrap() };
        let (said, made) = (read(&manifest), read(&config));
        assert_eq!(said["config"]["digest"], format!("sha256:{}", config.0));
        assert_eq!(said["config"]["size"], config.2);
        assert_eq!(
            said["layers"],
            json!([{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", layer.0), "size": layer.2 }])
        );
        assert_eq!(made["rootfs"]["diff_ids"], json!([format!("sha256:{}", layer.0)]));
        assert_eq!(
            made["config"],
            json!({ "Entrypoint": ["/bin/hello"], "Cmd": [], "Env": ["A=b"], "WorkingDir": "/srv" })
        );
        assert_eq!(made["os"], "linux");
        // The layer: the files, and a link as a link (never what it points at).
        let mut tar = tar::Archive::new(std::fs::File::open(blobs.join(&layer.1)).unwrap());
        let mut entries: Vec<(String, bool)> = tar
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.path().unwrap().to_string_lossy().into_owned(),
                    entry.header().entry_type().is_symlink(),
                )
            })
            .collect();
        entries.sort();
        assert!(
            entries.contains(&("bin/hello".into(), false)) && entries.contains(&("link".into(), true)),
            "{entries:?}"
        );
    }

    fn cluster(image_status: Value, job_state: &str) -> Store {
        let mut store = store(json!([
            { "apiVersion": "kith.dev/v1", "kind": "Volume", "metadata": { "name": "out" }, "spec": { "node": "n1", "path": "out" } },
            { "apiVersion": "kith.dev/v1", "kind": "Job", "metadata": { "name": "build" },
              "spec": { "template": { "exec": [{ "name": "x", "command": ["true"] }] } } },
            { "apiVersion": "kith.dev/v1", "kind": "Image", "metadata": { "name": "hello" },
              "spec": { "volume": "out", "tag": "1", "job": "build" } },
        ]));
        let ran = json!({ "state": job_state, "observedRevision": 1 });
        store.set_status("Job/default/build", Some(ran)).unwrap();
        if !image_status.is_null() {
            store.set_status("Image/default/hello", Some(image_status)).unwrap();
        }
        store
    }

    fn say_waiting(store: &mut Store) {
        let statuses = waiting(store);
        kith_store::run(store, Command::Patch { statuses }).unwrap();
        assert!(waiting(store).is_empty(), "do not write the same status every round");
    }

    #[test]
    fn images_a_waiting_image_says_what_it_waits_for() {
        let key = "Image/default/hello";
        let mut store = cluster(json!({"of": "last run"}), "running");
        say_waiting(&mut store);
        let status = |store: &Store| store.get(key).unwrap().status.clone().unwrap();
        assert!(
            status(&store)["message"]
                .as_str()
                .unwrap()
                .contains("Job/default/build")
        );
        assert!(status(&store)["of"].is_null());
        store.remove("Volume/default/out");
        say_waiting(&mut store);
        assert!(
            status(&store)["message"]
                .as_str()
                .unwrap()
                .contains("Volume/default/out")
        );
        let mut ready = cluster(status(&store), "succeeded");
        say_waiting(&mut ready);
        assert!(status(&ready)["message"].is_null());
    }

    #[test]
    fn images_a_job_applied_again_makes_the_image_again() {
        let mut store = cluster(Value::Null, "succeeded");
        store.mark();
        let of = due(&store, "n1", 100)[0].of.clone();
        store.set_status("Image/default/hello", Some(json!({"of":of}))).unwrap();
        say_waiting(&mut store);
        assert!(due(&store, "n1", 100).is_empty());
        // Delete, recreate and finish before the next scan. Same name, revision and spec.
        let key = "Job/default/build";
        let mut job = store.get(key).unwrap().clone();
        let ran = job.status.take();
        job.metadata.revision = None;
        store.remove(key);
        store.entry(30);
        store.apply(job).unwrap();
        store.set_status(key, ran).unwrap();
        say_waiting(&mut store);
        assert_eq!(due(&store, "n1", 105).len(), 1);
    }

    #[test]
    fn images_a_failing_image_waits_longer_each_time() {
        let failed = cluster(json!({"tried":90, "failures": 1}), "succeeded");
        let job = due(&failed, "n1", 150).pop().unwrap();
        let status = failure(&job, "disk full", 170);
        assert_eq!(status["failures"], 2);
        assert_eq!(status["tried"], 170);
        assert_eq!(status["message"], "disk full (retry in 300 seconds)");
        let late = cluster(json!({"tried":u64::MAX}), "succeeded");
        assert!(due(&late, "n1", 150).is_empty());
        for (failures, wait) in [(1, 60), (2, 300), (3, 1500), (4, 1800), (u32::MAX, 1800)] {
            let failed = cluster(json!({"tried": 90, "failures": failures}), "succeeded");
            assert!(due(&failed, "n1", 90 + wait - 1).is_empty(), "attempt {failures}");
            assert_eq!(due(&failed, "n1", 90 + wait).len(), 1);
        }
    }

    /// An image is made on its volume's node, when its Job has succeeded, once for a spec;
    /// one that failed is tried again later.
    #[test]
    fn an_image_is_made_once_its_job_has_succeeded_on_the_volumes_node() {
        let made = cluster(Value::Null, "succeeded");
        let jobs = due(&made, "n1", 100);
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            (jobs[0].key.as_str(), jobs[0].dir.node.as_str()),
            ("Image/default/hello", "n1")
        );
        assert!(due(&made, "n2", 100).is_empty(), "only the volume's node makes it");
        assert!(due(&cluster(Value::Null, "running"), "n1", 100).is_empty());
        // A Job that was changed and has not run again yet: what its status says is of before.
        let mut changed = cluster(Value::Null, "succeeded");
        let mut job = changed.get("Job/default/build").unwrap().clone();
        (job.spec["retries"], job.metadata.revision) = (1.into(), None);
        changed.apply(job).unwrap();
        assert!(due(&changed, "n1", 100).is_empty());
        let of = jobs[0].of.clone();
        let mut done = cluster(json!({ "of": of, "blobs": { "aa": "b1" } }), "succeeded");
        // (A Blob that is missing, let go of as unlisted while the status was being written, is made again.)
        assert_eq!(due(&done, "n1", 100).len(), 1, "a Blob of it is gone");
        let kept =
            json!({ "apiVersion": "kith.dev/v1", "kind": "Blob", "metadata": { "name": "b1" }, "spec": { "size": 1 } });
        done.apply(serde_json::from_value(kept).unwrap()).unwrap();
        assert!(due(&done, "n1", 100).is_empty(), "made once");
        let stale = cluster(json!({ "of": "another spec", "blobs": { "aa": "b1" } }), "succeeded");
        assert_eq!(due(&stale, "n1", 100)[0].old, ["b1"]);
        let failed = cluster(json!({ "tried": 90, "message": "no" }), "succeeded");
        assert!(due(&failed, "n1", 100).is_empty());
        assert_eq!(due(&failed, "n1", 90 + 60).len(), 1);
    }

    /// The registry answers for an Image's tag and for its pieces by digest, in its own
    /// namespace and name only.
    #[test]
    fn an_image_is_served_by_its_tag_and_its_digests_and_nothing_else_is() {
        let status = json!({ "digest": "sha256:mm", "blobs": { "mm": "blob-m", "cc": "blob-c", "ll": "blob-l" } });
        let store = cluster(status, "succeeded");
        let blob = |path: &str| found(&store, path).map(|(key, sha)| (key.replace("Blob/default/", ""), sha));
        assert_eq!(
            blob("/v2/default/hello/manifests/1"),
            Some(("blob-m".into(), "mm".into()))
        );
        assert_eq!(
            blob("/v2/default/hello/manifests/sha256:mm"),
            Some(("blob-m".into(), "mm".into()))
        );
        assert_eq!(
            blob("/v2/default/hello/blobs/sha256:ll"),
            Some(("blob-l".into(), "ll".into()))
        );
        for none in [
            "/v2/default/hello/manifests/latest",
            "/v2/default/hello/manifests/sha256:cc",
            "/v2/default/hello/blobs/sha256:zz",
            "/v2/default/hello/blobs/1",
            "/v2/other/hello/manifests/1",
            "/v2/default/hello/tags/list",
            "/v2/default/hello/blobs/sha256:ll/more",
            "/v2/default/hello/blobs/",
            "/v1/default/hello/blobs/sha256:ll",
        ] {
            assert_eq!(blob(none), None, "{none}");
        }
        // What an Image is made of is not a Backup's to remove, nor the other way round.
        let listed = |but: &str, blob: &str| crate::backups::listed(&store, "default", but, blob);
        assert!(listed("Backup/default/nightly", "blob-l") && !listed("Image/default/hello", "blob-l"));
        assert!(!listed("Backup/default/nightly", "blob-x"));
        assert!(
            found(&cluster(Value::Null, "succeeded"), "/v2/default/hello/manifests/1").is_none(),
            "not made yet"
        );
    }

    #[tokio::test]
    async fn an_image_forget_leaves_a_blob_of_another_maker() {
        use crate::blobs::{BACKUP, IMAGE};
        let (own, theirs, hand) = ("aa".repeat(31), "bb".repeat(31), "cc".repeat(31));
        let blobs = [(&*own, IMAGE), (&*theirs, BACKUP), (&*hand, "mine")];
        let (shared, _dir) = crate::blobs::shared_with_blobs("image-forget", &blobs).await;
        let job = Job {
            base: None,
            failures: 0,
            key: "Image/default/hello".into(),
            namespace: "default".into(),
            dir: Dir {
                namespace: "default".into(),
                name: "data".into(),
                path: "d".into(),
                node: "n".into(),
                encrypted: false,
            },
            spec: serde_json::from_value(json!({ "volume": "data" })).unwrap(),
            of: "x".into(),
            old: vec![theirs.clone(), hand.clone(), own.clone()],
        };
        forget(&shared, &job, &json!({ "blobs": {} })).await;
        let has = |name: &str| {
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get(&format!("Blob/default/{name}"))
                .is_some()
        };
        assert!(!has(&own), "an image's own Blob is let go");
        assert!(has(&theirs), "a backup's Blob is not an image's to delete");
        assert!(has(&hand), "nor is one put by hand");
    }
}

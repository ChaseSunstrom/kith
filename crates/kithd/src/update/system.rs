//! What only root does of an update of kith OS (T-1090): the other slot and the ESP, the release keys, the
//! floor, and the notes of what was tried. [`System`] is that, and [`Side`] who has it: this process, or the
//! root part of a node with `--split`, where the serving part fetches the update and gives it as a file.
//!
//! WHO CALLS IT: `update::node`, by a [`Side`]; and `root_part::more`, for a serving part, which is not trusted:
//! what it says is what release it was asked to become and the bytes of it. Whether those are a release of a
//! key held here, of the version named and not under the floor, is looked at here, as they are written.
use super::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::sync::Mutex;

/// What is asked of a node's [`System`]. (A take comes with the update as a file: [`System::take`].)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Ask {
    /// What it says of itself, for the Node's status (`os`).
    Report,
    /// No plan speaks of this node any more: what failed may be tried again.
    Forget,
    /// Why no update to `version` was made, for the report.
    Failed { version: String, why: String },
    /// Whether `release` is one this node may take at all, before it is fetched.
    May { release: Value },
    /// The update beside this, into the other slot. `back`: the plan lets it go back.
    Take { release: Value, back: bool },
    /// The start of what was taken last is called off: this node's turn is over.
    Withdraw,
    /// The kithd of what was taken last made ready to be started in this one's place.
    Stage,
    /// This kithd's end is a hand-over to the one staged.
    HandOver,
}

/// What it answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Told {
    Done,
    Report(Value),
    /// It is in the other slot. `alone`: kithd alone differs, and the one that runs can hand over to it.
    Taken {
        alone: bool,
    },
}

/// The most a release's version is long, and what is in one.
const VERSION: usize = 64;
/// The most of a reason that is kept.
const WHY: usize = 1024;

/// Why `ask` is refused by what it says, or `Ok`.
pub fn check(ask: &Ask) -> Result<(), String> {
    let version = |version: Option<&str>| {
        let plain = |b: u8| b.is_ascii_graphic() && b != b'/';
        match version {
            Some(said) if !said.is_empty() && said.len() <= VERSION && said.bytes().all(plain) => Ok(()),
            _ => Err(format!(
                "the release names no version of at most {VERSION} letters, digits and signs, without a space or a /"
            )),
        }
    };
    match ask {
        Ask::May { release } | Ask::Take { release, .. } => version(release["version"].as_str()),
        Ask::Failed { version: of, why } => match why.len() > WHY {
            true => Err(format!("a reason of {} bytes: at most {WHY}", why.len())),
            // (Of any form: that a release was refused for its version is said too, or its plan waits for ever.)
            false if of.len() > WHY => Err(format!("a version of {} bytes: at most {WHY}", of.len())),
            false => Ok(()),
        },
        Ask::Report | Ask::Forget | Ask::Withdraw | Ask::Stage | Ask::HandOver => Ok(()),
    }
}

/// What is asked of `release`, of an OSRelease's spec: what a node looks at before it takes one.
pub(super) fn named(release: &Value) -> Value {
    let fields = ["version", "publicKey", "signature", "handover"];
    let of = |field: &&str| release.get(*field).map(|value| (field.to_string(), value.clone()));
    Value::Object(fields.iter().filter_map(of).collect())
}

/// The boot files the key of an encrypted state is sealed ahead from, or why they could not be had: none where
/// there is to be no such seal.
type Ahead = Option<Result<crate::os::Boots, String>>;

/// An update that was written into the other slot.
struct Armed {
    version: String,
    generation: u64,
    /// The sha256 of its kithd, where that alone differs from what runs.
    kithd: Option<String>,
    staged: bool,
}

/// This node's system: the slot it runs from, the release it is, and what it takes for the next.
pub struct System {
    state: PathBuf,
    keys: Keys,
    slot: char,
    version: String,
    /// Not in one process with who asks: a release is taken only by a key this node has, never on trust.
    apart: bool,
    /// The floor is this version's, and the keys it handed over are taken.
    raised: bool,
    unraised: String,
    armed: Option<Armed>,
}

impl System {
    /// The system this kithd runs on, with the release keys `given` to it: none off kith OS. `apart`: who asks
    /// is another process, which is not trusted.
    pub fn new(given: Vec<String>, state: &Path, apart: bool) -> Option<System> {
        let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let slot = crate::init::options(&line).0.slot?;
        // (After a kithd-only hand-over the root still says the old version: see `effective`.)
        let os_release = version_in(&std::fs::read_to_string("/etc/os-release").ok()?)?;
        let (record, exe) = (Path::new(HANDED_OVER), Path::new("/proc/self/exe"));
        forgo_failed_hand_over(state, &os_release, record, exe);
        let version = effective(os_release, record, exe);
        let keys = crate::update::keys(given, state);
        if let Some(unkeyed) = keys.unkeyed() {
            eprintln!("{unkeyed}");
        }
        Some(System::of(state, keys, slot, version, apart))
    }

    pub(super) fn of(state: &Path, keys: Keys, slot: char, version: String, apart: bool) -> System {
        System {
            state: state.to_path_buf(),
            keys,
            slot,
            version,
            apart,
            raised: false,
            unraised: String::new(),
            armed: None,
        }
    }

    /// Once this system is marked good (a little after the start, and no update is taken before), its version is
    /// the floor, and the keys its release handed over are this node's. That it is good is this process's own to
    /// find, and what a serving part says raises nothing.
    pub fn settled(&mut self) {
        if self.raised || !crate::os::GOOD.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        match raise(&self.keys.floor, &self.version).and_then(|()| self.keys.taken(&self.version)) {
            Ok(taken) => {
                if taken {
                    let (version, kept) = (&self.version, self.keys.kept.display());
                    eprintln!(
                        "kithd: kith OS {version} handed over its release keys: this node takes releases from those in {kept} now (the ones before: {kept}.before)"
                    );
                }
                self.raised = true;
            }
            Err(e) if e != self.unraised => {
                eprintln!("kithd: {e}");
                self.unraised = e;
            }
            Err(_) => {}
        }
    }

    /// `ask` done, but a take ([`System::take`]).
    pub fn act(&mut self, ask: Ask) -> Result<Told, String> {
        check(&ask)?;
        match ask {
            Ask::Report => Ok(Told::Report(self.report())),
            Ask::Forget => {
                let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
                match forget(&self.state) {
                    Err(e) if !gone(&e) => Err(format!("forgetting the update that failed: {e}")),
                    _ => Ok(Told::Done),
                }
            }
            Ask::Failed { version, why } => {
                let tried = Tried {
                    version,
                    why,
                    fetching: false,
                };
                let kept = tried.write(&self.state);
                kept.map(|()| Told::Done)
                    .map_err(|e| format!("keeping a note of the update: {e}"))
            }
            Ask::May { release } => self.may(&release).map(|_| Told::Done),
            Ask::Take { .. } => Err("an update is taken from a file".into()),
            Ask::Withdraw => self.withdraw("its turn ended before the restart").map(|()| Told::Done),
            Ask::Stage => self.stage().map(|()| Told::Done),
            Ask::HandOver => match &self.armed {
                Some(armed) if armed.staged => {
                    crate::init::HANDING_OVER.store(true, std::sync::atomic::Ordering::Relaxed);
                    Ok(Told::Done)
                }
                _ => Err("no kithd is staged to hand over to".into()),
            },
        }
    }

    fn report(&mut self) -> Value {
        self.settled();
        // (A note of a download cut short is told from a failed try by the ESP, mounted for the look.)
        let on_esp = download_note(&self.state) && tried_on_esp(self.slot);
        let trial = crate::os::on_trial();
        boot_report(&self.state, &self.version, self.slot, self.keys.whose(), on_esp, trial)
    }

    /// Refuses a release under the floor or of a key this node takes none from. `Ok(true)`: none is kept yet, and
    /// what `Keys::first_kept` says is to be, once it has signed an update.
    fn may(&self, release: &Value) -> Result<bool, String> {
        above(&self.keys.floor, release["version"].as_str().unwrap_or_default())?;
        let first = self.keys.refused(release["publicKey"].as_str())?;
        // (The first release a node takes on trust is the choice of whoever may write one, and here of whoever
        // took the part that asks: it would have the machine.)
        if self.apart && self.keys.mine()?.0.is_empty() {
            return Err(
                "this node has no release key, and with --split it takes none on trust: give it one with --release-key"
                    .into(),
            );
        }
        Ok(first)
    }

    /// The update read from `from` into this node's other slot, if it is `release`'s: signed by its key, and
    /// the version it says. Whether kithd alone differs and can be handed over to, and with it the boot files
    /// the key of an encrypted state is sealed ahead from ([`sealed`]), where there is to be such a seal.
    pub fn take(&mut self, from: &mut impl Read, release: &Value, back: bool) -> Result<(Told, Ahead), String> {
        check(&Ask::Take {
            release: release.clone(),
            back,
        })?;
        let version = release["version"].as_str().unwrap_or_default().to_string();
        let first = self.may(release)?;
        self.stay();
        self.armed = None;
        let mut trying = Tried {
            version: version.clone(),
            why: String::new(),
            fetching: true,
        };
        trying
            .write(&self.state)
            .map_err(|e| format!("keeping a note of the update: {e}"))?;
        let (generation, kithd, boots) = match self.write(from, release, &version, first, back) {
            Ok(written) => written,
            Err(why) => {
                // (The slot this node runs from is not good yet: no try, and it is asked again.)
                if why == crate::os::TOO_EARLY {
                    let _ = forget(&self.state);
                }
                return Err(why);
            }
        };
        // (The image is on the ESP now: a restart that finds this note reads a try that failed, from the image's
        // tries alone too. A note not cleared is only that.)
        trying.fetching = false;
        if let Err(e) = trying.write(&self.state) {
            eprintln!("kithd: update: {e}: the note still says the download is on");
        }
        let alone = kithd.is_some() && crate::keeper::kept().is_some();
        self.armed = Some(Armed {
            version,
            generation,
            kithd,
            staged: false,
        });
        Ok((Told::Taken { alone }, boots))
    }

    /// The writing of [`System::take`]: the boot generation, the sha256 of its kithd where that alone differs,
    /// and the boot files.
    fn write(
        &self,
        from: &mut impl Read,
        release: &Value,
        wanted: &str,
        first: bool,
        back: bool,
    ) -> Result<(u64, Option<String>, Ahead), String> {
        let (signature, public) = (release["signature"].as_str(), release["publicKey"].as_str());
        let (keys, slot) = (&self.keys, self.slot);
        let ahead = keys.seals_ahead(public, back);
        let running = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        // The signed digest of the new kithd, when the header says kithd alone differs; and the header the writer
        // vouched for, kept for the slot once the slot is written (T-1462).
        let (mut only, mut header_of) = (None, None);
        let vouched = |header: &[u8]| -> Result<(), String> {
            // (Decided here, before a slot is written, on the signed header: the slot is written
            // whichever way it is, and a reboot into it is the way back.)
            let running_image = crate::os::running_image_here(slot).unwrap_or_default();
            let check = Vouch {
                signature,
                public,
                wanted,
                back,
                runs: &self.version,
                keys,
                slot,
                running: &running_image,
            };
            let (version, kithd) = vouch(&check, header)?;
            // (The first release this node takes, signed and the version asked for: its key is the
            // one it takes from now on.)
            if let (true, Some(public)) = (first, public) {
                let keep = crate::split::write_own(&keys.kept, keys.first_kept(public).as_bytes());
                keep.map_err(|e| format!("keeping the release's key ({}): {e}", keys.kept.display()))?;
            }
            only = kithd;
            keys.pend(release, &version, header, &self.version)?;
            header_of = Some(header.to_vec());
            Ok(())
        };
        let wrote = crate::os::into_slot(from, slot, &running, vouched, ahead);
        let into = crate::os::other(slot);
        keep_written(&self.state, into, signature, public, header_of.as_deref(), &wrote);
        match wrote? {
            (Some((_, generation)), boots) => Ok((generation, only, boots)),
            (None, _) => Err("that release is what this node runs already, under another version".into()),
        }
    }

    /// This kithd's end is no hand-over, whatever was said before.
    fn stay(&self) {
        crate::init::HANDING_OVER.store(false, std::sync::atomic::Ordering::Relaxed);
        if self.armed.as_ref().is_some_and(|armed| armed.staged) {
            // (The note is of a kithd that ran: the next start would say that this one failed.)
            let _ = std::fs::remove_file(HANDED_OVER);
        }
    }

    /// The part that asked for an update ended before the restart or the hand-over it was taken for, and what
    /// runs goes on under this one: it is called off, not left to start with the machine some other day.
    pub fn asker_ended(&mut self) {
        if self.armed.is_some()
            && let Err(e) = self.withdraw("kithd's serving part ended before the restart into it")
        {
            eprintln!("kithd: update: {e}");
        }
    }

    fn withdraw(&mut self, why: &str) -> Result<(), String> {
        self.stay();
        let armed = self
            .armed
            .take()
            .ok_or("no update was taken that could be called off")?;
        let slot = self.slot;
        let disarmed = crate::os::esp(|esp| crate::os::disarm(esp, slot, armed.generation)).and_then(|done| done);
        let mut tried = Tried {
            version: armed.version,
            why: String::new(),
            fetching: false,
        };
        let kept = tried.call_off(&self.state, why, disarmed);
        eprintln!("kithd: no restart into kith OS {}: {}", tried.version, tried.why);
        kept.map_err(|e| format!("recording the cancelled update: {e}"))
    }

    fn stage(&mut self) -> Result<(), String> {
        let version = &self.version;
        let armed = self.armed.as_mut().ok_or("no update was taken")?;
        let kithd = armed.kithd.as_ref().ok_or("more than kithd differs")?;
        stage_release(crate::os::other(self.slot), kithd)?;
        hand_over(Path::new(HANDED_OVER), version, &armed.version, kithd)?;
        armed.staged = true;
        Ok(())
    }
}

/// Says what came of sealing the state's key ahead for `version`. (The update is in the other slot whatever
/// comes of it: a key not sealed ahead is a node that asks the cluster for it at its next start, as before.)
pub fn sealed(version: &str, made: Result<Option<String>, String>) {
    match made {
        Ok(Some(_)) => eprintln!("kithd: update: the key of this node's state is sealed ahead for {version}"),
        Ok(None) => {}
        Err(why) => eprintln!("kithd: update: no key is sealed ahead for {version}: {why}"),
    }
}

/// Who has this node's [`System`].
#[derive(Clone)]
pub enum Side {
    Here(Arc<Mutex<System>>),
    There,
}

impl Side {
    /// Where it is, for a node on kith OS.
    pub fn of(given: Vec<String>, state: &Path) -> Option<Side> {
        match crate::split::told() {
            Some(told) => told.system.as_ref().map(|_| Side::There),
            None => System::new(given, state, false).map(|system| Side::Here(Arc::new(Mutex::new(system)))),
        }
    }

    /// `ask` done, on a thread that may wait: the ESP is mounted for some of it.
    pub async fn ask(&self, ask: Ask) -> Result<Told, String> {
        let side = self.clone();
        let done = tokio::task::spawn_blocking(move || match side {
            Side::Here(system) => held(&system).act(ask),
            Side::There => crate::root_part::more::system(ask, None),
        });
        done.await.unwrap_or_else(|e| Err(e.to_string()))
    }

    /// The update at `url` into the other slot, as `release`: `true` when kithd alone differs and can be
    /// handed over to. A serving part fetches it into a file of its own first, on `state`'s disk.
    pub async fn fetch(&self, url: &str, release: &Value, back: bool, state: &Path, lan: bool) -> Result<bool, String> {
        let release = named(release);
        let may = Ask::May {
            release: release.clone(),
        };
        self.ask(may).await?;
        let version = release["version"].as_str().unwrap_or_default().to_string();
        let (told, boots) = match self {
            Side::Here(system) => {
                let system = system.clone();
                arriving(url, lan, move |mut from| held(&system).take(&mut from, &release, back)).await?
            }
            Side::There => {
                let (state, of) = (state.to_path_buf(), release.clone());
                let file = arriving(url, lan, move |from| whole(from, &of, &state)).await?;
                (given(file, release, back).await?, None)
            }
        };
        match boots {
            Some(Ok(boots)) => sealed(&version, crate::crypt::ahead(boots).await),
            Some(Err(why)) => sealed(&version, Err(why)),
            None => {}
        }
        Ok(told == Told::Taken { alone: true })
    }
}

fn held(system: &Mutex<System>) -> std::sync::MutexGuard<'_, System> {
    system.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long an update that is fetched is offered to the root part: it unpacks images and counts files by the
/// same lane, one after the other.
const OFFERED: Duration = Duration::from_secs(1800);

/// The update in `file` taken by the root part. One that is asked for too early, that the root part has no time
/// for now, or whose answer is late is asked again with the same file: it was long to fetch, none of these is
/// a release that failed, and one that is written twice is the same. If none is answered in all that time, what
/// may have been taken is called off: it is not to start outside of its plan.
async fn given(file: std::fs::File, release: Value, back: bool) -> Result<Told, String> {
    let take = Ask::Take { release, back };
    let ask = |ask: Ask, file: Option<std::fs::File>| async move {
        let done = tokio::task::spawn_blocking(move || crate::root_part::more::system(ask, file));
        done.await.unwrap_or_else(|e| Err(e.to_string()))
    };
    offered(OFFERED, ask, take, file).await
}

/// [`given`], for as long as `most`, by `ask`.
async fn offered<F: std::future::Future<Output = Result<Told, String>>>(
    most: Duration,
    ask: impl Fn(Ask, Option<std::fs::File>) -> F,
    take: Ask,
    file: std::fs::File,
) -> Result<Told, String> {
    let begun = tokio::time::Instant::now();
    loop {
        let again = file.try_clone().map_err(|e| e.to_string())?;
        let why = match ask(take.clone(), Some(again)).await {
            Err(why) if why == crate::os::TOO_EARLY || crate::root_part::late(&why) => why,
            done => return done,
        };
        if begun.elapsed() > most {
            let _ = ask(Ask::Withdraw, None).await;
            return Err(why);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// All of the update that arrives by `from`, in a file with no name on the disk of `state`. Nothing is kept of
/// one whose header is not signed as `release` says, or is of another version: root looks at all of it again.
pub(super) fn whole(from: &mut dyn Read, release: &Value, state: &Path) -> Result<std::fs::File, String> {
    let mut header = vec![0; crate::os::HEADER];
    from.read_exact(&mut header)
        .map_err(|e| format!("this is not a kith OS update: {e}"))?;
    crate::os::signed(release["signature"].as_str(), release["publicKey"].as_str())(&header)?;
    let (version, size) = crate::os::size(&header)?;
    if release["version"] != version.as_str() {
        return Err(format!("the update at that address is kith OS {version}"));
    }
    let dir = state.join("blobs");
    let failed = |e: std::io::Error| format!("keeping the update until it is written ({}): {e}", dir.display());
    let free = crate::os::free_bytes(&dir)?;
    if size > free {
        return Err(format!(
            "the update is {size} bytes and the state partition has {free} free: a node started with --split keeps it there until it is written"
        ));
    }
    let name = dir.join("os-update.part");
    match std::fs::remove_file(&name) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&name)
        .map_err(failed)?;
    // (Its room is given back with its last handle, however this ends.)
    std::fs::remove_file(&name).map_err(failed)?;
    file.write_all(&header).map_err(failed)?;
    let rest = size - header.len() as u64;
    let came = std::io::copy(&mut from.take(rest), &mut file).map_err(failed)?;
    match came == rest {
        true => Ok(file),
        false => Err(format!("the update ended after {came} of {rest} bytes")),
    }
}

/// `with` reads the image at `url` as it arrives, on a thread of its own: an update is tens of megabytes, a node
/// may have little memory, and who reads checks every piece against the signed header. Not from this node or its
/// own networks (their private ranges only with `lan`, `--lan-releases`): an OSRelease is written by whoever may
/// write one.
pub(super) async fn arriving<T: Send + 'static>(
    url: &str,
    lan: bool,
    with: impl FnOnce(&mut dyn Read) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    // (Said without the address: it may hold a password or a signed query.)
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("the release's image address: {e}"))?;
    let (mut response, came_from) = get(parsed, lan).await?;
    let failed = |e: reqwest::Error| format!("fetching {}: {}", shown(&came_from), e.without_url());
    let (send, pieces) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let reader = tokio::task::spawn_blocking(move || {
        with(&mut Arriving {
            pieces,
            piece: Vec::new(),
            read: 0,
        })
    });
    let mut cut = None;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                // (Who reads has stopped: it has what it needs, or has refused.)
                if send.send(chunk.to_vec()).await.is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                cut = Some(failed(e));
                break;
            }
        }
    }
    drop(send);
    let read = reader.await.map_err(|e| e.to_string())?;
    match (read, cut) {
        (Err(_), Some(cut)) => Err(cut),
        (read, _) => read,
    }
}

struct Arriving {
    pieces: tokio::sync::mpsc::Receiver<Vec<u8>>,
    piece: Vec<u8>,
    read: usize,
}

impl Read for Arriving {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if self.read == self.piece.len() {
            match self.pieces.blocking_recv() {
                Some(more) => (self.piece, self.read) = (more, 0),
                None => return Ok(0),
            }
        }
        let some = into.len().min(self.piece.len() - self.read);
        into[..some].copy_from_slice(&self.piece[self.read..self.read + some]);
        self.read += some;
        Ok(some)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{pair, scratch};
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn system(state: &Path, given: &[String], apart: bool) -> System {
        let keys = Keys::new(given.to_vec(), state);
        System::of(state, keys, 'a', "1".into(), apart)
    }

    /// An update of `version`, as `sh os/update.sh` lays one out, and its header's signature by `sign`.
    fn update(version: &str, sign: &impl Fn(&[u8]) -> String) -> (Vec<u8>, String) {
        let sum = |bytes: &[u8]| crate::pki::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
        let pieces: [(&str, &[u8]); 4] = [("root", b"root"), ("verity", b"tree"), ("a", b"a's"), ("b", b"b's")];
        let said = |(name, bytes): &(&str, &[u8])| json!({ "name": name, "size": bytes.len(), "sha256": sum(bytes) });
        let header = json!({
            "format": 1, "version": version, "hash": "0".repeat(64),
            "pieces": pieces.iter().map(said).collect::<Vec<_>>(),
        });
        let mut all = header.to_string().into_bytes();
        all.resize(crate::os::HEADER, b' ');
        let signature = sign(&all);
        pieces.iter().for_each(|(_, bytes)| all.extend_from_slice(bytes));
        (all, signature)
    }

    #[test]
    fn a_release_is_asked_for_by_a_version_that_is_one() {
        for version in ["", "1/2", "../1", "1 2", "1\n", &"1".repeat(65)] {
            let release = json!({ "version": version });
            assert!(
                check(&Ask::May {
                    release: release.clone()
                })
                .is_err(),
                "{version:?}"
            );
            assert!(check(&Ask::Take { release, back: true }).is_err(), "{version:?}");
            // (What was refused for that is still said, or its plan would wait for it for ever.)
            let (version, why) = (version.to_string(), "no version".to_string());
            assert_eq!(check(&Ask::Failed { version, why }), Ok(()));
        }
        assert!(check(&Ask::May { release: json!({}) }).is_err());
        for version in ["1", "0.0.0-test", "1.0.1+gpu-amd"] {
            let release = json!({ "version": version });
            assert_eq!(check(&Ask::May { release }), Ok(()), "{version}");
        }
        let (version, why) = ("1".into(), "x".repeat(WHY + 1));
        assert!(check(&Ask::Failed { version, why }).is_err());
    }

    /// The first release a node with no key takes makes its key the node's: with --split it would be the key of
    /// whoever took the part that reads the network. A key given, kept or of the image is asked for there.
    #[test]
    fn a_release_is_taken_on_trust_by_no_node_of_two_processes() {
        let state = scratch("apart");
        let release = json!({ "version": "2", "publicKey": "aa11", "signature": "00" });
        assert_eq!(system(&state, &[], false).may(&release), Ok(true));
        let why = system(&state, &[], true).may(&release).unwrap_err();
        assert!(why.contains("--release-key"), "{why}");
        assert_eq!(system(&state, &["aa11".into()], true).may(&release), Ok(false));
        assert!(system(&state, &["bb22".into()], true).may(&release).is_err());
        // (As it is made for a node that has none, so that the name is taken: it says none.)
        std::fs::write(state.join("os-release-keys"), "# none kept yet\n").unwrap();
        assert!(system(&state, &[], true).may(&release).is_err());
        // Nor one under the floor, whatever is said of going back: it is asked before that.
        std::fs::write(state.join("os-release-floor"), "3\n").unwrap();
        let why = system(&state, &["aa11".into()], true).may(&release).unwrap_err();
        assert!(why.contains("older than 3"), "{why}");
        let mut none = std::io::empty();
        let took = system(&state, &["aa11".into()], true).take(&mut none, &release, true);
        assert!(took.is_err_and(|why| why.contains("older than 3")));
        assert!(!tried(&state).exists(), "nothing is noted of one that was never begun");
    }

    /// The names of root's own files are in a directory the serving part makes files in: what it put at one of
    /// them is not read, above all not as the keys a release handed over.
    #[test]
    fn what_a_serving_part_put_at_a_name_of_roots_is_not_taken() {
        let state = scratch("planted");
        std::fs::create_dir(state.join("os")).unwrap();
        let others = |mode| std::fs::set_permissions(&*state, PermissionsExt::from_mode(mode)).unwrap();
        others(0o1770);
        let (next, theirs) = (
            state.join("os-release-keys.next"),
            format!("# since 1\n{}\n", "ee".repeat(32)),
        );
        let put = |path: &Path, text: &str, mode| {
            std::fs::write(path, text).unwrap();
            std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        };
        let keys = Keys::new(Vec::new(), &state);
        std::fs::write(&keys.kept, "aa11\n").unwrap();
        // (One others may write stands for one that is another user's: only root can make that.)
        put(&next, &theirs, 0o666);
        assert!(keys.taken("1").is_err());
        assert_eq!(keys.mine().unwrap().0, ["aa11"]);
        // Nor what a link at that name leads to, a file of root's own too.
        std::fs::remove_file(&next).unwrap();
        put(&state.join("roots"), &theirs, 0o600);
        std::os::unix::fs::symlink(state.join("roots"), &next).unwrap();
        assert!(keys.taken("1").is_err());
        assert_eq!(keys.mine().unwrap().0, ["aa11"]);
        std::fs::remove_file(&next).unwrap();
        put(&tried(&state), r#"{"version":"2","why":"planted"}"#, 0o666);
        assert!(noted(&state).is_none());
        // What the keys were is kept in a file of its own, not through a link at that name.
        let (away, before) = (state.join("away"), keys.kept.with_extension("before"));
        std::fs::write(&away, "as it was").unwrap();
        std::os::unix::fs::symlink(&away, &before).unwrap();
        put(&next, &theirs, 0o600);
        assert_eq!(keys.taken("1"), Ok(true));
        assert_eq!(std::fs::read_to_string(&away).unwrap(), "as it was");
        assert_eq!(std::fs::read_to_string(&before).unwrap(), "aa11\n");
        assert_eq!(keys.mine().unwrap().0, ["ee".repeat(32)]);
        // A directory of the serving part's beside the floor does not keep it from rising.
        std::fs::create_dir_all(state.join("os-release-floor.new/full")).unwrap();
        raise(&keys.floor, "7").unwrap();
        assert_eq!(floor(&keys.floor), Ok(Some("7".into())));
        // And the names are not free after it, for the serving part to take: they say nothing.
        assert!(next.is_file());
        assert_eq!(keys.taken("1"), Ok(false));
        put(&tried(&state), r#"{"version":"2"}"#, 0o600);
        forget(&state).unwrap();
        assert!(tried(&state).is_file() && noted(&state).is_none());
        others(0o700);
        forget(&state).unwrap();
        assert!(!tried(&state).exists());
    }

    /// What the serving part hands to root is the whole of the update its release names, and nothing it can tell
    /// is another's is fetched to its end.
    #[test]
    fn an_update_is_kept_whole_or_not_at_all_until_it_is_handed_over() {
        let state = scratch("whole");
        std::fs::create_dir(state.join("blobs")).unwrap();
        let (sign, public) = pair();
        let (update, signature) = update("2", &sign);
        let release = json!({ "version": "2", "publicKey": public, "signature": signature });
        let took = |mut from: &[u8], release: &Value| {
            let took = whole(&mut from, release, &state);
            assert_eq!(
                std::fs::read_dir(state.join("blobs")).unwrap().count(),
                0,
                "no name is left"
            );
            took.map(|mut file| {
                let mut all = Vec::new();
                std::io::Seek::rewind(&mut file).unwrap();
                file.read_to_end(&mut all).unwrap();
                all
            })
        };
        assert_eq!(took(&update, &release).unwrap(), update);
        // (A signature for a stick, or a disk's old bytes, after it: not read.)
        let mut longer = update.clone();
        longer.extend_from_slice(b"0123");
        assert_eq!(took(&longer, &release).unwrap(), update);
        let why = took(&update[..update.len() - 1], &release).unwrap_err();
        assert!(why.contains("ended after"), "{why}");
        assert!(took(&update[..100], &release).is_err());
        let other = json!({ "version": "3", "publicKey": public, "signature": signature });
        let why = took(&update, &other).unwrap_err();
        assert!(why.contains("is kith OS 2"), "{why}");
        let (_, stranger) = pair();
        let theirs = json!({ "version": "2", "publicKey": stranger, "signature": signature });
        assert!(took(&update, &theirs).is_err());
    }

    /// While nobody can put a file at a name of root's, the one that swaps what is there wins nothing: however
    /// often the keys that wait are asked for, only root's own are taken.
    #[test]
    fn keys_that_wait_are_roots_own_however_often_what_is_there_is_swapped() {
        let state = scratch("swapped");
        std::fs::create_dir(state.join("os")).unwrap();
        std::fs::set_permissions(&*state, PermissionsExt::from_mode(0o1770)).unwrap();
        let keys = Keys::new(Vec::new(), &state);
        std::fs::write(&keys.kept, "aa11\n").unwrap();
        let (next, theirs) = (keys.next(), state.join("theirs"));
        let over = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !over.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::fs::create_dir(&next);
                    let _ = std::fs::remove_dir(&next);
                    let _ = std::fs::write(&theirs, format!("# since 1\n{}\n", "ee".repeat(32)));
                    let _ = std::fs::set_permissions(&theirs, PermissionsExt::from_mode(0o666));
                    let _ = std::fs::rename(&theirs, &next);
                    let _ = std::fs::remove_file(&next);
                }
            });
            for _ in 0..20_000 {
                assert_ne!(keys.taken("1"), Ok(true));
            }
            over.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert_eq!(keys.mine().unwrap().0, ["aa11"]);
        std::fs::set_permissions(&*state, PermissionsExt::from_mode(0o700)).unwrap();
    }

    /// The root part being busy, or late, is no release that failed; and what it may have taken after nobody
    /// waited any more is called off.
    #[tokio::test(start_paused = true)]
    async fn an_update_the_root_part_has_no_time_for_is_offered_again_and_then_called_off() {
        const LATE: &str = "the root part did not answer in time";
        let dir = scratch("offered");
        std::fs::write(dir.join("update"), "x").unwrap();
        let file = || std::fs::File::open(dir.join("update")).unwrap();
        let take = || Ask::Take {
            release: json!({ "version": "2" }),
            back: false,
        };
        let asked = std::cell::RefCell::new(Vec::new());
        let answers = std::cell::RefCell::new(vec![
            Ok(Told::Taken { alone: false }),
            Err(LATE.to_string()),
            Err(crate::os::TOO_EARLY.to_string()),
            Err("waited 31 s in the queue: past its deadline".to_string()),
        ]);
        let ask = |ask: Ask, file: Option<std::fs::File>| {
            asked.borrow_mut().push((ask, file.is_some()));
            let answer = answers.borrow_mut().pop();
            std::future::ready(answer.unwrap_or_else(|| Err(LATE.into())))
        };
        let most = Duration::from_secs(60);
        let took = offered(most, &ask, take(), file()).await;
        assert_eq!(took, Ok(Told::Taken { alone: false }));
        assert_eq!(*asked.borrow(), vec![(take(), true); 4]);
        // Never answered: called off.
        asked.borrow_mut().clear();
        assert!(offered(most, &ask, take(), file()).await.is_err());
        assert_eq!(asked.borrow().last(), Some(&(Ask::Withdraw, false)));
        // Refused is refused, once.
        asked.borrow_mut().clear();
        answers.borrow_mut().push(Err("the signature is not".into()));
        assert!(offered(most, &ask, take(), file()).await.is_err());
        assert_eq!(asked.borrow().len(), 1);
    }

    /// A hand-over, and calling an update off, are of one that was taken and vouched for here.
    #[test]
    fn nothing_is_handed_over_to_or_called_off_that_was_not_taken() {
        let state = scratch("unasked");
        let mut system = system(&state, &["aa11".into()], true);
        for ask in [Ask::HandOver, Ask::Stage, Ask::Withdraw] {
            assert!(system.act(ask.clone()).is_err(), "{ask:?}");
        }
        assert!(!crate::init::handing_over());
        // One that was taken and is not staged is not handed over to either.
        system.armed = Some(Armed {
            version: "2".into(),
            generation: 2,
            kithd: None,
            staged: false,
        });
        assert!(system.act(Ask::Stage).is_err() && system.act(Ask::HandOver).is_err());
        assert!(!crate::init::handing_over());
        // What failed is said till no plan names it, and forgetting what is not there is no error.
        let failed = Ask::Failed {
            version: "2".into(),
            why: "no such place".into(),
        };
        assert_eq!(system.act(failed), Ok(Told::Done));
        let said = noted(&state).unwrap();
        assert_eq!((said.version.as_str(), said.why.as_str()), ("2", "no such place"));
        assert_eq!(system.act(Ask::Forget), Ok(Told::Done));
        assert_eq!(system.act(Ask::Forget), Ok(Told::Done));
        assert!(noted(&state).is_none());
    }
}

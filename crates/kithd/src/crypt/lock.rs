//! The lock record and the key of the state, for as long as the node runs: the [`Keeper`] alone has
//! them. With `--split` it is in the root part, and what is asked of it ([`Lock`]) and what it says
//! ([`Locked`]) crosses to the serving part: neither ever has the state's key or the record's
//! secret in it. What crosses is what the cluster's store has already (the key wrapped under that
//! secret), how the lock stands, and a new recovery key, which is made to be shown.

use super::*;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// What is asked of the [`Keeper`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Lock {
    /// How this node's NodeKey is now, for the record to follow.
    Look(Look),
    /// A passphrase that opens the state, or none any more.
    Passphrase(Option<String>),
    /// A PIN the TPM asks for, or none any more.
    Pin(Option<String>),
    /// A new recovery key in place of the one there is.
    Recovery,
    /// Nobody was shown the recovery key just made: the one before it is put back.
    PutBack,
    /// The fido2 keys no longer open the state.
    KeysGone,
}

/// (What a passphrase or a PIN is, is in no log and no panic.)
impl std::fmt::Debug for Lock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Lock::Look(_) => "Look",
            Lock::Passphrase(_) => "Passphrase",
            Lock::Pin(_) => "Pin",
            Lock::Recovery => "Recovery",
            Lock::PutBack => "PutBack",
            Lock::KeysGone => "KeysGone",
        })
    }
}

/// The cluster's side of the lock, as the store of this node has it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Look {
    /// The spec of the NodeKey of this node's name, if there is one.
    pub key: Option<Value>,
    /// Where the other nodes are asked.
    pub peers: Vec<String>,
    /// What those that answered handed out for this disk (each: who, and the wrapped key as hex),
    /// where the keeper asked for it ([`Locked::Ask`]).
    pub answers: Option<Vec<(String, String)>>,
}

/// What the [`Keeper`] says.
#[derive(Serialize, Deserialize)]
pub enum Locked {
    /// How the lock stands, for the NodeKey's status.
    Status(Value),
    /// The other nodes are to be asked what they hand out, and this then again with the answers.
    Ask,
    /// The cluster has no key of this disk: this one is to be held, wrapped, by it.
    Register(String),
    /// The NodeKey of this node's name is of another disk.
    Mismatch,
    /// kithd is to stop: this node was locked, or wiped.
    Stop,
    /// A change made, and what it says to whoever asked for it; or why it was not.
    Changed(Result<Option<String>, String>),
    /// Done, with nothing to say.
    Done,
}

/// (A new recovery key is for who asked for it.)
impl std::fmt::Debug for Locked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Locked::Status(_) => "Status",
            Locked::Ask => "Ask",
            Locked::Register(_) => "Register",
            Locked::Mismatch => "Mismatch",
            Locked::Stop => "Stop",
            Locked::Changed(Ok(_)) => "Changed(Ok)",
            Locked::Changed(Err(_)) => "Changed(Err)",
            Locked::Done => "Done",
        })
    }
}

impl Lock {
    /// `change`, as it is asked of a keeper in another process. What only one process can do is
    /// refused: a fido2 key is touched, and an update made, where the root part is this one.
    fn of(change: Change) -> Result<Lock, String> {
        match change {
            Change::Passphrase(passphrase) => Ok(Lock::Passphrase(passphrase)),
            Change::Pin(pin) => Ok(Lock::Pin(pin.map(|pin| pin.to_string()))),
            Change::Recovery => Ok(Lock::Recovery),
            Change::Fido2(None) => Ok(Lock::KeysGone),
            Change::Fido2Ready | Change::Fido2(Some(_)) => Err(crate::split::lacks("adding a FIDO2 key")),
            Change::Ahead(_) => Err(crate::split::lacks("an update of kith OS")),
        }
    }
}

const UNWRITTEN: &str = "the lock record could not be written";
const SHUT: &str = "the cluster does not hand this node's key out (locked, or forgotten): unlock it first";

/// The lock record of this node as it is on its disk, and the key its state was opened with.
pub struct Keeper {
    record: Record,
    config: PathBuf,
    opened: Vec<u8>,
    by: By,
    keys: crate::update::Keys,
    policy: crate::policy::Policy,
    /// Whether the cluster said locked at the last look. (Locked before this start: then it was
    /// opened with the recovery key, by its owner, and stays open.)
    was_locked: Option<bool>,
    /// Whether the record's seal is one this system opens, and why none could be made.
    progress: SealProgress,
    shut: bool,
    /// The seal made ahead that was tried to be promoted last (once each: one that does not
    /// open here is not asked of the TPM again every half minute).
    promote_tried: Option<(Vec<u8>, u8)>,
    /// The record before the recovery key made last, until the next thing asked.
    before: Option<Record>,
}

impl Keeper {
    /// `opened`: the key the state was opened with, and who gave it at this start (the cluster: so
    /// it was not locked).
    pub fn new(record: Record, config: PathBuf, (opened, by): (Vec<u8>, By), keys: crate::update::Keys) -> Keeper {
        let mut keeper = Keeper {
            record,
            config,
            opened,
            by,
            keys,
            policy: crate::policy::get(),
            was_locked: (!matches!(by, By::Owner | By::Recovery | By::NewRecovery | By::Key)).then_some(false),
            progress: SealProgress {
                fits: matches!(by, By::Tpm | By::Pin),
                refused: None,
            },
            shut: false,
            promote_tried: None,
            before: None,
        };
        // (Typed at the console: somebody has this disk's recovery key.)
        if matches!(by, By::Recovery | By::NewRecovery) && !keeper.record.seen {
            keeper.keep(Record {
                seen: true,
                ..keeper.record.clone()
            });
        }
        // (And whoever is at this machine has the one made last: the one before it opens no more.)
        if by == By::NewRecovery
            && let Some(recovery) = keeper.record.recovery_next.clone()
            && keeper.keep(Record {
                recovery,
                recovery_next: None,
                ..keeper.record.clone()
            })
        {
            eprintln!(
                "kithd: the new recovery key was typed at the console: the one before it opens this node no more"
            );
        }
        keeper
    }

    /// What the cluster knows this disk by.
    pub fn id(&self) -> String {
        self.record.id()
    }

    /// `record` written, and then the one there is. Whether it was.
    fn keep(&mut self, record: Record) -> bool {
        let wrote = self.write(&record);
        if wrote {
            self.record = record;
        }
        wrote
    }

    fn write(&self, record: &Record) -> bool {
        let disk = File::options().read(true).write(true).open(&self.config);
        let wrote = disk.map_err(|e| e.to_string()).and_then(|disk| record.write(&disk, AT));
        wrote.inspect_err(|e| eprintln!("kithd: {e}")).is_ok()
    }

    /// Whether the NodeKey `spec` is of this disk: its id, and the state's key under its secret (or
    /// none any more).
    fn ours(&self, spec: &Value) -> bool {
        let wrapped = spec["wrapped"].as_str().and_then(unhex);
        let key = wrapped.and_then(|wrapped| unwrap(&self.record.secret, &wrapped));
        spec["id"] == self.record.id().as_str() && (gone_by(spec) || key.as_ref() == Some(&self.opened))
    }

    /// One thing asked, by the serving part: what it is asked with is not taken at its word where the
    /// node's own policy or the record says otherwise.
    pub fn act(&mut self, lock: Lock) -> Locked {
        match lock {
            Lock::Look(look) => {
                self.before = None;
                self.look(look)
            }
            Lock::PutBack => {
                if let Some(before) = self.before.take() {
                    self.keep(before);
                }
                Locked::Done
            }
            Lock::Passphrase(passphrase) => Locked::Changed(self.change(Change::Passphrase(passphrase))),
            // (Asked again here of a peer that is not trusted: see `pin`.)
            Lock::Pin(Some(pin)) if !pin_shaped(&pin) => Locked::Changed(Err(PIN_SHAPE.into())),
            Lock::Pin(pin) => Locked::Changed(self.change(Change::Pin(pin.map(zeroize::Zeroizing::new)))),
            Lock::Recovery => Locked::Changed(self.change(Change::Recovery)),
            Lock::KeysGone => Locked::Changed(self.change(Change::Fido2(None))),
        }
    }

    /// The record follows what the cluster says of this node: see [`keep`].
    fn look(&mut self, look: Look) -> Locked {
        let registered = look.key.is_some();
        let Some(spec) = look.key.filter(|spec| self.ours(spec)) else {
            return match registered {
                true => Locked::Mismatch,
                false => Locked::Register(hex(&wrap(&self.record.secret, &self.opened))),
            };
        };
        let peers = look.peers;
        // (Refused whole, by whoever sent it: written, such a one would be a line of the record.)
        if let Some(odd) = peers.iter().find(|peer| !peer_shaped(peer)) {
            return Locked::Changed(Err(format!(
                "`{}` is no peer's address: the lock record stays as it is",
                odd.chars().take(64).collect::<String>().escape_debug()
            )));
        }
        // (Each opened here: what does not open under this disk's secret is no answer.)
        let answers = look.answers.map(|answers| {
            let open =
                |(peer, wrapped): (String, String)| Some((peer, unwrap(&self.record.secret, &unhex(&wrapped)?)?));
            answers.into_iter().filter_map(open).collect::<Vec<_>>()
        });
        // (A node whose own policy takes no wipe from the cluster: its record is kept, and
        // the cluster's duress codes are not made its own. A wipe is then as the cluster
        // forgetting its key: it runs on, and opens next with its recovery key alone.)
        let wipes = self.policy.allows("wipe");
        if spec["wiped"] == true && wipes {
            eprintln!(
                "kithd: the cluster has wiped this node: its lock record is erased and its state can no longer be opened"
            );
            if let Err(e) = erase(&self.config) {
                eprintln!("kithd: erasing the lock record: {e}");
            }
            init::POWER_OFF.store(true, std::sync::atomic::Ordering::Relaxed);
            return Locked::Stop;
        }
        let locked = spec["locked"] == true;
        // (Forgotten, by the cluster's duress code: this node runs on, and what
        // opens it with no node asked goes as it does when it is locked. Its
        // recovery key is then what opens it, until `kith node unlock`.)
        let forgotten = gone_by(&spec);
        if spec["wiped"] == true && !self.shut {
            eprintln!(
                "kithd: the cluster has wiped this node, and this node's policy takes no wipe from the cluster (wipe is off): its lock record is kept, it runs on, and opens next with its recovery key alone"
            );
        } else if forgotten && !self.shut {
            eprintln!(
                "kithd: the cluster has forgotten the key of this node's state (its duress code was typed): this node runs on, and opens next with its recovery key alone"
            );
        }
        let seal = spec["seal"] == true && !locked && !forgotten;
        self.shut = locked || forgotten;
        self.follow(&spec, seal, wipes);
        // (A seal that could not be dropped is tried again: restarted beside it,
        // the node would open by its TPM, locked or not. And so a passphrase.)
        if locked && self.was_locked == Some(false) && opens_nothing_asked(&self.record) {
            // (This node's store may be behind, just after an unlock: a peer that
            // still hands the key out says it is not locked, or not yet.)
            match &answers {
                None => return Locked::Ask,
                Some(answers) if answers.is_empty() => {
                    eprintln!("kithd: the cluster has locked this node: restarting, to wait until it is unlocked");
                    return Locked::Stop;
                }
                Some(_) => {}
            }
        } else {
            self.was_locked = Some(locked);
        }
        if let Some(key) = &self.record.key {
            let Some(answers) = &answers else {
                return Locked::Ask;
            };
            let holder = answers.iter().find(|(_, answer)| answer == key).map(|(peer, _)| peer);
            if let Some(peer) = holder {
                let held = Record {
                    key: None,
                    peers,
                    ..self.record.clone()
                };
                if self.keep(held) {
                    eprintln!("kithd: {peer} holds the key of this node's state: it is no longer on this node's disk");
                }
            }
        } else if self.record.peers != peers && !peers.is_empty() {
            self.record.peers = peers;
            self.write(&self.record);
        }
        self.promote();
        self.seal(seal, answers)
    }

    /// The ways in the cluster takes away are taken from the record, and the public keys of its
    /// duress codes put there: known here with no node in reach.
    fn follow(&mut self, spec: &Value, seal: bool, wipes: bool) {
        let record = &self.record;
        let public = |field: &str, had: &Option<Vec<u8>>| match wipes {
            true => spec[field].as_str().and_then(unhex).filter(|key| key.len() == 32),
            false => had.clone(),
        };
        let left = Record {
            duress: public("duress", &record.duress),
            duress_all: public("duressAll", &record.duress_all),
            ..ways_left(record, seal, self.shut)
        };
        if left == *record || !self.write(&left) {
            return;
        }
        if left.tpm != record.tpm {
            eprintln!("kithd: this machine's TPM no longer holds the key of its state");
        }
        for (gone, what) in [
            (left.pass != record.pass, "passphrase no longer opens"),
            (left.pin != record.pin, "PIN no longer opens"),
            (left.fido2 != record.fido2, "fido2 keys no longer open"),
        ] {
            if gone {
                eprintln!("kithd: the cluster no longer hands this node's key out: its {what} its state");
            }
        }
        adopt(&mut self.record, left);
    }

    /// (The system runs and is good: the seal made ahead for it, if it opens here,
    /// takes the old seal's place. Tried once for each seal ahead.)
    fn promote(&mut self) {
        let ahead = self.record.next.clone().or(self.record.pin_next.clone());
        let ahead = ahead.filter(|seal| {
            !seal.is_empty()
                && crate::os::GOOD.load(std::sync::atomic::Ordering::Relaxed)
                && promotions_used(&self.promote_tried, seal) < PROMOTE_TRIES
        });
        let Some(seal) = ahead else { return };
        let made = crate::tpm::open().and_then(|mut tpm| promoted(&mut tpm, &self.record, &self.opened, &self.config));
        // (A failure is tried again at a later wake; done, or refused, is not.)
        self.promote_tried = Some(promotion_tried(&self.promote_tried, &seal, made.is_ok()));
        match made {
            Ok(Some(with)) => {
                eprintln!(
                    "kithd: this machine's TPM seal for this system is the one made ahead: the old seal is dropped"
                );
                self.record = with;
                self.progress.fits = true;
            }
            Ok(None) => {}
            Err(why) => eprintln!("kithd: the seal made ahead is not promoted: {why}"),
        }
    }

    /// The TPM's seal made again where one is due, and how the lock stands.
    fn seal(&mut self, seal: bool, answers: Option<Vec<(String, Vec<u8>)>>) -> Locked {
        let due = self.progress.due(&self.record, seal, crate::os::on_trial, Instant::now);
        // (A cluster handed the key out this start: it opened by one, or a peer answers with it. Only
        // then is the system checked.)
        if due && self.by != By::Cluster && answers.is_none() {
            return Locked::Ask;
        }
        let answered = answers.is_some_and(|answers| answers.iter().any(|(_, key)| *key == self.opened));
        let handed = self.by == By::Cluster || answered;
        let (keys, opened, config) = (&self.keys, &self.opened, &self.config);
        let step = self.progress.step(
            &mut self.record,
            seal,
            crate::os::on_trial,
            Instant::now,
            async |record| {
                let system = if handed { system_vouched(keys) } else { Ok(()) };
                again(seal, handed, || system).and_then(|()| {
                    let mut tpm = crate::tpm::open()?;
                    sealed_anew(&mut tpm, record, opened, config)
                })
            },
        );
        // (Nothing in it waits: it is done by its first poll.)
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(step).poll(&mut context) {
            std::task::Poll::Ready(status) => Locked::Status(status),
            std::task::Poll::Pending => unreachable!("sealing awaits nothing"),
        }
    }

    /// A change its owner asks for (or an update): what it says to whoever asked.
    pub(super) fn change(&mut self, change: Change) -> Result<Option<String>, String> {
        self.before = None;
        match change {
            Change::Recovery => {
                let (mut with, recovery) = renewed(&self.record, &self.opened);
                let had = self.record.clone();
                // (A node that takes no wipe from the cluster takes this no way around it: with a new key
                // and then a lock, only whoever asked for both would open it. The key somebody has opens
                // it still, until the new one is typed at its console.)
                if had.seen && !self.policy.allows("wipe") {
                    with.recovery_next = Some(std::mem::replace(&mut with.recovery, had.recovery.clone()));
                    eprintln!(
                        "kithd: a new recovery key was made: it opens this node's state, and so does the one before it until the new one is typed at this console once (this node's policy has wipe off)"
                    );
                }
                if !self.keep(with) {
                    return Err(UNWRITTEN.into());
                }
                self.before = Some(had);
                Ok(Some(recovery))
            }
            Change::Passphrase(passphrase) => {
                let pass = match passphrase {
                    None => None,
                    Some(_) if self.shut => return Err(SHUT.into()),
                    Some(passphrase) => {
                        let made = Pass::new(&passphrase, &self.opened, COST);
                        Some(made.ok_or("no key could be drawn from the passphrase (19 MiB of memory are needed)")?)
                    }
                };
                let with = Record {
                    pass,
                    ..self.record.clone()
                };
                self.keep(with).then_some(None).ok_or(UNWRITTEN.into())
            }
            Change::Pin(None) => {
                // (The record's `tpm:` comes back by itself where the NodeKey says seal.)
                let with = Record {
                    pin: None,
                    pin_next: None,
                    ..self.record.clone()
                };
                self.keep(with).then_some(None).ok_or(UNWRITTEN.into())
            }
            Change::Pin(Some(_)) if self.shut => Err(SHUT.into()),
            Change::Pin(Some(pin)) => {
                let mut tpm = crate::tpm::open()?;
                let kept = lockout_kept();
                let sealed = pin_sealed(
                    &mut tpm,
                    &self.record,
                    &self.opened,
                    pin.as_bytes(),
                    &self.config,
                    &kept,
                );
                let (with, lockout) = sealed?;
                self.record = with;
                eprintln!("kithd: this machine's TPM and its PIN open its state; its TPM alone no longer does");
                Ok(Some(format!(
                    "this TPM refuses every PIN after {} wrong ones, and allows one more every {} seconds",
                    lockout.max, lockout.interval
                )))
            }
            Change::Fido2Ready => fido2_ready(&self.record, self.shut).map(|()| None),
            // (Checked again: the record, or the cluster's word, may have changed while the
            // keys were touched. Written in the record's order, read back, proven.)
            Change::Fido2(new) => change_keys(&mut self.record, &self.opened, new.as_deref(), &self.config, self.shut),
            Change::Ahead(_) if self.record.tpm.is_none() && self.record.pin.is_none() => Ok(None),
            Change::Ahead(boots) => {
                let log = measurements()?;
                let mut tpm = crate::tpm::open()?;
                let over = ahead_over(&mut tpm, &log, &boots)?;
                self.record = ahead_sealed(&mut tpm, &self.record, &self.opened, &self.config, &over)?;
                eprintln!("kithd: this machine's TPM holds the key of its state for the next system too (tpm-next:)");
                Ok(Some("sealed ahead".to_string()))
            }
        }
    }
}

impl Keeper {
    /// The state's key sealed ahead for the system an update has put in the other slot; none where there is no
    /// seal. (Asked by the root part itself, which wrote the update.)
    pub fn ahead(&mut self, boots: crate::os::Boots) -> Result<Option<String>, String> {
        self.change(Change::Ahead(boots))
    }
}

/// Where the [`Keeper`] is.
#[derive(Clone)]
pub enum Side {
    Here(Arc<Mutex<Keeper>>),
    /// In the root part, which is a process of its own.
    There,
}

impl Side {
    /// (Off the threads that serve: the TPM and a passphrase take their time.)
    async fn off<T: Send + 'static>(
        &self,
        here: impl FnOnce(&mut Keeper) -> T + Send + 'static,
        there: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let side = self.clone();
        let done = tokio::task::spawn_blocking(move || match side {
            Side::Here(keeper) => Ok(here(&mut keeper.lock().unwrap_or_else(|e| e.into_inner()))),
            Side::There => there(),
        });
        done.await
            .unwrap_or_else(|_| Err("keeping the lock record failed".into()))
    }

    async fn act(&self, lock: Lock) -> Result<Locked, String> {
        let asked = lock.clone();
        self.off(
            move |keeper| keeper.act(lock),
            move || crate::root_part::more::lock(asked),
        )
        .await
    }

    async fn change(&self, change: Change) -> Result<Option<String>, String> {
        if let Side::There = self {
            return match self.act(Lock::of(change)?).await? {
                Locked::Changed(done) => done,
                other => Err(format!("the root part answered {other:?}")),
            };
        }
        let here = move |keeper: &mut Keeper| keeper.change(change);
        self.off(here, || Err("no keeper here".into())).await?
    }
}

/// What the nodes at `peers` hand out for the disk `id`. The one the store has (`known`) is what a
/// node that hands it out says: the rest are not asked then.
async fn handed(client: &reqwest::Client, peers: &[String], id: &str, known: &Value) -> Vec<(String, String)> {
    let mut answers = Vec::new();
    for peer in peers {
        if let Ok(wrapped) = answered(client, peer, id).await {
            let same = *known == wrapped.as_str();
            answers.push((peer.clone(), wrapped));
            if same {
                break;
            }
        }
    }
    answers
}

/// How long what was looked at is not looked at again in another process, where it is the same.
const SAME: Duration = Duration::from_secs(25);

/// For as long as the node runs: have the cluster hold the key and take it off the disk
/// once another node does; restart when the cluster locks this node, and end when it
/// wipes it. A missing NodeKey is given again. The node may
/// create its registration once. Only the owner may change one already there.
///
/// And the TPM's seal: made while the cluster's NodeKey says `seal` and the node is not
/// locked, and only when a cluster handed the key out this start and the running system is
/// signed and predicted ([`again`]); a refused one is tried again every [`UNSEALED_RETRY`].
/// Dropped as soon as the NodeKey says otherwise; the NodeKey's status says which, and why not.
///
/// And the passphrase: its line is written when one is given ([`pass`]), and dropped when
/// one is taken away or the cluster locks this node.
///
/// All of that is the [`Keeper`]'s, at `side`, for the disk `id`: here is what it is told by the store
/// and by the other nodes, and what it says to them.
pub async fn keep(shared: Arc<Shared>, side: Side, id: String, mut stopping: tokio::sync::watch::Receiver<bool>) {
    let Some(cluster) = &shared.cluster else {
        return;
    };
    let (me, client) = (format!("NodeKey/{}", cluster.me.name), client());
    let mut generation = shared.generation.subscribe();
    let (chosen, mut chosen_here) = tokio::sync::mpsc::channel::<Chosen>(1);
    #[cfg(not(test))]
    let _ = CHOSEN.set(chosen);
    // (One process has many nodes in the tests: each under its name.)
    #[cfg(test)]
    let stood = STOOD_IN
        .lock()
        .map(|mut stood| stood.push((cluster.me.name.clone(), chosen)));
    #[cfg(test)]
    stood.unwrap();
    let mut last = None::<(Look, Instant)>;
    loop {
        let (mut look, said) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let held = state.store.get(&me);
            let look = Look {
                key: held.map(|key| key.spec.clone()),
                peers: boot_peers(state.store.list(Some("Node")), &cluster.me.name),
                answers: None,
            };
            (look, held.and_then(|key| key.status.clone()))
        };
        // (Every write of the store wakes this: in one process a look at the same is nothing.)
        let same = matches!(side, Side::There)
            && last
                .as_ref()
                .is_some_and(|(was, at)| *was == look && at.elapsed() < SAME);
        if !same {
            let asked = look.clone();
            let mut done = side.act(Lock::Look(look.clone())).await;
            if matches!(done, Ok(Locked::Ask)) {
                let known = look.key.as_ref().map_or(Value::Null, |spec| spec["wrapped"].clone());
                look.answers = Some(handed(&client, &look.peers, &id, &known).await);
                done = side.act(Lock::Look(look)).await;
            }
            last = matches!(done, Ok(Locked::Status(_))).then(|| (asked, Instant::now()));
            match done {
                Ok(Locked::Status(status)) => {
                    if said.as_ref() != Some(&status) {
                        let statuses = vec![(me.clone(), Some(status))];
                        if let Err(e) = shared.submit(Command::Status { statuses }).await {
                            eprintln!("kithd: saying whether this node's key is sealed: {e}");
                        }
                    }
                }
                Ok(Locked::Mismatch) => {
                    eprintln!("kithd: this node's registered key does not match its disk");
                }
                Ok(Locked::Register(wrapped)) => {
                    let key = held_as(&cluster.me.name, &id, &wrapped);
                    // (It waits for a leader, for longer than a shutdown may take: the next start gives it.)
                    let given = tokio::select! {
                        given = register_key(&shared, key) => given,
                        _ = stopping.wait_for(|stop| *stop) => return,
                    };
                    if let Err(e) = given {
                        eprintln!("kithd: giving the cluster this node's key to hold: {e}");
                    }
                }
                Ok(Locked::Stop) => {
                    shared.stop.send_replace(true);
                    return;
                }
                Ok(Locked::Changed(Err(why))) => eprintln!("kithd: keeping this node's lock record: {why}"),
                Ok(other) => eprintln!("kithd: keeping this node's lock record: an odd answer ({other:?})"),
                Err(why) => eprintln!("kithd: keeping this node's lock record: {why}"),
            }
        }
        tokio::select! {
            _ = generation.changed() => {}
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = stopping.changed() => return,
            Some((change, done)) = chosen_here.recv() => {
                last = None;
                let recovery = matches!(change, Change::Recovery);
                // (Whoever asked has gone already: no key is made for nobody to see.)
                if recovery && done.is_closed() {
                    continue;
                }
                let made = side.change(change).await;
                let wrote = made.is_ok();
                let shown = done.send(made).is_ok();
                // (Whoever asked is gone, and nobody was shown the new key: the one
                // somebody has is put back. Where that fails, the new one stays.)
                if recovery && wrote && !shown && let Err(why) = side.act(Lock::PutBack).await {
                    eprintln!("kithd: putting this node's recovery key back: {why}");
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

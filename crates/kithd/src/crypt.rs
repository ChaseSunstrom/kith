//! A node's state partition under dm-crypt, its key held by the cluster.
//!
//! Chosen when the machine is installed (`encrypt: true`). The installer makes a key
//! (512 bits, aes-xts), writes the state's file system through it, and leaves a *lock
//! record* in the config partition:
//!
//! ```text
//! kith-lock v1
//! secret: …      32 bytes only this disk has: what the key is wrapped with for the cluster
//! recovery: …    the key wrapped with the recovery key the installer showed, once
//! recovery-next: …  the same with a newer one, on a node whose policy has `wipe` off: both open it
//!                until the newer is typed at the console, and is then the only one
//! key: …         the key itself, only until another node holds it
//! tpm: …         the key as this machine's TPM sealed it, if the cluster lets it
//! tpm-next: …    the same, sealed ahead for the system an update will start (tried after
//!                `tpm:`; tpm-pin: has tpm-pin-next:, its k1 so sealed)
//! passphrase: …  the key wrapped under its owner's passphrase, if one was given
//! seen: yes      somebody was shown the recovery key, or typed it
//! duress: …      the public key of this node's duress code, if the cluster made one
//! duress-all: …  and of the cluster's, which forgets every node
//! peers: …       where to ask
//! ```
//!
//! Once the node is in a cluster it writes a `NodeKey` (the key wrapped with the secret,
//! under an id made from the secret); when a node other than itself answers
//! `POST /v1/unlock` with it, the key is taken off the disk. From then on the node, at
//! each start, brings its network up and asks the nodes it knows for its key before it
//! mounts anything. A disk away from its cluster opens for nobody; `kith node lock` has
//! the cluster refuse, `kith node wipe` has it forget. The recovery key, typed at the
//! machine's console, opens it where no cluster answers.
//!
//! A node the cluster lets (`kith node seal`) also has its own TPM keep the key, sealed to
//! the system it runs (tpm.rs): a `tpm:` line of the record. It then opens its state with
//! no node asked (a laptop away from home), for as long as it starts that very system: a
//! start the TPM refuses (an update, other firmware, another command line) asks the
//! cluster as before and, once open, seals again. The cost is said plainly: such a
//! machine, taken whole, opens its state by itself; locked or wiped, it drops the seal
//! when it hears of it, not before.
//!
//! And a passphrase its owner gives it (`kith node passphrase`), for the machine without a
//! TPM, or whose owner will not have the machine alone be enough: a `passphrase:` line,
//! the key wrapped under what Argon2id draws from the passphrase. Typed at the console
//! where the recovery key is typed, it opens the state with no node in reach. The cost:
//! the key is on the disk again, behind a secret a person chose, which whoever has the
//! disk can guess at for as long as they like; a locked node drops the line when it
//! hears of it.
//!
//! A recovery key nobody saw opens nothing: an install nobody watched printed it to a log.
//! `kith node recovery` has a running node make a new one (the old one stops opening) and
//! shows it, once; the record says `seen` from then on, as it does once a recovery key
//! typed at the console opened the state, and the NodeKey's status says so
//! (`recoverySeen`), for the cluster to warn while no node has one.
//!
//! A duress code (`kith node duress`) is for whoever is made to open a node: it has the
//! recovery key's shape, and typed at the waiting console it erases the lock record (the
//! disk's secret and every wrapped key with it), has the cluster forget the node's key
//! when a node answers, and is answered as a wrong key is, at the same time after it was
//! entered. Only the public key of a signing key drawn from the code is kept (in the
//! NodeKey and in the record), so neither says what the code is; the cluster forgets
//! (`POST /v1/forget`) only for a signature of that key over a number it just gave.
//! The store keeps no earlier version of a NodeKey, and every control node snapshots and
//! drops its log up to the write that forgot a key (kith-store's `scrub`), so no control
//! node's store keeps the key after it. What it does not do: a disk copied beforehand, with its recovery key, still opens;
//! flash may keep the record's old blocks; and the record shows that a code exists.
//!
//! The cluster's code (`kith node duress --all`) is one code on every NodeKey there is
//! when it is made. Typed at one node's console it does to that node what its own code
//! does, and has the cluster forget the key of every other node under it (`forgotten`):
//! those run on, with their records, drop what opens them with no node asked (the TPM's
//! seal, a passphrase), and from then on open with their own recovery keys alone, until
//! `kith node unlock` has the cluster hold a key again. So no such code is made while one
//! of them has a recovery key nobody was shown.
//!
//! Neither the store alone (the key is wrapped with what only the disk has) nor the disk
//! alone opens the state. Who answers `/v1/unlock` is not checked by certificate (the
//! node's own are in the state it cannot read yet): what comes back is sealed with the
//! disk's secret, so nobody else could have made it, and TLS keeps it from a listener.

use crate::cluster::refuse;
use crate::init;
use crate::pki::hex;
use crate::{Shared, access::Caller};
use axum::extract::{Path as Named, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use kith_store::Command;
use ring::rand::SecureRandom;
use ring::{aead, digest, hkdf};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod disk;
pub(crate) mod lock;
use disk::{from_disk, plain_under_a_record};
pub(crate) use disk::{opened, unmap};
pub use lock::{Keeper, Lock, Locked, Side, keep};

/// Where in the config partition the record is (the node's config is its first 64 kB),
/// and how long it may be. A copy of it follows, written first: a write cut by a power
/// cut leaves one of the two whole (T-0596).
pub const AT: u64 = 512 << 10;
const ROOM: usize = 4096;
const FIRST: &str = "kith-lock v1";
/// The newest record format this build reads: the number in `FIRST`.
const LOCK_FORMAT: u32 = 1;

/// The format a room's first line names (`kith-lock v<N>`) when it is newer than [`LOCK_FORMAT`].
fn newer_format(room: &[u8]) -> Option<u32> {
    let digits = room.strip_prefix(b"kith-lock v")?;
    let digits = &digits[..digits.iter().take_while(|byte| byte.is_ascii_digit()).count()];
    let format = std::str::from_utf8(digits).ok()?.parse().unwrap_or(u32::MAX);
    (!digits.is_empty() && format > LOCK_FORMAT).then_some(format)
}
/// What an erased lock record's room begins with (see `erase`).
const TOMBSTONE: &[u8] = b"kith-lock erased\n";
/// What [`Record::read`] says of an erased record: init powers off on it, as a restart would
/// find the same.
pub const ERASED: &str = "this node's lock record was erased (a duress code or a wipe): its state cannot be opened";
/// `sum: ` and the SHA-256 of the lines after it, in hex: a record cut part way is not taken.
const SUM_LINE: usize = "sum: \n".len() + 64;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Record {
    secret: Vec<u8>,
    recovery: Vec<u8>,
    /// The key wrapped with a newer recovery key that nobody has typed at the console yet.
    recovery_next: Option<Vec<u8>>,
    key: Option<Vec<u8>>,
    /// The key as this machine's TPM sealed it (tpm.rs).
    tpm: Option<Vec<u8>>,
    /// The name of the TPM's storage key it was sealed under (34 bytes); empty when the
    /// line cannot be read, which still counts as one: the seal is then not opened.
    parent: Option<Vec<u8>>,
    pass: Option<Pass>,
    /// The key under this machine's TPM and a PIN; empty when the line cannot be read,
    /// which opens nothing.
    pin: Option<PinSeal>,
    /// The key sealed ahead for the next system (`tpm-next:`), and k1 for it
    /// (`tpm-pin-next:`): tried after the seals they stand for, which stay until the next
    /// system opened the state. Empty when the line cannot be read, which opens nothing.
    next: Option<Vec<u8>>,
    pin_next: Option<Vec<u8>>,
    /// Whether somebody was shown this disk's recovery key, or typed it.
    seen: bool,
    /// The public keys of the duress codes the cluster made for this node, and for all.
    duress: Option<Vec<u8>>,
    duress_all: Option<Vec<u8>>,
    /// The state's key wrapped under what each FIDO2 key gives (`fido2:` lines, at most
    /// [`FIDO2_KEYS`]; docs/adr-fido2.md section 4).
    fido2: Vec<Fido2>,
    peers: Vec<String>,
    /// The lines a later kithd wrote that this one does not know, as they were: kept and written
    /// back, so that a rewrite by this kithd does not drop what a newer one needs.
    unknown: Vec<String>,
}

/// How many `fido2:` lines a record holds: two keys, so a lost one does not lock the node
/// out; four would not fit [`ROOM`] beside the other ways.
const FIDO2_KEYS: usize = 2;
/// What a wrapped key is made of (a nonce, the key, a tag), and what CTAP2 gives a
/// `fido2:` line: a credential id of 128 bytes at most, a salt and a secret of 32.
const NONCE: usize = aead::NONCE_LEN;
const TAG: usize = aead::MAX_TAG_LEN;
const CRED_ID_MAX: usize = 128;
const SALT: usize = 32;
/// A wrapped state key at most (a 64-byte key is 92; this leaves room for a longer one).
const WRAPPED_MAX: usize = 128;

/// A FIDO2 key's line: its credential id (not secret), the salt asked of its `hmac-secret`,
/// and the state's key wrapped under what it gave.
#[derive(Clone, Debug, PartialEq)]
struct Fido2 {
    id: Vec<u8>,
    salt: Vec<u8>,
    wrapped: Vec<u8>,
}

impl Fido2 {
    /// A line of the sizes CTAP2 gives (an id of 128 bytes at most, a salt of 32) and a
    /// wrapped key of a nonce, a key and a tag: one that is none is not written, as it
    /// would be dropped when read.
    fn shaped(self) -> Option<Fido2> {
        let fits = (1..=CRED_ID_MAX).contains(&self.id.len())
            && self.salt.len() == SALT
            && (NONCE + 1 + TAG..=WRAPPED_MAX).contains(&self.wrapped.len());
        fits.then_some(self)
    }

    /// A line for a key that gave `secret` (the 32 bytes `hmac-secret` gives: a shorter one
    /// is not wrapped under).
    fn new(id: &[u8], salt: &[u8], secret: &[u8], key: &[u8]) -> Option<Fido2> {
        (secret.len() == SALT).then_some(())?;
        let (id, salt, wrapped) = (id.to_vec(), salt.to_vec(), wrap(secret, key));
        Fido2 { id, salt, wrapped }.shaped()
    }

    /// The state's key, if `secret` is what this key gave for the line's salt.
    fn open(&self, secret: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        unwrap_kept(secret, &self.wrapped)
    }

    fn parse(line: &str) -> Option<Fido2> {
        let mut words = line.split_whitespace().map(unhex);
        let (id, salt, wrapped) = (words.next()??, words.next()??, words.next()??);
        // (A fourth word is a line of another shape: dropped, not read as its first three.)
        words.next().is_none().then_some(())?;
        Fido2 { id, salt, wrapped }.shaped()
    }

    fn text(&self) -> String {
        format!("{} {} {}", hex(&self.id), hex(&self.salt), hex(&self.wrapped))
    }
}

/// The key wrapped under a passphrase: what drawing the wrapping key from it costs
/// (Argon2id's memory in KiB, and its passes), the salt, and the wrapped key.
#[derive(Clone, Debug, PartialEq)]
struct Pass {
    cost: (u32, u32),
    salt: Vec<u8>,
    wrapped: Vec<u8>,
}

/// The key under the TPM and a PIN (docs/adr-unlock.md, "TPM plus PIN"): `k1` sealed to the
/// system this machine runs (drawn from the key, so made again with no PIN), `k2` sealed
/// under the PIN (each wrong one counted by the TPM), and the key wrapped under both.
#[derive(Clone, Debug, Default, PartialEq)]
struct PinSeal {
    k1: Vec<u8>,
    k2: Vec<u8>,
    wrapped: Vec<u8>,
}

impl PinSeal {
    fn parse(line: &str) -> Option<PinSeal> {
        let mut words = line.split_whitespace().map(unhex);
        let (k1, k2, wrapped) = (words.next()??, words.next()??, words.next()??);
        Some(PinSeal { k1, k2, wrapped })
    }

    fn text(&self) -> String {
        format!("{} {} {}", hex(&self.k1), hex(&self.k2), hex(&self.wrapped))
    }
}

/// k1 of the state whose key is `key`: what the TPM seals to the system (never kept).
fn k1_of(key: &[u8]) -> zeroize::Zeroizing<[u8; 32]> {
    let drawn = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(key);
    let mut k1 = zeroize::Zeroizing::new([0; 32]);
    let filled = drawn
        .expand(&[b"kith-lock tpm-pin pcr"], hkdf::HKDF_SHA256)
        .and_then(|k1_of| k1_of.fill(&mut k1[..]));
    filled.expect("32 bytes are within what HKDF gives");
    k1
}

/// What is said to one that cannot.
const PIN_SHAPE: &str = "a PIN is 6 to 32 digits and nothing else (the row above the letters, which a starting machine's console reads as digits whatever its layout)";
/// What can be a PIN: 6 to 32 digits.
fn pin_shaped(line: &str) -> bool {
    (6..=32).contains(&line.len()) && line.bytes().all(|byte| byte.is_ascii_digit())
}

/// What a passphrase given now costs to try: 19 MiB and 2 passes, in one lane (OWASP's
/// floor for Argon2id; a record says its own, so this can rise).
const COST: (u32, u32) = (19 << 10, 2);
/// What can be a passphrase: 8 characters or more, of those every keyboard has (a console
/// at start has the kernel's layout and no way to compose others), and no more than a line.
fn chosen(passphrase: &str) -> bool {
    let typed = |byte: u8| byte == b' ' || byte.is_ascii_graphic();
    (8..=256).contains(&passphrase.len()) && passphrase.bytes().all(typed)
}

/// How a state was opened at a start: by its owner (the key was still on the disk, or its
/// passphrase was typed), by the recovery key typed (so somebody has it), by the cluster's
/// answer, by the machine's own TPM, by its TPM and the PIN typed, or by a security key touched.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum By {
    Owner,
    Recovery,
    /// The recovery key made last, typed for the first time while the one before it opens too.
    NewRecovery,
    Cluster,
    Tpm,
    Pin,
    /// A security key touched at the console (docs/adr-fido2.md), as a passphrase typed is.
    Key,
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: &u8| (*byte as char).to_digit(16).map(|digit| digit as u8);
    let (pairs, rest) = text.trim().as_bytes().as_chunks::<2>();
    let bytes = pairs.iter().map(|[high, low]| Some(digit(high)? << 4 | digit(low)?));
    rest.is_empty().then(|| bytes.collect())?
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    let filled = ring::rand::SystemRandom::new().fill(&mut bytes);
    filled.expect("the kernel gives random bytes");
    bytes
}

fn sealing(secret: &[u8]) -> aead::LessSafeKey {
    sealing_for(secret, b"wrap")
}

/// The key drawn from `secret` for one purpose (`info`): a NodeKey's wrap and a volume key copy's
/// never share a key.
fn sealing_for(secret: &[u8], info: &[u8]) -> aead::LessSafeKey {
    let drawn = hkdf::Salt::new(hkdf::HKDF_SHA256, b"kith-lock").extract(secret);
    let info = [info];
    let key = drawn.expand(&info, &aead::CHACHA20_POLY1305);
    aead::LessSafeKey::new(aead::UnboundKey::from(key.expect("a key's length")))
}

/// `key` sealed under `secret` (ChaCha20-Poly1305, its key drawn from the secret): a
/// nonce, then what only the secret opens.
fn wrap(secret: &[u8], key: &[u8]) -> Vec<u8> {
    wrap_with(sealing(secret), b"", key)
}

/// This node's lock record's secret, set once by [`hold`] before anything is served: what a volume
/// key copy this node keeps for another node's volume is wrapped under (`encrypted.rs`). None on a
/// node with no lock record.
static HOLDER: std::sync::OnceLock<zeroize::Zeroizing<Vec<u8>>> = std::sync::OnceLock::new();

pub(crate) fn hold(record: &Record) {
    let _ = HOLDER.set(zeroize::Zeroizing::new(record.secret.clone()));
}

#[cfg(test)]
pub(crate) fn test_holder() {
    hold(&Record {
        secret: vec![4; 32],
        ..Record::default()
    });
}

/// The record whose secret this kithd [`hold`]s: the one this start opens the state with, else the
/// config partition's own, read and nothing more (no pass, no stop on a record that is not read). A
/// kithd started again over a mounted state opens nothing, and still keeps wrapped copies.
/// (A record that is not read is said, not taken for none: see [`refuse_bare_copies`].)
pub(crate) fn held_record(
    opened: Option<&Record>,
    installing: bool,
    config: Option<&Path>,
) -> Result<Option<Record>, String> {
    if let Some(record) = opened {
        return Ok(Some(record.clone()));
    }
    match config.filter(|_| !installing) {
        Some(config) => Record::read(config),
        None => Ok(None),
    }
}

/// Fill `buf` from `at` of `file`: past its end the rest is left as it is (zeros: a copy the disk does
/// not have is no copy), and an I/O error is said.
fn read_part(file: &File, buf: &mut [u8], at: u64) -> std::io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match file.read_at(&mut buf[got..], at + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Set when this start could not read the lock record it would hold: a key copy kept bare then
/// would be one a copy of the state alone holds, so none is kept by this start (`encrypted.rs`).
static BARE_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn refuse_bare_copies(why: &str) {
    BARE_REFUSED.store(true, std::sync::atomic::Ordering::Relaxed);
    eprintln!("kithd: the lock record is not read, so no key copy is kept bare: {why}");
}

pub(crate) fn bare_copies_refused() -> bool {
    BARE_REFUSED.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn holder() -> Option<&'static [u8]> {
    HOLDER.get().map(|secret| secret.as_slice())
}

/// `key` wrapped under `secret` and bound to `bound` (a name: the AAD), so a wrapped copy opens
/// only where it was made for, and a NodeKey's wrap (no AAD) is not one.
pub(crate) fn wrap_bound(secret: &[u8], bound: &[u8], key: &[u8]) -> Vec<u8> {
    wrap_with(sealing_for(secret, b"volume-key"), bound, key)
}

fn wrap_with(cipher: aead::LessSafeKey, bound: &[u8], key: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE] = random();
    let mut sealed = zeroize::Zeroizing::new(key.to_vec());
    let nonced = aead::Nonce::assume_unique_for_key(nonce);
    let done = cipher.seal_in_place_append_tag(nonced, aead::Aad::from(bound), &mut *sealed);
    done.expect("a key is short enough to seal");
    [&nonce[..], &sealed].concat()
}

pub(crate) fn unwrap_bound(secret: &[u8], bound: &[u8], wrapped: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    unwrap_with(sealing_for(secret, b"volume-key"), bound, wrapped)
}

fn unwrap(secret: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    unwrap_kept(secret, wrapped).map(|key| key.to_vec())
}

/// The key `wrapped` holds, if `secret` opens it: kept in what wipes itself, as is the copy
/// it was opened in.
fn unwrap_kept(secret: &[u8], wrapped: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    unwrap_with(sealing(secret), b"", wrapped)
}

/// Open `wrapped` (a nonce, then the sealed key) with `key` and `bound` as its AAD; the key opened
/// is kept in what wipes itself.
fn unwrap_with(key: aead::LessSafeKey, bound: &[u8], wrapped: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let (nonce, sealed) = wrapped.split_at_checked(NONCE)?;
    let mut sealed = zeroize::Zeroizing::new(sealed.to_vec());
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
    let opened = key.open_in_place(nonce, aead::Aad::from(bound), &mut sealed);
    opened.ok().map(|opened| zeroize::Zeroizing::new(opened.to_vec()))
}

fn drawn(passphrase: &str, salt: &[u8], (memory, passes): (u32, u32)) -> Option<[u8; 32]> {
    let cost = argon2::Params::new(memory, passes, 1, Some(32)).ok()?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, cost);
    let mut key = [0; 32];
    let filled = argon.hash_password_into(passphrase.as_bytes(), salt, &mut key);
    filled.ok().map(|()| key)
}

impl Pass {
    fn new(passphrase: &str, key: &[u8], cost: (u32, u32)) -> Option<Pass> {
        let salt: [u8; 16] = random();
        let wrapped = wrap(&drawn(passphrase, &salt, cost)?, key);
        Some(Pass {
            cost,
            salt: salt.to_vec(),
            wrapped,
        })
    }

    /// The key, if `passphrase` is the one it was wrapped under.
    fn open(&self, passphrase: &str) -> Option<Vec<u8>> {
        unwrap(&drawn(passphrase, &self.salt, self.cost)?, &self.wrapped)
    }

    fn parse(line: &str) -> Option<Pass> {
        let mut words = line.split_whitespace();
        let cost: (u32, u32) = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
        let (salt, wrapped) = (unhex(words.next()?)?, unhex(words.next()?)?);
        // (Whoever wrote the record does not have a start take a quarter of a GiB or more.)
        (cost.0 <= 1 << 18 && cost.1 <= 16).then_some(Pass { cost, salt, wrapped })
    }

    fn text(&self) -> String {
        let (memory, passes) = self.cost;
        format!("{memory} {passes} {} {}", hex(&self.salt), hex(&self.wrapped))
    }
}

/// The signing key drawn from a duress code (16 bytes, shown and typed as a recovery key
/// is): what is kept of a code is this key's public half, which says nothing of the code.
fn duress_key(code: &[u8]) -> ring::signature::Ed25519KeyPair {
    let drawn = hkdf::Salt::new(hkdf::HKDF_SHA256, b"kith-lock duress").extract(code);
    let mut seed = [0; 32];
    let filled = drawn
        .expand(&[b"sign"], hkdf::HKDF_SHA256)
        .and_then(|seed_of| seed_of.fill(&mut seed));
    filled.expect("32 bytes are within what HKDF gives");
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("32 bytes are a seed")
}

/// What a forget is signed over: the disk's id and the number the cluster just gave.
fn forget_text(id: &str, nonce: &[u8]) -> Vec<u8> {
    [b"kith-forget ", id.as_bytes(), b" ", nonce].concat()
}

/// The recovery key as shown and typed: 32 hex digits in fours.
fn shown(recovery: &[u8]) -> String {
    let digits = hex(recovery);
    let fours: Vec<&str> = (0..digits.len()).step_by(4).map(|at| &digits[at..at + 4]).collect();
    fours.join("-")
}

/// What was typed, if it can be a recovery key: dashes, spaces and capitals are forgiven.
fn typed(line: &str) -> Option<Vec<u8>> {
    let digits: String = line.chars().filter(|c| !"- ".contains(*c)).collect();
    unhex(&digits.to_ascii_lowercase()).filter(|bytes| bytes.len() == 16)
}

/// What a line the record keeps, that cannot be read, is said to be.
fn unread(read: bool, name: &str, said: &mut dyn FnMut(&str)) {
    if !read {
        said(&format!(
            "kithd: init: the lock record's {name}: line cannot be read: it opens nothing, and the rest of the record stands"
        ));
    }
}

impl Record {
    /// The record in `bytes`, and each line of a known kind that was left out (or counts as
    /// there and opens nothing) said to `said`: a flipped byte in one seal does not cost the
    /// seals that still hold.
    fn parse_said(bytes: &[u8], said: &mut dyn FnMut(&str)) -> Option<Record> {
        let text = std::str::from_utf8(bytes.split(|byte| *byte == 0).next()?).ok()?;
        // (One an older kithd wrote has no sum, and is taken as it is.)
        let mut verified = false;
        if let Some(summed) = text.strip_prefix(FIRST).and_then(|text| text.strip_prefix("\nsum: ")) {
            let (sum, rest) = summed.split_once('\n')?;
            (unhex(sum)?[..] == *digest::digest(&digest::SHA256, rest.as_bytes()).as_ref()).then_some(())?;
            verified = true;
        }
        // (The sum's line, checked above, is the second one when there is a sum: it is no line of the record.)
        let lines = text.lines().skip(if verified { 2 } else { 1 });
        (text.lines().next()? == FIRST).then_some(())?;
        let mut record = Record::default();
        for line in lines {
            // (A seal line cut to its bare name is an unreadable one, not a damaged record.)
            let bare = |name: &'static str| line.strip_suffix(':').filter(|n| *n == name).map(|n| (n, ""));
            let Some((name, value)) = line.split_once(": ").or_else(|| {
                [
                    "tpm-parent",
                    "tpm-pin",
                    "tpm-next",
                    "tpm-pin-next",
                    "passphrase",
                    "fido2",
                ]
                .into_iter()
                .find_map(bare)
            }) else {
                // (A line of no form this kithd knows, in a record whose sum verified: a later kithd's,
                // kept as it is. Under no sum it is damage, as before.)
                if !verified {
                    return None;
                }
                record.unknown.push(line.to_string());
                continue;
            };
            match name {
                "secret" => record.secret = unhex(value)?,
                "recovery" => record.recovery = unhex(value)?,
                "recovery-next" => {
                    record.recovery_next = unhex(value);
                    unread(record.recovery_next.is_some(), "recovery-next", said);
                }
                "key" => record.key = Some(unhex(value)?),
                "tpm" => record.tpm = Some(unhex(value)?),
                "tpm-parent" => {
                    let name = unhex(value).filter(|name| name.len() == 34);
                    unread(name.is_some(), "tpm-parent", said);
                    record.parent = Some(name.unwrap_or_default());
                }
                // (One that cannot be read opens nothing: the node asks as if it had none.)
                "passphrase" => {
                    record.pass = Pass::parse(value);
                    unread(record.pass.is_some(), "passphrase", said);
                }
                // (One that cannot be read is dropped, and said; so is a third, which no
                // kithd writes: a record's room holds two. Neither is a damaged record.)
                "fido2" => match Fido2::parse(value) {
                    // (A second line of one credential is no spare key: with_fido2 refuses it too.)
                    Some(line)
                        if record.fido2.len() < FIDO2_KEYS && record.fido2.iter().any(|have| have.id == line.id) =>
                    {
                        said(
                            "kithd: init: the lock record has two fido2: lines of one key: the second is dropped (kith node key remove NAME takes the keys off, and kith node key add NAME enrols two again)",
                        )
                    }
                    Some(line) if record.fido2.len() < FIDO2_KEYS => record.fido2.push(line),
                    Some(_) => said(&format!(
                        "kithd: init: the lock record has more than {FIDO2_KEYS} fido2: lines: the others are dropped (kith node key remove NAME takes both off, and kith node key add NAME enrols two again)"
                    )),
                    None => said(
                        "kithd: init: the lock record's fido2: line cannot be read: it is dropped, and the rest of the record stands (kith node key remove NAME takes the keys off, and kith node key add NAME enrols two again)",
                    ),
                },
                "tpm-pin" => {
                    let pin = PinSeal::parse(value);
                    unread(pin.is_some(), "tpm-pin", said);
                    record.pin = Some(pin.unwrap_or_default());
                }
                // (These count as there if they cannot be read: a next seal beside no storage
                // key's name is not opened.)
                "tpm-next" | "tpm-pin-next" => {
                    let seal = unhex(value).filter(|seal| !seal.is_empty());
                    unread(seal.is_some(), name, said);
                    let seal = Some(seal.unwrap_or_default());
                    match name {
                        "tpm-next" => record.next = seal,
                        _ => record.pin_next = seal,
                    }
                }
                "seen" => record.seen = true,
                // (One that cannot be a key is none: nothing typed is then a duress code.)
                "duress" => record.duress = unhex(value).filter(|key| key.len() == 32),
                "duress-all" => record.duress_all = unhex(value).filter(|key| key.len() == 32),
                "peers" => record.peers = value.split_whitespace().map(str::to_string).collect(),
                // (A line of a later kithd's: kept as it is, and written back as it is.)
                _ => record.unknown.push(line.to_string()),
            }
        }
        (record.secret.len() == 32).then_some(record)
    }

    fn text(&self) -> String {
        let mut text = format!(
            "{FIRST}\nsecret: {}\nrecovery: {}\n",
            hex(&self.secret),
            hex(&self.recovery)
        );
        if let Some(next) = &self.recovery_next {
            text += &format!("recovery-next: {}\n", hex(next));
        }
        if let Some(key) = &self.key {
            text += &format!("key: {}\n", hex(key));
        }
        if let Some(sealed) = &self.tpm {
            text += &format!("tpm: {}\n", hex(sealed));
        }
        if let Some(name) = &self.parent {
            text += &format!("tpm-parent: {}\n", hex(name));
        }
        if let Some(pass) = &self.pass {
            text += &format!("passphrase: {}\n", pass.text());
        }
        for line in &self.fido2 {
            text += &format!("fido2: {}\n", line.text());
        }
        if let Some(pin) = &self.pin {
            text += &format!("tpm-pin: {}\n", pin.text());
        }
        for (name, seal) in [("tpm-next", &self.next), ("tpm-pin-next", &self.pin_next)] {
            if let Some(seal) = seal {
                text += &format!("{name}: {}\n", hex(seal));
            }
        }
        if self.seen {
            text += "seen: yes\n";
        }
        for (name, key) in [("duress", &self.duress), ("duress-all", &self.duress_all)] {
            if let Some(key) = key {
                text += &format!("{name}: {}\n", hex(key));
            }
        }
        // (Before the peers, which are the lines trimmed first to fit: these are not.)
        for line in &self.unknown {
            text += line;
            text += "\n";
        }
        // (Last, with as many whole peers as fit the room and its ending zero: the rest are
        // left out, as a node finds its peers again. What is no address is left out too: with a line's
        // end in it, it would be a line of this record.)
        let mut line = "peers:".to_string();
        for peer in self.peers.iter().filter(|peer| peer_shaped(peer)) {
            if SUM_LINE + text.len() + line.len() + peer.len() + 2 >= ROOM {
                break;
            }
            line += &format!(" {peer}");
        }
        if line.len() > "peers:".len() {
            text += &line;
            text += "\n";
        }
        let rest = &text[FIRST.len() + 1..];
        let sum = digest::digest(&digest::SHA256, rest.as_bytes());
        format!("{FIRST}\nsum: {}\n{rest}", hex(sum.as_ref()))
    }

    /// The state's key as the record holds it plain (the `key:` line, until another node holds
    /// it): what an encryption in place is done under (in_place.rs).
    pub fn plain_key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// The record of the node whose config partition is `config`, if its state is encrypted.
    /// A record that begins as one and cannot be read is an error: the state under it is
    /// not a file system to mount as it lies.
    pub fn read(config: &Path) -> Result<Option<Record>, String> {
        let mut bytes = vec![0; 2 * ROOM];
        let read = File::open(config).and_then(|config| read_part(&config, &mut bytes, AT));
        let (record, copy) = bytes.split_at(ROOM);
        // (The copy, where a write was cut in the record: it was written first.)
        let said = &mut |line: &str| eprintln!("{line}");
        let parsed = Record::parse_said(record, said).or_else(|| Record::parse_said(copy, said));
        // A record a newer kithd wrote (its first line says so) is refused by name, not called
        // damaged (T-0219).
        if let (Ok(()), None, Some(format)) = (&read, &parsed, [record, copy].into_iter().find_map(newer_format)) {
            return kith_store::refuse_newer(config, format, LOCK_FORMAT).map(|()| None);
        }
        Ok(match (read, parsed) {
            (Ok(()), None) if record.starts_with(FIRST.as_bytes()) || copy.starts_with(FIRST.as_bytes()) => {
                return Err("this node's state is encrypted, and its lock record is damaged".into());
            }
            (Ok(()), None) if record.starts_with(TOMBSTONE) || copy.starts_with(TOMBSTONE) => {
                return Err(ERASED.into());
            }
            (Ok(()), record) => record,
            // (No config partition is no record; one that is there and is not read is not taken for none.)
            (Err(e), _) if e.kind() == std::io::ErrorKind::NotFound => None,
            (Err(e), _) => return Err(format!("this node's lock record is not read: {}", e.kind())),
        })
    }

    /// Write it `at` this place of `disk` (a config partition's start and [`AT`]), over
    /// all of what was there, and read it back. One that would not fit its room but by
    /// peers left out is not written: the line it would cut is named.
    fn write(&self, disk: &File, at: u64) -> Result<(), String> {
        let order = self.order()?;
        let bytes = &order[1].1;
        let mut back = vec![0; ROOM];
        let wrote = order.iter().try_for_each(|(to, bytes)| {
            let written = disk.write_all_at(bytes, at + *to as u64);
            written.and_then(|()| disk.sync_all())
        });
        let read = wrote.and_then(|()| from_disk(disk, at).read_exact_at(&mut back, at));
        read.map_err(|e| format!("writing the lock record: {e}"))?;
        (back == *bytes)
            .then_some(())
            .ok_or("the lock record did not stay on the disk as written".into())
    }

    /// The writes that put this record on a disk, in their order: where each goes (from the
    /// record's place) and its ROOM bytes. The copy is first, so the record stays the old one,
    /// whole, until the copy holds the new; a cut after that is read as the new one (from the
    /// copy, where the record was cut).
    fn order(&self) -> Result<[(usize, Vec<u8>); 2], String> {
        let mut bytes = self.text().into_bytes();
        // (A zero ends it, so one byte less than the room.)
        if bytes.len() >= ROOM {
            let mut end = 0;
            let cut = bytes.split(|b| *b == b'\n').find(|line| {
                end += line.len() + 1;
                end >= ROOM
            });
            let cut = cut
                .and_then(|line| line.split(|b| *b == b':').next())
                .unwrap_or_default();
            return Err(format!(
                "the lock record would not fit its {ROOM} bytes: its {}: line would be cut, so it is not written",
                String::from_utf8_lossy(cut)
            ));
        }
        bytes.resize(ROOM, 0);
        Ok([(ROOM, bytes.clone()), (0, bytes)])
    }
}

impl Record {
    /// This record with `new` (a credential id, its salt and the secret the key gave for it)
    /// as its two fido2 keys, the state's `key` wrapped under each secret. Two keys or none;
    /// none held yet (a third line is refused); and it must fit its room, which is said here
    /// and not when the write is begun. Every other line stays as it is.
    fn with_fido2(&self, key: &[u8], new: &[(&[u8], &[u8], &[u8])]) -> Result<Record, String> {
        if new.len() != FIDO2_KEYS {
            return Err(format!(
                "{FIDO2_KEYS} fido2 keys are enrolled together: not {}",
                new.len()
            ));
        }
        if !self.fido2.is_empty() {
            return Err("this node already holds fido2 keys: they are removed before others are enrolled".into());
        }
        // (Two keys that gave one secret are one way in: the second would be no spare.)
        if new[0].0 == new[1].0 || new[0].2 == new[1].2 {
            return Err("that is the same key".into());
        }
        let made = new.iter().map(|(id, salt, secret)| Fido2::new(id, salt, secret, key));
        let fido2 = made.collect::<Option<Vec<_>>>();
        let fido2 = fido2.ok_or("a credential id, a salt or a secret is not of a size a fido2 key gives")?;
        let mut with = Record { fido2, ..self.clone() };
        // (The clone holds the plaintext `key:` if the record has one: wiped when it is refused.
        // The other clones of a Record, as `ways_left` makes, are not: a Drop on Record would
        // end the `..record.clone()` updates the module is built on. ponytail: wipe all clones, if Record is split from its key.)
        if let Err(why) = with.order() {
            zeroize::Zeroize::zeroize(&mut with.key);
            return Err(why);
        }
        let kept = |record: &Record| {
            let text = record.text();
            let peers = text.lines().find_map(|line| line.strip_prefix("peers:"));
            peers.map_or(0, |peers| peers.split_whitespace().count())
        };
        if kept(&with) < self.peers.len() {
            eprintln!(
                "kithd: the lock record has room for {} of this node's {} peers once its fido2 keys are in: the rest are found again, as they are when the record is full",
                kept(&with),
                self.peers.len()
            );
        }
        Ok(with)
    }

    /// This record without its fido2 keys, all of them (the verb asks for none or two: a record
    /// that holds one line, as a cut write or an older node leaves, gives it up whole). Refused until the
    /// recovery key was shown, so the record is never left with only a lost key's way in.
    fn without_fido2(&self) -> Result<Record, String> {
        if self.fido2.is_empty() {
            return Err("this node holds no fido2 keys".into());
        }
        if !self.seen {
            return Err(
                "the recovery key was not shown yet: it is, before the keys that open the state are removed".into(),
            );
        }
        Ok(Record {
            fido2: Vec::new(),
            ..self.clone()
        })
    }

    /// Whether each of `secrets` opens one of the fido2 lines to `key`: what a record read
    /// back must do, with the secrets still in memory, before a key is said to be enrolled.
    fn fido2_proves(&self, key: &[u8], secrets: &[&[u8]]) -> bool {
        secrets.len() == FIDO2_KEYS
            && self.fido2.len() == FIDO2_KEYS
            && self
                .fido2
                .iter()
                .zip(secrets)
                .all(|(line, secret)| line.open(secret).is_some_and(|opened| opened[..] == *key))
    }

    /// What the cluster knows this disk by: says nothing of the secret it is made from.
    pub fn id(&self) -> String {
        hex(digest::digest(&digest::SHA256, &[b"kith-lock id", &self.secret[..]].concat()).as_ref())
    }
}

/// The installer's part, once the image is on `disk`: write the state partition again,
/// through a key made here, and leave the lock record. Says the recovery key.
pub fn seal(image: &File, disk: &Path) -> Result<String, String> {
    let (at, length) = crate::install::named(image, "state")?;
    let (config, _) = crate::install::named(image, "config")?;
    let (key, secret, recovery) = draw();
    let io = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
    let mapped = kith_dm_sys::crypt("kith-install", disk, at / 512, length / 512, &key);
    let mapped = mapped.map_err(io("opening the state partition under its key"))?;
    let copied = opened(&mapped).and_then(|through| {
        let (mut block, mut done) = (vec![0; 1 << 20], 0);
        while done < length {
            let some = block.len().min((length - done) as usize);
            image.read_exact_at(&mut block[..some], at + done)?;
            through.write_all_at(&block[..some], done)?;
            done += some as u64;
        }
        through.sync_all()
    });
    let removed = unmap("kith-install");
    copied.map_err(io("writing the state under its key"))?;
    removed.map_err(io("closing the state partition"))?;
    let disk = File::options().read(true).write(true).open(disk);
    let disk = disk.map_err(io("opening the disk again"))?;
    // The image's file system must not be readable where the image had it.
    let (mut plain, mut there) = ([0; 4096], [0; 4096]);
    let read = image.read_exact_at(&mut plain, at + 1024);
    let read = read.and_then(|()| disk.read_exact_at(&mut there, at + 1024));
    read.map_err(io("reading the state partition back"))?;
    if plain == there {
        return Err("the state partition is still readable without its key".into());
    }
    let record = sealed_record(&key, &secret, &recovery);
    record.write(&disk, config + AT)?;
    Ok(shown(&recovery))
}

/// One `kith node encrypt` (or its cancel) at a time: a second ask must see the first's record,
/// not draw a key over it, or the recovery key the first one showed opens nothing.
static ENCRYPTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The state's key, the lock record's secret and the recovery key, drawn as the installer draws
/// them (and as `kith node encrypt` does for a node that is already installed).
fn draw() -> ([u8; 64], [u8; 32], [u8; 16]) {
    (random(), random(), random())
}

/// The lock record of a state under `key`, with its `secret` and the `recovery` key that wraps the
/// key.
fn sealed_record(key: &[u8; 64], secret: &[u8; 32], recovery: &[u8; 16]) -> Record {
    Record {
        secret: secret.to_vec(),
        recovery: wrap(recovery, key),
        recovery_next: None,
        key: Some(key.to_vec()),
        tpm: None,
        parent: None,
        pass: None,
        pin: None,
        next: None,
        pin_next: None,
        peers: Vec::new(),
        unknown: Vec::new(),
        seen: false,
        duress: None,
        duress_all: None,
        fido2: Vec::new(),
    }
}

/// Whether a plain node's state may be encrypted in place now: not in the installer, drained,
/// with no lock record yet and no marker (or pass) already put.
fn may_encrypt(config: &Path, drained: Result<(), String>, installing: bool, name: &str) -> Result<(), String> {
    if installing {
        return Err(format!(
            "{name} is in its installer: its state is encrypted by the install"
        ));
    }
    drained?;
    if Record::read(config)?.is_some() {
        return Err(format!("{name} is already encrypted"));
    }
    let disk = File::open(config).map_err(|e| format!("opening the config partition: {e}"))?;
    let reading = |e: std::io::Error| format!("reading the config partition: {e}");
    if crate::in_place::marked(&disk).map_err(reading)? || crate::in_place::begun(&disk).map_err(reading)? {
        return Err(format!("{name} is already marked for an encryption"));
    }
    Ok(())
}

/// Write a lock record under a new key on the config partition `config`, then put the marker that
/// the next start encrypts the state under it. A marker that cannot be put takes the record back:
/// a record over a state that is not marked would have the next start open it under a key the
/// state is not under. Says the recovery key, once: so the record is `seen` (the key is shown to
/// the asker, as `renewed` does), and the cluster does not warn that nobody was shown one.
///
/// A power cut between the two writes leaves a record and no marker: the next start finds a lock
/// record over a state that is still plain, which `open` names (`plain_under_a_record`) and stops
/// at, with the record and the state as they are. `kith node encrypt` cannot be asked of a node
/// that is down: that start is mended from its disk (the record's lines taken out), not by a verb.
fn begin_encrypt(config: &Path) -> Result<String, String> {
    let (key, secret, recovery) = draw();
    let disk = File::options().read(true).write(true).open(config);
    let disk = disk.map_err(|e| format!("opening the config partition: {e}"))?;
    let record = Record {
        seen: true,
        ..sealed_record(&key, &secret, &recovery)
    };
    let put = record
        .write(&disk, AT)
        .and_then(|()| crate::in_place::mark(&disk).map_err(|e| format!("putting the marker down: {e}")));
    if let Err(why) = put {
        let zero = [0; 2 * ROOM];
        let taken = disk.write_all_at(&zero, AT).and_then(|()| disk.sync_all());
        taken.map_err(|e| format!("{why}, and the lock record could not be taken back: {e}"))?;
        return Err(why);
    }
    Ok(shown(&recovery))
}

/// Take an unstarted marker away, and the lock record written with it: the record first, so a
/// cut leaves a marker with no record, which the next start takes for nothing.
fn cancel_encrypt(config: &Path) -> Result<(), String> {
    let disk = File::options().read(true).write(true).open(config);
    let disk = disk.map_err(|e| format!("opening the config partition: {e}"))?;
    let io = |e: std::io::Error| format!("reading the config partition: {e}");
    if crate::in_place::begun(&disk).map_err(io)? {
        return Err("the encryption has begun: it is not cancelled".into());
    }
    if !crate::in_place::marked(&disk).map_err(io)? {
        return Err("no encryption is marked here".into());
    }
    let zero = [0; 2 * ROOM];
    let taken = disk.write_all_at(&zero, AT).and_then(|()| disk.sync_all());
    taken.map_err(|e| format!("taking the lock record back: {e}"))?;
    crate::in_place::unmark(&disk).map_err(|e| format!("taking the marker away: {e}"))
}

/// The body of `POST /v1/lock/NAME/encrypt`: `cancel` takes an unstarted marker away instead.
#[derive(serde::Deserialize)]
pub struct Encrypt {
    #[serde(default)]
    cancel: bool,
}

/// `POST /v1/lock/NAME/encrypt` (`kith node encrypt NAME`): NAME, a drained node that is not
/// installing, makes its state's key as the installer does, writes its lock record, marks its
/// state for an encryption in place and says its recovery key once. The next start encrypts the
/// state (in_place.rs), so NAME restarts after this answer is sent. Another node asks NAME, as
/// itself, having checked the caller.
pub async fn encrypt(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
    Json(asked): Json<Encrypt>,
) -> Response {
    let config = || crate::init::labelled("config");
    let installing = || {
        let line = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
        crate::init::options(&line).0.install.is_some()
    };
    encrypt_by(
        &shared,
        &caller,
        &name,
        asked.cancel,
        &config,
        &installing,
        crate::os::in_place_slots,
    )
    .await
}

/// [`encrypt`], with where this node's config partition is and whether it is in its installer
/// given, so a test can say both.
async fn encrypt_by(
    shared: &Arc<Shared>,
    caller: &Caller,
    name: &str,
    cancel: bool,
    config: &(dyn Fn() -> Option<PathBuf> + Sync),
    installing: &(dyn Fn() -> bool + Sync),
    slots: impl FnOnce() -> Result<(), String> + Send + 'static,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(shared, caller, kith_api::kinds::Verb::Apply, kind) {
        return crate::cluster::no_store(refused.into_response());
    }
    let done: Result<Value, String> = async {
        let cluster = shared.cluster.as_ref();
        let cluster = cluster.ok_or(
            "this node is in no cluster: `kith node encrypt` needs one, for the drain it requires and to keep the node's key after",
        )?;
        if name != cluster.me.name {
            return at_node(shared, caller, name, "encrypt", json!({ "cancel": cancel })).await;
        }
        if crate::split::serving() {
            return Err(crate::split::lacks("encrypting a node that runs"));
        }
        let config = config().ok_or("no partition is labelled config")?;
        // An update can hold the ESP for an entire download. Wait off the
        // serving thread, then check the drain and config under the usual lock.
        if !cancel {
            tokio::task::spawn_blocking(slots).await.map_err(|e| format!("checking the boot slots: {e}"))??;
        }
        let _one = ENCRYPTING.lock().unwrap_or_else(|e| e.into_inner());
        if cancel {
            cancel_encrypt(&config)?;
            return Ok(json!({ "node": name, "cancelled": true }));
        }
        // (Drained is the drain record, and nothing left on the node that the scheduler would move
        // off it: what is still stopping is not to be cut by a restart.)
        let drained = {
            let state = shared.store.lock().expect("a handler panicked holding the store");
            let node = state.store.get(&format!("Node/{name}"));
            if node.is_some_and(|node| crate::sched::has_record(&node.spec, kith_sched::DRAIN)) {
                let seen = crate::sched::seen_at(shared, std::time::Instant::now());
                let left = crate::sched::drain_lines(&state.store, &seen, shared.lost_after, name).len();
                match left {
                    0 => Ok(()),
                    left => Err(format!(
                        "{name} still runs {left} thing(s): wait until `kith node drain {name}` shows nothing left on it"
                    )),
                }
            } else {
                Err(format!("drain {name} first: its state is encrypted with nothing running on it"))
            }
        };
        may_encrypt(&config, drained, installing(), name)?;
        let recovery = begin_encrypt(&config)?;
        // (The restart comes after this answer: the next start is what encrypts the state.)
        let stop = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            stop.stop.send_replace(true);
        });
        Ok(json!({ "node": name, "recovery": recovery }))
    }
    .await;
    let said = done.as_ref().map(drop).map_err(String::clone);
    shared
        .audit
        .record(&caller, "encrypt", vec![format!("NodeKey/{name}")], said);
    // (The key is this answer's alone: no cache keeps it, and the web UI shows it once.)
    crate::cluster::no_store(match done {
        Ok(answer) => Json(answer).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    })
}

fn client() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // (Whoever answers: see the module's last paragraph.)
    let client = reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .no_proxy();
    client.build().expect("a client without settings of the machine's")
}

/// What the node at `peer` hands out for the disk `id`: the wrapped key, as hex.
async fn answered(client: &reqwest::Client, peer: &str, id: &str) -> Result<String, String> {
    let ask = client.post(format!("https://{peer}/v1/unlock"));
    let reply = ask.json(&json!({ "id": id })).send().await;
    let reply = reply.map_err(|e| format!("{peer} cannot be reached ({e})"))?;
    if !reply.status().is_success() {
        return Err(refusing(peer));
    }
    let said = reply.json::<Value>().await.ok();
    let wrapped = said.and_then(|said| said["wrapped"].as_str().map(str::to_string));
    wrapped.ok_or(format!("what {peer} answered is not this node's key"))
}

/// Ask the node at `peer` for the key of `record`.
async fn asked(client: &reqwest::Client, peer: &str, record: &Record) -> Result<Vec<u8>, String> {
    let wrapped = unhex(&answered(client, peer, &record.id()).await?);
    let key = wrapped.and_then(|wrapped| unwrap(&record.secret, &wrapped));
    key.ok_or(format!("what {peer} answered is not this node's key"))
}

fn refusing(peer: &str) -> String {
    format!("{peer} does not hand this node's key out: it is locked (`kith node unlock`), wiped, or not known there")
}

/// Have the node at `peer` forget the key of the disk `id`, by a duress code's key: it
/// gives a number, and takes the number signed. Whether it did.
async fn forgotten(client: &reqwest::Client, peer: &str, id: &str, pair: &ring::signature::Ed25519KeyPair) -> bool {
    let ask = |body: Value| client.post(format!("https://{peer}/v1/forget")).json(&body).send();
    let taken = async {
        let given: Value = ask(json!({ "id": id })).await.ok()?.json().await.ok()?;
        let nonce = unhex(given["nonce"].as_str()?)?;
        let signature = hex(pair.sign(&forget_text(id, &nonce)).as_ref());
        let answer = ask(json!({ "id": id, "nonce": hex(&nonce), "signature": signature })).await;
        answer.ok().filter(|answer| answer.status().is_success())
    };
    taken.await.is_some()
}

/// The lock record of the config partition `config`, erased, and its copy: the disk's
/// secret and every wrapped key with it. Read back from the disk: one that took the write
/// and kept the record is not erased.
fn erase(config: &Path) -> std::io::Result<()> {
    let disk = File::options().read(true).write(true).open(config)?;
    let mut back = [1; 2 * ROOM];
    // (A tombstone in both places, no secret in it: `Record::read` says it was erased.)
    let mut tomb = [0; 2 * ROOM];
    tomb[..TOMBSTONE.len()].copy_from_slice(TOMBSTONE);
    tomb[ROOM..ROOM + TOMBSTONE.len()].copy_from_slice(TOMBSTONE);
    disk.write_all_at(&tomb, AT)?;
    disk.sync_all()?;
    from_disk(&disk, AT).read_exact_at(&mut back, AT)?;
    match back == tomb {
        true => Ok(()),
        false => Err(std::io::Error::other("the lock record is still on the disk")),
    }
}

/// How long after a line is read from the console it is answered, whatever it was: a
/// wrong key and a duress code are answered with the same words at the same time.
const ANSWER: Duration = Duration::from_secs(2);
/// What is said of every line that opens nothing.
const WRONG: &str = "kithd: init: that does not open this node's state";

/// What a line typed at the waiting console is.
enum Typed {
    /// (The key is wiped when this is dropped, as it is when the line did not stand.)
    Opens(zeroize::Zeroizing<Vec<u8>>, By),
    Duress(ring::signature::Ed25519KeyPair),
    Wrong,
    /// Not tried: what is said instead of [`WRONG`] (the TPM refuses every PIN for now).
    Refused(String),
}

/// What opens the key by a PIN typed (its digits): [`by_pin`].
type Pin = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

/// The PIN's way in, once this system's k1 opened: k2 from `tpm` under the PIN typed, then
/// the key unwrapped from W under both. While the TPM refuses every PIN, the refusal says
/// within how long the next is taken.
fn by_pin<T: std::io::Read + std::io::Write + Send + 'static>(
    tpm: crate::tpm::Tpm<T>,
    seal: &PinSeal,
    k1: zeroize::Zeroizing<[u8; 32]>,
    parent: Option<Vec<u8>>,
) -> Pin {
    let (tpm, k2, wrapped) = (std::sync::Mutex::new(tpm), seal.k2.clone(), seal.wrapped.clone());
    Arc::new(move |pin| {
        let mut tpm = tpm
            .lock()
            .map_err(|_| "the TPM was left by a thread that failed".to_string())?;
        match tpm.unseal_pin(&k2, pin, parent.as_deref()) {
            Ok(k2) => {
                let k2 = zeroize::Zeroizing::new(k2);
                let both = zeroize::Zeroizing::new([&k1[..], &k2[..]].concat());
                unwrap(&both, &wrapped).ok_or("the TPM gave the PIN's half, and the key is not under it".into())
            }
            Err(why) if why == crate::tpm::LOCKED_OUT => Err(match tpm.lockout() {
                Ok(lockout) => format!("{why}: the next is taken within {} seconds", lockout.interval),
                Err(_) => why,
            }),
            Err(why) => Err(why),
        }
    })
}

/// Whether a PIN is asked at all, by `seal`: only once the TPM gave k1, so the system that
/// runs is the one it was sealed to (no PIN typed into another is counted, or heard). Else
/// why not, as said at the console. k1 is the same for every system: `seal`'s opens it for
/// the system the PIN was set on, `next` (`tpm-pin-next:`, if there is one) for the next.
fn pin_way<T: std::io::Read + std::io::Write + Send + 'static>(
    seal: &PinSeal,
    next: Option<&[u8]>,
    parent: Option<&[u8]>,
    tpm: impl FnOnce() -> Result<crate::tpm::Tpm<T>, String>,
) -> Result<Pin, String> {
    if *seal == PinSeal::default() {
        return Err("the lock record's tpm-pin: line cannot be read: no PIN is asked".into());
    }
    if parent.is_none_or(|name| name.len() != 34) {
        return Err(
            "the lock record's tpm-pin: line has no tpm-parent: line it can be checked by: no PIN is asked".into(),
        );
    }
    let mut tpm = tpm().map_err(|why| format!("no PIN is asked: {why}"))?;
    // (An unreadable `tpm-pin-next:` is empty: not tried. The refusal said is the first's.)
    let k1 = tpm.unseal(&seal.k1, parent).or_else(|why| {
        let next = next.filter(|next| !next.is_empty());
        next.map_or(Err(why.clone()), |next| tpm.unseal(next, parent).map_err(|_| why))
    });
    let k1 = k1.map_err(|why| format!("this system is not the one the PIN's seal names, so no PIN is asked: {why}"))?;
    let (k1, mut held) = (zeroize::Zeroizing::new(k1), zeroize::Zeroizing::new([0; 32]));
    if k1.len() != held.len() {
        return Err("the PIN's seal gave a key of another length: no PIN is asked".into());
    }
    held.copy_from_slice(&k1);
    Ok(by_pin(tpm, seal, held, parent.map(<[u8]>::to_vec)))
}

/// (Off the thread that asks the cluster: a passphrase costs its tries, a PIN the TPM's.)
fn judged(record: &Record, line: &str, pin: Option<&Pin>) -> Typed {
    let code = typed(line);
    if let Some(key) = code.as_ref().and_then(|recovery| unwrap(recovery, &record.recovery)) {
        return Typed::Opens(zeroize::Zeroizing::new(key), By::Recovery);
    }
    let next = record.recovery_next.as_ref();
    if let Some(key) = code
        .as_ref()
        .zip(next)
        .and_then(|(recovery, next)| unwrap(recovery, next))
    {
        return Typed::Opens(zeroize::Zeroizing::new(key), By::NewRecovery);
    }
    if let Some(pair) = code.map(|code| duress_key(&code)) {
        use ring::signature::KeyPair;
        let public = pair.public_key().as_ref();
        let made = [&record.duress, &record.duress_all].into_iter().flatten();
        if made.into_iter().any(|key| key == public) {
            return Typed::Duress(pair);
        }
    }
    // (Only what can be a passphrase is tried.)
    let pass = record.pass.as_ref().filter(|_| chosen(line));
    if let Some(key) = pass.and_then(|pass| pass.open(line)) {
        return Typed::Opens(zeroize::Zeroizing::new(key), By::Owner);
    }
    // (And a PIN last: a wrong one is counted. One the TPM refuses is said so, as the
    // right one is refused then too.)
    match pin.filter(|_| pin_shaped(line)).map(|pin| pin(line.as_bytes())) {
        Some(Ok(key)) => Typed::Opens(zeroize::Zeroizing::new(key), By::Pin),
        Some(Err(why)) if why.starts_with(crate::tpm::LOCKED_OUT) => Typed::Refused(why),
        Some(Err(why)) if why != crate::tpm::NOT_THE_PIN => {
            // (Not the PIN's fault: the TPM failed. Said where the machine logs, not as
            // an answer: the console answers it as every line that opens nothing.)
            eprintln!("kithd: init: a PIN could not be tried: {why}");
            Typed::Wrong
        }
        _ => Typed::Wrong,
    }
}

/// The security keys at the waiting console (docs/adr-fido2.md section 6): the `fido2:`
/// lines of the record, and `plugged`, which hands out each key plugged in once.
struct Touch {
    lines: Vec<Fido2>,
    /// The keys plugged in that were not tried yet, by name; asked with the names of those to
    /// be tried again.
    plugged: Finder,
    /// Called each time keys are found: somebody is there (see [`touched`]).
    present: Box<dyn Fn() + Send>,
    /// The keys that timed out, by name, and when: tried again after [`RETRY_GAP`].
    retry: Vec<(String, std::time::Instant)>,
}

/// A security key plugged in.
type SecurityKey = Box<dyn crate::fido2::frame::Device + Send>;
/// A security key with the name it was found under.
type FoundKey = (String, SecurityKey);
type Finder = Box<dyn FnMut(&[String]) -> Vec<FoundKey> + Send>;

/// How long after a key timed out (or did not answer) it is tried again: no sooner, so a key
/// that is stuck is not asked, and said of, every second.
const RETRY_GAP: Duration = Duration::from_secs(5);

/// A [`Touch`] for the node's record: none without `fido2:` lines, so a node that has no
/// key never looks for one; the keys are those on this machine's hidraw devices.
fn touch_of(record: &Record) -> Option<Arc<std::sync::Mutex<Touch>>> {
    let present = Box::new(|| TYPED.notify_one());
    let lines = record.fido2.clone();
    (!lines.is_empty()).then(|| {
        Arc::new(std::sync::Mutex::new(Touch {
            lines,
            plugged: hidraw_finder(),
            present,
            retry: Vec::new(),
        }))
    })
}

/// The keys on this machine's hidraw devices, each handed out once.
fn hidraw_finder() -> Finder {
    let mut tried = std::collections::HashSet::new();
    Box::new(move |again: &[String]| {
        // (A key to be tried again is one that is not tried: it is handed out again.)
        tried.retain(|name| !again.contains(name));
        let keys = crate::fido2::hidraw::plugged_in(Path::new("/sys/class/hidraw"), Path::new("/dev"), &mut tried);
        keys.into_iter()
            .map(|(name, key)| (name, Box::new(key) as SecurityKey))
            .collect()
    })
}

/// A credential id, its salt, and the `hmac-secret` the key gave for them: one enrolled key.
type Enrolled = (Vec<u8>, [u8; 32], zeroize::Zeroizing<[u8; 32]>);

use kith_api::{KEY_ENROL_TOTAL as ENROL_TOTAL, KEY_ENROL_WAIT as ENROL_WAIT};

/// Whose enrolment is on: one at a time, as two would fight for the keys that are plugged in.
static ENROLLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Held while keys are enrolled; let go of when dropped.
struct Enrolling;

impl Enrolling {
    fn take() -> Result<Enrolling, String> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let taken = ENROLLING.compare_exchange(false, true, AcqRel, Acquire);
        taken.map(|_| Enrolling).map_err(|_| {
            "keys are already being enrolled at this node: wait for that to end, or for it to give up".to_string()
        })
    }
}

impl Drop for Enrolling {
    fn drop(&mut self) {
        ENROLLING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Two keys enrolled in turn (docs/adr-fido2.md section 4, items 2 and 3): each is waited for
/// until `wait` (and `stop`), made a credential for [`flow::RP_ID`] on its touch, and asked
/// for its `hmac-secret` under a fresh salt on a second touch; the second with the first's
/// credential in its `excludeList`, so the same key answers CREDENTIAL_EXCLUDED and is refused
/// by name. `say` is told what to do (the console, where the person is): never a secret.
/// Two keys or none: a failure of either is the failure of both, with nothing kept.
/// (Blocking: off the threads that serve.)
fn enrol_keys(
    found: &mut Finder,
    stop: &std::sync::atomic::AtomicBool,
    wait: Duration,
    say: &dyn Fn(&str),
) -> Result<Vec<Enrolled>, String> {
    use crate::fido2::{flow, frame};
    use std::sync::atomic::Ordering::Relaxed;
    let mut waiting = std::collections::VecDeque::<FoundKey>::new();
    let mut made: Vec<Enrolled> = Vec::new();
    for n in 1..=FIDO2_KEYS {
        say(&format!(
            "kithd: key: touch key {n} of {FIDO2_KEYS}: plug it in, and touch it twice"
        ));
        let until = Instant::now() + wait;
        let (name, mut key) = loop {
            if stop.load(Relaxed) {
                return Err("enrolling was stopped (whoever asked has gone)".into());
            }
            if let Some(key) = waiting.pop_front() {
                break key;
            }
            waiting.extend(found(&[]));
            if waiting.is_empty() {
                if Instant::now() >= until {
                    let others = if n > 1 {
                        " (the key already touched is not enrolled: none is)"
                    } else {
                        ""
                    };
                    return Err(format!(
                        "no key was plugged in for key {n} of {FIDO2_KEYS} within {} seconds{others}",
                        wait.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        let mut key = Stopping(&mut *key, stop);
        let failed = |what: &str, why: String| -> String {
            if why.contains(frame::PIN_REQUIRED) {
                return format!(
                    "the security key {name} has a PIN set, which kith does not ask for: use a key with none, or another way in"
                );
            }
            if why.contains(frame::CREDENTIAL_EXCLUDED) {
                return format!(
                    "that is the same key as key {} of {FIDO2_KEYS} ({}): two different keys are enrolled together, not one twice; none is enrolled now",
                    n - 1,
                    frame::CREDENTIAL_EXCLUDED
                );
            }
            format!("key {n} of {FIDO2_KEYS} ({name}): {what}: {why}")
        };
        let channel = frame::init(&mut key, random()).map_err(|why| failed("it did not answer", why))?;
        let exclude: Vec<Vec<u8>> = made.iter().map(|(id, ..)| id.clone()).collect();
        let id = flow::make_credential(&mut key, channel.cid, flow::RP_ID, &exclude)
            .map_err(|why| failed("making its credential failed", why))?;
        let salt: [u8; 32] = random();
        let secret = flow::get_assertion(&mut key, channel.cid, flow::RP_ID, &id, &salt)
            .map_err(|why| failed("asking it for its secret failed", why))?;
        // (A key that made a credential and gave the same secret is refused by `with_fido2`.)
        made.push((id, salt, secret));
    }
    Ok(made)
}

/// A security key that reads and writes until `stop` is set (the console is done with it).
struct Stopping<'a>(
    &'a mut (dyn crate::fido2::frame::Device + Send),
    &'a std::sync::atomic::AtomicBool,
);

impl crate::fido2::frame::Device for Stopping<'_> {
    fn write(&mut self, report: &[u8; crate::fido2::frame::REPORT]) -> std::io::Result<()> {
        if self.1.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(std::io::Error::other("the console is done with the key"));
        }
        self.0.write(report)
    }

    fn read(&mut self) -> std::io::Result<Vec<u8>> {
        if self.1.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(std::io::Error::other("the console is done with the key"));
        }
        self.0.read()
    }
}

/// Said of a key that could not be used (where the machine logs, not as an answer: no secret
/// is in `why`), and whether it is worth trying again: a touch not given in time or a key
/// that said nothing is, a key that wants its PIN is not (and nothing but the PIN helps).
fn unusable(name: &str, why: &str, stop: &std::sync::atomic::AtomicBool) -> bool {
    use crate::fido2::frame;
    if stop.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    if why.contains(frame::PIN_REQUIRED) {
        eprintln!(
            "kithd: init: the security key {name} needs its PIN: kith asks for none at the console; use another way in"
        );
        return false;
    }
    let again = why.contains(frame::USER_ACTION_TIMEOUT) || why.contains("timed out");
    let then = if again {
        "it is tried again"
    } else {
        "unplug it and plug it in to try again"
    };
    eprintln!("kithd: init: the security key {name} could not be used: {why}: {then}");
    again
}

/// Each key plugged in that was not tried yet, asked for its secret under each line (a
/// touch, if the key holds the line's credential: one that does not says so at once), and
/// the state's key from the first line it opens. None where no key is there (or `stop`);
/// a key that opens nothing is [`Typed::Wrong`], as is a line that opens nothing. A key
/// that timed out is asked again after [`RETRY_GAP`], and each time keys are found the
/// wait of a system on trial starts over (a key plugged in and never touched, for good,
/// holds that off: somebody is there, or something is stuck).
/// (Off the thread that asks the cluster: a key waits for a touch.)
fn touched(touch: &mut Touch, stop: &std::sync::atomic::AtomicBool) -> Option<Typed> {
    use crate::fido2::{flow, frame};
    let (due, waiting) = std::mem::take(&mut touch.retry)
        .into_iter()
        .partition::<Vec<_>, _>(|(_, at)| at.elapsed() >= RETRY_GAP);
    touch.retry = waiting;
    let again: Vec<String> = due.into_iter().map(|(name, _)| name).collect();
    let keys = (touch.plugged)(&again);
    if keys.is_empty() {
        return None;
    }
    (touch.present)();
    eprintln!("kithd: init: a security key is plugged in: touch it, if it is this node's");
    for (name, mut key) in keys {
        let mut key = Stopping(&mut *key, stop);
        let channel = match frame::init(&mut key, random()) {
            Ok(channel) => channel,
            Err(why) => {
                if unusable(&name, &why, stop) {
                    touch.retry.push((name, std::time::Instant::now()));
                }
                continue;
            }
        };
        for line in &touch.lines {
            let Ok(salt) = <[u8; crate::fido2::hmac::SALT]>::try_from(&line.salt[..]) else {
                continue;
            };
            match flow::get_assertion(&mut key, channel.cid, flow::RP_ID, &line.id, &salt) {
                Ok(secret) => {
                    if let Some(opened) = line.open(&secret[..]) {
                        return Some(Typed::Opens(opened, By::Key));
                    }
                }
                Err(why) if why.contains(frame::NO_CREDENTIALS) => {}
                Err(why) => {
                    if unusable(&name, &why, stop) {
                        touch.retry.push((name, std::time::Instant::now()));
                    }
                    break;
                }
            }
        }
    }
    // (A key let go of, mid-attempt, is no wrong answer: nobody is left to hear it.)
    (!stop.load(std::sync::atomic::Ordering::Relaxed)).then_some(Typed::Wrong)
}

/// Sets the flag it holds when dropped: [`touched`] stops at its key's next report.
struct StopKeys(Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopKeys {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A duress code that was typed: its key, for the cluster to be told with.
type Duressed = tokio::sync::watch::Sender<Option<Arc<ring::signature::Ed25519KeyPair>>>;

/// The waiting console: each of `lines` judged as it is read, until one opens the state.
/// A line that opens nothing is answered ([`ANSWER`] after it was read, by `say`) in the
/// same words whatever it was, and the next is judged meanwhile: a duress code does not
/// wait behind the answer to a wrong key. For a duress code the record is `erase`d
/// first (whether it is: tried again for as long as it is not) and `forget` is given its
/// key; nothing typed opens from then on. A PIN is tried by `pin`, if this node has one;
/// what was typed is zeroed once judged. A security key plugged in is tried by `touch`
/// (beside the lines, after what was typed in the same pass: a key that waits for its
/// touch holds no line), and one that opens nothing is answered as a wrong line is,
/// [`ANSWER`] after it was found. After a duress code no key is looked for.
async fn console(
    mut record: Record,
    lines: std::sync::mpsc::Receiver<String>,
    say: impl Fn(&str),
    erase: impl Fn() -> bool,
    forget: &Duressed,
    mut pin: Option<Pin>,
    mut touch: Option<Arc<std::sync::Mutex<Touch>>>,
) -> (Vec<u8>, By) {
    let (mut answers, mut erased) = (std::collections::VecDeque::new(), true);
    // The key being tried (off this thread), when it began, and when the keys are looked for next.
    let mut trying: Option<(tokio::time::Instant, tokio::task::JoinHandle<Option<Typed>>)> = None;
    let mut looked = tokio::time::Instant::now();
    // (Set when this returns, or is dropped because the cluster gave the key first: a key
    // being tried is let go of at its next report, not at its touch timeout.)
    let stop = StopKeys(Arc::new(std::sync::atomic::AtomicBool::new(false)));
    loop {
        while let Ok(line) = lines.try_recv() {
            let line = zeroize::Zeroizing::new(line);
            if line.is_empty() {
                continue;
            }
            // (Somebody is there: the wait of a system on trial starts over.)
            TYPED.notify_one();
            let due = tokio::time::Instant::now() + ANSWER;
            let (judge, by) = (record.clone(), pin.clone());
            let judged = tokio::task::spawn_blocking(move || judged(&judge, &line, by.as_ref())).await;
            let gone = forget.borrow().is_some();
            let answer = match judged.unwrap_or(Typed::Wrong) {
                Typed::Opens(mut key, by) if !gone => return (std::mem::take(&mut *key), by),
                Typed::Duress(pair) if !gone => {
                    erased = erase();
                    // (And from memory: what was typed before no longer opens either.)
                    (record.recovery, record.pass, pin) = (Vec::new(), None, None);
                    record.recovery_next = None;
                    // (And no security key opens it either: its lines go, and none is looked for.)
                    (record.fido2, touch) = (Vec::new(), None);
                    forget.send_replace(Some(Arc::new(pair)));
                    WRONG.to_string()
                }
                Typed::Refused(why) if !gone => format!("kithd: init: {why}"),
                _ => WRONG.to_string(),
            };
            answers.push_back((due, answer));
        }
        // A key, after the lines: tried off this thread (it waits for a touch, and a line typed
        // meanwhile is judged all the same), looked at when it is done, looked for each second.
        if let Some((started, handle)) = trying.take_if(|(_, handle)| handle.is_finished()) {
            let gone = forget.borrow().is_some();
            let found = handle.await.unwrap_or_else(|why| {
                // (A thread that failed: said, and the keys are looked for again.)
                eprintln!("kithd: init: a security key could not be tried: {why}");
                None
            });
            match found {
                Some(Typed::Opens(mut key, by)) if !gone => return (std::mem::take(&mut *key), by),
                Some(_) => answers.push_back((started + ANSWER, WRONG.to_string())),
                None => {}
            }
        }
        let now = tokio::time::Instant::now();
        match &touch {
            Some(shared) if trying.is_none() && now >= looked => {
                let (shared, stop) = (Arc::clone(shared), Arc::clone(&stop.0));
                let attempt = tokio::task::spawn_blocking(move || {
                    // (A thread that failed while it held this left nothing half-done in it.)
                    let mut touch = shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    touched(&mut touch, &stop)
                });
                (trying, looked) = (Some((now, attempt)), now + Duration::from_secs(1));
            }
            _ => {}
        }
        erased = erased || erase();
        let next = tokio::time::Instant::now() + Duration::from_millis(100);
        match answers.front() {
            Some(&(due, _)) if due <= next => {
                tokio::time::sleep_until(due).await;
                if let Some((_, answer)) = answers.pop_front() {
                    say(&answer);
                }
            }
            _ => tokio::time::sleep_until(next).await,
        }
    }
}

/// Whether the machine's consoles show what is typed at them.
fn echo(shown: bool) {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let active = std::fs::read_to_string("/sys/class/tty/console/active").unwrap_or_default();
    for name in active.split_whitespace() {
        let Ok(console) = File::open(format!("/dev/{name}")) else {
            continue;
        };
        if let Ok(mut how) = tcgetattr(&console) {
            how.local_flags.set(LocalFlags::ECHO, shown);
            let _ = tcsetattr(&console, SetArg::TCSANOW, &how);
        }
    }
}

/// The key, from the cluster or from whoever types the recovery key or the node's
/// passphrase, or its PIN (where `pin` tries one): asked until one gives it. And which did.
async fn fetched(record: &Record, config: &Path, join: Option<&String>, pin: Option<Pin>) -> (Vec<u8>, By) {
    let (client, lines, id) = (client(), crate::install::keyboard(), record.id());
    let (pass, hidden) = (record.pass.as_ref(), record.pass.is_some() || pin.is_some());
    let asks = match (pass.is_some(), pin.is_some()) {
        (true, true) => "its PIN, its passphrase, or the recovery key, here: none is shown",
        (false, true) => "its PIN, or the recovery key, here: neither is shown",
        (true, false) => "its passphrase, or the recovery key, here: neither is shown",
        (false, false) => "the recovery key here",
    };
    let (forget, mut forgetting) = tokio::sync::watch::channel(None);
    // (Said nowhere: a duress code looks like a wrong key, whatever became of it. A disk
    // that did not take it is written again, ten times a second, while this node waits.)
    let erased = || erase(config).is_ok();
    // (Read all the while: a peer that does not answer takes its time to say so.)
    let console = console(
        record.clone(),
        lines,
        |said| eprintln!("{said}"),
        erased,
        &forget,
        pin,
        touch_of(record),
    );
    let cluster = async {
        let (mut said, mut told) = (String::new(), false);
        loop {
            let mut why = "it knows of no node to ask".to_string();
            for peer in record.peers.iter().chain(join) {
                // (After a duress code the cluster forgets before it is asked again: then
                // it hands nothing out, and this node looks like one that is locked.)
                let duress = forgetting.borrow_and_update().clone();
                if let Some(pair) = duress.as_ref().filter(|_| !told) {
                    told = forgotten(&client, peer, &id, pair).await;
                }
                match asked(&client, peer, record).await {
                    // (Looked at only now: a code typed while the key was on its way.)
                    Ok(key) if forgetting.borrow().is_none() => return key,
                    // (Not taken: the record is erased, and this state opens no more. And
                    // the cluster has the key still, or again: it is told again.)
                    Ok(_) => (why, told) = (refusing(peer), false),
                    Err(e) => why = e,
                }
            }
            if why != said {
                eprintln!("kithd: init: still locked: {why}");
                said = why;
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = forgetting.changed() => {}
            }
        }
    };
    eprintln!("kithd: init: this node's state is encrypted: asking the cluster for its key. (Or type {asks}.)");
    if !record.fido2.is_empty() {
        eprintln!("kithd: init: (Or plug in a security key of this node's, and touch it when it blinks.)");
    }
    // (A passphrase or a PIN is not for whoever looks at the screen.)
    if hidden {
        echo(false);
    }
    let fetched = tokio::select! {
        key = cluster => (key, By::Cluster),
        (key, by) = console => {
            let with = match by {
                By::Recovery => "the recovery key",
                By::Pin => "its PIN",
                By::Key => "its security key",
                _ => "its passphrase",
            };
            eprintln!("kithd: init: opened with {with}");
            (key, by)
        }
    };
    if hidden {
        echo(true);
    }
    fetched
}

/// The seals the TPM tries to open `record`'s state by alone, in order: `tpm:`, then
/// `tpm-next:` (one that cannot be read is none). None where its key is still on the disk,
/// nor where a PIN guards it (a record with both lines, as the first PIN-setting kithd
/// could leave, never opens without the PIN).
fn seals(record: &Record) -> Vec<&Vec<u8>> {
    let next = record.next.as_ref().filter(|seal| !seal.is_empty());
    let alone = record.key.is_none() && record.pin.is_none();
    [record.tpm.as_ref(), next]
        .into_iter()
        .flatten()
        .filter(|_| alone)
        .collect()
}

/// What a `tpm-next:` seal beside no `tpm-parent:` line is: not opened, as no storage key's
/// name says which key answered.
const NAMELESS: &str = "the lock record has a tpm-next: seal and no tpm-parent: line to check the TPM's storage key by, so its TPM seals are not opened (kith node seal NAME --off, then kith node seal NAME, makes a new one)";

/// The key the TPM gives from `seals(record)`, and whether it was `tpm-next:` that opened.
/// The refusal said is `tpm:`'s, the seal of the system that runs now.
fn unsealed<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    record: &Record,
) -> Result<(Vec<u8>, bool), String> {
    match &record.parent {
        Some(name) if name.len() != 34 => return Err(UNREAD.to_string()),
        None if record.next.is_some() || record.pin_next.is_some() => return Err(NAMELESS.to_string()),
        None => eprintln!(
            "kithd: init: this machine's TPM seal is of the old form (no tpm-parent: line): which storage key answers is not checked; once open, it is sealed again with its name"
        ),
        Some(_) => {}
    }
    let mut refused = None;
    for (at, sealed) in seals(record).into_iter().enumerate() {
        match tpm.unseal(sealed, record.parent.as_deref()) {
            Ok(key) => return Ok((key, at > 0 || record.tpm.is_none())),
            Err(why) => refused = refused.or(Some(why)),
        }
    }
    Err(refused.unwrap_or_default())
}

/// Whether this kernel's slot is one still counting its tries on the ESP: an update that
/// has not come up yet (os.rs). No slot, or an ESP that cannot be read: not.
async fn on_trial() -> bool {
    let Some(slot) = running_slot() else {
        return false;
    };
    let said = tokio::task::spawn_blocking(move || crate::os::esp(|esp| crate::os::trial(slot, esp)));
    said.await.is_ok_and(|said| said.unwrap_or(false))
}

/// The slot this kernel booted from, from the kernel command line.
fn running_slot() -> Option<char> {
    let line = std::fs::read_to_string("/proc/cmdline").ok()?;
    init::options(&line).0.slot
}

/// Check 3 of docs/adr-unlock.md: the running system is release-signed by a key this node
/// takes, and the TPM's PCR 4 and 9 are the ones its boot predicts (the log replayed with
/// the running files as they are).
fn system_vouched(keys: &crate::update::Keys) -> Result<(), String> {
    let slot = running_slot().ok_or("the kernel command line names no slot")?;
    let running = crate::os::esp(|esp| crate::os::running_image(esp, slot))??;
    let log = measurements()?;
    let mut tpm = crate::tpm::open()?;
    let (read4, read9) = (tpm.read(4)?, tpm.read(9)?);
    // (predict_pcrs refuses unless the running image is in the log once in PCR 4 and once in PCR 9.)
    crate::predict::predict_pcrs(&log, &read4, &read9, &running, &running)?;
    let events = crate::predict::parse_log(&log)?;
    vouched(&events, &[(4, read4), (9, read9)], || {
        keys.signed_system(slot, &running)
    })
}

/// [`system_vouched`]'s decision on values: the log explains PCRs 4 and 9 as read, and `signed`
/// (the release header, and the piece of it that runs) vouches for the system.
fn vouched(
    events: &[crate::predict::Event],
    read: &[(u32, [u8; 32])],
    signed: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    crate::predict::explains(events, read)?;
    signed()
}

/// Open and mount the state of a node that has `record`. Returns once it is mounted,
/// however long the key takes to come: the key, and who gave it.
pub async fn open(record: &Record, config: &Path, join: Option<&String>) -> Result<(Vec<u8>, By), String> {
    let device = init::labelled("state").ok_or("this node's state is encrypted, and no partition is labelled state")?;
    let name = device.file_name().unwrap_or_default().to_string_lossy();
    let sectors = std::fs::read_to_string(format!("/sys/class/block/{name}/size"));
    let sectors = sectors.ok().and_then(|size| size.trim().parse::<u64>().ok());
    let sectors = sectors.ok_or(format!("{}: how long is it?", device.display()))?;
    // (The TPM is asked first: it answers at once, and where no node is in reach.)
    let own = || crate::tpm::open().and_then(|mut tpm| unsealed(&mut tpm, record));
    let (key, by) = match (&record.key, (!seals(record).is_empty()).then(own)) {
        (Some(key), _) => {
            eprintln!(
                "kithd: init: the key of this node's encrypted state is still on its disk: no other node holds it yet"
            );
            (key.clone(), By::Owner)
        }
        (None, Some(Ok((key, next)))) => {
            let ahead = if next {
                " (the seal made ahead for this system, tpm-next:)"
            } else {
                ""
            };
            eprintln!("kithd: init: this machine's TPM gave the key of its state{ahead}: no node was asked");
            (key, By::Tpm)
        }
        (None, refused) => {
            if let Some(Err(why)) = refused {
                eprintln!("kithd: init: {why}");
            }
            let pin = record.pin.as_ref().and_then(|seal| {
                let next = record.pin_next.as_deref();
                match pin_way(seal, next, record.parent.as_deref(), crate::tpm::open) {
                    Ok(pin) => Some(pin),
                    Err(why) => {
                        eprintln!("kithd: init: {why}");
                        None
                    }
                }
            });
            // (A system on trial that holds a TPM seal and could not open by it: its measured
            // start is not the one that seal was made for. It does not wait for a key for
            // good: five minutes with nobody typing, and it restarts, the boot loader counting
            // the try, until it goes back to the system that was sealed for.)
            let holds = record.tpm.is_some() || record.next.is_some() || record.pin.is_some();
            let trial = holds && on_trial().await;
            let waiting = fetched(record, config, join, pin);
            if trial {
                match given_up(waiting, TRIAL_WAIT, &TYPED).await {
                    Some(fetched) => fetched,
                    None => {
                        eprintln!(
                            "kithd: init: this system is on trial, its TPM seal did not open, and no key came in {} minutes: restarting",
                            TRIAL_WAIT.as_secs() / 60
                        );
                        init::end(true)
                    }
                }
            } else {
                waiting.await
            }
        }
    };
    let mapped = kith_dm_sys::crypt("kith-state", &device, 0, sectors, &key);
    let mapped = mapped.map_err(|e| format!("opening {} under its key: {e}", device.display()))?;
    if plain_under_a_record(&device, &mapped) {
        eprintln!(
            "kithd: init: this node has a lock record and its state is not encrypted, and no marker asks for an encryption: a `kith node encrypt` was cut by a power loss between writing the record and the marker. The state is untouched; the lock record on the config partition is what to take away (or put the marker down) to start this node"
        );
        init::end(true)
    }
    drop(opened(&mapped));
    init::mount_state(&mapped);
    Ok((key, by))
}

/// `record` with a new recovery key for the state `opened` is the key of, and the key as
/// it is shown. The old one stops opening: one line of the record holds one. Whoever
/// asked is shown it: seen.
fn renewed(record: &Record, opened: &[u8]) -> (Record, String) {
    let recovery: [u8; 16] = random();
    let with = Record {
        recovery: wrap(&recovery, opened),
        recovery_next: None,
        seen: true,
        ..record.clone()
    };
    (with, shown(&recovery))
}

/// The ways in `record` the cluster's word leaves: the TPM's seal while it says `seal`; a
/// passphrase, a PIN and the fido2 keys until the node is locked or forgotten (`shut`). The storage key's
/// name stays while either seal it checks may: a PIN's seal is checked by it as well. The
/// seals made ahead for the next system go as the ones they stand for do.
fn ways_left(record: &Record, seal: bool, shut: bool) -> Record {
    let pin = record.pin.clone().filter(|_| !shut);
    Record {
        // (Beside a PIN, a plain seal would open the state with no PIN typed.)
        tpm: record.tpm.clone().filter(|_| seal && pin.is_none()),
        next: record.next.clone().filter(|_| seal && pin.is_none()),
        pin_next: record.pin_next.clone().filter(|_| pin.is_some()),
        parent: record.parent.clone().filter(|_| seal || pin.is_some()),
        pass: record.pass.clone().filter(|_| !shut),
        // (A key touched is a way in with no node asked, as a passphrase is.)
        fido2: if shut { Vec::new() } else { record.fido2.clone() },
        pin,
        ..record.clone()
    }
}

/// Whether none of `record`'s ways in is left that opens the state with no node asked: a
/// node locked while one is, restarted, would open by it.
fn opens_nothing_asked(record: &Record) -> bool {
    record.tpm.is_none()
        && record.next.is_none()
        && record.pass.is_none()
        && record.pin.is_none()
        && record.fido2.is_empty()
}

/// `left` (written) is now the record in memory, its peers (which are kept apart) aside: a
/// field not copied would stay, and a later write would put it back on the disk.
fn adopt(record: &mut Record, left: Record) {
    *record = Record {
        peers: std::mem::take(&mut record.peers),
        ..left
    };
}

/// What a `tpm-parent:` line that cannot be read is: present, so the seal beside it is not
/// opened without the check it stands for.
const UNREAD: &str = "the lock record's tpm-parent: line cannot be read, so its TPM seal is not opened (kith node seal NAME --off, then kith node seal NAME, makes a new one)";

/// NodeKey's status of a node's key: sealed when the seal fits this system (`fits`: it opened
/// this start, or was made again), else why the last try refused, when a seal is wanted; and
/// the secrets the node holds.
fn sealed_status(record: &Record, fits: bool, unsealed: Option<&(Instant, String)>, seal: bool) -> Value {
    let sealed = fits && (record.tpm.is_some() || record.pin.is_some());
    let mut status = match unsealed.filter(|_| seal && !sealed) {
        Some((_, why)) => json!({ "sealed": false, "message": why }),
        None => json!({ "sealed": sealed }),
    };
    for (name, set) in [
        ("passphrase", record.pass.is_some()),
        // (Not while a plain seal is beside it: that opens with no PIN.)
        ("pin", record.pin.is_some() && record.tpm.is_none()),
        ("recoverySeen", record.seen),
        ("duress", record.duress.is_some()),
        ("duressAll", record.duress_all.is_some()),
    ] {
        if set {
            status[name] = true.into();
        }
    }
    // (The keys a node holds, by the first 8 hex digits of each credential id, which are not
    // secret: two keys can be told apart. docs/adr-fido2.md section 4.)
    if !record.fido2.is_empty() {
        let ids = record.fido2.iter().map(|line| hex(&line.id[..line.id.len().min(4)]));
        status["fido2"] = ids.collect::<Vec<_>>().into();
    }
    status
}

/// Whether a seal may be made again now (docs/adr-unlock.md): the NodeKey says `seal`, a
/// cluster handed this node's key out this start, and `system` vouches for the running
/// system. Else the check that failed, as the NodeKey's status says it.
fn again(seal: bool, handed: bool, system: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    if !seal {
        return Err("the NodeKey does not say seal (the node is locked, forgotten, or seal is off)".into());
    }
    if !handed {
        return Err(
            "no cluster handed this node's key out this start: it opened by its recovery key, passphrase or PIN".into(),
        );
    }
    system()
}

/// `opened` sealed by this machine's TPM again (under the storage key whose name `record`
/// keeps, if it keeps one), written in place of `record`'s seal in one write, read back,
/// and unsealed from what was read: the record as it now is. When that does not open,
/// `record` is written back as it was. A PIN node's seal is of k1 alone (k2 and the wrapped
/// key stay as they are: the state key is the same).
fn sealed_anew<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    record: &Record,
    opened: &[u8],
    config: &Path,
) -> Result<Record, String> {
    if record.parent.as_ref().is_some_and(|name| name.len() != 34) {
        return Err(UNREAD.into());
    }
    let k1 = k1_of(opened);
    let data: &[u8] = if record.pin.is_some() { &k1[..] } else { opened };
    let (sealed, parent) = tpm.seal(data, record.parent.as_deref())?;
    let with = match &record.pin {
        Some(pin) => Record {
            pin: Some(PinSeal {
                k1: sealed,
                ..pin.clone()
            }),
            parent: Some(parent),
            ..record.clone()
        },
        None => Record {
            tpm: Some(sealed),
            parent: Some(parent),
            ..record.clone()
        },
    };
    tried(record, &with, config, |back| {
        let (sealed, expect): (&[u8], &[u8]) = match &back.pin {
            Some(pin) => (&pin.k1, &k1[..]),
            None => (back.tpm.as_deref().unwrap_or_default(), opened),
        };
        let key = tpm.unseal(sealed, back.parent.as_deref())?;
        (key == expect)
            .then_some(())
            .ok_or("the TPM gave another key back".into())
    })
}

/// `with` written in place of `record` in one write, read back, and `opens` asked of what
/// was read: the record as it now is. When it does not read back or open, `record` is
/// written back as it was.
fn tried(
    record: &Record,
    with: &Record,
    config: &Path,
    opens: impl FnOnce(&Record) -> Result<(), String>,
) -> Result<Record, String> {
    let disk = File::options().read(true).write(true).open(config);
    let disk = disk.map_err(|e| format!("writing the lock record: {e}"))?;
    let back = with.write(&disk, AT).and_then(|()| Record::read(config));
    // (As written but for peers that did not fit, which are left out.)
    let back = back.and_then(|back| {
        back.filter(|back| {
            *back
                == Record {
                    peers: back.peers.clone(),
                    ..with.clone()
                }
        })
        .ok_or("the lock record did not read back as written".into())
    });
    let why = match back.and_then(|back| opens(&back).map(|()| back)) {
        Ok(back) => return Ok(back),
        Err(why) => why,
    };
    match record.write(&disk, AT) {
        Ok(()) => Err(format!(
            "the new record did not open as written ({why}): the old one stays"
        )),
        Err(e) => Err(format!(
            "the new record did not open as written ({why}), and the old record could not be put back ({e})"
        )),
    }
}

/// What a removal of fido2 keys says it did not do (docs/adr-fido2.md section 8).
const NOT_ROTATED: &str = "the fido2 keys are removed from this node's lock record, and this does not change the key of the state: a copy of the config partition made before (a backup, a disk image) and a key that was lost still open it; treat a lost key as that until the state's key is changed, which no verb of kith does yet";

/// Whether a body's `keys` asks to enrol (2) or to remove (0); one key alone is neither: a node
/// with one key is the state that two keys guard against (docs/adr-fido2.md section 4).
fn fido2_asked(keys: u64) -> Result<bool, String> {
    match keys {
        2 => Ok(true),
        0 => Ok(false),
        _ => Err("fido2 keys are enrolled two keys at once (\"keys\": 2) and removed both at once (\"keys\": 0): one key alone is not a spare".into()),
    }
}

/// Whether keys may be enrolled at this record now, as it is, before any key is asked to
/// be touched: a node the cluster locked or forgot hands its key out to nothing, and a node
/// that holds keys is not given others.
fn fido2_ready(record: &Record, shut: bool) -> Result<(), String> {
    if shut {
        return Err("the cluster does not hand this node's key out (locked, or forgotten): unlock it first".into());
    }
    if !record.fido2.is_empty() {
        return Err(
            "this node already holds fido2 keys: remove them (kith node key remove) before others are enrolled".into(),
        );
    }
    Ok(())
}

/// `record` with the two keys of `new` enrolled for `opened`: written (the copy first),
/// read back, and each secret still in memory shown to open its line to `opened`. The record as
/// it now is; where a step fails, it is put back as it was.
fn fido2_added(record: &Record, opened: &[u8], new: &[Enrolled], config: &Path) -> Result<Record, String> {
    let given: Vec<(&[u8], &[u8], &[u8])> = new
        .iter()
        .map(|(id, salt, secret)| (&id[..], &salt[..], &secret[..]))
        .collect();
    let secrets: Vec<&[u8]> = given.iter().map(|(.., secret)| *secret).collect();
    let with = record.with_fido2(opened, &given)?;
    tried(record, &with, config, |back| {
        back.fido2_proves(opened, &secrets)
            .then_some(())
            .ok_or("a key's line did not open to the state's key".into())
    })
}

/// `record` without its fido2 keys, both, written and read back.
fn fido2_removed(record: &Record, config: &Path) -> Result<Record, String> {
    let with = record.without_fido2()?;
    tried(record, &with, config, |back| {
        back.fido2
            .is_empty()
            .then_some(())
            .ok_or("a fido2 line is still there".into())
    })
}

/// The owner checks the current lock state again after enrollment. Removing a
/// pair only takes away access, so it remains available while the node is shut.
fn change_keys(
    record: &mut Record,
    opened: &[u8],
    new: Option<&[Enrolled]>,
    config: &Path,
    shut: bool,
) -> Result<Option<String>, String> {
    if let Some(keys) = new {
        fido2_ready(record, shut)?;
        *record = fido2_added(record, opened, keys, config)?;
        eprintln!("kithd: two fido2 keys open this node's state: they are touched at its console");
        Ok(None)
    } else {
        *record = fido2_removed(record, config)?;
        eprintln!("kithd: this node's fido2 keys no longer open its state");
        Ok(Some(NOT_ROTATED.to_string()))
    }
}

/// The VM test of two keys (ci/vm/fido2.sh, docs/adr-fido2.md section 4): the verbs' own
/// steps, through the kernel's uhid and hidraw and the client's real device, on a disk file at
/// `disk` and not a disk. `nodes` are the hidraw names of four stand-ins: seed 4, seed 5,
/// seed 6, and seed 4 again (the same key plugged in twice). The same key twice is refused;
/// two keys are enrolled and read back; either opens the state while the other is lost (left
/// out of what the finder returns, by its name: it stays plugged in); a third is refused, as a
/// key that was never enrolled; both lines are removed from the disk file and no other, which is
/// read before and after. Not covered: the route's handler, its permit, the node's `keep` loop
/// and the CLI (their unit tests are). Each step is said
/// (`kithd: fido2-test: keys: ...`), never a secret; the first thing that is not as it must be is
/// the error.
#[cfg(feature = "fido2-test")]
pub(crate) fn vm_keys(nodes: &[String; 4], disk: &Path) -> Result<(), String> {
    use crate::fido2::frame;
    let say = |line: &str| eprintln!("kithd: fido2-test: keys: {line}");
    let [a, b, c, d] = nodes;
    // (Only these, of the keys the machine has: the stand-ins of the other checks are plugged in too.)
    let only = |names: &[&String]| -> Finder {
        let (mut all, names) = (hidraw_finder(), names.iter().map(|n| (*n).clone()).collect::<Vec<_>>());
        Box::new(move |again: &[String]| {
            all(again)
                .into_iter()
                .filter(|(name, _)| names.contains(name))
                .collect()
        })
    };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let wait = Duration::from_secs(20);
    std::fs::write(disk, vec![0u8; AT as usize + 2 * ROOM]).map_err(|e| format!("making the disk file: {e}"))?;
    let (state, recovery): ([u8; 64], [u8; 16]) = (random(), random());
    let base = Record {
        secret: random::<32>().to_vec(),
        recovery: wrap(&recovery, &state),
        seen: true,
        ..Record::default()
    };
    let file = File::options()
        .read(true)
        .write(true)
        .open(disk)
        .map_err(|e| format!("opening the disk file: {e}"))?;
    base.write(&file, AT)?;
    // One key plugged in twice is one key: the second answers CREDENTIAL_EXCLUDED, and nothing is kept.
    match enrol_keys(&mut only(&[a, d]), &stop, wait, &|_| {}) {
        Err(why) if why.contains("same key") && why.contains(frame::CREDENTIAL_EXCLUDED) => {
            say(&format!("the same key twice is refused: {why}"));
        }
        Err(why) => {
            return Err(format!(
                "the same key twice was refused, but not by its credential: {why}"
            ));
        }
        Ok(_) => return Err("the same key twice was enrolled".into()),
    }
    if Record::read(disk)?.is_none_or(|read| !read.fido2.is_empty()) {
        return Err("the same key twice left a line on the disk".into());
    }
    let made = enrol_keys(&mut only(&[a, b]), &stop, wait, &say)?;
    let held = fido2_added(&base, &state, &made, disk)?;
    let ids: Vec<String> = held.fido2.iter().map(|line| hex(&line.id)).collect();
    say(&format!(
        "enrolled {} keys, read back from the disk file: ids {}",
        held.fido2.len(),
        ids.join(" ")
    ));
    // (Each secret is shown to open its line, and nothing else, by `fido2_added`.)
    let opens = |lines: &[Fido2], plugged: &[&String]| -> Option<Typed> {
        let present = Box::new(|| {});
        touched(
            &mut Touch {
                lines: lines.to_vec(),
                plugged: only(plugged),
                present,
                retry: Vec::new(),
            },
            &stop,
        )
    };
    for (n, key, other) in [(1, a, 2), (2, b, 1)] {
        match opens(&held.fido2, &[key]) {
            Some(Typed::Opens(opened, By::Key)) if opened[..] == state[..] => {
                say(&format!(
                    "key {n} opens the state, key {other} lost (left out of what is found, by its name)"
                ));
            }
            _ => return Err(format!("key {n} did not open the state with key {other} lost")),
        }
    }
    match fido2_ready(&held, false) {
        Err(why) => say(&format!("a third key is refused, two are held: {why}")),
        Ok(()) => return Err("a third key was asked for, with two held".into()),
    }
    match opens(&held.fido2, &[c]) {
        Some(Typed::Wrong) => say("key 3, never enrolled, opens nothing"),
        _ => return Err("a key that was never enrolled opened the state, or was not asked".into()),
    }
    // (The disk file is read here, as a restart would: what is on it before, and after.)
    let before = Record::read(disk)?.ok_or("the disk file holds no record before the removal")?;
    if before.fido2.len() != FIDO2_KEYS {
        return Err(format!(
            "{} fido2 lines on the disk file before the removal",
            before.fido2.len()
        ));
    }
    fido2_removed(&held, disk)?;
    let after = Record::read(disk)?.ok_or("the disk file holds no record after the removal")?;
    if !after.fido2.is_empty() {
        return Err(format!(
            "{} fido2 lines are still on the disk file after the removal",
            after.fido2.len()
        ));
    }
    // Every other line is as it was, so the state's key is the same (it is not rotated): the
    // recovery key still opens it.
    if after
        != (Record {
            fido2: Vec::new(),
            ..before
        })
    {
        return Err("the removal changed a line that is not a fido2 line".into());
    }
    if unwrap(&recovery, &after.recovery).as_deref() != Some(&state[..]) {
        return Err("the recovery key no longer opens the state after the removal".into());
    }
    say(&format!(
        "both keys removed: {} lines on the disk file before, {} after, every other line as it was and the state's key unchanged",
        held.fido2.len(),
        after.fido2.len()
    ));
    let _ = std::fs::remove_file(disk);
    Ok(())
}

/// Where kithd keeps the TPM's lockout authorization, once it set it: in the state, which
/// only an opened node reads.
fn lockout_kept() -> PathBuf {
    Path::new(init::STATE).join("tpm-lockout")
}

/// The state's key under this machine's TPM and `pin` (docs/adr-unlock.md, "TPM plus PIN"):
/// the TPM's lockout bounds checked and its authorization taken where it is empty (kept at
/// `kept` first); `tpm-pin:` written in place of `tpm:` (whose seal would open the state with
/// no PIN), read back and opened by the PIN. The record as it now is, and the TPM's lockout
/// settings. Where a step fails, the record is put back as it was.
fn pin_sealed<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    record: &Record,
    opened: &[u8],
    pin: &[u8],
    config: &Path,
    kept: &Path,
) -> Result<(Record, crate::tpm::Lockout), String> {
    if record.parent.as_ref().is_some_and(|name| name.len() != 34) {
        return Err(UNREAD.into());
    }
    let keep = |auth: &[u8]| {
        let kept = crate::pki::write_whole(kept, auth);
        kept.map_err(|e| format!("keeping the TPM's lockout authorization in the state: {e}"))
    };
    // (One a serving part put there, while there was none, is not this node's: see `split`.)
    let held = match crate::split::planted(kept) {
        true => None,
        false => std::fs::read(kept).ok().map(zeroize::Zeroizing::new),
    };
    let lockout = tpm.guard(
        pin.len(),
        held.as_deref().map(|h| &h[..]),
        record.parent.as_deref(),
        keep,
    )?;
    let k1 = k1_of(opened);
    let (k1_sealed, parent) = tpm.seal(&k1[..], record.parent.as_deref())?;
    let k2 = zeroize::Zeroizing::new(random::<32>());
    let (k2_sealed, _) = tpm.seal_pin(&k2[..], pin, Some(&parent))?;
    let both = zeroize::Zeroizing::new([&k1[..], &k2[..]].concat());
    let seal = PinSeal {
        k1: k1_sealed,
        k2: k2_sealed,
        wrapped: wrap(&both, opened),
    };
    // (One write, `tpm:` gone with it: written beside it first, a power cut between would
    // leave a node that opens by its TPM alone while it says a PIN guards it.)
    let alone = Record {
        tpm: None,
        // (Nor its next seal: it would open the state with no PIN typed as well.)
        next: None,
        pin: Some(seal),
        parent: Some(parent),
        ..record.clone()
    };
    let alone = tried(record, &alone, config, |back| {
        let seal = back.pin.clone().unwrap_or_default();
        let k1 = zeroize::Zeroizing::new(tpm.unseal(&seal.k1, back.parent.as_deref())?);
        let k2 = zeroize::Zeroizing::new(tpm.unseal_pin(&seal.k2, pin, back.parent.as_deref())?);
        let both = zeroize::Zeroizing::new([&k1[..], &k2[..]].concat());
        let key = unwrap(&both, &seal.wrapped).map(zeroize::Zeroizing::new);
        key.filter(|key| key[..] == *opened)
            .map(drop)
            .ok_or("the PIN's seal gave another key back".into())
    })?;
    Ok((alone, lockout))
}

/// What its owner asks of this node's record: a passphrase to give its state (none: to take
/// away), a PIN (the same), or a new recovery key. And what an update asks: the TPM's seal
/// made ahead for the system it has put in the other slot.
enum Change {
    Passphrase(Option<String>),
    Pin(Option<zeroize::Zeroizing<String>>),
    Recovery,
    Ahead(crate::os::Boots),
    /// Whether two fido2 keys may be enrolled now, asked before any key is asked for a touch.
    Fido2Ready,
    /// Two fido2 keys, as they were enrolled, to be wrapped for (the state's key is here, not
    /// at whoever touched them); none: both removed.
    Fido2(Option<Vec<Enrolled>>),
}

/// The PCR 4 and PCR 9 values the system `boots.new` will start with, as an override for
/// sealing: the log of the firmware's measurements, replayed with the two files that
/// change, once it is shown to explain the values the TPM holds now (predict.rs).
fn ahead_over<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    log: &[u8],
    boots: &crate::os::Boots,
) -> Result<[(u8, [u8; 32]); 2], String> {
    let (read4, read9) = (tpm.read(4)?, tpm.read(9)?);
    let (four, nine) = crate::predict::predict_pcrs(log, &read4, &read9, &boots.running, &boots.new)?;
    Ok([(4, four), (9, nine)])
}

/// The firmware's event log, as the kernel gives it.
const MEASUREMENTS: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";

/// [`MEASUREMENTS`] read (securityfs mounted first, where nothing mounted it yet).
fn measurements() -> Result<Vec<u8>, String> {
    if !Path::new(MEASUREMENTS).exists() {
        use nix::mount::{MsFlags, mount};
        // (Read only: the log is all this reads of it; T-1180's VM run reads it so.)
        let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC | MsFlags::MS_RDONLY;
        // (Already mounted, or no TPM: the read says.)
        let _ = mount(
            Some("securityfs"),
            "/sys/kernel/security",
            Some("securityfs"),
            flags,
            None::<&str>,
        );
    }
    std::fs::read(MEASUREMENTS).map_err(|e| format!("reading {MEASUREMENTS}: {e}"))
}

/// What `record` can have no seal made ahead beside: one that is not promoted yet, and a
/// storage key's name that is not there to check the TPM by.
const AHEAD_NOT_NOW: &str =
    "the seal made ahead for the system that runs is not promoted yet, so none is made for the next";
const AHEAD_NAMELESS: &str = "the TPM seal has no tpm-parent: line (it is of the old form), so none is made ahead";

/// `opened` sealed by this machine's TPM for the PCRs `over` gives (the system an update
/// put in the other slot will start with them), written beside the seal that stays
/// (`tpm-next:`, or `tpm-pin-next:` for the PIN's k1) in one write, read back. The seal
/// that opens this system is opened again from what was read: where it does not, or the
/// write does not read back, the record is put back as it was. The record as it now is.
fn ahead_sealed<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    record: &Record,
    opened: &[u8],
    config: &Path,
    over: &[(u8, [u8; 32])],
) -> Result<Record, String> {
    let parent = match &record.parent {
        Some(name) if name.len() == 34 => name,
        Some(_) => return Err(UNREAD.into()),
        None => return Err(AHEAD_NAMELESS.into()),
    };
    // (The key that the PCR-bound seal holds: k1 in PIN mode.)
    let now = zeroize::Zeroizing::new(if record.pin.is_some() {
        k1_of(opened).to_vec()
    } else {
        opened.to_vec()
    });
    // A seal ahead that opens here is this system's, not promoted yet: it stays. One that does
    // not, because the TPM's PCR policy refuses it, is for a system that did not come up (the
    // node fell back to this one): the new signed update's takes its place. Any other failure
    // (a device error, a busy TPM, a seal that is not TPM-shaped) cannot tell whether the seal
    // still opens: it stays, and the seal ahead waits for the next update or wake. (`tpm:` is
    // untouched either way.)
    let waiting = if record.pin.is_some() {
        &record.pin_next
    } else {
        &record.next
    };
    if let Some(seal) = waiting.as_ref().filter(|seal| !seal.is_empty()) {
        match tpm.unseal(seal, Some(parent)).map(zeroize::Zeroizing::new) {
            Ok(key) if key[..] == now[..] => return Err(AHEAD_NOT_NOW.into()),
            Ok(_) => {}
            Err(why) if why == crate::tpm::NOT_THIS_SYSTEM => {}
            Err(why) => return Err(format!("{AHEAD_NOT_NOW} (the seal that waits was not tried: {why})")),
        }
    }
    let with = match (&record.pin, &record.tpm) {
        (Some(_), _) => {
            let (sealed, _) = tpm.seal_over(&now[..], Some(parent), over)?;
            Record {
                pin_next: Some(sealed),
                ..record.clone()
            }
        }
        (None, Some(_)) => {
            let (sealed, _) = tpm.seal_over(&now[..], Some(parent), over)?;
            Record {
                next: Some(sealed),
                ..record.clone()
            }
        }
        (None, None) => return Err("the record holds no TPM seal".into()),
    };
    tried(record, &with, config, |back| {
        let kept = match &back.pin {
            Some(pin) => &pin.k1,
            None => back.tpm.as_ref().ok_or("the lock record lost its TPM seal")?,
        };
        let gives = zeroize::Zeroizing::new(tpm.unseal(kept, Some(parent))?);
        let ahead = back.next.as_ref().or(back.pin_next.as_ref());
        (gives[..] == now[..] && ahead.is_some_and(|ahead| !ahead.is_empty()))
            .then_some(())
            .ok_or("the record did not keep the seal for this system and the one ahead".into())
    })
}

/// The seal made ahead, promoted: it opens what this system runs on now, so it takes the
/// place of the seal of the system before (one write, read back, and opened from what was
/// read). `None` where there is nothing to promote, or the seal ahead does not open here
/// (the old seal stays). A write that fails is put back as it was.
fn promoted<T: std::io::Read + std::io::Write>(
    tpm: &mut crate::tpm::Tpm<T>,
    record: &Record,
    opened: &[u8],
    config: &Path,
) -> Result<Option<Record>, String> {
    let parent = record.parent.as_deref().filter(|name| name.len() == 34);
    let Some(parent) = parent else { return Ok(None) };
    let ahead = |seal: &Option<Vec<u8>>| seal.clone().filter(|seal| !seal.is_empty());
    let (with, wanted) = match (&record.pin, ahead(&record.next), ahead(&record.pin_next)) {
        (Some(pin), _, Some(next)) => {
            let with = Record {
                pin: Some(PinSeal {
                    k1: next.clone(),
                    ..pin.clone()
                }),
                pin_next: None,
                ..record.clone()
            };
            (with, k1_of(opened).to_vec())
        }
        (None, Some(next), _) => {
            let with = Record {
                tpm: Some(next),
                next: None,
                ..record.clone()
            };
            (with, opened.to_vec())
        }
        _ => return Ok(None),
    };
    let now = with.pin.as_ref().map(|pin| &pin.k1).or(with.tpm.as_ref());
    let opens = |tpm: &mut crate::tpm::Tpm<T>, seal: Option<&Vec<u8>>| {
        let given = seal
            .ok_or("no seal".to_string())
            .and_then(|seal| tpm.unseal(seal, Some(parent)));
        given.map(zeroize::Zeroizing::new)
    };
    // (Not this system's seal: the old one stays. Asked before anything is written.)
    if opens(tpm, now).is_ok_and(|key| key[..] == wanted[..]) {
        let kept = tried(record, &with, config, |back| {
            let seal = back.pin.as_ref().map(|pin| &pin.k1).or(back.tpm.as_ref());
            let key = opens(tpm, seal)?;
            (key[..] == wanted[..] && back.next.is_none() && back.pin_next.is_none())
                .then_some(())
                .ok_or("the promoted seal did not open the state's key".into())
        });
        return kept.map(Some);
    }
    Ok(None)
}

/// How many times promoting one seal made ahead is tried, a failure (the TPM would not
/// open, the write did not read back) being tried again at a later wake of [`keep`].
const PROMOTE_TRIES: u8 = 3;

/// How many of those tries `seal` has used up, given what [`promotion_tried`] last said.
fn promotions_used(tried: &Option<(Vec<u8>, u8)>, seal: &[u8]) -> u8 {
    tried
        .as_ref()
        .filter(|(was, _)| was == seal)
        .map_or(0, |(_, used)| *used)
}

/// What is known of the tries after one more at `seal`: all used up when it ended (done or
/// refused, `ended`), one more when it failed.
fn promotion_tried(tried: &Option<(Vec<u8>, u8)>, seal: &[u8], ended: bool) -> (Vec<u8>, u8) {
    let used = if ended {
        PROMOTE_TRIES
    } else {
        promotions_used(tried, seal) + 1
    };
    (seal.to_vec(), used)
}

/// How long a system on trial waits for the key of its state (see `open`) with nobody typing:
/// its seal was made ahead and did not open, so what it would run and measure is not what was
/// predicted, and the boot loader is better off counting the try and going back.
const TRIAL_WAIT: Duration = Duration::from_secs(300);

/// Told when a line is typed at the console (the wait for the key starts over).
static TYPED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// What `waiting` gives, or `None` once `limit` has passed since the start, or since a line
/// was last typed (`typed`).
async fn given_up<F: std::future::Future>(
    waiting: F,
    limit: Duration,
    typed: &tokio::sync::Notify,
) -> Option<F::Output> {
    tokio::pin!(waiting);
    loop {
        tokio::select! {
            out = &mut waiting => return Some(out),
            () = typed.notified() => {}
            () = tokio::time::sleep(limit) => return None,
        }
    }
}

/// Have [`keep`] seal this node's key ahead for the system an update put in the other slot
/// (docs/adr-unlock.md). `Ok(None)` where the node holds no TPM seal: nothing to make ahead.
pub async fn ahead(boots: crate::os::Boots) -> Result<Option<String>, String> {
    changed("this node", Change::Ahead(boots)).await
}

/// A change, and where to say how it went (a new recovery key: the key, as shown): from
/// [`pass`] and [`recovery`] to [`keep`], which alone writes the record.
type Chosen = (Change, tokio::sync::oneshot::Sender<Result<Option<String>, String>>);
static CHOSEN: std::sync::OnceLock<tokio::sync::mpsc::Sender<Chosen>> = std::sync::OnceLock::new();
/// Each test can stand in for [`keep`] under its own node name.
#[cfg(test)]
static STOOD_IN: std::sync::Mutex<Vec<(String, tokio::sync::mpsc::Sender<Chosen>)>> = std::sync::Mutex::new(Vec::new());

/// How long a seal that [`again`] refused waits before it is tried again.
const UNSEALED_RETRY: Duration = Duration::from_secs(300);

/// The running image has its good name only after the slot settles. Trying
/// earlier would count the missing file as a refusal and delay the first seal.
fn seal_ready(trial: bool, refused: Option<Duration>) -> bool {
    !trial && refused.is_none_or(|age| age >= UNSEALED_RETRY)
}

/// What the keeper remembers from the last seal attempt, across wakes and status writes.
#[derive(Default)]
struct SealProgress {
    fits: bool,
    refused: Option<(Instant, String)>,
}

impl SealProgress {
    /// Whether a seal is to be made now. Beside a key still on disk a seal keeps nothing. Replace a
    /// seal that does not fit this system or lacks its storage key's name.
    fn due(&self, record: &Record, seal: bool, on_trial: impl FnOnce() -> bool, now: impl Fn() -> Instant) -> bool {
        let wanted = seal
            && record.key.is_none()
            && !(self.fits && record.parent.is_some() && (record.tpm.is_some() || record.pin.is_some()));
        let refused = || self.refused.as_ref().map(|(at, _)| now().duration_since(*at));
        wanted && seal_ready(on_trial(), refused())
    }

    /// One wake of the keeper. Publish the reason for a refusal until the retry succeeds.
    async fn step(
        &mut self,
        record: &mut Record,
        seal: bool,
        on_trial: impl FnOnce() -> bool,
        now: impl Fn() -> Instant,
        attempt: impl AsyncFnOnce(&Record) -> Result<Record, String>,
    ) -> Value {
        if self.due(record, seal, on_trial, &now) {
            match attempt(record).await {
                Ok(with) => {
                    eprintln!("kithd: this machine's TPM holds the key of its state, for this system");
                    *record = with;
                    self.fits = true;
                    self.refused = None;
                }
                Err(why) => {
                    eprintln!("kithd: the key of this node's state is not sealed: {why}");
                    self.refused = Some((now(), why));
                }
            }
        }
        sealed_status(record, self.fits, self.refused.as_ref(), seal)
    }
}

/// What a peer is written as in the lock record: a word of an address, and no more of it than one is.
/// (The line it is in ends at a line's end, and is read by its words.)
fn peer_shaped(peer: &str) -> bool {
    (1..=128).contains(&peer.len()) && peer.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Before the state is open there may be no working mesh or new view of
/// the cluster. Remember the leader's LAN contact behind each moved peer.
fn boot_peers<'a>(nodes: impl Iterator<Item = &'a kith_api::Resource>, me: &str) -> Vec<String> {
    let mut peers = Vec::new();
    for node in nodes {
        if node.metadata.name == me {
            continue;
        }
        if let Some(address) = node.status.as_ref().and_then(|s| s["address"].as_str()) {
            peers.push(address.to_owned());
            if let Some(lan) = crate::view::lan_fallback(node) {
                peers.push(lan.to_owned());
            }
        }
    }
    // (A node says its own address: one that is none is not asked, and holds up no other's.)
    peers.retain(|peer| peer_shaped(peer));
    peers
}

/// The node and wrapped key the store hands out for the disk of this `id`. Every NodeKey
/// of that id is asked: a second one, written beside a locked one, opens nothing.
fn handed_out<'a>(store: &'a kith_api::store::Store, id: &str) -> Option<(&'a str, &'a str)> {
    let held = || store.list(Some("NodeKey")).filter(|key| key.spec["id"] == id);
    let shut = held().any(|key| key.spec["locked"] == true || gone(key));
    let wrapped = |key: &'a kith_api::Resource| {
        let wrapped = key.spec["wrapped"].as_str().filter(|wrapped| !wrapped.is_empty())?;
        Some((key.metadata.name.as_str(), wrapped))
    };
    held().filter(|_| !shut).find_map(wrapped)
}

#[derive(serde::Deserialize)]
pub struct Asked {
    id: String,
}

/// `POST /v1/unlock {id}` → `{wrapped}`: open to whoever reaches the port, as a node that
/// asks cannot yet read its certificate. One refusal for every reason.
pub async fn unlock(State(shared): State<Arc<Shared>>, Json(asked): Json<Asked>) -> Response {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    match handed_out(&state.store, &asked.id) {
        Some((node, wrapped)) => {
            eprintln!("kithd: handed out the key of {node}'s state");
            Json(json!({ "wrapped": wrapped })).into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, "no key is handed out for that").into_response(),
    }
}

/// `POST /v1/lock/NAME?do=lock|unlock|wipe|seal|unseal|duress|no-duress` (`kith node lock`,
/// `unlock`, `wipe`, `seal`, `duress`): for who may apply NodeKeys. A duress code is made
/// here and answered this once (`code`); the NodeKey keeps its public key alone.
pub async fn set(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
    Query(asked): Query<BTreeMap<String, String>>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return refused.into_response();
    }
    let what = asked.get("do").map(String::as_str).unwrap_or_default();
    let held = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        state.store.get(&format!("NodeKey/{name}")).cloned()
    };
    let done = async {
        let mut held = held.ok_or(format!(
            "the cluster holds no key for {name}: its state is not encrypted, or its key is still on its own disk"
        ))?;
        let wiped = held.spec["wiped"] == true;
        let mut code = None;
        match what {
            // (Forgotten: the NodeKey goes, and the node, running or opened next with its
            // recovery key, gives the cluster its key to hold as a new node does.)
            "unlock" if held.spec["forgotten"] == true => {
                let key = held.key();
                let deleted = shared.submit_as(Command::Delete { key }, Some(&caller)).await;
                let said = json!({ "node": name, "locked": false, "wiped": false, "seal": false });
                return deleted.map(|_| said).map_err(|e| e.to_string());
            }
            "wipe" => {}
            // (Taking a code away gives nobody power: a leaked one is revoked before the unlock.
            // The write below is held to `stays_forgotten` as any is.)
            "no-duress" if held.spec["forgotten"] == true && !wiped => {}
            _ if held.spec["forgotten"] == true => {
                return Err(format!(
                    "the cluster has forgotten {name}'s key (a duress code was typed): `kith node unlock {name}` has it held again"
                ));
            }
            _ if wiped => return Err(format!("{name} was wiped: its key is gone")),
            _ => {}
        }
        match what {
            "lock" => held.spec["locked"] = true.into(),
            "unlock" => drop(held.spec.as_object_mut().and_then(|spec| spec.remove("locked"))),
            "wipe" => held.spec = json!({ "id": held.spec["id"], "wiped": true }),
            "seal" => held.spec["seal"] = true.into(),
            "unseal" => drop(held.spec.as_object_mut().and_then(|spec| spec.remove("seal"))),
            "duress" => {
                let (made, public) = duress_made();
                (code, held.spec["duress"]) = (Some(made), public.into());
            }
            "no-duress" => drop(held.spec.as_object_mut().and_then(|spec| spec.remove("duress"))),
            _ => return Err("do=lock, unlock, wipe, seal, unseal, duress or no-duress".to_string()),
        }
        let mut said = json!({
            "node": name, "locked": held.spec["locked"] == true, "wiped": held.spec["wiped"] == true,
            "seal": held.spec["seal"] == true,
        });
        if let Some(code) = code {
            said["code"] = code.into();
        }
        let (resources, at) = (vec![held], kith_api::store::now());
        let applied = shared.submit_as(Command::Apply { resources, at }, Some(&caller)).await;
        stays_forgotten(&shared, &caller, &applied.map_err(|e| e.to_string())?).await?;
        Ok(said)
    }
    .await;
    let said = done.as_ref().map(drop).map_err(String::clone);
    shared
        .audit
        .record(&caller, what, vec![format!("NodeKey/{name}")], said);
    match done {
        Ok(said) => Json(said).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    }
}

/// The NodeKeys a write put back that the cluster had forgotten, as they were before it:
/// the write was made from what the store held a moment earlier, and a duress code was
/// taken in between.
fn put_back(done: &kith_store::Done) -> Vec<kith_api::Resource> {
    let kith_store::Done::Changes(changes) = done else {
        return Vec::new();
    };
    let was = |change: &kith_api::store::Change| {
        let before = change.before.clone()?;
        (gone(&before) && !gone(&change.after)).then_some(before)
    };
    changes.iter().filter_map(was).collect()
}

/// Forgotten stays forgotten: what [`put_back`] names of a write that was `done` is
/// written as it was, and the write is said to have failed.
async fn stays_forgotten(shared: &Shared, caller: &Caller, done: &kith_store::Done) -> Result<(), String> {
    let back = put_back(done);
    if back.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = back.iter().map(|key| key.metadata.name.clone()).collect();
    let (resources, at) = (back, kith_api::store::now());
    let again = shared.submit_as(Command::Apply { resources, at }, Some(caller)).await;
    let names = names.join(", ");
    Err(match again {
        Ok(_) => format!("a duress code was typed meanwhile: the cluster has forgotten the key of {names}"),
        Err(e) => format!(
            "a duress code was typed meanwhile, and the key of {names} could not be forgotten again ({e}): `kith node wipe` it"
        ),
    })
}

#[derive(serde::Deserialize)]
pub struct Given {
    passphrase: Option<String>,
}

/// Sends a request to `first`, and when that did not connect, once to `lan`. A request that was
/// received may have done what it asked, so it is never sent twice: only a connection that was not made
/// is tried again.
async fn send_once_or_lan<F, Fut>(first: &str, lan: Option<&str>, send: F) -> Result<reqwest::Response, reqwest::Error>
where
    F: Fn(&str) -> Fut,
    Fut: std::future::Future<Output = Result<reqwest::Response, reqwest::Error>>,
{
    match send(first).await {
        Err(e) if e.is_connect() => match lan {
            Some(lan) => send(lan).await,
            None => Err(e),
        },
        answered => answered,
    }
}

/// Have NAME, another node, change its own lock record (`what`: its passphrase, its
/// recovery key) for whoever asked this node, and what it answered.
async fn at_node(shared: &Shared, caller: &Caller, name: &str, what: &str, body: Value) -> Result<Value, String> {
    // The store key and the peer URL both use this name as a single path segment.
    kith_api::check_name(name)?;
    let cluster = shared.cluster.as_ref().ok_or("this node is in no cluster")?;
    // (Asked by a node, this is the node it meant, or nobody is.)
    // (Its mesh address, and its LAN address where `lan_fallback` gives one: read under one lock.)
    let (there, lan) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let node = state
            .store
            .get(&format!("Node/{name}"))
            .filter(|_| caller.node().is_none());
        let lan = node.and_then(crate::view::lan_fallback).map(str::to_owned);
        (node.and_then(crate::view::Upstream::of), lan)
    };
    let there = there.ok_or(format!("{name} is not a node known here with an address"))?;
    // (Only the node named is sent it: not another of the cluster at its address.)
    let client = cluster.to(&there)?;
    // (Keys enrolled wait for two plugs and four touches of a person: the node's own bound, and some.)
    let wait = if what == "fido2" {
        kith_api::KEY_ENROL_FORWARD
    } else {
        Duration::from_secs(60)
    };
    // (For whoever asked this node: the node the record is of asks what they may.)
    let post = |address: &str| {
        let ask = client.post(format!("https://{address}/v1/lock/{name}/{what}"));
        let ask = ask.timeout(wait).json(&body);
        crate::access_sign::pass_on(ask.header(crate::access::FOR, caller.to_string()))
    };
    let unreached = |e: reqwest::Error| {
        let e = crate::cluster::why(&e);
        format!("{name} cannot be reached, and its lock record is its own to write ({e})")
    };
    let answer = send_once_or_lan(&there.address, lan.as_deref(), |address| post(address).send())
        .await
        .map_err(unreached)?;
    let fine = answer.status().is_success();
    let said: Value = answer.json().await.map_err(unreached)?;
    match said["error"].as_str() {
        _ if fine => Ok(said),
        why => Err(why.map_or(format!("{name} refused"), String::from)),
    }
}

/// Have [`keep`] make a change to this node's (`name`'s) record, and what came of it.
async fn changed(name: &str, change: Change) -> Result<Option<String>, String> {
    let here = CHOSEN.get().cloned();
    #[cfg(test)]
    let here = STOOD_IN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(node, _)| node == name)
        .map(|(_, sender)| sender.clone())
        .or(here);
    let here = here.ok_or_else(|| format!("{name}'s state is not encrypted"))?;
    let (done, said) = tokio::sync::oneshot::channel();
    let gone = format!("{name} is stopping");
    here.send((change, done)).await.map_err(|_| gone.clone())?;
    said.await.map_err(|_| gone)?
}

/// A duress code, as shown, and the public key (hex) that is kept of it.
fn duress_made() -> (String, String) {
    use ring::signature::KeyPair;
    let code: [u8; 16] = random();
    (shown(&code), hex(duress_key(&code).public_key().as_ref()))
}

/// `POST /v1/lock/NAME/recovery` (`kith node recovery`): NAME makes itself a new recovery
/// key, which is answered this once and kept nowhere (not in the store, nor in the audit
/// log); the one it had opens its state no more. For who may apply NodeKeys. Another node
/// asks NAME, as itself, having checked the caller.
pub async fn recovery(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return crate::cluster::no_store(refused.into_response());
    }
    let done = async {
        let cluster = shared.cluster.as_ref();
        let cluster = cluster.ok_or("this node is in no cluster: the key of its state is its own to keep")?;
        let made = match name != cluster.me.name {
            true => at_node(&shared, &caller, &name, "recovery", json!({})).await?["recovery"]
                .as_str()
                .map(String::from),
            false => changed(&name, Change::Recovery).await?,
        };
        made.ok_or(format!("{name} answered no recovery key"))
    }
    .await;
    let said = done.as_ref().map(drop).map_err(String::clone);
    shared
        .audit
        .record(&caller, "recovery", vec![format!("NodeKey/{name}")], said);
    // (The key is this answer's alone: no cache keeps it, and the web UI shows it once.)
    crate::cluster::no_store(match done {
        Ok(recovery) => Json(json!({ "node": name, "recovery": recovery })).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    })
}

/// The nodes of these NodeKeys whose recovery key nobody was shown. Forgotten, a node
/// opens with its recovery key alone: so each has one somebody was shown before there is
/// a code that forgets them all.
fn never_shown(keys: &[kith_api::Resource]) -> Vec<&str> {
    let unseen = |key: &&kith_api::Resource| key.status.as_ref().is_none_or(|status| status["recoverySeen"] != true);
    keys.iter()
        .filter(unseen)
        .map(|key| key.metadata.name.as_str())
        .collect()
}

/// The NodeKeys the cluster's code is written to or taken from: every one not wiped. A
/// forgotten one too, for it keeps the code (its node's record is still there to erase).
fn under_all(store: &kith_api::store::Store) -> Vec<kith_api::Resource> {
    let kept = store.list(Some("NodeKey")).filter(|key| key.spec["wiped"] != true);
    kept.cloned().collect()
}

/// Set the cluster's code `public` on these keys, or (`None`) take it from them; a
/// forgotten key stays forgotten.
fn code_all(keys: &mut [kith_api::Resource], public: Option<&String>) {
    for key in keys {
        match (public, key.spec.as_object_mut()) {
            (None, Some(spec)) => drop(spec.remove("duressAll")),
            (Some(public), _) => key.spec["duressAll"] = public.clone().into(),
            (None, None) => {}
        }
    }
}

/// `POST /v1/duress[?off]` (`kith node duress --all`): one duress code for the cluster,
/// its public key written to every NodeKey there is (`off`: taken from each). Typed at
/// any of those nodes' waiting consoles, it has the cluster forget all of their keys. For
/// who may apply NodeKeys; a node whose key the cluster comes to hold later is not under it.
pub async fn duress_all(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Query(asked): Query<BTreeMap<String, String>>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return refused.into_response();
    }
    let (code, public) = duress_made();
    let off = asked.contains_key("off");
    let mut keys = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        under_all(&state.store)
    };
    let held: Vec<kith_api::Resource> = keys.iter().filter(|key| !gone(key)).cloned().collect();
    let unseen = never_shown(&held);
    if !off && !unseen.is_empty() {
        let why = format!(
            "nobody was shown the recovery key of {}: `kith node recovery NAME` shows a new one, and with the cluster's key forgotten it alone opens a node",
            unseen.join(", ")
        );
        return refuse(StatusCode::CONFLICT, why).into_response();
    }
    code_all(&mut keys, (!off).then_some(&public));
    let names: Vec<String> = keys.iter().map(|key| key.metadata.name.clone()).collect();
    let what = if off {
        "no duress code for all"
    } else {
        "duress code for all"
    };
    let done = async {
        if held.is_empty() {
            return Err("the cluster holds no node's key: no node's state is encrypted".to_string());
        }
        let applied = shared
            .submit_as(
                Command::Apply {
                    resources: keys,
                    at: kith_api::store::now(),
                },
                Some(&caller),
            )
            .await;
        stays_forgotten(&shared, &caller, &applied.map_err(|e| e.to_string())?).await
    }
    .await;
    let about = names.iter().map(|name| format!("NodeKey/{name}")).collect();
    shared.audit.record(&caller, what, about, done.clone());
    match done {
        Ok(()) if off => Json(json!({ "nodes": names })).into_response(),
        Ok(()) => Json(json!({ "nodes": names, "code": code })).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    }
}

/// What is to be said while the cluster holds nodes' keys and nobody was shown the
/// recovery key of any of them: with every node off, nothing then opens one.
fn unseen(store: &kith_api::store::Store) -> Option<String> {
    let mut held = store.list(Some("NodeKey")).filter(|key| key.spec["wiped"] != true);
    let seen = |key: &kith_api::Resource| key.status.as_ref().is_some_and(|status| status["recoverySeen"] == true);
    let first = held.next().filter(|first| !seen(first))?;
    (!held.any(seen)).then(|| {
        format!(
            "nobody was shown the recovery key of any node whose state is encrypted: once all of them are off, nothing opens one. `kith node recovery {}` shows a new one",
            first.metadata.name
        )
    })
}

/// `GET /v1/lock` → `{warning}`: what [`unseen`] says, for who may read NodeKeys
/// (`kith get node` and the web UI show it).
pub async fn warned(State(shared): State<Arc<Shared>>, Extension(caller): Extension<Caller>) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::List, kind) {
        return refused.into_response();
    }
    let state = shared.store.lock().expect("a handler panicked holding the store");
    Json(json!({ "warning": unseen(&state.store) })).into_response()
}

#[derive(serde::Deserialize)]
pub struct Forget {
    id: String,
    nonce: Option<String>,
    signature: Option<String>,
}

/// The numbers given to whoever asked to forget and not yet answered: when, for which
/// disk, and the number. A minute each, and [`OUTSTANDING`] at most (the oldest goes):
/// whoever reaches the port can ask.
static GIVEN: std::sync::Mutex<std::collections::VecDeque<(std::time::Instant, String, [u8; 32])>> =
    std::sync::Mutex::new(std::collections::VecDeque::new());
const OUTSTANDING: usize = 64;
const FRESH: Duration = Duration::from_secs(60);

/// A number for a forget of the disk `id`, to be signed.
fn given(id: String) -> [u8; 32] {
    let nonce = random();
    let mut given = GIVEN.lock().expect("nothing panics holding the numbers");
    if given.len() >= OUTSTANDING {
        given.pop_front();
    }
    given.push_back((std::time::Instant::now(), id, nonce));
    nonce
}

/// Whether `nonce` was given for `id` within the last minute; it answers this once.
fn taken(id: &str, nonce: &[u8]) -> bool {
    let mut given = GIVEN.lock().expect("nothing panics holding the numbers");
    let at = given
        .iter()
        .position(|(_, of, number)| of == id && number[..] == *nonce);
    let was = at.and_then(|at| given.remove(at));
    was.is_some_and(|(when, ..)| when.elapsed() < FRESH)
}

async fn register_key(shared: &Shared, key: kith_api::Resource) -> Result<(), kith_api::store::Error> {
    // At startup the leader can already have the registration while we are still
    // replaying. A worker follows a view instead and has no Raft log to wait on.
    if shared.view.borrow().is_none() {
        crate::cluster::committed_here(shared).await?;
    }
    {
        let state = shared.store.lock().expect("nothing panics holding the store");
        if state.store.get(&key.key()).is_some() {
            return Ok(());
        }
    }
    let resources = vec![key];
    let at = kith_api::store::now();
    shared.submit_node(Command::Apply { resources, at }).await.map(drop)
}

/// The NodeKey node `name` gives the cluster to hold: the key of its disk `id`, `wrapped`
/// with the secret only that disk has, as hex.
fn held_as(name: &str, id: &str, wrapped: &str) -> kith_api::Resource {
    let held = json!({
        "apiVersion": "kith.dev/v1", "kind": "NodeKey",
        "metadata": { "name": name }, "spec": { "id": id, "wrapped": wrapped },
    });
    serde_json::from_value(held).expect("a NodeKey")
}

#[cfg(test)]
fn to_hold(name: &str, id: &str, secret: &[u8], key: &[u8]) -> kith_api::Resource {
    held_as(name, id, &hex(&wrap(secret, key)))
}

/// The NodeKeys a forget of the disk `id` wipes, as they are to be written: the one of
/// that id whose duress key signed `nonce`, or, signed by the cluster's code, every one
/// under that code. None unless a key the cluster made signed it.
fn forgetting(store: &kith_api::store::Store, id: &str, nonce: &[u8], signature: &[u8]) -> Vec<kith_api::Resource> {
    let text = forget_text(id, nonce);
    let signed = |key: &Value| {
        let public = key.as_str().and_then(unhex);
        let public = public.map(|public| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public));
        public.is_some_and(|public| public.verify(&text, signature).is_ok())
    };
    // (The disk the code was typed at erased its record: wiped. Another node under the
    // cluster's code has its record still, and its recovery key: forgotten. Both codes
    // stay with it: typed at it later, either still erases its record.)
    let without = |key: &kith_api::Resource| {
        let mut spec = json!({ "id": key.spec["id"] });
        match key.spec["id"] == id {
            true => spec["wiped"] = true.into(),
            false => {
                spec["forgotten"] = true.into();
                // (Both codes stay: a node that was off when the cluster's was used has
                // its record still, and typed at it later, either one erases it.)
                for code in ["duress", "duressAll"] {
                    if let Some(kept) = key.spec.get(code) {
                        spec[code] = kept.clone();
                    }
                }
            }
        }
        kith_api::Resource { spec, ..key.clone() }
    };
    // (The disk asked for is in it though forgotten: its record is what the code erases.)
    let live = || {
        let live = store.list(Some("NodeKey"));
        live.filter(|key| !gone(key) || (key.spec["id"] == id && key.spec["wiped"] != true))
    };
    // (Every NodeKey of that id is asked: one written beside it hides no code. A
    // forgotten one too, for its node's own code.)
    let kept = store.list(Some("NodeKey")).filter(|key| key.spec["wiped"] != true);
    let asking: Vec<&kith_api::Resource> = kept.filter(|key| key.spec["id"] == id).collect();
    let all = asking.iter().find(|key| signed(&key.spec["duressAll"]));
    match (all, asking.iter().find(|key| signed(&key.spec["duress"]))) {
        (Some(under), _) => live()
            .filter(|key| key.spec["duressAll"] == under.spec["duressAll"])
            .map(without)
            .collect(),
        (None, Some(one)) => vec![without(one)],
        (None, None) => Vec::new(),
    }
}

/// Whether the cluster no longer has the key this NodeKey was made for: wiped (its node's
/// record is erased with it), or forgotten (the cluster's duress code: the node has its
/// record, and its recovery key opens it).
fn gone(key: &kith_api::Resource) -> bool {
    gone_by(&key.spec)
}

fn gone_by(spec: &Value) -> bool {
    spec["wiped"] == true || spec["forgotten"] == true
}

/// `POST /v1/forget {id}` → `{nonce}`, then `POST /v1/forget {id, nonce, signature}`: a
/// node at whose waiting console a duress code was typed has the cluster forget its key
/// (the cluster's code: every node's under it). Open to whoever reaches the port, as
/// `/v1/unlock` is; taken only for the number just given, once, signed by the key of a
/// duress code the cluster made. One refusal for every reason.
pub async fn forget(State(shared): State<Arc<Shared>>, Json(asked): Json<Forget>) -> Response {
    let refused = || refuse(StatusCode::NOT_FOUND, "no key is handed out for that").into_response();
    let hexed = |text: &Option<String>| text.as_deref().and_then(unhex);
    // (An id is a SHA-256 in hex: what is kept for whoever asks is no longer than one.)
    if asked.id.len() != 64 {
        return refused();
    }
    let (Some(nonce), Some(signature)) = (hexed(&asked.nonce), hexed(&asked.signature)) else {
        return Json(json!({ "nonce": hex(&given(asked.id)) })).into_response();
    };
    if !taken(&asked.id, &nonce) {
        return refused();
    }
    let wiped = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        forgetting(&state.store, &asked.id, &nonce, &signature)
    };
    if wiped.is_empty() {
        return refused();
    }
    let about: Vec<String> = wiped.iter().map(kith_api::Resource::key).collect();
    let (resources, at) = (wiped, kith_api::store::now());
    // (The duress code typed at this node's console is the authority here, as the console token is
    // for `claim`: the admin's. A node that is not the leader passes it on as the admin's write.)
    let admin = crate::access::Caller::Admin;
    let applied = shared.submit_as(Command::Apply { resources, at }, Some(&admin)).await;
    let applied = applied.map(drop).map_err(|e| e.to_string());
    eprintln!("kithd: a duress code was typed: forgetting {}", about.join(", "));
    shared.audit.record(&"a duress code", "forget", about, applied.clone());
    match applied {
        Ok(()) => Json(json!({})).into_response(),
        Err(_) => refused(),
    }
}

/// `POST /v1/lock/NAME/passphrase {passphrase}` (`kith node passphrase`): NAME's state
/// opens with it from then on, typed at its console, with no node in reach; with none in
/// the body, no longer. For who may apply NodeKeys. The passphrase goes to NAME alone
/// (another node asks it, as itself, having checked the caller) and is kept nowhere: not
/// in the store, nor in the audit log.
pub async fn pass(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
    Json(given): Json<Given>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return refused.into_response();
    }
    let passphrase = given.passphrase.map(|passphrase| passphrase.trim().to_string());
    let what = if passphrase.is_some() {
        "passphrase"
    } else {
        "no passphrase"
    };
    let done = async {
        if passphrase.as_ref().is_some_and(|passphrase| !chosen(passphrase)) {
            let why = "a passphrase has 8 characters or more (256 at most): letters, digits, spaces and signs of ASCII, which the console of a starting machine can type";
            return Err(why.to_string());
        }
        let cluster = shared.cluster.as_ref();
        let cluster = cluster.ok_or("this node is in no cluster: the key of its state is its own to keep")?;
        if name != cluster.me.name {
            let body = json!({ "passphrase": passphrase });
            return at_node(&shared, &caller, &name, "passphrase", body).await.map(drop);
        }
        changed(&name, Change::Passphrase(passphrase.clone())).await.map(drop)
    }
    .await;
    shared
        .audit
        .record(&caller, what, vec![format!("NodeKey/{name}")], done.clone());
    match done {
        Ok(()) => Json(json!({ "node": name, "passphrase": passphrase.is_some() })).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct Fido2Given {
    /// 2 to enrol two keys, 0 to remove both: see [`fido2_asked`].
    keys: u64,
}

/// `POST /v1/lock/NAME/fido2 {keys}` (`kith node key add` and `remove`): with 2, NAME
/// enrols two security keys in turn (it asks on kithd's console, its log), two touches each, and its state opens
/// by either from then on; with 0, both are removed (docs/adr-fido2.md section 4). For who
/// may apply NodeKeys, by `pass`'s route and permit: NAME answers it alone (another node asks
/// it as itself, having checked the caller), a node in no cluster refuses it as `pass` does,
/// and the audit log records that it was done, never a secret. No secret leaves this
/// function: the keys' secrets go to [`keep`], which wraps the state's key under them.
pub async fn fido2(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
    Json(given): Json<Fido2Given>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return crate::cluster::no_store(refused.into_response());
    }
    let asked = fido2_asked(given.keys);
    let what = if asked == Ok(false) { "no fido2" } else { "fido2" };
    // (A task of its own, which ends and says what it did whether or not whoever asked is still
    // there: a record rewritten, a wait that failed or timed out, and a request that was given
    // up, are in the audit log. The stop is the requester's: set when this future is dropped
    // (the client went away) or ends, so no touch after that enrols or removes anything.)
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _stops = StopKeys(Arc::clone(&stop));
    let task = tokio::spawn(fido2_done(shared, caller, name, given.keys, asked, what, stop));
    let done = task
        .await
        .unwrap_or_else(|_| Err("enrolling the keys failed".to_string()));
    match done {
        Ok(said) => Json(said).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    }
}

/// What a request that was given up (`stop` set by [`fido2`]'s end) is recorded as.
const CANCELLED: &str = "cancelled: whoever asked went away, and nothing was changed";

/// Ends when `stop` is set.
async fn stopped(stop: &std::sync::atomic::AtomicBool) {
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What [`fido2`] does, and the audit entry of how it ended (never a secret). `stop` is set
/// when whoever asked has gone: the hardware wait ends, a forwarded request is let go of, and
/// nothing is sent to [`keep`] after the check of `stop` that comes before it (a drop between
/// that check and the send still rewrites the record, and is audited as done).
async fn fido2_done(
    shared: Arc<Shared>,
    caller: Caller,
    name: String,
    keys: u64,
    asked: Result<bool, String>,
    what: &'static str,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Value, String> {
    use std::sync::atomic::Ordering::Relaxed;
    let cancelled = || stop.load(Relaxed).then_some(CANCELLED.to_string());
    let done = async {
        let add = asked?;
        let cluster = shared.cluster.as_ref();
        let cluster = cluster.ok_or("this node is in no cluster: the key of its state is its own to keep")?;
        if let Some(why) = cancelled() {
            return Err(why);
        }
        if name != cluster.me.name {
            let forwarded = at_node(&shared, &caller, &name, "fido2", json!({ "keys": keys }));
            return tokio::select! {
                said = forwarded => said,
                // (Sent already: the node may have applied it, so this does not say nothing changed.)
                () = stopped(&stop) => Err(format!(
                    "cancelled here: node {name} may have applied it, see its audit log"
                )),
            };
        }
        if !add {
            let note = changed(&name, Change::Fido2(None)).await?;
            return Ok(json!({ "node": name, "keys": 0, "note": note }));
        }
        // (Before any key is asked for a touch: a node that cannot keep them is not asked.)
        changed(&name, Change::Fido2Ready).await?;
        let busy = Enrolling::take()?;
        let wait = Arc::clone(&stop);
        let made = tokio::task::spawn_blocking(move || {
            let _busy = busy;
            enrol_keys(&mut hidraw_finder(), &wait, ENROL_WAIT, &|line| eprintln!("{line}"))
        });
        let made = tokio::time::timeout(ENROL_TOTAL, made).await;
        if made.is_err() {
            // (So the hardware wait that outlived the total ends too.)
            stop.store(true, Relaxed);
        }
        let made = made.map_err(|_| format!("the keys were not enrolled within {} seconds", ENROL_TOTAL.as_secs()))?;
        // (Touched after whoever asked went: not kept, whatever the keys gave.)
        if let Some(why) = cancelled() {
            return Err(why);
        }
        let made = made.map_err(|_| "enrolling the keys failed".to_string())??;
        changed(&name, Change::Fido2(Some(made))).await?;
        Ok(json!({ "node": name, "keys": FIDO2_KEYS }))
    }
    .await;
    let said = done.as_ref().map(drop).map_err(String::clone);
    shared
        .audit
        .record(&caller, what, vec![format!("NodeKey/{name}")], said);
    done
}

#[derive(serde::Deserialize)]
pub struct PinGiven {
    pin: Option<String>,
    /// The owner's word that this machine's TPM is not yet known to hold to its lockout:
    /// a PIN is set nowhere without it.
    #[serde(default)]
    untried: bool,
}

/// What a PIN asked for without the owner's word is refused with.
const UNTRIED: &str = "a PIN has run against a software TPM only, never yet against this machine's: run \"On hardware: the owner's checklist\" in docs/adr-unlock.md on it, then give the PIN with --untried-tpm. Know first: where the TPM's lockout authorization is empty, kithd takes the TPM's lockout authorization and keeps it only in this node's encrypted state; if that state is lost, only clearing the TPM gives it back. And each setting of a PIN tries one wrong PIN, which the TPM counts. Make the PIN random digits: a date or 123456 is among the first guesses";

/// `POST /v1/lock/NAME/pin {pin, untried}` (`kith node pin`): NAME's state opens with its
/// TPM and the PIN from then on, typed at its console, and with its TPM alone no more; with
/// no PIN in the body, no longer. For who may apply NodeKeys, and only with `untried`: no
/// TPM of a machine has yet been shown to hold to its lockout (docs/adr-unlock.md). Asked of
/// NAME alone, over TLS: no node passes it on. The PIN is kept nowhere: not in the store,
/// nor in the audit log. The answer says the TPM's lockout.
pub async fn pin(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Named(name): Named<String>,
    Json(given): Json<PinGiven>,
) -> Response {
    let kind = |_: &_| vec![("NodeKey".to_string(), None)];
    if let Err(refused) = crate::api::permit(&shared, &caller, kith_api::kinds::Verb::Apply, kind) {
        return refused.into_response();
    }
    let pin = given.pin.map(zeroize::Zeroizing::new);
    let what = if pin.is_some() { "pin" } else { "no pin" };
    let done = async {
        if pin.is_some() && !given.untried {
            return Err(UNTRIED.to_string());
        }
        if pin.as_ref().is_some_and(|pin| !pin_shaped(pin)) {
            return Err(PIN_SHAPE.to_string());
        }
        let cluster = shared.cluster.as_ref();
        let cluster = cluster.ok_or("this node is in no cluster: the key of its state is its own to keep")?;
        // ponytail: never passed on, as the PIN would cross the node passing it in plain;
        // whether one may be is the owner's call (docs/adr-unlock.md "Open").
        if name != cluster.me.name {
            return Err(format!(
                "a PIN is passed on by no node: ask node {name} itself, at its own API address"
            ));
        }
        changed(&name, Change::Pin(pin.clone())).await
    }
    .await;
    shared
        .audit
        .record(&caller, what, vec![format!("NodeKey/{name}")], done.clone().map(drop));
    match done {
        Ok(lockout) => Json(json!({ "node": name, "pin": pin.is_some(), "lockout": lockout })).into_response(),
        Err(why) => refuse(StatusCode::CONFLICT, why).into_response(),
    }
}

#[cfg(test)]
mod tests;

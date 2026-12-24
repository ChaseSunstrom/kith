//! A sealed copy of the cluster's CA for its owner (T-1844): `ca.key` with the two local roots beside
//! it, encrypted to a recovery key. It has a format of its own, so that neither copy is taken for the
//! other: a kind and a version, the cluster's id, the node it came from, and then each file as its name,
//! its length and its text ([`Kept`]).
//!
//! The node that holds the CA gives one ([`export`]) on the admin's signature, always, and where its own policy
//! lets it (`ca-copy`). Before a byte leaves, the log has a record of it ([`kith_store::Command::CaCopy`]), and
//! what the log answers decides: the admin's keys are those at that place in it.

use super::*;
use crate::pki::kept::Kept;
use kith_api::store::{CaCopy, Error};
use kith_store::Command;

/// How every version of the format begins.
pub(super) const KIND: &str = "kith ca ";
const VERSION: &str = "1";
const BAD: &str = "invalid copy of a CA";

/// The text that is sealed. Made in memory of its whole size at once: one that grew would leave its first
/// bytes behind, unwiped.
fn clear(id: &str, node: &str, kept: &Kept) -> Zeroizing<Vec<u8>> {
    let files: usize = kept.files().map(|(name, text)| name.len() + text.len() + 24).sum();
    let size = KIND.len() + VERSION.len() + id.len() + node.len() + 3 + files;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    let mut put = |text: &str| out.extend_from_slice(text.as_bytes());
    put(&format!("{KIND}{VERSION}\n{id}\n{node}\n"));
    for (name, text) in kept.files() {
        put(&format!("{name} {}\n", text.len()));
        put(text);
    }
    debug_assert!(out.len() <= size, "the text was moved as it grew");
    out
}

/// A copy opened, and found whole: its CA is the cluster's it names, and every key its certificate's.
pub struct Copy {
    pub id: String,
    /// The node it came from.
    pub node: String,
    /// When the CA's certificate ends, in seconds since 1970.
    pub ends: u64,
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the restore of a cluster is to use it: T-1839")
    )]
    pub kept: Kept,
}

impl Copy {
    /// Opens the file `copy` with the private key in the file `key`, if its digest is the `trusted` one.
    pub fn open(copy: &Path, key: &Path, trusted: &str) -> Result<Copy> {
        Copy::read(&opened(copy, key, trusted)?)
    }

    fn read(mut rest: &[u8]) -> Result<Copy> {
        fn line<'a>(rest: &mut &'a [u8]) -> Result<&'a str> {
            let end = rest.iter().position(|b| *b == b'\n').ok_or(BAD)?;
            let line = std::str::from_utf8(&rest[..end]).map_err(|_| BAD)?;
            *rest = &rest[end + 1..];
            Ok(line)
        }
        if rest.starts_with(b"kith store ") {
            return Err("this is a copy of a store, not of a CA: kithd verify-store reads it");
        }
        match line(&mut rest)?.strip_prefix(KIND) {
            Some(VERSION) => {}
            Some(_) => return Err("a copy of a CA in a format this kithd does not know: use a newer one"),
            None => return Err(BAD),
        }
        let (id, node) = (line(&mut rest)?.to_string(), line(&mut rest)?.to_string());
        kith_api::check_name(&node).map_err(|_| BAD)?;
        let mut kept = Kept::default();
        while !rest.is_empty() {
            let (name, length) = line(&mut rest)?.split_once(' ').ok_or(BAD)?;
            let length = length.parse().map_err(|_| BAD)?;
            let (text, after) = rest.split_at_checked(length).ok_or(BAD)?;
            let text = std::str::from_utf8(text).map_err(|_| BAD)?;
            kept.add(name, Zeroizing::new(text.to_string()))?;
            rest = after;
        }
        let (own, ends) = kept.check()?;
        if own != id {
            return Err("the CA in this copy is not that of the cluster it names");
        }
        Ok(Copy { id, node, ends, kept })
    }

    /// This copy, if its CA is that of the cluster `id`. A node that was taken can call itself the holder and seal
    /// a CA of its own making: whole, with its digest, and nothing that opens the cluster. Only the id, from
    /// somewhere else than the copy, tells the two apart.
    pub fn of(self, id: &str) -> Result<Copy> {
        match self.id.eq_ignore_ascii_case(id.trim()) {
            true => Ok(self),
            false => Err(
                "this is the CA of another cluster than --cluster names: do not keep it. The node that gave \
                          it may be in other hands",
            ),
        }
    }

    /// What `kithd verify-ca` says of it: nothing of a key but that it is there. `checked`: its id was asked of
    /// it ([`Copy::of`]).
    pub fn said(&self, checked: bool) -> String {
        let inside: Vec<&str> = self
            .kept
            .files()
            .map(|(name, _)| name)
            .filter(|name| name.ends_with(".key"))
            .collect();
        let ends = crate::backups::stamp(self.ends);
        let (year, month, day) = (&ends[..4], &ends[4..6], &ends[6..8]);
        let of = match checked {
            true => "the cluster named with --cluster",
            false => {
                "NOT CHECKED whether that is your cluster: name yours with --cluster ID (the SHA-256 of its ca.crt, which \
                 kith ca backup prints)"
            }
        };
        format!(
            "verified the CA of cluster {}\n{of}\nfrom {}, its certificate ends {year}-{month}-{day}\ninside: {}",
            self.id,
            self.node,
            inside.join(", ")
        )
    }
}

/// What stands in the way of a copy before the CA is read: the status and why.
fn hindered(
    shared: &Shared,
    caller: &Caller,
    name: &str,
    policy: &crate::policy::Policy,
) -> Option<(StatusCode, String)> {
    let state = shared.store.lock().expect("a handler panicked holding the store");
    let store = &state.store;
    // (Signed whatever the caller and the setting: at the local socket too, and where signing is open.)
    if *caller != Caller::Admin || !access_sign::by_admin() {
        let why = match access_sign::admin_keys_by_cluster(store).is_empty() {
            true => {
                "a copy of the CA's key is given on the admin's signature alone, and this cluster has no admin's \
                 key yet: set one with `kith admin key`"
            }
            false => "a copy of the CA's key is given on the admin's signature alone: this request has none that holds",
        };
        return Some((StatusCode::FORBIDDEN, why.into()));
    }
    // (Asked before the CA is read, and in words of its own: what the log says of it depends on which node leads.)
    let signed = access_sign::current();
    let signed = signed
        .as_ref()
        .and_then(|signed| kith_store::header(&signed.header).ok());
    if signed.is_none_or(|header| header.target != "*") {
        let why = "a copy of the CA's key has to be signed for every node (*), as its record is every node's to check";
        return Some((StatusCode::FORBIDDEN, why.into()));
    }
    let me = access_sign::me(shared);
    let holds = shared.cluster.as_ref().is_some_and(|cluster| cluster.ca.is_some());
    if !holds || name != me {
        let holder = store.list(Some("Node")).find(|node| {
            let status = node.status.as_ref();
            status.is_some_and(|status| status["ca"] == true)
        });
        let holder = holder.map_or("the node the cluster began on".to_string(), |node| {
            format!("node {}", node.metadata.name)
        });
        let why = format!("asked for the CA of {name}, and this is {me}: {holder} holds the CA, ask it directly");
        return Some((StatusCode::CONFLICT, why));
    }
    if let Some(why) = policy.refusal("caCopy") {
        return Some((StatusCode::FORBIDDEN, why));
    }
    let format = kith_store::format_of(store);
    (format < kith_store::FIELDS).then(|| {
        let why = format!(
            "a copy of the CA's key is recorded in store format {}, and this cluster's is {format}: update every \
             member first",
            kith_store::FIELDS
        );
        (StatusCode::CONFLICT, why)
    })
}

/// `POST /v1/ca/backup/NODE`, its body the recipient's public key: the digest and a sealed copy of the CA.
pub async fn export(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Param(name): Param<String>,
    body: Bytes,
) -> Response {
    let audit = shared.audit.clone();
    let refusal = |status: StatusCode, why: String| {
        audit.record(&caller, "ca-backup", vec![name.clone()], Err(why.clone()));
        (status, why).into_response()
    };
    if let Some((status, why)) = hindered(&shared, &caller, &name, &crate::policy::get()) {
        return refusal(status, why);
    }
    let recipient = (body.len() <= 96).then(|| serde_json::from_slice::<String>(&body).ok());
    let public = recipient.flatten().ok_or("expected the recipient public key");
    let (public, print) = match public.and_then(|key| recipient_key(&key)) {
        Ok(public) => match access_sign::recipient_print(&body) {
            Ok(print) => (public, print),
            Err(why) => return refusal(StatusCode::BAD_REQUEST, why),
        },
        Err(why) => return refusal(StatusCode::BAD_REQUEST, why.into()),
    };
    let Some(signer) = access_sign::current().and_then(|signed| access_sign::admin_key_of(&shared, &signed)) else {
        return refusal(StatusCode::CONFLICT, RETRY.1.into());
    };
    let Ok(permit) = EXPORT.try_acquire() else {
        return refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            "another backup is already in progress".into(),
        );
    };
    let (of, node) = (shared.clone(), name.clone());
    let sealed = tokio::task::spawn_blocking(move || {
        let cluster = of.cluster.as_ref().ok_or("this node is of no cluster")?;
        let kept = cluster.ca.as_ref().ok_or("this node does not hold the CA")?.kept()?;
        let (id, _) = kept.check()?;
        let sealed = public.seal(&mut OsRng, &clear(&id, &node, &kept));
        sealed.map_err(|_| "cannot encrypt the copy of the CA")
    });
    let bytes = match sealed.await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(why)) => return refusal(StatusCode::INTERNAL_SERVER_ERROR, why.into()),
        Err(_) => return refusal(StatusCode::INTERNAL_SERVER_ERROR, "could not make the copy".into()),
    };
    let digest = checksum(&bytes);
    // The record first. Only an answer that it is in the log, and was taken there, lets the file go.
    let record = Command::CaCopy {
        node: name.clone(),
        recipient: print.clone(),
        signer,
        digest: digest.clone(),
    };
    let answer = shared.submit_as(record.clone(), Some(&Caller::Admin)).await;
    if let Err((status, why)) = recorded(&shared, &record, answer.map(drop), crate::raft::PATIENCE).await {
        return refusal(
            status,
            format!("no copy was given, as its record is not known to be in the log: {why}"),
        );
    }
    if !audit.record_checked(&caller, "ca-backup", vec![name, print, digest.clone()], Ok(())) {
        let why = "no copy was given: it could not be written in the audit log";
        return (StatusCode::INTERNAL_SERVER_ERROR, why).into_response();
    }
    deliver(bytes, &digest, permit)
}

/// Is `record` in this node's own store? The leader's `answer` that it is in the log is that node's word, and one
/// that was taken can say so of an entry it never wrote, or wrote with another digest. So this node waits, `most`
/// at the longest, until it has applied the entry itself, as asked for: the digest is of this file alone.
async fn recorded(
    shared: &Shared,
    record: &Command,
    answer: std::result::Result<(), Error>,
    most: std::time::Duration,
) -> std::result::Result<(), (StatusCode, String)> {
    answer.map_err(|e| match e {
        Error::Io(_) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
        _ => (StatusCode::FORBIDDEN, e.to_string()),
    })?;
    let here = || {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        state.store.ca_copies().iter().rev().any(|copy| {
            matches!(record, Command::CaCopy { node, recipient, signer, digest }
                if *node == copy.node && *recipient == copy.recipient && *signer == copy.signer && *digest == copy.digest)
        })
    };
    let mut generation = shared.generation.subscribe();
    let applied = async {
        loop {
            generation.borrow_and_update();
            if here() {
                return true;
            }
            if generation.changed().await.is_err() {
                return false;
            }
        }
    };
    match tokio::time::timeout(most, applied).await {
        Ok(true) => Ok(()),
        _ => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "the leader says that it is, and this node has not seen it there".into(),
        )),
    }
}

/// What a node says of a record, on its console.
fn said(copy: &CaCopy) -> String {
    format!(
        "a sealed copy of the cluster CA's key may have left node {} (recipient {}, on the word of the admin's key {}, \
         SHA-256 {}). If you did not ask for it, whoever did can be this cluster: SECURITY.md, \"A copy of the CA's key\"",
        copy.node, copy.recipient, copy.signer, copy.digest
    )
}

/// Says each record of the store once, on this node's console and in its audit log: `told`, a file, says which
/// it said. So every control node has a trace of it, whichever gave the copy.
pub async fn tend(shared: Arc<Shared>, told: PathBuf, mut stopping: tokio::sync::watch::Receiver<bool>) {
    let mut generation = shared.generation.subscribe();
    let mut known = None;
    loop {
        generation.borrow_and_update();
        tell(&shared, &told, &mut known, &mut |line| eprintln!("kithd: {line}"));
        tokio::select! {
            changed = generation.changed() => if changed.is_err() { return },
            _ = stopping.wait_for(|stop| *stop) => return,
        }
    }
}

/// Which records these are: how many, and the SHA-256 of them all.
fn print_of(copies: &[CaCopy]) -> String {
    let all = serde_json::to_vec(copies).expect("a record is plain JSON");
    format!("{} {}", copies.len(), checksum(&all))
}

/// `known`: how many records there were when this was last asked, and the last of them (it is asked at every
/// change of the store, so no file is read for one that changed none).
fn tell(shared: &Shared, told: &Path, known: &mut Option<(usize, Option<CaCopy>)>, say: &mut dyn FnMut(String)) {
    let copies = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let copies = state.store.ca_copies();
        if known
            .as_ref()
            .is_some_and(|(count, last)| *count == copies.len() && last.as_ref() == copies.last())
        {
            return;
        }
        copies.to_vec()
    };
    *known = Some((copies.len(), copies.last().cloned()));
    let text = fs::read_to_string(told).ok();
    if copies.is_empty() && text.is_none() {
        return;
    }
    // Only those that the file names in full are passed over: a count alone, of a file from before the store was
    // put back or another's, would keep quiet about a copy nobody was told of.
    let said_before = text.and_then(|text| {
        let count = text.split(' ').next()?.parse::<usize>().ok()?;
        (print_of(copies.get(..count)?) == text.trim()).then_some(count)
    });
    for copy in &copies[said_before.unwrap_or(0)..] {
        say(said(copy));
        let what = vec![
            format!("Node/{}", copy.node),
            copy.recipient.clone(),
            copy.digest.clone(),
            copy.signer.clone(),
        ];
        shared.audit.record(&Caller::Admin, "ca-copy", what, Ok(()));
    }
    if said_before != Some(copies.len())
        && let Err(e) = crate::pki::write_whole(told, print_of(&copies).as_bytes())
    {
        say(format!(
            "{}: {e}: the copies of the CA's key are said again at the next start",
            told.display()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::Ca;

    struct Made {
        dir: Scratch,
        ca: Ca,
        id: String,
        recipient: String,
        clear: Zeroizing<Vec<u8>>,
    }

    fn made() -> Made {
        let dir = Scratch::new().unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir.0.join("pki"));
        ca.lan(&[]).unwrap();
        ca.lan_root_when(true).unwrap();
        let id = crate::pki::fingerprint(&ca.cert).unwrap();
        let recipient = generate(&dir.0.join("recovery")).unwrap();
        let clear = clear(&id, "elm", &ca.kept().unwrap());
        Made {
            dir,
            ca,
            id,
            recipient,
            clear,
        }
    }

    impl Made {
        /// `text` sealed and written to a file: the file, and its digest.
        fn sealed(&self, text: &[u8]) -> (PathBuf, String) {
            let sealed = recipient_key(&self.recipient).unwrap().seal(&mut OsRng, text).unwrap();
            let path = self.dir.0.join("copy");
            fs::write(&path, &sealed).unwrap();
            (path, checksum(&sealed))
        }

        fn refused(&self, text: &[u8]) -> &'static str {
            let (path, digest) = self.sealed(text);
            Copy::open(&path, &self.dir.0.join("recovery"), &digest)
                .err()
                .expect("refused")
        }
    }

    #[test]
    fn a_ca_copy_opens_for_its_recipient_alone_and_says_what_is_inside() {
        let made = made();
        let (path, digest) = made.sealed(&made.clear);
        let key = made.dir.0.join("recovery");
        let sealed = fs::read(&path).unwrap();
        let secret = fs::read_to_string(made.dir.0.join("pki/lan.key")).unwrap();
        let secret = secret.lines().nth(1).unwrap();
        assert!(made.clear.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

        let copy = Copy::open(&path, &key, &digest).unwrap();
        assert_eq!((copy.id.as_str(), copy.node.as_str()), (made.id.as_str(), "elm"));
        // The cluster's id from elsewhere tells its CA from one that somebody made up.
        assert!(copy.said(false).contains("NOT CHECKED"));
        let foreign = crate::pki::fingerprint(&Ca::create().unwrap().cert).unwrap();
        for other in [foreign.as_str(), "", &made.id[1..]] {
            let copy = Copy::open(&path, &key, &digest).unwrap();
            assert!(
                copy.of(other).is_err_and(|why| why.contains("another cluster")),
                "{other}"
            );
        }
        let copy = copy.of(&made.id).unwrap();
        let said = copy.said(true);
        assert!(!said.contains("NOT CHECKED"), "{said}");
        assert!(
            said.contains(&made.id) && said.contains("inside: ca.key, lan.key, lan-ca.key"),
            "{said}"
        );
        let year = crate::backups::stamp(copy.ends)[..4].to_string();
        assert!(said.contains(&format!("ends {year}-01-01")), "{said}");
        for (name, text) in copy.kept.files().filter(|(name, _)| name.ends_with(".key")) {
            assert!(!said.contains(text.lines().nth(1).unwrap()), "{name} is said");
        }
        // The same CA: what the copy signs, a node of the old one takes.
        let (_, again) = copy.kept.found(&made.dir.0.join("new"), "omega", None).unwrap();
        assert_eq!(crate::pki::fingerprint(&again.cert).unwrap(), made.id);

        let other = made.dir.0.join("other");
        generate(&other).unwrap();
        assert!(Copy::open(&path, &other, &digest).is_err());
        assert!(Copy::open(&path, &key, &checksum(b"another")).is_err());
        for at in [0, 40, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            fs::write(&path, &changed).unwrap();
            assert!(Copy::open(&path, &key, &digest).is_err());
            // Even where the digest is made to fit it.
            assert!(Copy::open(&path, &key, &checksum(&changed)).is_err());
        }
    }

    #[test]
    fn a_ca_copy_that_is_not_whole_or_not_its_clusters_is_refused() {
        let made = made();
        let text = std::str::from_utf8(&made.clear).unwrap();
        let other = Ca::create().unwrap();
        let id = crate::pki::fingerprint(&other.cert).unwrap();
        let kept = made.ca.kept().unwrap();
        assert!(
            made.refused(&clear(&id, "elm", &kept))
                .contains("not that of the cluster")
        );
        // Another cluster's certificate beside this one's key.
        let mut foreign = Kept::default();
        for (name, text) in kept.files() {
            let text = if name == "ca.crt" { other.cert.as_str() } else { text };
            foreign.add(name, Zeroizing::new(text.to_string())).unwrap();
        }
        assert!(
            made.refused(&clear(&id, "elm", &foreign))
                .contains("not its certificate's")
        );
        assert!(
            made.refused(text.replacen("ca 1", "ca 2", 1).as_bytes())
                .contains("newer")
        );
        for wrong in [
            text[..text.len() - 1].to_string(),
            format!("{text}more"),
            format!("{text}ca.key 0\n"),
            text.replacen("\nelm\n", "\nElm/..\n", 1),
            text.replacen("lan.key ", "lan.kex ", 1),
            text.replacen("lan.key ", "lan.key 9", 1),
            text.replacen("lan.key ", "lan.key -", 1),
            String::new(),
        ] {
            made.refused(wrong.as_bytes());
        }
    }

    #[test]
    fn neither_copy_is_taken_for_the_other() {
        let made = made();
        assert!(made.refused(b"kith store 1\nid\nelm\n{}").contains("verify-store"));
        let (path, digest) = made.sealed(&made.clear);
        let key = made.dir.0.join("recovery");
        assert!(inspect(&path, &key, &digest).is_err_and(|why| why.contains("verify-ca")));
        let words = |digest: &str| {
            [
                "kithd",
                "verify-ca",
                path.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
                "--sha256",
                digest,
            ]
            .map(String::from)
        };
        let code = |args: &[String]| format!("{:?}", offline(args).expect("one of its commands"));
        assert_eq!(code(&words(&digest)), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_ne!(code(&words("0")), format!("{:?}", std::process::ExitCode::SUCCESS));
        let of = |id: &str| [words(&digest).to_vec(), vec!["--cluster".into(), id.into()]].concat();
        assert_eq!(code(&of(&made.id)), format!("{:?}", std::process::ExitCode::SUCCESS));
        for wrong in ["0".repeat(64), String::new()] {
            assert_ne!(code(&of(&wrong)), format!("{:?}", std::process::ExitCode::SUCCESS));
        }
        assert_ne!(
            code(&of(&made.id)[..8]),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        assert_ne!(
            code(&words(&digest)[..3]),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
    }

    async fn node(dir: &Path) -> Arc<Shared> {
        crate::replica(None, dir, std::time::Duration::from_secs(300))
            .await
            .unwrap()
    }

    fn record(n: u8) -> CaCopy {
        CaCopy {
            at: 7,
            entry: 9,
            node: "elm".into(),
            recipient: format!("{n:016x}"),
            signer: "ab".repeat(32),
            digest: format!("{n:064x}"),
        }
    }

    /// Each record is said once by a node, and once more by none of its later starts.
    #[tokio::test]
    async fn a_node_says_each_record_once() {
        let dir = crate::scratch::Scratch::new("kithd-ca-told");
        let shared = node(&dir).await;
        let told = dir.join("told");
        let copied = |n| shared.store.lock().unwrap().store.ca_copied(record(n)).unwrap();
        let run = |known: &mut Option<_>| {
            let mut lines = Vec::new();
            tell(&shared, &told, known, &mut |line| lines.push(line));
            lines
        };
        let mut known = None;
        assert!(run(&mut known).is_empty() && !told.exists());
        copied(1);
        let lines = run(&mut known);
        assert!(
            lines.len() == 1 && lines[0].contains("may have left node elm"),
            "{lines:?}"
        );
        assert!(run(&mut known).is_empty());
        copied(2);
        // (A start: what was said before it is in the file.)
        let lines = run(&mut None);
        assert!(
            lines.len() == 1 && lines[0].contains(&format!("{:016x}", 2)),
            "{lines:?}"
        );
        assert!(run(&mut None).is_empty());
        let audit = shared.audit.tail(10).unwrap();
        let ours = audit.iter().filter(|entry| entry["verb"] == "ca-copy");
        assert_eq!(ours.count(), 2);
    }

    /// A file of another book, or one that cannot be read, keeps quiet about nothing.
    #[tokio::test]
    async fn a_stale_note_of_what_was_said_hides_no_record() {
        let dir = crate::scratch::Scratch::new("kithd-ca-stale");
        let shared = node(&dir).await;
        let told = dir.join("told");
        let run = || {
            let mut lines = Vec::new();
            tell(&shared, &told, &mut None, &mut |line| lines.push(line));
            lines.len()
        };
        let another = [record(8), record(9)];
        // The store was put back to a time before the copies it speaks of: it is not kept for the next ones.
        fs::write(&told, print_of(&another)).unwrap();
        assert_eq!(run(), 0);
        assert_eq!(fs::read_to_string(&told).unwrap(), print_of(&[]));
        for n in [1, 2] {
            shared.store.lock().unwrap().store.ca_copied(record(n)).unwrap();
        }
        for stale in [
            print_of(&another),
            print_of(&another[..1]),
            "2".into(),
            "1\n".into(),
            format!("2 {}", "0".repeat(64)),
            format!("7 {}", "0".repeat(64)),
            String::new(),
            "none".into(),
        ] {
            fs::write(&told, &stale).unwrap();
            assert_eq!((run(), run()), (2, 0), "{stale:?}");
        }
        fs::write(&told, [0xff_u8, 0xfe]).unwrap();
        assert_eq!((run(), run()), (2, 0));
        fs::write(&told, print_of(&[record(1)])).unwrap();
        assert_eq!(run(), 1);
    }

    /// The leader's Ok is not enough: the entry has to be in this node's own store, and be the one asked for.
    #[tokio::test]
    async fn a_copy_waits_for_its_record_in_this_nodes_own_store() {
        let dir = crate::scratch::Scratch::new("kithd-ca-recorded");
        let shared = node(&dir).await;
        let CaCopy {
            node,
            recipient,
            signer,
            digest,
            ..
        } = record(1);
        let asked = Command::CaCopy {
            node,
            recipient,
            signer,
            digest,
        };
        let soon = std::time::Duration::from_millis(200);
        let ok = || recorded(&shared, &asked, Ok(()), soon);
        let (status, why) = ok().await.unwrap_err();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(why.contains("this node has not seen it"), "{why}");
        // One that the leader wrote otherwise is another copy's.
        type Change = fn(&mut CaCopy);
        let changes: [Change; 4] = [
            |copy| copy.node = "oak".into(),
            |copy| copy.recipient = "0".repeat(16),
            |copy| copy.signer = "cd".repeat(32),
            |copy| copy.digest = "0".repeat(64),
        ];
        for change in changes {
            let mut other = record(1);
            change(&mut other);
            shared.store.lock().unwrap().store.ca_copied(other).unwrap();
            assert!(ok().await.is_err());
        }
        // It comes while this node waits.
        let long = std::time::Duration::from_secs(20);
        let comes = async {
            tokio::time::sleep(soon).await;
            shared.store.lock().unwrap().store.ca_copied(record(1)).unwrap();
            shared.generation.send_modify(|at| *at += 1);
        };
        let (seen, ()) = tokio::join!(recorded(&shared, &asked, Ok(()), long), comes);
        seen.unwrap();
        // And a refusal is one, whatever the store has.
        let no = recorded(&shared, &asked, Err(Error::Invalid("refused".into())), long).await;
        assert_eq!(no.unwrap_err().0, StatusCode::FORBIDDEN);
        let no = recorded(&shared, &asked, Err(Error::Io("no leader".into())), long).await;
        assert_eq!(no.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
    }
}

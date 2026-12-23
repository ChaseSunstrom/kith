//! What the console's touch tests share: a node enrolled with two scripted security keys, and
//! the keys the console finds plugged in.

use crate::crypt::*;
use crate::fido2::frame::Device;
use crate::fido2::{flow, frame};
use crate::fido2_test::auth::Key;

pub const STATE: [u8; 64] = [5; 64];
pub const PASS: &str = "correct horse battery";
pub type Plugged = Box<dyn Device + Send>;

/// A node that opens by a passphrase, or by either of two keys (made as `kith` makes them).
pub fn enrolled() -> (Record, Key, Key) {
    let (mut a, mut b) = (Key::new(), Key::new());
    b.seed = 2;
    let mut lines = Vec::new();
    for key in [&mut a, &mut b] {
        let cid = frame::init(key, [1; 8]).unwrap().cid;
        let id = flow::make_credential(key, cid, flow::RP_ID, &[]).unwrap();
        let salt: [u8; 32] = random();
        let secret = flow::get_assertion(key, cid, flow::RP_ID, &id, &salt).unwrap();
        lines.push((id, salt.to_vec(), secret.to_vec()));
    }
    let new = [
        (&lines[0].0[..], &lines[0].1[..], &lines[0].2[..]),
        (&lines[1].0[..], &lines[1].1[..], &lines[1].2[..]),
    ];
    let record = Record {
        secret: vec![7; 32],
        recovery: wrap(&[1; 16], &STATE),
        pass: Pass::new(PASS, &STATE, (64, 1)),
        ..Record::default()
    };
    (record.with_fido2(&STATE, &new).unwrap(), a, b)
}

/// A key this node was never enrolled with.
pub fn stranger() -> Key {
    let mut key = Key::new();
    key.seed = 3;
    key
}

/// Each of `keys` handed out once, as a key is when it is plugged in.
pub fn once(keys: Vec<Plugged>) -> impl FnMut() -> Vec<Plugged> + Send {
    let mut slot = Some(keys);
    move || slot.take().unwrap_or_default()
}

pub fn touch(
    record: &Record,
    mut plugged: impl FnMut() -> Vec<Plugged> + Send + 'static,
) -> Option<Arc<std::sync::Mutex<Touch>>> {
    Some(Arc::new(std::sync::Mutex::new(Touch {
        lines: record.fido2.clone(),
        plugged: Box::new(move |_| {
            let keys = plugged();
            keys.into_iter()
                .enumerate()
                .map(|(n, key)| (format!("key{n}"), key))
                .collect()
        }),
        present: Box::new(|| ()),
        retry: Vec::new(),
    })))
}

/// `touched`, with nothing to stop it.
pub fn touch_once(touch: &mut Touch) -> Option<Typed> {
    touched(touch, &std::sync::atomic::AtomicBool::new(false))
}

/// A key that waits for `release` (a message, or its sender dropped) before it answers, as
/// one waiting for a touch does; `started` is sent when it is first read, so a test goes
/// on when the key is waiting, not after a time. Gives up after ten seconds.
pub struct Gate {
    pub key: Plugged,
    pub started: std::sync::mpsc::Sender<()>,
    pub release: std::sync::mpsc::Receiver<()>,
    pub open: bool,
}

impl Device for Gate {
    fn write(&mut self, report: &[u8; frame::REPORT]) -> std::io::Result<()> {
        self.key.write(report)
    }
    fn read(&mut self) -> std::io::Result<Vec<u8>> {
        if !std::mem::replace(&mut self.open, true) {
            let _ = self.started.send(());
            let _ = self.release.recv_timeout(Duration::from_secs(10));
        }
        self.key.read()
    }
}

/// A `Gate` round `key`: the key, when it is first read, and what lets it go.
pub fn gated(key: Key) -> (Plugged, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let ((started, waiting), (release, go)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
    let gate = Gate {
        key: Box::new(key),
        started,
        release: go,
        open: false,
    };
    (Box::new(gate), waiting, release)
}

pub fn keyboard(lines: &[&str]) -> (std::sync::mpsc::Sender<String>, std::sync::mpsc::Receiver<String>) {
    let (type_it, typed) = std::sync::mpsc::channel();
    for line in lines {
        type_it.send(line.to_string()).unwrap();
    }
    (type_it, typed)
}

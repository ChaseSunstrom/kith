//! After a duress code no security key opens the state: not one found later, not one being
//! tried, and not one the record keeps.

use super::touch_fixture::*;
use crate::crypt::*;
use crate::fido2_test::auth::Key;

/// `enrolled()`, with a duress code that was made for it: the code typed, as it is shown.
fn with_duress() -> (Record, String, Key, Key) {
    use ring::signature::KeyPair;
    let (record, a, b) = enrolled();
    let code: [u8; 16] = random();
    let public = duress_key(&code).public_key().as_ref().to_vec();
    (
        Record {
            duress: Some(public),
            ..record
        },
        shown(&code),
        a,
        b,
    )
}

#[tokio::test(start_paused = true)]
async fn a_duress_code_leaves_no_key_to_look_for() {
    let (record, duress, a, _) = with_duress();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = asked.clone();
    let mut keys = once(vec![Box::new(a) as Plugged]);
    let touch = touch(&record, move || {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        keys()
    });
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let (told, _) = tokio::sync::watch::channel(None);
    let (_open, lines) = keyboard(&[&duress]);
    let waiting = console(record, lines, &say, &|| true, &told, None, touch);
    assert!(tokio::time::timeout(Duration::from_secs(60), waiting).await.is_err());
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no key was looked for"
    );
    assert_eq!(*said.borrow(), [WRONG], "the code is answered as a wrong line");
    assert!(told.borrow().is_some());
}

/// (Real time, no margins: the code is typed once the key is waiting for its touch, and the key is
/// touched once the console has acted on the code, which it says by erasing the record. A
/// key in flight holds the paused clock still, so this one runs on the real one: two seconds.)
#[tokio::test]
async fn a_key_touched_after_a_duress_code_opens_nothing() {
    let (record, duress, a, _) = with_duress();
    let (gated, waiting_key, release) = gated(a);
    let touch = touch(&record, once(vec![gated]));
    let (say_it, said) = std::sync::mpsc::channel();
    let say = move |line: &str| {
        let _ = say_it.send(line.to_string());
    };
    let (told, _) = tokio::sync::watch::channel(None);
    let (type_it, lines) = keyboard(&[]);
    let (erased, erasing) = std::sync::mpsc::channel();
    let typing = std::thread::spawn(move || {
        waiting_key.recv_timeout(Duration::from_secs(10)).unwrap();
        type_it.send(duress).unwrap();
        erasing.recv_timeout(Duration::from_secs(10)).unwrap();
        release.send(()).unwrap();
        type_it
    });
    let erase = || {
        let _ = erased.send(());
        true
    };
    let waiting = console(record, lines, &say, &erase, &told, None, touch);
    // The code is answered, and so is the key (as a wrong line is): nothing opened.
    let heard = async {
        let mut heard = Vec::new();
        while heard.len() < 2 {
            heard.extend(said.try_iter());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        heard
    };
    let heard = tokio::select! {
        opened = waiting => panic!("opened: {opened:?}"),
        heard = tokio::time::timeout(Duration::from_secs(20), heard) => heard.expect("two answers"),
    };
    let _kept = typing.join().unwrap();
    assert!(told.borrow().is_some());
    assert_eq!(heard, [WRONG, WRONG]);
}

#[test]
fn a_shut_node_keeps_no_key() {
    let (record, ..) = with_duress();
    assert!(!record.fido2.is_empty());
    for seal in [false, true] {
        assert!(ways_left(&record, seal, true).fido2.is_empty());
    }
}

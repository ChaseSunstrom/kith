//! A security key touched at the console opens the state, as a typed line does, and one that
//! is not this node's is refused like a wrong line (docs/adr-fido2.md section 6).

use super::touch_fixture::*;
use crate::crypt::*;

#[test]
fn each_enrolled_key_opens_the_state_through_its_line() {
    let (record, a, b) = enrolled();
    for key in [a, b] {
        let touch = touch(&record, once(vec![Box::new(key)])).unwrap();
        let opened = touch_once(&mut touch.lock().unwrap());
        assert!(matches!(opened, Some(Typed::Opens(key, By::Key)) if *key == STATE));
        // (And handed out once: nothing is plugged in the next time.)
        assert!(touch_once(&mut touch.lock().unwrap()).is_none());
    }
}

/// A key that says nothing.
struct Dead;
impl crate::fido2::frame::Device for Dead {
    fn write(&mut self, _: &[u8; crate::fido2::frame::REPORT]) -> std::io::Result<()> {
        Ok(())
    }
    fn read(&mut self) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::TimedOut.into())
    }
}

#[test]
fn a_key_that_timed_out_is_handed_out_again_after_the_gap() {
    let (record, ..) = enrolled();
    let asked = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
    let log = Arc::clone(&asked);
    let mut dead = Some(Box::new(Dead) as Plugged);
    let mut touch = Touch {
        lines: record.fido2.clone(),
        plugged: Box::new(move |again| {
            log.lock().unwrap().push(again.to_vec());
            dead.take()
                .map(|key| vec![("hidraw9".to_string(), key)])
                .unwrap_or_default()
        }),
        present: Box::new(|| ()),
        retry: Vec::new(),
    };
    // A key that says nothing is a key that was tried, and is said of.
    assert!(matches!(touch_once(&mut touch), Some(Typed::Wrong)));
    assert_eq!(touch.retry.len(), 1);
    // Not asked for again at once, and then, after the gap, it is.
    assert!(touch_once(&mut touch).is_none());
    touch.retry[0].1 = std::time::Instant::now().checked_sub(RETRY_GAP).unwrap();
    assert!(touch_once(&mut touch).is_none());
    assert!(touch.retry.is_empty());
    let none = Vec::<String>::new();
    assert_eq!(
        *asked.lock().unwrap(),
        [none.clone(), none, vec!["hidraw9".to_string()]]
    );
}

#[test]
fn each_find_of_keys_says_somebody_is_there_and_no_find_does_not() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (record, a, _) = enrolled();
    let said = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&said);
    let touch = touch(&record, once(vec![Box::new(a)])).unwrap();
    touch.lock().unwrap().present = Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
    });
    assert!(touch_once(&mut touch.lock().unwrap()).is_some());
    assert_eq!(said.load(Ordering::SeqCst), 1);
    assert!(touch_once(&mut touch.lock().unwrap()).is_none());
    assert_eq!(said.load(Ordering::SeqCst), 1, "no key, nobody there");
}

#[test]
fn a_key_is_let_go_of_when_the_console_is_done_with_it() {
    let (record, a, _) = enrolled();
    let touch = touch(&record, once(vec![Box::new(a)])).unwrap();
    let stopped = std::sync::atomic::AtomicBool::new(true);
    assert!(touched(&mut touch.lock().unwrap(), &stopped).is_none());
    assert!(
        touch.lock().unwrap().retry.is_empty(),
        "a key let go of is not tried again"
    );
}

#[test]
fn a_key_that_wants_its_pin_is_not_tried_again() {
    let running = std::sync::atomic::AtomicBool::new(false);
    let said = "the key answered status 0x36 (PIN_REQUIRED)";
    assert!(!unusable("hidraw0", said, &running));
    assert!(unusable("hidraw0", "reading from the key: timed out", &running));
    assert!(unusable(
        "hidraw0",
        "the key answered status 0x2f (USER_ACTION_TIMEOUT)",
        &running
    ));
    assert!(!unusable("hidraw0", "a report of 3 bytes: 64 expected", &running));
    let stopped = std::sync::atomic::AtomicBool::new(true);
    assert!(!unusable("hidraw0", "reading from the key: timed out", &stopped));
}

#[test]
fn a_key_that_is_not_enrolled_opens_nothing() {
    let (record, ..) = enrolled();
    let touch = touch(&record, once(vec![Box::new(stranger())])).unwrap();
    assert!(matches!(touch_once(&mut touch.lock().unwrap()), Some(Typed::Wrong)));
    // None plugged in: nothing to say.
    let none = super::touch_fixture::touch(&record, Vec::new).unwrap();
    assert!(touch_once(&mut none.lock().unwrap()).is_none());
    // A node with no fido2 lines looks for no key.
    assert!(touch_of(&Record::default()).is_none());
}

#[tokio::test(start_paused = true)]
async fn the_console_is_opened_by_the_key() {
    let (record, _, b) = enrolled();
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let (told, _) = tokio::sync::watch::channel(None);
    let (_open, lines) = keyboard(&[]);
    let touch = touch(&record, once(vec![Box::new(b)]));
    let opened = console(record, lines, &say, &|| true, &told, None, touch).await;
    assert_eq!(opened, (STATE.to_vec(), By::Key));
    assert!(said.borrow().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_key_not_enrolled_is_refused_after_the_delay_of_a_wrong_passphrase() {
    let (record, ..) = enrolled();
    let began = tokio::time::Instant::now();
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push((began.elapsed(), line.to_string()));
    let (told, _) = tokio::sync::watch::channel(None);
    // A wrong passphrase, typed as the stranger's key is found.
    let (_open, lines) = keyboard(&["correct horse batterz"]);
    let touch = touch(&record, once(vec![Box::new(stranger())]));
    let waiting = console(record, lines, &say, &|| true, &told, None, touch);
    assert!(tokio::time::timeout(Duration::from_secs(60), waiting).await.is_err());
    // Both answered ANSWER after they were found, in the same words; the key once.
    let both: Vec<(Duration, String)> = (1..=2).map(|_| (ANSWER, WRONG.to_string())).collect();
    assert_eq!(*said.borrow(), both);
}

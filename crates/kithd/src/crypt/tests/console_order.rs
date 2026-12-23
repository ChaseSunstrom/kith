//! The console tries what is typed before a key, and a key that is not there, or that waits,
//! holds nothing up.

use super::touch_fixture::*;
use crate::crypt::*;

#[tokio::test(start_paused = true)]
async fn the_passphrase_is_tried_before_the_key() {
    let (record, a, _) = enrolled();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = asked.clone();
    let mut keys = once(vec![Box::new(a) as Plugged]);
    let touch = touch(&record, move || {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        keys()
    });
    let (told, _) = tokio::sync::watch::channel(None);
    let (_open, lines) = keyboard(&["correct horse battery"]);
    let opened = console(record, lines, &|_: &str| (), &|| true, &told, None, touch).await;
    assert_eq!(opened, (STATE.to_vec(), By::Owner));
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no key was looked for"
    );
}

#[tokio::test(start_paused = true)]
async fn a_wrong_line_then_the_key() {
    let (record, a, _) = enrolled();
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let (told, _) = tokio::sync::watch::channel(None);
    let (_open, lines) = keyboard(&["correct horse batterz"]);
    let touch = touch(&record, once(vec![Box::new(a)]));
    let opened = console(record, lines, &say, &|| true, &told, None, touch).await;
    assert_eq!(opened, (STATE.to_vec(), By::Key));
    assert!(said.borrow().is_empty(), "the key opened before the line was answered");
}

#[tokio::test(start_paused = true)]
async fn a_missing_key_does_not_stall_a_passphrase() {
    let (record, ..) = enrolled();
    let looked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = looked.clone();
    let touch = touch(&record, move || {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Vec::new()
    });
    let (told, _) = tokio::sync::watch::channel(None);
    let (type_it, lines) = keyboard(&[]);
    let later = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        type_it.send(PASS.to_string()).unwrap();
        std::future::pending::<()>().await
    };
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let opened = tokio::select! {
        opened = console(record, lines, &say, &|| true, &told, None, touch) => opened,
        () = later => unreachable!(),
    };
    assert_eq!(opened, (STATE.to_vec(), By::Owner));
    assert!(said.borrow().is_empty(), "a missing key is not answered");
    assert!(
        looked.load(std::sync::atomic::Ordering::SeqCst) >= 3,
        "looked for each second"
    );
}

/// (Real time, no margins: the passphrase is typed once the key is waiting for its touch, which
/// is not given until the console has opened.)
#[tokio::test]
async fn a_key_waiting_for_its_touch_does_not_hold_a_passphrase() {
    let (record, a, _) = enrolled();
    let (gated, waiting, _release) = gated(a);
    let touch = touch(&record, once(vec![gated]));
    let (told, _) = tokio::sync::watch::channel(None);
    let (type_it, lines) = keyboard(&[]);
    let typing = std::thread::spawn(move || {
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        type_it.send(PASS.to_string()).unwrap();
    });
    let opened = console(record, lines, &|_: &str| (), &|| true, &told, None, touch).await;
    typing.join().unwrap();
    assert_eq!(opened, (STATE.to_vec(), By::Owner));
}

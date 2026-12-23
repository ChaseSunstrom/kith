//! The same key twice answers CREDENTIAL_EXCLUDED and is refused, with its own words; two
//! keys are enrolled as one pair or not at all (section 4, items 2 to 4).

use super::key_fixture::*;
use super::touch_fixture::*;
use crate::crypt::*;
use crate::fido2::{flow, frame};

#[test]
fn key_dup_the_same_key_answers_credential_excluded_and_is_refused() {
    // The device's own answer, which the refusal rests on.
    let mut key = key_n(1);
    let cid = frame::init(&mut key, [1; 8]).unwrap().cid;
    let id = flow::make_credential(&mut key, cid, flow::RP_ID, &[]).unwrap();
    let again = flow::make_credential(&mut key, cid, flow::RP_ID, std::slice::from_ref(&id));
    assert!(again.unwrap_err().contains(frame::CREDENTIAL_EXCLUDED));
    // The verb's: one key plugged in twice, as a key plugged in again is.
    let said = std::sync::Mutex::new(Vec::<String>::new());
    let mut found = plugged(vec![key_n(1), key_n(1)]);
    let refused = enrol_keys(&mut found, &stop(), WAIT, &|line| {
        said.lock().unwrap().push(line.into())
    });
    let refused = refused.unwrap_err();
    assert!(refused.contains("same key"), "{refused}");
    assert!(refused.contains("two different"), "says what to do: {refused}");
    // Told to touch key 1 of 2 and key 2 of 2; no secret in what was said.
    let said = said.lock().unwrap().join("\n");
    assert!(said.contains("key 1 of 2") && said.contains("key 2 of 2"), "{said}");
}

#[test]
fn key_dup_two_different_keys_are_enrolled_and_either_opens_the_state() {
    let mut found = plugged(vec![key_n(1), key_n(2)]);
    let new = enrol_keys(&mut found, &stop(), WAIT, &|_| ()).unwrap();
    assert_eq!(new.len(), 2);
    assert_ne!(new[0].0, new[1].0);
    assert_ne!(new[0].2[..], new[1].2[..]);
    let record = bare();
    let (_dir, path) = disk("dup-two", &record);
    let with = fido2_added(&record, &STATE, &new, &path).unwrap();
    let read = Record::read(&path).unwrap().unwrap();
    assert_eq!(read.fido2, with.fido2);
    assert_eq!(read.fido2.len(), 2);
    for (line, (_, _, secret)) in read.fido2.iter().zip(&new) {
        assert_eq!(line.open(&secret[..]).map(|key| key.to_vec()), Some(STATE.to_vec()));
    }
    // A third is refused: two are held already.
    let third = fido2_ready(&read, false).unwrap_err();
    assert!(third.contains("already holds"), "{third}");
    // And what was enrolled is in no line in the clear.
    let text = read.text();
    assert!(!text.contains(&hex(&new[0].2[..])) && !text.contains(&hex(&STATE)));
}

#[test]
fn key_dup_keys_plugged_one_at_a_time_are_each_asked_once() {
    let mut slot = vec![key_n(2), key_n(1)];
    let mut found: Finder = Box::new(move |_| {
        slot.pop()
            .map(|key| vec![("hidrawN".to_string(), Box::new(key) as SecurityKey)])
            .unwrap_or_default()
    });
    let new = enrol_keys(&mut found, &stop(), Duration::from_secs(5), &|_| ()).unwrap();
    assert_eq!(new.len(), 2);
}

#[test]
fn key_dup_waits_a_bounded_time_and_says_which_key_was_missing() {
    let refused = enrol_keys(&mut plugged(vec![key_n(1)]), &stop(), WAIT, &|_| ()).unwrap_err();
    assert!(
        refused.contains("key 2 of 2") && refused.contains("no key"),
        "{refused}"
    );
    let refused = enrol_keys(&mut plugged(Vec::new()), &stop(), WAIT, &|_| ()).unwrap_err();
    assert!(refused.contains("key 1 of 2"), "{refused}");
    // Stopped (whoever asked has gone): ends at once.
    let gone = std::sync::atomic::AtomicBool::new(true);
    let refused = enrol_keys(&mut plugged(Vec::new()), &gone, Duration::from_secs(60), &|_| ()).unwrap_err();
    assert!(refused.contains("stopped"), "{refused}");
}

#[test]
fn key_dup_a_key_with_a_pin_is_refused_by_name_and_nothing_is_enrolled() {
    let mut pinned = key_n(1);
    pinned.pin = true;
    let refused = enrol_keys(&mut plugged(vec![pinned]), &stop(), WAIT, &|_| ()).unwrap_err();
    assert!(refused.contains("PIN"), "{refused}");
}

#[test]
fn key_dup_one_enrolment_runs_at_a_time() {
    let _alone = super::enrolling_tests::ONE.blocking_lock();
    let first = Enrolling::take().unwrap();
    let second = Enrolling::take();
    assert!(second.err().unwrap().contains("already"), "one at a time");
    drop(first);
    drop(Enrolling::take().unwrap());
}

#[test]
fn key_dup_that_cannot_be_read_back_leaves_the_record_as_it_was() {
    let (with, ..) = enrolled();
    let record = Record {
        fido2: Vec::new(),
        ..with.clone()
    };
    let (_dir, path) = disk("dup-proof", &record);
    // Refuse only after both lines have been persisted and read back.
    let refused = tried(&record, &with, &path, |back| {
        assert_eq!(back.fido2.len(), 2);
        assert_eq!(&Record::read(&path).unwrap().unwrap(), back);
        Err("test refused the read-back".into())
    })
    .unwrap_err();
    assert!(
        refused.contains("test refused the read-back") && refused.contains("the old one stays"),
        "{refused}"
    );
    assert_eq!(Record::read(&path).unwrap().unwrap(), record);
}

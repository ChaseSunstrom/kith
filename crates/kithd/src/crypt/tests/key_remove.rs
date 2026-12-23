//! `remove` takes every fido2 line of the record and no other; the verb asks for none or two,
//! never one (section 4, item 6), and a record that holds a lone line gives it up whole; the
//! state's key is not rotated, and the answer says so (section 8).

use super::key_fixture::*;
use super::touch_fixture::*;
use crate::crypt::*;

#[test]
fn key_remove_takes_both_lines_and_every_other_line_stays() {
    let (record, ..) = enrolled();
    let held = Record { seen: true, ..record };
    assert_eq!(held.fido2.len(), 2);
    let (_dir, path) = disk("remove", &held);
    let gone = fido2_removed(&held, &path).unwrap();
    let read = Record::read(&path).unwrap().unwrap();
    assert!(gone.fido2.is_empty() && read.fido2.is_empty());
    assert_eq!(
        read,
        Record {
            fido2: Vec::new(),
            ..held.clone()
        }
    );
    // The state's key is the same one: the passphrase line still opens it.
    let pass = read.pass.as_ref().unwrap();
    assert_eq!(pass.open(PASS).map(|key| key.to_vec()), Some(STATE.to_vec()));
}

#[test]
fn key_remove_asked_for_one_key_is_refused_and_a_lone_line_goes_whole() {
    // The verb's body says how many keys: 2 enrol, 0 remove, and nothing between or above.
    assert_eq!(fido2_asked(2), Ok(true));
    assert_eq!(fido2_asked(0), Ok(false));
    for keys in [1, 3, 4, u64::MAX] {
        let refused = fido2_asked(keys).unwrap_err();
        assert!(refused.contains("two keys") || refused.contains("2 keys"), "{refused}");
    }
    // And a record that holds one line (an older node's) gives up that one with the rest:
    // never one line of a key left, and never a lone key in a record that held two.
    let (held, ..) = enrolled();
    let one = Record {
        seen: true,
        fido2: held.fido2[..1].to_vec(),
        ..held
    };
    let (_dir, path) = disk("remove-one", &one);
    assert!(fido2_removed(&one, &path).unwrap().fido2.is_empty());
}

#[test]
fn key_remove_is_refused_with_no_keys_or_before_the_recovery_key_was_shown() {
    let bare = bare();
    let (_dir, path) = disk("remove-refused", &bare);
    let none = fido2_removed(&bare, &path).unwrap_err();
    assert!(none.contains("no fido2 keys"), "{none}");
    let (held, ..) = enrolled();
    assert!(!held.seen);
    let unseen = fido2_removed(&held, &path).unwrap_err();
    assert!(unseen.contains("recovery key"), "{unseen}");
    // Nothing was written: the disk still holds what it did.
    assert_eq!(Record::read(&path).unwrap().unwrap(), bare);
}

#[test]
fn key_remove_that_cannot_be_written_leaves_the_record_as_it_was() {
    let (held, ..) = enrolled();
    let held = Record { seen: true, ..held };
    let dir = crate::scratch::Scratch::new("kith-key");
    let missing = dir.join("missing");
    let refused = fido2_removed(&held, &missing).unwrap_err();
    assert!(refused.contains("lock record"), "{refused}");
}

#[test]
fn key_remove_answer_says_the_state_key_was_not_changed() {
    assert!(
        NOT_ROTATED.contains("does not change the key of the state"),
        "{NOT_ROTATED}"
    );
    assert!(
        NOT_ROTATED.contains("backup") || NOT_ROTATED.contains("copy"),
        "{NOT_ROTATED}"
    );
}

#[test]
fn key_remove_while_shut_takes_away_both_keys_and_refuses_add() {
    let mut held = Record {
        seen: true,
        ..enrolled().0
    };
    let (_dir, path) = disk("remove-shut", &held);
    assert!(fido2_ready(&held, false).unwrap_err().contains("already holds"));
    let note = change_keys(&mut held, &STATE, None, &path, true).unwrap();
    assert_eq!(note.as_deref(), Some(NOT_ROTATED));
    assert!(held.fido2.is_empty());
    assert!(fido2_ready(&held, false).is_ok());
    let refused = change_keys(&mut held, &STATE, Some(&[]), &path, true).unwrap_err();
    assert!(refused.contains("locked"), "{refused}");
    assert_eq!(Record::read(&path).unwrap().unwrap(), held);
}

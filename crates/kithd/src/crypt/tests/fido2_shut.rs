//! A cluster that locks or forgets a node takes its fido2 keys off, as it does a passphrase.

use super::fido2_fixture::*;
use crate::crypt::*;

#[test]
fn fido2_shut_node_loses_its_keys_and_is_restarted_without_them() {
    let record = Record {
        // (A TPM seal beside the keys, as the console keeps one.)
        tpm: Some(vec![5; 40]),
        pin: None,
        ..two(&every_other_way())
    };
    // Not shut: kept, sealed or not.
    for seal in [false, true] {
        assert_eq!(ways_left(&record, seal, false).fido2, record.fido2);
    }
    // Locked or forgotten: gone, with the seal or without it.
    for seal in [false, true] {
        assert!(ways_left(&record, seal, true).fido2.is_empty(), "seal {seal}");
    }
    // A node locked with a key left restarts to wait (it would open by the key's touch); with
    // none left, it has nothing that opens it.
    assert!(!opens_nothing_asked(&record));
    let only_keys = Record {
        tpm: None,
        next: None,
        pass: None,
        pin: None,
        ..record.clone()
    };
    assert!(
        !opens_nothing_asked(&only_keys),
        "a record with only its keys has a way in"
    );
    assert!(opens_nothing_asked(&ways_left(&only_keys, false, true)));
    assert!(opens_nothing_asked(&Record {
        fido2: Vec::new(),
        ..only_keys
    }));
}

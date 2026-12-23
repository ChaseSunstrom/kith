//! What the fido2 tests share: a record that has every other line, each as long as it
//! is likely to be, and two keys of the largest sizes a `fido2:` line has.

use crate::crypt::*;

pub const KEY: [u8; 64] = [9; 64];

pub fn every_other_way() -> Record {
    Record {
        secret: vec![7; 32],
        recovery: wrap(&[1; 16], &KEY),
        recovery_next: None,
        key: Some(KEY.to_vec()),
        // (The PIN's way and its next seal are the longest; a plain seal is beside no PIN.)
        tpm: None,
        parent: Some(vec![6; 34]),
        pass: Some(Pass {
            cost: COST,
            salt: vec![3; 16],
            wrapped: vec![4; 92],
        }),
        seen: true,
        duress: Some(vec![6; 32]),
        duress_all: Some(vec![8; 32]),
        pin: Some(PinSeal {
            k1: vec![1; 200],
            k2: vec![2; 200],
            wrapped: vec![3; 92],
        }),
        next: None,
        pin_next: Some(vec![5; 200]),
        fido2: Vec::new(),
        peers: (0..40).map(|n| format!("10.0.{n}.1:7443")).collect(),
        unknown: Vec::new(),
    }
}

/// (credential id, salt, hmac-secret) of key `n`: the id 128 bytes, as long as CTAP2 has one.
pub fn key(n: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (vec![n; 128], vec![n + 10; 32], vec![n + 20; 32])
}

pub fn two(record: &Record) -> Record {
    let (a, b) = (key(1), key(2));
    let new = [(&a.0[..], &a.1[..], &a.2[..]), (&b.0[..], &b.1[..], &b.2[..])];
    record.with_fido2(&KEY, &new).unwrap()
}

pub fn said(bytes: &[u8]) -> (Option<Record>, Vec<String>) {
    let mut said = Vec::new();
    let read = Record::parse_said(bytes, &mut |line| said.push(line.to_string()));
    (read, said)
}

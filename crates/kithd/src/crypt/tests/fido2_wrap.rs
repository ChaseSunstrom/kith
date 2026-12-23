//! The state's key wrapped under a key's derived secret opens with that secret only.

use super::fido2_fixture::*;
use crate::crypt::*;

#[test]
fn fido2_wrap_opens_with_its_secret_and_not_with_another() {
    let (a, b) = (key(1), key(2));
    let line = Fido2::new(&a.0, &a.1, &a.2, &KEY).unwrap();
    let kept = |opened: Option<zeroize::Zeroizing<Vec<u8>>>| opened.map(|key| key.to_vec());
    assert_eq!(kept(line.open(&a.2)), Some(KEY.to_vec()));
    assert_eq!(kept(line.open(&b.2)), None);
    assert_eq!(kept(line.open(&[0; 32])), None);
    assert_eq!(kept(line.open(&[])), None);
    // A secret that is not the 32 bytes hmac-secret gives is not wrapped under.
    assert_eq!(Fido2::new(&a.0, &a.1, &a.2[..16], &KEY), None);
    assert_eq!(Fido2::new(&a.0, &a.1, &[a.2.clone(), vec![0]].concat(), &KEY), None);
    // The key is not in the line, and the same secret wraps to another line each time.
    assert!(!line.text().contains(&hex(&KEY)));
    assert_ne!(line, Fido2::new(&a.0, &a.1, &a.2, &KEY).unwrap());
    // Through the record: each of the two lines opens with its own key's secret.
    let record = two(&every_other_way());
    let (first, second) = (&record.fido2[0], &record.fido2[1]);
    assert_eq!(
        (kept(first.open(&a.2)), kept(second.open(&b.2))),
        (Some(KEY.to_vec()), Some(KEY.to_vec()))
    );
    assert_eq!((kept(first.open(&b.2)), kept(second.open(&a.2))), (None, None));
    // What is read back proves the enrolment with the secrets still in memory, and a
    // line that stood for another key's does not.
    let mut read = Record::parse(record.text().as_bytes()).unwrap();
    assert!(read.fido2_proves(&KEY, &[&a.2, &b.2]));
    assert!(!read.fido2_proves(&KEY, &[&b.2, &a.2]));
    assert!(!read.fido2_proves(&[1; 64], &[&a.2, &b.2]));
    assert!(!read.fido2_proves(&KEY, &[&a.2]));
    read.fido2.pop();
    assert!(!read.fido2_proves(&KEY, &[&a.2, &b.2]));
}

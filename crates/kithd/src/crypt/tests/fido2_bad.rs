//! A `fido2:` line that cannot be read is dropped and said, and a third is refused.

use super::fido2_fixture::*;
use crate::crypt::*;

const HEAD: &str = "kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\n"; // pragma: allowlist secret

fn line(n: u8) -> String {
    let (id, salt, wrapped) = (vec![n + 1; 64], vec![n + 5; 32], vec![n + 9; 92]);
    format!("fido2: {}\n", Fido2 { id, salt, wrapped }.text())
}

#[test]
fn fido2_bad_line_is_dropped_and_said_and_the_rest_stands() {
    let good = line(0);
    let id = hex(&[1; 8]);
    let salt = hex(&[2; 32]);
    let wrapped = hex(&[3; 92]);
    for bad in [
        format!("fido2: zz {salt} {wrapped}\n"),
        format!("fido2: {id} {salt}\n"),
        format!("fido2: {id} {} {wrapped}\n", hex(&[2; 31])),
        format!("fido2: {} {salt} {wrapped}\n", hex(&[1; 129])),
        format!("fido2: {id} {salt} {}\n", hex(&[3; 20])),
        format!("fido2: {} {salt} {wrapped}\n", ""),
        "fido2: 0\n".to_string(),
        "fido2: \n".to_string(),
        "fido2:\n".to_string(),
    ] {
        let (read, said) = said(format!("{HEAD}{bad}passphrase: 1 1 00 00\nseen: yes\n{good}").as_bytes());
        let read = read.unwrap_or_else(|| panic!("a bad line made the record damaged: {bad:?}"));
        assert_eq!(read.fido2.len(), 1, "{bad:?}");
        assert!(read.seen, "the rest of the record stands");
        let said: Vec<_> = said.iter().filter(|said| said.contains("fido2:")).collect();
        assert_eq!(said.len(), 1, "{bad:?}: {said:?}");
        assert!(said[0].contains("dropped"), "{said:?}");
    }
    // Said as the lines before are: a good record says nothing.
    let (read, said) = said(format!("{HEAD}{good}{}", line(1)).as_bytes());
    assert_eq!((read.unwrap().fido2.len(), said), (2, Vec::new()));
}

#[test]
fn fido2_bad_third_line_is_refused_not_kept_and_not_silent() {
    let three = format!("{HEAD}{}{}{}", line(0), line(1), line(0));
    let (read, said) = said(three.as_bytes());
    let read = read.unwrap();
    assert_eq!(read.fido2.len(), 2, "a record holds two");
    assert_eq!(read.fido2[0].text(), line(0).trim_start_matches("fido2: ").trim_end());
    let said: Vec<_> = said.iter().filter(|said| said.contains("fido2:")).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("more than 2"), "{said:?}");
    // And not enrolled: a record that holds two refuses two more, and one that holds one.
    let held = two(&every_other_way());
    let (a, b) = (key(3), key(4));
    let new = [(&a.0[..], &a.1[..], &a.2[..]), (&b.0[..], &b.1[..], &b.2[..])];
    assert!(held.with_fido2(&KEY, &new).unwrap_err().contains("already holds"));
    let one = Record {
        fido2: held.fido2[..1].to_vec(),
        ..held
    };
    assert!(one.with_fido2(&KEY, &new).unwrap_err().contains("already holds"));
    assert!(one.with_fido2(&KEY, &new[..1]).is_err());
}

//! A `fido2:` line is read as written and no other: a fourth word drops it, and a second line
//! of one credential is dropped, both said.

use super::fido2_fixture::*;
use crate::crypt::*;

const HEAD: &str = "kith-lock v1\nsecret: 0707070707070707070707070707070707070707070707070707070707070707\n"; // pragma: allowlist secret

fn line(n: u8) -> Fido2 {
    Fido2 {
        id: vec![n + 1; 64],
        salt: vec![n + 5; 32],
        wrapped: vec![n + 9; 92],
    }
}

#[test]
fn a_trailing_word_drops_the_line() {
    let good = line(0).text();
    assert!(Fido2::parse(&good).is_some());
    for bad in [format!("{good} 00"), format!("{good} zz"), format!("{good} {good}")] {
        assert!(Fido2::parse(&bad).is_none(), "{bad}");
        let record = format!("{HEAD}fido2: {bad}\nfido2: {}\n", line(1).text());
        let (read, said) = said(record.as_bytes());
        let read = read.unwrap();
        assert_eq!(read.fido2.len(), 1, "only the line of three words stands");
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].contains("cannot be read") && said[0].contains("dropped"),
            "{said:?}"
        );
    }
}

#[test]
fn a_second_line_of_one_credential_is_dropped_and_said() {
    let (first, second) = (
        line(0),
        Fido2 {
            salt: vec![99; 32],
            ..line(0)
        },
    );
    let record = format!(
        "{HEAD}fido2: {}\nfido2: {}\nfido2: {}\n",
        first.text(),
        second.text(),
        line(1).text()
    );
    let (read, told) = said(record.as_bytes());
    let read = read.unwrap();
    assert_eq!(
        read.fido2,
        [first, line(1)],
        "the spare is the other key's line, not a copy"
    );
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("two fido2: lines of one key"), "{told:?}");
    // As two keys are written, never two of one.
    assert_eq!(
        said(format!("{HEAD}fido2: {}\nfido2: {}\n", line(0).text(), line(1).text()).as_bytes()).1,
        Vec::<String>::new()
    );
}

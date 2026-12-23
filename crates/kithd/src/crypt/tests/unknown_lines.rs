//! A lock record a later kithd wrote, with a line this one does not know: what this one writes
//! back keeps that line as it was, under a sum that still verifies.

use crate::crypt::*;

#[test]
fn a_line_this_kithd_does_not_know_is_written_back_as_it_was() {
    let rest = format!(
        "secret: {}\nrecovery: {}\nfuture-seal: 0a1b2c\n",
        hex(&[7; 32]),
        hex(&[1; 16])
    );
    let sum = digest::digest(&digest::SHA256, rest.as_bytes());
    let later = format!("{FIRST}\nsum: {}\n{rest}", hex(sum.as_ref()));
    let mut record = Record::parse(later.as_bytes()).expect("a later record is read");
    assert_eq!(record.key, None, "a line it does not know opens nothing");
    record.seen = true;
    let written = record.text();
    assert!(written.contains("\nfuture-seal: 0a1b2c\n"), "{written}");
    assert!(Record::parse(written.as_bytes()).is_some(), "the sum does not verify");
}

/// A line of no form this kithd knows (a bare word, a name with no value) is kept under a sum that
/// verified, and written back as it was; under no sum the same line is damage, as it was.
#[test]
fn a_line_of_no_known_form_is_kept_under_a_verified_sum() {
    let rest = format!(
        "secret: {}\nrecovery: {}\nflag-word\nlater-name:\n",
        hex(&[7; 32]),
        hex(&[1; 16])
    );
    let sum = digest::digest(&digest::SHA256, rest.as_bytes());
    let later = format!("{FIRST}\nsum: {}\n{rest}", hex(sum.as_ref()));
    let record = Record::parse(later.as_bytes()).expect("a later record is read");
    let written = record.text();
    assert!(
        written.contains("\nflag-word\n") && written.contains("\nlater-name:\n"),
        "{written}"
    );
    assert!(Record::parse(written.as_bytes()).is_some(), "the sum does not verify");
    let unsummed = format!("{FIRST}\n{rest}");
    assert!(Record::parse(unsummed.as_bytes()).is_none(), "damage without a sum");
}

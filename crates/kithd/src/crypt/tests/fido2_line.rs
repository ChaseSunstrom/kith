//! Two `fido2:` lines go through the record's writer and reader, within its room beside
//! every other line, and are written in an order a cut cannot take a line out of.

use super::fido2_fixture::*;
use crate::crypt::*;

#[test]
fn fido2_line_two_round_trip_beside_every_other_way() {
    let old = every_other_way();
    let new = two(&old);
    let text = new.text();
    let lines: Vec<&str> = text.lines().filter(|line| line.starts_with("fido2: ")).collect();
    assert_eq!(lines.len(), 2, "{text}");
    // (The ADR sizes a line at about 520 characters at its worst.)
    assert!(lines.iter().all(|line| line.len() <= 520), "{lines:?}");
    let [(_, copy), (_, record)] = new.order().unwrap();
    assert_eq!((copy.len(), record.len()), (ROOM, ROOM));
    assert!(
        text.len() < ROOM,
        "two lines and every other way take {} of {ROOM}",
        text.len()
    );
    let path = std::env::temp_dir().join(format!("kith-fido2-line-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + 2 * ROOM]).unwrap();
    let disk = File::options().read(true).write(true).open(&path).unwrap();
    new.write(&disk, AT).unwrap();
    let read = Record::read(&path).unwrap().unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(read, new);
    assert_eq!(read.fido2.len(), 2);
    // Every other line is as it was.
    assert_eq!(
        Record {
            fido2: Vec::new(),
            ..read
        },
        old
    );
    // Not as a Vec in another order: the first key stays the first.
    assert_eq!(Record::parse(&record).unwrap().fido2[0], new.fido2[0]);
}

#[test]
fn fido2_line_refuses_what_would_not_fit_before_a_write() {
    // A record that fits as it is, and does not once two keys are in: the keys do not
    // fit, and it is said which line would be cut; nothing was written.
    let long = Record {
        tpm: Some(vec![5; 500]),
        ..every_other_way()
    };
    assert!(long.order().is_ok(), "the record fits without its fido2 lines");
    let (a, b) = (key(1), key(2));
    let new = [(&a.0[..], &a.1[..], &a.2[..]), (&b.0[..], &b.1[..], &b.2[..])];
    let refused = long.with_fido2(&KEY, &new).unwrap_err();
    assert!(refused.contains("would not fit"), "{refused}");
    // One key alone, the same key twice (by its id, or by what it gave) and a salt or a
    // secret of the wrong size are not enrolled.
    let held = every_other_way();
    assert!(held.with_fido2(&KEY, &new[..1]).is_err());
    assert!(held.with_fido2(&KEY, &[new[0], new[0]]).is_err());
    assert!(
        held.with_fido2(&KEY, &[new[0], (&b.0[..], &b.1[..], &a.2[..])])
            .unwrap_err()
            .contains("same key")
    );
    assert!(
        held.with_fido2(&KEY, &[new[0], (&a.0[..], &b.1[..], &b.2[..])])
            .unwrap_err()
            .contains("same key")
    );
    assert!(
        held.with_fido2(&KEY, &[new[0], (&b.0[..], &b.1[..], &b.2[..16])])
            .is_err()
    );
    assert!(
        held.with_fido2(&KEY, &[new[0], (&b.0[..], &b.1[..8], &b.2[..])])
            .is_err()
    );
}

/// The new record goes over the old in the order pinned here (the copy at ROOM, then the
/// record at 0), cut at some 70 places of the 8192 bytes: the region not being written
/// is whole, and what is read is the old record or the new, both seen. This is a write
/// cut short, not a disk that puts sectors down in another order
/// (`lock_record_cut_at_any_sector_reads_as_old_or_new` is the one near it).
#[test]
fn fido2_line_cut_anywhere_leaves_the_old_record_or_the_new() {
    let without = every_other_way();
    let with = two(&without);
    let path = std::env::temp_dir().join(format!("kith-fido2-cut-{}", std::process::id()));
    assert_eq!(with.without_fido2().unwrap(), without);
    for (old, new) in [(&without, &with), (&with, &without)] {
        let disk = {
            std::fs::write(&path, vec![0; AT as usize + 2 * ROOM]).unwrap();
            File::options().read(true).write(true).open(&path).unwrap()
        };
        old.write(&disk, AT).unwrap();
        // (The order is pinned here, from a literal: the copy at ROOM, then the record at
        // 0. `order` must say the same, or the cuts below are not the writes made.)
        let (before, after) = (old.order().unwrap(), new.order().unwrap());
        assert_eq!((before[0].0, before[1].0, after[0].0, after[1].0), (ROOM, 0, ROOM, 0));
        let (old_bytes, new_bytes) = (&before[1].1, &after[1].1);
        let (mut total, mut seen) = (0, [false; 2]);
        for cut in (0..=2 * ROOM).step_by(61).chain([ROOM - 1, ROOM, ROOM + 1, 2 * ROOM]) {
            // Back to the old on the disk, then the new put over it up to `cut` bytes.
            disk.write_all_at(old_bytes, AT + ROOM as u64).unwrap();
            disk.write_all_at(old_bytes, AT).unwrap();
            let mut left = cut;
            for to in [ROOM, 0] {
                let part = left.min(ROOM);
                disk.write_all_at(&new_bytes[..part], AT + to as u64).unwrap();
                left -= part;
            }
            let mut regions = vec![0; 2 * ROOM];
            disk.read_exact_at(&mut regions, AT).unwrap();
            let (record, copy) = regions.split_at(ROOM);
            // The region not being written is whole: the record while the copy is, and
            // the copy while the record is.
            if cut <= ROOM {
                assert_eq!(Record::parse(record).as_ref(), Some(old), "cut at {cut}");
            }
            if cut >= ROOM {
                assert_eq!(Record::parse(copy).as_ref(), Some(new), "cut at {cut}");
            }
            let read = Record::read(&path).unwrap().unwrap();
            assert!(
                &read == old || &read == new,
                "cut at {cut} read a record that is neither"
            );
            // (Where the new record is read whole, it is the new; where it is not, the old.)
            total += 1;
            assert_eq!(read.fido2.len(), if read == with { 2 } else { 0 });
            seen[usize::from(&read == new)] = true;
        }
        assert!(
            total > 100 && seen == [true, true],
            "a cut left the old at times, and the new at others"
        );
    }
    std::fs::remove_file(&path).unwrap();
}

/// One region torn (a byte flipped in it) while the other is whole: read falls back to
/// the whole one, with its two keys; both torn is a damaged record, not an empty one.
#[test]
fn fido2_line_torn_record_is_read_from_the_copy_and_the_other_way() {
    let with = two(&every_other_way());
    let path = std::env::temp_dir().join(format!("kith-fido2-torn-{}", std::process::id()));
    std::fs::write(&path, vec![0; AT as usize + 2 * ROOM]).unwrap();
    let disk = File::options().read(true).write(true).open(&path).unwrap();
    with.write(&disk, AT).unwrap();
    let tear = |region: usize| {
        let at = AT + (region * ROOM) as u64 + 300;
        let mut byte = [0];
        disk.read_exact_at(&mut byte, at).unwrap();
        disk.write_all_at(&[byte[0] ^ 1], at).unwrap();
    };
    tear(0);
    let read = Record::read(&path).unwrap().unwrap();
    assert_eq!(
        (read.fido2.len(), &read),
        (2, &with),
        "the record is torn, the copy is whole"
    );
    tear(0);
    tear(1);
    let read = Record::read(&path).unwrap().unwrap();
    assert_eq!(read, with, "the copy is torn, the record is whole again");
    tear(0);
    assert!(Record::read(&path).unwrap_err().contains("damaged"));
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn fido2_line_come_off_both_and_after_the_recovery_key_was_shown() {
    let with = two(&every_other_way());
    let without = with.without_fido2().unwrap();
    assert!(without.fido2.is_empty() && !without.text().contains("fido2"));
    assert!(
        Record { seen: false, ..with }
            .without_fido2()
            .unwrap_err()
            .contains("recovery key")
    );
    assert!(without.without_fido2().is_err());
}

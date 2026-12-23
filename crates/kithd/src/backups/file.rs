//! What a backup's file holds: the archive itself, or only what changed since an earlier whole one
//! ([`crate::delta`]), and either of them encrypted with a passphrase ([`crate::age`]).
//!
//! A restore reads which of these it is from the file and from the entry that lists it, not from
//! what the Backup asks for now: that may have changed since.

use super::{Incoming, stream_as};
use crate::{age, delta};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// A file that was made.
#[derive(Debug, PartialEq)]
pub struct Made {
    pub blob: String,
    pub size: u64,
    /// Whether it holds only what changed since the archive it was given the pieces of.
    pub partial: bool,
    /// The pieces of the archive, when it holds all of it and they were asked for.
    pub pieces: Vec<delta::Piece>,
}

/// `dir` archived into `blobs`, encrypted where there is a `passphrase`. `since`: none for the
/// archive alone; else the pieces of the last whole one, for a file of what changed since. That
/// is made when it is half the archive or less, and the whole is made when there is no such list.
pub fn make(
    dir: &Path,
    blobs: &Path,
    passphrase: Option<&str>,
    since: Option<Option<Vec<delta::Piece>>>,
) -> Result<Made, String> {
    let failed = |e: std::io::Error| format!("archiving {}: {e}", dir.display());
    let make = || {
        let new = || Incoming::new(blobs);
        let Some(since) = since else {
            let file = match passphrase {
                None => stream_as(dir, new()?, true)?,
                Some(passphrase) => stream_as(dir, age::Sealing::new(new()?, passphrase)?, true)?.finish()?,
            };
            return Ok((file, false, Vec::new()));
        };
        let whole = stream_as(dir, new()?, true)?;
        let archive = File::open(whole.path())?;
        let pieces = delta::pieces(&archive)?;
        let changed = match since {
            None => None,
            Some(base) => {
                let base = delta::hashes_in(&delta::hashes(&base)).unwrap_or_default();
                let file = delta::write(&base, &archive, &pieces, &whole.name(), new()?)?;
                let half = archive.metadata()?.len() / 2;
                (File::open(file.path())?.metadata()?.len() <= half).then_some(file)
            }
        };
        let (plain, partial) = match changed {
            Some(changed) => (changed, true),
            None => (whole, false),
        };
        let pieces = if partial { Vec::new() } else { pieces };
        let Some(passphrase) = passphrase else {
            return Ok((plain, partial, pieces));
        };
        let mut sealing = age::Sealing::new(new()?, passphrase)?;
        std::io::copy(&mut File::open(plain.path())?, &mut sealing)?;
        Ok((sealing.finish()?, partial, pieces))
    };
    let (file, partial, pieces) = make().map_err(failed)?;
    let (blob, size) = file.keep(None)?;
    Ok(Made {
        blob,
        size,
        partial,
        pieces,
    })
}

/// A file that can be read as it is: the one it was, or what was encrypted in it.
enum Clear<'a> {
    AsItWas(&'a Path),
    Opened(Box<Incoming>),
}

impl Clear<'_> {
    fn path(&self) -> &Path {
        match self {
            Clear::AsItWas(path) => path,
            Clear::Opened(file) => file.path(),
        }
    }
}

/// `file`, opened with the one of `passphrases` it was made with, into `temp`. (What was opened is
/// gone with what this gives.) One that was `encrypted` and is not any more is an error: whoever
/// writes the bucket could put one of their own there, which no passphrase vouches for.
fn clear<'a>((file, encrypted): (&'a Path, bool), passphrases: &[String], temp: &Path) -> std::io::Result<Clear<'a>> {
    let mut start = Vec::new();
    File::open(file)?
        .take(age::MAGIC.len() as u64)
        .read_to_end(&mut start)?;
    if start != age::MAGIC {
        return match encrypted {
            true => Err(std::io::Error::other("it was made encrypted, and this file is not")),
            false => Ok(Clear::AsItWas(file)),
        };
    }
    let mut refused = std::io::Error::other(
        "it is encrypted: `encryptedWith` must name the Secret with the passphrase it was made with",
    );
    for passphrase in passphrases {
        let from = std::io::BufReader::new(File::open(file)?);
        match age::Opened::new(from, passphrase) {
            Ok(mut opened) => {
                let mut into = Incoming::new(temp)?;
                std::io::copy(&mut opened, &mut into)?;
                return Ok(Clear::Opened(Box::new(into)));
            }
            Err(e) => refused = e,
        }
    }
    Err(refused)
}

/// The archive that `file` holds, given to `then`: the file itself, or what it makes of the
/// archive in `base` (which must be the one it was made against, or this is an error). `most`: how
/// long it may be. With each file, whether it was made encrypted. What is made on the way is in
/// `temp`, and gone when this returns.
pub fn read<T>(
    file: (&Path, bool),
    base: Option<(&Path, bool)>,
    passphrases: &[String],
    temp: &Path,
    most: u64,
    then: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    let failed = |e: std::io::Error| format!("reading the backup: {e}");
    let file = clear(file, passphrases, temp).map_err(failed)?;
    let Some(base) = base else { return then(file.path()) };
    let build = || {
        let base = clear(base, passphrases, temp)?;
        let first = File::open(base.path())?;
        let pieces = delta::pieces(&first)?;
        let changed = File::open(file.path())?;
        let plan = delta::read(&changed, &pieces, most)?;
        let mut whole = Incoming::new(temp)?;
        whole.filled(|into| {
            plan.build(&changed, &pieces, into, |out: &mut dyn Write| {
                std::io::copy(&mut File::open(base.path())?, out).map(drop)
            })
        })?;
        match whole.name() == plan.name {
            true => Ok(whole),
            false => Err(std::io::Error::other(
                "the whole copy it is built on is not the one it was made for",
            )),
        }
    };
    then(build().map_err(failed)?.path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backups::{Destination, unpack};

    const PASSPHRASE: &str = "correct horse battery staple";

    /// A backup of what changed is small, with a passphrase nothing of the volume can be read in it,
    /// and with the whole copy it was made against it restores the volume to the byte.
    #[test]
    fn a_backup_of_what_changed_restores_the_volume_encrypted_or_not() {
        for passphrase in [None, Some(PASSPHRASE)] {
            let root = crate::scratch::Scratch::new("kith-backup-changed");
            let (from, blobs) = (root.join("from"), root.join("blobs"));
            std::fs::create_dir_all(&from).unwrap();
            let mut noise = vec![0; 12 << 20];
            blake3::Hasher::new().finalize_xof().fill(&mut noise);
            std::fs::write(from.join("big"), &noise).unwrap();
            std::fs::write(from.join("note"), "a line to look for").unwrap();
            let whole = make(&from, &blobs, passphrase, Some(None)).unwrap();
            assert!(!whole.partial && whole.pieces.len() > 2, "{}", whole.pieces.len());
            noise[6 << 20] ^= 1;
            std::fs::write(from.join("big"), &noise).unwrap();
            let changed = make(&from, &blobs, passphrase, Some(Some(whole.pieces.clone()))).unwrap();
            assert!(changed.partial && changed.pieces.is_empty());
            assert!(changed.size < 6 << 20, "{}", changed.size);
            let secrets: Vec<String> = ["an older passphrase, kept", PASSPHRASE].map(String::from).to_vec();
            let restore = |base: Option<&str>, secrets: &[String]| {
                let into = root.join("into");
                let _ = std::fs::remove_dir_all(&into);
                std::fs::create_dir_all(&into).unwrap();
                let target = Destination::open(&into).unwrap();
                let base = base.map(|base| blobs.join(base));
                let encrypted = passphrase.is_some();
                let file = blobs.join(&changed.blob);
                let base = base.as_deref().map(|base| (base, encrypted));
                let read = read((&file, encrypted), base, secrets, &blobs, u64::MAX, |archive| {
                    unpack(archive, &target, u64::MAX, false)
                });
                read.map(|()| std::fs::read(into.join("big")).unwrap() == noise)
            };
            assert_eq!(restore(Some(&whole.blob), &secrets), Ok(true));
            // (Not on another copy, nor alone.)
            assert!(restore(Some(&changed.blob), &secrets).is_err());
            assert!(restore(None, &secrets).is_err());
            // (The line did not change: it is in the whole copy only, and there only in the clear.)
            for (blob, there) in [(&whole.blob, passphrase.is_none()), (&changed.blob, false)] {
                let bytes = std::fs::read(blobs.join(blob)).unwrap();
                let shown = bytes.windows(18).any(|at| at == b"a line to look for");
                assert_eq!(shown, there, "{blob}");
            }
            if passphrase.is_some() {
                let said = restore(Some(&whole.blob), &secrets[..1]).unwrap_err();
                assert!(said.contains("another passphrase"), "{said}");
                let said = restore(Some(&whole.blob), &[]).unwrap_err();
                assert!(said.contains("encryptedWith"), "{said}");
            }
            // Nothing in the clear is left on the way: the two files, and no more.
            assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 2);
            // Most of it is new: a whole one again, whose pieces the next is made against.
            blake3::Hasher::new_derive_key("other").finalize_xof().fill(&mut noise);
            std::fs::write(from.join("big"), &noise).unwrap();
            let again = make(&from, &blobs, passphrase, Some(Some(whole.pieces))).unwrap();
            assert!(!again.partial && again.pieces.len() > 2);
        }
    }

    /// Encrypted and whole, which is the plain case: it is written once, encrypted as it is read.
    #[test]
    fn an_encrypted_backup_restores_the_volume() {
        let root = crate::scratch::Scratch::new("kith-backup-sealed");
        let (from, blobs, into) = (root.join("from"), root.join("blobs"), root.join("into"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&into).unwrap();
        std::fs::write(from.join("note"), "a line to look for").unwrap();
        let made = make(&from, &blobs, Some(PASSPHRASE), None).unwrap();
        assert_eq!(std::fs::metadata(blobs.join(&made.blob)).unwrap().len(), made.size);
        let secrets = [PASSPHRASE.to_string()];
        let target = Destination::open(&into).unwrap();
        read(
            (&blobs.join(&made.blob), true),
            None,
            &secrets,
            &blobs,
            u64::MAX,
            |archive| unpack(archive, &target, u64::MAX, false),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(into.join("note")).unwrap(),
            "a line to look for"
        );
        assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 1);
        // An archive somebody else put in its place, which has no passphrase to be wrong.
        let plain = make(&from, &blobs, None, None).unwrap();
        let read = |encrypted: bool| {
            read(
                (&blobs.join(&plain.blob), encrypted),
                None,
                &secrets,
                &blobs,
                u64::MAX,
                |_| Ok(()),
            )
        };
        assert!(read(true).unwrap_err().contains("made encrypted"));
        assert_eq!(read(false), Ok(()));
    }
}

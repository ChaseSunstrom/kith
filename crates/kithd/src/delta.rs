//! What changed between two archives of one directory, so that the second need not be sent or
//! kept whole.
//!
//! An archive is cut into pieces where its own bytes say so (a rolling hash), not every so many
//! bytes: a file that grows moves all that is after it, and the pieces after it are the same
//! pieces still. Whoever has the first archive says the SHA-256 of each of its pieces; a delta
//! is then the second as a list of those pieces and of the bytes that are in none of them:
//!
//! ```text
//! kith-delta 1 HASH SIZE\n     the second archive's blob name and length
//! = FIRST COUNT                that many pieces of the first archive, from that one
//! + LENGTH BYTES               bytes it does not have
//! ```
//!
//! (The numbers are 32 bits, little-endian.) What is built from a delta is checked against
//! HASH, so a wrong piece is an error and never a wrong copy.

use ring::digest::{Context, SHA256};
use std::io::{Error, Read, Result, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::OnceLock;

/// The least and the most bytes of a piece (the last of an archive may be shorter). They are
/// about 1.3 MiB in the middle: a byte changed sends as much.
const LEAST: usize = 256 << 10;
const MOST: usize = 4 << 20;
/// A piece ends where these bits of the rolling hash are all 0.
const ENDS: u64 = 0xffff_f000_0000_0000;
/// The most pieces a list has: over a terabyte of archive. One of more is sent whole.
pub const PIECES: usize = 1 << 20;
const MAGIC: &str = "kith-delta 1";

pub type Hash = [u8; 32];

#[derive(Clone, Debug, PartialEq)]
pub struct Piece {
    pub hash: Hash,
    len: u32,
}

/// What each byte adds to the rolling hash: the same numbers on every node, for no reason but
/// that they were drawn once.
fn gear() -> &'static [u64; 256] {
    static GEAR: OnceLock<[u64; 256]> = OnceLock::new();
    GEAR.get_or_init(|| {
        let mut drawn = blake3::Hasher::new_derive_key("kith delta 1: gear").finalize_xof();
        std::array::from_fn(|_| {
            let mut number = [0; 8];
            drawn.fill(&mut number);
            u64::from_le_bytes(number)
        })
    })
}

/// How many of `bytes` belong to a piece that has `len` already, and whether it ends there.
/// (The hash holds the last 64 bytes; none before those matters to where a piece may end.)
fn cut(bytes: &[u8], len: usize, rolling: &mut u64) -> (usize, bool) {
    let gear = gear();
    let skipped = (LEAST - 64).saturating_sub(len);
    for (at, byte) in bytes.iter().enumerate().skip(skipped) {
        *rolling = (*rolling << 1).wrapping_add(gear[usize::from(*byte)]);
        let len = len + at + 1;
        if len >= MOST || (len >= LEAST && *rolling & ENDS == 0) {
            return (at + 1, true);
        }
    }
    (bytes.len(), false)
}

/// Cuts what is written to it into its pieces.
pub struct Cutter {
    found: Vec<Piece>,
    hashed: Context,
    len: usize,
    rolling: u64,
}

impl Cutter {
    pub fn new() -> Cutter {
        Cutter {
            found: Vec::new(),
            hashed: Context::new(&SHA256),
            len: 0,
            rolling: 0,
        }
    }

    fn end(&mut self) {
        let hashed = std::mem::replace(&mut self.hashed, Context::new(&SHA256));
        let hash = hashed.finish().as_ref().try_into().expect("32 bytes of SHA-256");
        let len = self.len as u32;
        self.found.push(Piece { hash, len });
        (self.len, self.rolling) = (0, 0);
    }

    pub fn finish(mut self) -> Vec<Piece> {
        if self.len > 0 {
            self.end();
        }
        self.found
    }
}

impl Write for Cutter {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let (taken, ends) = cut(rest, self.len, &mut self.rolling);
            self.hashed.update(&rest[..taken]);
            (self.len, rest) = (self.len + taken, &rest[taken..]);
            if ends {
                self.end();
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// `from`, cut into its pieces.
pub fn pieces(from: impl Read) -> Result<Vec<Piece>> {
    let mut cutter = Cutter::new();
    std::io::copy(&mut std::io::BufReader::with_capacity(LEAST, from), &mut cutter)?;
    Ok(cutter.finish())
}

/// `archive`, whose blob name is `name` and whose pieces are `pieces`, written to `out` as a delta
/// against the archive whose pieces have the hashes `base`.
pub fn write<W: Write>(base: &[Hash], archive: &std::fs::File, pieces: &[Piece], name: &str, mut out: W) -> Result<W> {
    let known: std::collections::HashMap<&Hash, u32> = base.iter().zip(0..).collect();
    let size: u64 = pieces.iter().map(|piece| u64::from(piece.len)).sum();
    writeln!(out, "{MAGIC} {name} {size}")?;
    let mut run: Option<(u32, u32)> = None;
    let say = |out: &mut W, run: Option<(u32, u32)>| match run {
        Some((first, count)) => {
            out.write_all(b"=")?;
            out.write_all(&first.to_le_bytes())?;
            out.write_all(&count.to_le_bytes())
        }
        None => Ok(()),
    };
    let (mut at, mut bytes) = (0u64, Vec::new());
    for piece in pieces {
        match (known.get(&piece.hash), &mut run) {
            (Some(index), Some((first, count))) if *first + *count == *index => *count += 1,
            (Some(index), run) => say(&mut out, run.replace((*index, 1)))?,
            (None, run) => {
                say(&mut out, run.take())?;
                bytes.resize(piece.len as usize, 0);
                archive.read_exact_at(&mut bytes, at)?;
                out.write_all(b"+")?;
                out.write_all(&piece.len.to_le_bytes())?;
                out.write_all(&bytes)?;
            }
        }
        at += u64::from(piece.len);
    }
    say(&mut out, run)?;
    Ok(out)
}

/// A delta that was read: what it makes, and from what.
#[derive(Debug)]
pub struct Delta {
    /// The blob name of what it makes.
    pub name: String,
    size: u64,
    /// (which piece of the first archive, where it goes), in the first archive's order.
    kept: Vec<(u32, u64)>,
    /// (where in the delta, how many bytes, where they go)
    new: Vec<(u64, u32, u64)>,
}

/// The delta `from`, against an archive of the pieces `base`, for an archive of no more than
/// `most` bytes. Nothing it says is taken on its word: it may come from another node.
pub fn read(from: &std::fs::File, base: &[Piece], most: u64) -> Result<Delta> {
    let wrong = |why: &str| Error::other(format!("the delta {why}"));
    let mut head = [0; 128];
    let got = from.read_at(&mut head, 0)?;
    let line = head[..got].split(|byte| *byte == b'\n').next().unwrap_or_default();
    let said = std::str::from_utf8(line).ok().and_then(|line| line.strip_prefix(MAGIC));
    let said = said.and_then(|said| said.trim().split_once(' '));
    let (name, size) = said.ok_or_else(|| wrong("does not start as one"))?;
    let size: u64 = size.parse().map_err(|_| wrong("does not say how long it is"))?;
    if !crate::blobs::named(name) {
        return Err(wrong("does not name what it makes"));
    }
    if size > most {
        return Err(wrong(&format!("makes {size} bytes, more than the {most} there may be")));
    }
    let (mut kept, mut new) = (Vec::new(), Vec::new());
    let (mut at, mut to, len) = (line.len() as u64 + 1, 0u64, from.metadata()?.len());
    let number = |at: u64| -> Result<u32> {
        let mut bytes = [0; 4];
        from.read_exact_at(&mut bytes, at)?;
        Ok(u32::from_le_bytes(bytes))
    };
    while at < len {
        let mut kind = [0; 1];
        from.read_exact_at(&mut kind, at)?;
        let first = number(at + 1)?;
        match &kind {
            b"=" => {
                let count = number(at + 5)?;
                let run = base.iter().enumerate().skip(first as usize).take(count as usize);
                if run.len() != count as usize || kept.len() + run.len() > PIECES {
                    return Err(wrong("names pieces that are not there"));
                }
                for (index, piece) in run {
                    kept.push((index as u32, to));
                    to += u64::from(piece.len);
                }
                at += 9;
            }
            b"+" => {
                if new.len() >= PIECES || first as usize > MOST {
                    return Err(wrong("has too many parts, or one too long"));
                }
                new.push((at + 5, first, to));
                to += u64::from(first);
                at += 5 + u64::from(first);
            }
            _ => return Err(wrong("has a part of no known kind")),
        }
    }
    if to != size || at != len {
        return Err(wrong("is cut short"));
    }
    kept.sort_unstable();
    let name = name.to_string();
    Ok(Delta { name, size, kept, new })
}

impl Delta {
    /// Writes what the delta `from` makes into the empty file `into`. `first` writes the first
    /// archive, from its start, into what it is given: it is read once and never kept.
    pub fn build(
        &self,
        from: &std::fs::File,
        base: &[Piece],
        into: &std::fs::File,
        first: impl FnOnce(&mut dyn Write) -> Result<()>,
    ) -> Result<()> {
        into.set_len(self.size)?;
        let mut bytes = Vec::new();
        for (at, len, to) in &self.new {
            bytes.resize(*len as usize, 0);
            from.read_exact_at(&mut bytes, *at)?;
            into.write_all_at(&bytes, *to)?;
        }
        first(&mut Picker {
            base,
            kept: &self.kept,
            index: 0,
            within: 0,
            into,
        })
    }
}

/// What is written to it is the first archive: each piece the delta keeps goes where it says.
struct Picker<'a> {
    base: &'a [Piece],
    /// Those not passed yet.
    kept: &'a [(u32, u64)],
    /// The piece being written, and how much of it has been.
    index: u32,
    within: u32,
    into: &'a std::fs::File,
}

impl Write for Picker<'_> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let mut rest = buf;
        while let (Some(piece), false) = (self.base.get(self.index as usize), rest.is_empty()) {
            let taken = rest.len().min((piece.len - self.within) as usize);
            for (_, to) in self.kept.iter().take_while(|(index, _)| *index == self.index) {
                self.into.write_all_at(&rest[..taken], to + u64::from(self.within))?;
            }
            (self.within, rest) = (self.within + taken as u32, &rest[taken..]);
            if self.within == piece.len {
                let passed = self.kept.iter().take_while(|(index, _)| *index == self.index).count();
                self.kept = &self.kept[passed..];
                (self.index, self.within) = (self.index + 1, 0);
            }
        }
        // (More than there was: it is not the archive the pieces are of, and the check says so.)
        Ok(buf.len())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// The hashes of `base`, as they are sent.
pub fn hashes(base: &[Piece]) -> Vec<u8> {
    base.iter().flat_map(|piece| piece.hash).collect()
}

/// The hashes in `sent` (see [`hashes`]), or none if that is no list of them.
pub fn hashes_in(sent: &[u8]) -> Option<Vec<Hash>> {
    let (hashes, rest) = sent.as_chunks::<32>();
    (rest.is_empty() && hashes.len() <= PIECES).then(|| hashes.to_vec())
}

/// Keeps at `path` the pieces of the archive `name`. An archive one piece long has nothing to
/// gain, and one of too many is sent whole: no list is kept.
pub fn remember(path: &Path, name: &str, pieces: &[Piece]) -> Result<()> {
    if !(2..=PIECES).contains(&pieces.len()) {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let mut text = format!("{name}\n").into_bytes();
    for piece in pieces {
        text.extend_from_slice(&piece.hash);
        text.extend_from_slice(&piece.len.to_le_bytes());
    }
    crate::replicas::write_synced(path, &text)
}

/// The pieces of the archive `name` that [`remember`] kept at `path`: none if they are another's.
pub fn recall(path: &Path, name: &str) -> Option<Vec<Piece>> {
    let text = std::fs::read(path).ok()?;
    let list = text.strip_prefix(name.as_bytes())?.strip_prefix(b"\n")?;
    let (list, rest) = list.as_chunks::<36>();
    let piece = |bytes: &[u8; 36]| Piece {
        hash: bytes[..32].try_into().expect("32 of 36"),
        len: u32::from_le_bytes(bytes[32..].try_into().expect("4 of 36")),
    };
    let pieces: Vec<Piece> = list.iter().map(piece).collect();
    let sound = rest.is_empty() && pieces.iter().all(|piece| piece.len as usize <= MOST);
    sound.then_some(pieces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs::Incoming;

    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        let mut drawn = blake3::Hasher::new();
        drawn.update(&seed.to_le_bytes()).finalize_xof().fill(&mut bytes);
        bytes
    }

    /// `bytes` as an archive in `dir`: its file, and its name.
    fn kept(dir: &Path, bytes: &[u8]) -> (std::fs::File, String) {
        let mut incoming = Incoming::new(dir).unwrap();
        incoming.write(bytes).unwrap();
        let (name, _) = incoming.keep(None).unwrap();
        (std::fs::File::open(dir.join(&name)).unwrap(), name)
    }

    fn delta(dir: &Path, old: &[u8], new: &[u8]) -> (std::fs::File, Vec<Piece>, String) {
        let base = pieces(old).unwrap();
        let (archive, name) = kept(dir, new);
        let sent = hashes_in(&hashes(&base)).unwrap();
        let made = write(&sent, &archive, &pieces(new).unwrap(), &name, Vec::new()).unwrap();
        (kept(dir, &made).0, base, name)
    }

    fn built(dir: &Path, delta: &std::fs::File, base: &[Piece], old: &[u8]) -> Result<String> {
        let plan = read(delta, base, u64::MAX)?;
        let mut into = Incoming::new(dir)?;
        into.filled(|file| {
            plan.build(delta, base, file, |out| {
                // (In writes that end anywhere.)
                old.chunks(100_003).try_for_each(|part| out.write_all(part))
            })
        })?;
        into.keep(Some(&plan.name)).map(|(name, _)| name).map_err(Error::other)
    }

    /// Bytes put in the middle move all that comes after them, and only the pieces they are in
    /// are sent.
    #[test]
    fn a_delta_holds_what_changed_and_makes_the_same_archive() {
        let dir = crate::scratch::Scratch::new("kith-delta-same");
        let old = noise(1, 24 << 20);
        let mut new = old.clone();
        new.splice(9_000_000..9_000_000, noise(2, 5000));
        new.truncate(23 << 20);
        let (delta, base, name) = delta(&dir, &old, &new);
        let size = delta.metadata().unwrap().len();
        assert!(size < 10 << 20, "{size}");
        assert_eq!(built(&dir, &delta, &base, &old).unwrap(), name);
        // An archive whose parts moved: pieces are taken in any order, and more than once.
        let moved = [&old[12 << 20..], &old[..12 << 20], &old[12 << 20..]].concat();
        let (delta, base, name) = self::delta(&dir, &old, &moved);
        assert!(delta.metadata().unwrap().len() < 20 << 20);
        assert_eq!(built(&dir, &delta, &base, &old).unwrap(), name);
        // Nothing in common, and nothing at all.
        for new in [noise(3, 3 << 20), Vec::new()] {
            let (delta, base, name) = self::delta(&dir, &old, &new);
            assert_eq!(built(&dir, &delta, &base, &old).unwrap(), name);
        }
    }

    /// The copy changed since its pieces were listed, or there is less of it than there was: an
    /// error, never a copy that is neither.
    #[test]
    fn a_delta_on_another_archive_is_an_error() {
        let dir = crate::scratch::Scratch::new("kith-delta-other");
        let old = noise(1, 8 << 20);
        let new = [&old[..], &noise(2, 100)[..]].concat();
        let (delta, base, _) = delta(&dir, &old, &new);
        let mut other = old.clone();
        other[100] ^= 1;
        assert!(built(&dir, &delta, &base, &other).is_err());
        assert!(built(&dir, &delta, &base, &old[..1 << 20]).is_err());
        assert!(built(&dir, &delta, &base, &old).is_ok());
    }

    #[test]
    fn a_delta_another_node_made_up_is_refused_before_anything_is_written() {
        let dir = crate::scratch::Scratch::new("kith-delta-forged");
        let base = pieces(&noise(1, 3 << 20)[..]).unwrap();
        let (_, name) = kept(&dir, b"x");
        let refused = |text: &[u8], most: u64| {
            let (file, _) = kept(&dir, text);
            read(&file, &base, most).unwrap_err().to_string()
        };
        let headed = |size: u64, rest: &[u8]| [format!("{MAGIC} {name} {size}\n").as_bytes(), rest].concat();
        let run = |first: u32, count: u32| [&b"="[..], &first.to_le_bytes(), &count.to_le_bytes()].concat();
        let some = base[0].len.into();
        for (text, most, why) in [
            (b"tar".to_vec(), 9, "does not start"),
            (format!("{MAGIC} ../../x 1\n").into_bytes(), 9, "does not name"),
            (headed(10, b""), 9, "more than the 9"),
            (headed(some, &run(0, u32::MAX)), u64::MAX, "not there"),
            (headed(some, &run(u32::MAX, 1)), u64::MAX, "not there"),
            (headed(some, b"?0000"), u64::MAX, "no known kind"),
            (headed(some + 1, &run(0, 1)), u64::MAX, "cut short"),
            (headed(4, b"+\x04\0\0\0abc"), u64::MAX, "cut short"),
            (headed(4, b"+\xff\xff\xff\xffabc"), u64::MAX, "too long"),
        ] {
            let said = refused(&text, most);
            assert!(said.contains(why), "{why}: {said}");
        }
        let (whole, _) = kept(&dir, &headed(some, &run(0, 1)));
        assert_eq!(read(&whole, &base, some).unwrap().kept, [(0, 0)]);
    }

    #[test]
    fn a_list_of_pieces_is_recalled_for_its_own_archive_only() {
        let dir = crate::scratch::Scratch::new("kith-delta-list");
        let path = dir.join("list");
        let found = pieces(&noise(1, 3 << 20)[..]).unwrap();
        remember(&path, "one", &found).unwrap();
        assert_eq!(recall(&path, "one").unwrap(), found);
        assert_eq!(recall(&path, "on"), None);
        assert_eq!(recall(&path, "two"), None);
        std::fs::write(&path, &std::fs::read(&path).unwrap()[..50]).unwrap();
        assert_eq!(recall(&path, "one"), None);
        // One piece is sent whole: an old list does not stay.
        remember(&path, "one", &found[..1]).unwrap();
        assert!(!path.exists());
        assert_eq!(hashes_in(&[0; 33]), None);
    }
}

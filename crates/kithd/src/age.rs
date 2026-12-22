//! A backup's archive encrypted with a passphrase, in the format of `age`
//! (<https://age-encryption.org/v1>, the `scrypt` recipient): a cluster that is gone took its
//! kithd with it, and `age -d` opens the file without either.
//!
//! The passphrase is stretched to a key that wraps the file's own random key, which encrypts
//! 64 KiB at a time (ChaCha20-Poly1305), the last piece marked as the last: a file cut short,
//! or with a byte changed, is an error.

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD as BASE64;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::{hkdf, hmac, pbkdf2};
use std::io::{Error, Read, Result, Write};
use zeroize::Zeroizing;

/// What an encrypted file starts with.
pub const MAGIC: &[u8] = b"age-encryption.org/v1\n";
/// The fewest characters of a passphrase.
pub const SHORTEST: usize = 20;
/// How hard the passphrase is stretched: 2^15 is 32 MiB and about 0.1 s. (`age` takes 2^18, for
/// passphrases people think up. A node may have 1 GiB in all, and SHORTEST is what guards it here.)
const COST: u32 = 15;
/// The hardest a file read here may ask for: 256 MiB, what `age` itself makes.
const HARDEST: u32 = 18;
const PIECE: usize = 64 << 10;
const TAG: usize = 16;

fn wrong(why: &str) -> Error {
    Error::other(format!("the encrypted archive {why}"))
}

// ---- The passphrase ----

/// Salsa20/8 on 16 words.
fn salsa(words: &mut [u32; 16]) {
    let was = *words;
    for _ in 0..4 {
        for [a, b, c, d] in [
            [0, 4, 8, 12],
            [5, 9, 13, 1],
            [10, 14, 2, 6],
            [15, 3, 7, 11],
            [0, 1, 2, 3],
            [5, 6, 7, 4],
            [10, 11, 8, 9],
            [15, 12, 13, 14],
        ] {
            words[b] ^= words[a].wrapping_add(words[d]).rotate_left(7);
            words[c] ^= words[b].wrapping_add(words[a]).rotate_left(9);
            words[d] ^= words[c].wrapping_add(words[b]).rotate_left(13);
            words[a] ^= words[d].wrapping_add(words[c]).rotate_left(18);
        }
    }
    for (word, was) in words.iter_mut().zip(was) {
        *word = word.wrapping_add(was);
    }
}

/// scrypt's BlockMix of `block` (2r times 16 words) into `out`.
fn mix(block: &[u32], out: &mut [u32]) {
    let (parts, _) = block.as_chunks::<16>();
    let mut last = parts[parts.len() - 1];
    for (index, part) in parts.iter().enumerate() {
        last.iter_mut().zip(part).for_each(|(word, other)| *word ^= other);
        salsa(&mut last);
        let to = index / 2 + (index % 2) * (parts.len() / 2);
        out[to * 16..][..16].copy_from_slice(&last);
    }
}

/// scrypt (RFC 7914) with p = 1 and N = 2^`cost`: ring has no memory-hard function, and argon2
/// is not what the format names.
fn scrypt(passphrase: &[u8], salt: &[u8], cost: u32, r: usize) -> Zeroizing<[u8; 32]> {
    let once = std::num::NonZeroU32::MIN;
    let mut bytes = Zeroizing::new(vec![0; 128 * r]);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, once, salt, passphrase, &mut bytes);
    let (words, _) = bytes.as_chunks::<4>();
    let mut block = Zeroizing::new(words.iter().map(|word| u32::from_le_bytes(*word)).collect::<Vec<_>>());
    let (size, times) = (block.len(), 1usize << cost);
    let mut mixed = Zeroizing::new(vec![0u32; size]);
    let mut seen = Zeroizing::new(vec![0u32; size * times]);
    for kept in seen.chunks_exact_mut(size) {
        kept.copy_from_slice(&block);
        mix(&block, &mut mixed);
        std::mem::swap(&mut *block, &mut *mixed);
    }
    for _ in 0..times {
        let at = block[size - 16] as usize & (times - 1);
        block
            .iter_mut()
            .zip(&seen[at * size..])
            .for_each(|(word, other)| *word ^= other);
        mix(&block, &mut mixed);
        std::mem::swap(&mut *block, &mut *mixed);
    }
    for (bytes, word) in bytes.chunks_exact_mut(4).zip(block.iter()) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, once, &bytes, passphrase, &mut *key);
    key
}

// ---- The keys ----

fn cipher(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32 bytes"))
}

/// The key that wraps the file's: from the passphrase and the header's salt.
fn wrapping(passphrase: &str, salt: &[u8; 16], cost: u32) -> LessSafeKey {
    let salt = [b"age-encryption.org/v1/scrypt", &salt[..]].concat();
    cipher(&scrypt(passphrase.as_bytes(), &salt, cost, 8))
}

fn derived(file: &[u8], salt: &[u8], what: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    let from = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(file);
    from.expand(&[what], hkdf::HKDF_SHA256)
        .and_then(|made| made.fill(&mut *key))
        .expect("as long as SHA-256");
    key
}

/// The authentication of a header, up to and with its `---`.
fn header_key(file: &[u8]) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &*derived(file, b"", b"header"))
}

/// The nonce of the piece `at`, and whether it is the last.
fn nonce(at: u64, last: bool) -> Nonce {
    let mut bytes = [0; 12];
    bytes[3..11].copy_from_slice(&at.to_be_bytes());
    bytes[11] = last.into();
    Nonce::assume_unique_for_key(bytes)
}

// ---- Writing ----

/// What is written to it goes to `out` encrypted. [`Sealing::finish`] writes the end.
pub struct Sealing<W> {
    out: W,
    key: LessSafeKey,
    piece: Vec<u8>,
    at: u64,
}

impl<W: Write> Sealing<W> {
    pub fn new(mut out: W, passphrase: &str) -> Result<Self> {
        let drawn = Zeroizing::new(crate::crypt::random::<48>());
        let (parts, _) = drawn.as_chunks::<16>();
        let (salt, file, start) = (&parts[0], &parts[1], &parts[2]);
        let mut wrapped = file.to_vec();
        wrapping(passphrase, salt, COST)
            .seal_in_place_append_tag(nonce(0, false), Aad::empty(), &mut wrapped)
            .map_err(|_| wrong("could not be begun"))?;
        let mut header = MAGIC.to_vec();
        header.extend(
            format!(
                "-> scrypt {} {COST}\n{}\n---",
                BASE64.encode(salt),
                BASE64.encode(&wrapped)
            )
            .bytes(),
        );
        let proof = hmac::sign(&header_key(file), &header);
        header.extend(format!(" {}\n", BASE64.encode(proof)).bytes());
        out.write_all(&header)?;
        out.write_all(start)?;
        let key = cipher(&*derived(file, start, b"payload"));
        let piece = Vec::with_capacity(PIECE + TAG);
        Ok(Self { out, key, piece, at: 0 })
    }

    fn piece(&mut self, last: bool) -> Result<()> {
        self.key
            .seal_in_place_append_tag(nonce(self.at, last), Aad::empty(), &mut self.piece)
            .map_err(|_| wrong("could not be written"))?;
        self.out.write_all(&self.piece)?;
        self.piece.clear();
        self.at += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.piece(true)?;
        Ok(self.out)
    }
}

impl<W: Write> Write for Sealing<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<usize> {
        // (A full piece waits for the byte after it: the last one is full, or shorter.)
        if self.piece.len() == PIECE && !bytes.is_empty() {
            self.piece(false)?;
        }
        let taken = bytes.len().min(PIECE - self.piece.len());
        self.piece.extend_from_slice(&bytes[..taken]);
        Ok(taken)
    }

    fn flush(&mut self) -> Result<()> {
        self.out.flush()
    }
}

// ---- Reading ----

/// The bytes that were encrypted into `from`, a piece at a time: each is checked before any of it
/// is given out.
pub struct Opened<R> {
    from: R,
    key: LessSafeKey,
    /// A piece as it came, with the byte after it if there is one.
    piece: Vec<u8>,
    /// What is still to give out of the piece that was opened.
    clear: std::ops::Range<usize>,
    at: u64,
    done: bool,
}

/// A line of the header, without its end.
fn line(from: &mut impl Read, header: &mut Vec<u8>) -> Result<String> {
    let start = header.len();
    loop {
        let mut byte = [0];
        from.read_exact(&mut byte).map_err(|_| wrong("ends in its header"))?;
        header.push(byte[0]);
        if byte[0] == b'\n' {
            let line = String::from_utf8_lossy(&header[start..header.len() - 1]);
            return Ok(line.into_owned());
        }
        if header.len() > 1024 {
            return Err(wrong("has a header longer than a passphrase's"));
        }
    }
}

impl<R: Read> Opened<R> {
    /// `from`, which starts with [`MAGIC`].
    pub fn new(from: R, passphrase: &str) -> Result<Self> {
        Self::by(from, |salt, cost| wrapping(passphrase, salt, cost))
    }

    /// [`Opened::new`], with the key that a salt and a cost give.
    fn by(mut from: R, wrapping: impl FnOnce(&[u8; 16], u32) -> LessSafeKey) -> Result<Self> {
        let other = || wrong("is not one that a passphrase alone opens");
        let mut header = Vec::new();
        if line(&mut from, &mut header)?.as_bytes() != &MAGIC[..MAGIC.len() - 1] {
            return Err(wrong("does not start as one"));
        }
        let recipient = line(&mut from, &mut header)?;
        let said = recipient
            .strip_prefix("-> scrypt ")
            .and_then(|said| said.split_once(' '));
        let (salt, cost) = said.ok_or_else(other)?;
        let salt: [u8; 16] = BASE64
            .decode(salt)
            .ok()
            .and_then(|salt| salt.try_into().ok())
            .ok_or_else(other)?;
        let cost: u32 = cost.parse().map_err(|_| other())?;
        if !(1..=HARDEST).contains(&cost) {
            return Err(wrong(&format!(
                "asks for 2^{cost} rounds of scrypt, more than the 2^{HARDEST} done here"
            )));
        }
        let mut file = BASE64.decode(line(&mut from, &mut header)?).map_err(|_| other())?;
        if file.len() != 32 {
            return Err(other());
        }
        let file: Zeroizing<Vec<u8>> = Zeroizing::new(
            wrapping(&salt, cost)
                .open_in_place(nonce(0, false), Aad::empty(), &mut file)
                .map_err(|_| wrong("was made with another passphrase"))?
                .to_vec(),
        );
        let signed = header.len() + 3;
        let proof = line(&mut from, &mut header)?;
        let proof = proof.strip_prefix("--- ").and_then(|proof| BASE64.decode(proof).ok());
        hmac::verify(&header_key(&file), &header[..signed], &proof.ok_or_else(other)?)
            .map_err(|_| wrong("has a header somebody changed"))?;
        let mut start = [0; 16];
        from.read_exact(&mut start).map_err(|_| wrong("ends in its header"))?;
        Ok(Self {
            key: cipher(&*derived(&file, &start, b"payload")),
            from,
            piece: Vec::with_capacity(PIECE + TAG + 1),
            clear: 0..0,
            at: 0,
            done: false,
        })
    }

    /// The next piece, opened. (The one after it is begun, to know whether this is the last.)
    fn next(&mut self) -> Result<()> {
        let held = PIECE + TAG;
        let over = self.piece.len().saturating_sub(held);
        self.piece.drain(..self.piece.len() - over);
        let want = held + 1 - self.piece.len();
        (&mut self.from).take(want as u64).read_to_end(&mut self.piece)?;
        let last = self.piece.len() <= held;
        let end = self.piece.len().min(held);
        let opened = self
            .key
            .open_in_place(nonce(self.at, last), Aad::empty(), &mut self.piece[..end])
            .map_err(|_| wrong("is cut short, or was changed"))?
            .len();
        // (Only an empty file has an empty piece.)
        if opened == 0 && self.at > 0 {
            return Err(wrong("ends in a piece with nothing in it"));
        }
        (self.clear, self.done) = (0..opened, last);
        self.at += 1;
        Ok(())
    }
}

impl<R: Read> Read for Opened<R> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        while self.clear.is_empty() {
            if self.done {
                return Ok(0);
            }
            self.next()?;
        }
        let taken = buf.len().min(self.clear.len());
        buf[..taken].copy_from_slice(&self.piece[self.clear.start..][..taken]);
        self.clear.start += taken;
        Ok(taken)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "correct horse battery staple";

    fn sealed(bytes: &[u8]) -> Vec<u8> {
        let mut sealing = Sealing::new(Vec::new(), PASSPHRASE).unwrap();
        // (In writes that end anywhere.)
        bytes.chunks(50_001).for_each(|part| sealing.write_all(part).unwrap());
        sealing.finish().unwrap()
    }

    fn opened(file: &[u8], passphrase: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        Opened::new(file, passphrase)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// RFC 7914's first example, and one of the size used here (from Python's `hashlib.scrypt`).
    #[test]
    fn age_scrypt_is_scrypt() {
        let hex = crate::pki::hex;
        assert_eq!(
            hex(&*scrypt(b"", b"", 4, 1)),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
        );
        assert_eq!(
            hex(&*scrypt(b"passphrase", b"salt", 10, 8)),
            "12b89583aaa583a69c7137cfae83af82c201675df13172714ebef5f73029d39c"
        );
    }

    #[test]
    fn age_gives_back_what_it_was_given_at_every_length() {
        for len in [0, 1, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE, 3 * PIECE + 7] {
            let bytes: Vec<u8> = (0..len).map(|at| (at * 31 % 251) as u8).collect();
            assert!(opened(&sealed(&bytes), PASSPHRASE).unwrap() == bytes, "{len}");
        }
    }

    /// A file that `age` 1.4.0 made (`age -p`), so the format is its and not just our own. (Its
    /// 2^18 rounds take a debug build half a minute: the key they give is Python's `hashlib.scrypt`'s.)
    #[test]
    fn age_opens_a_file_that_age_made() {
        let file = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBoMkt6KzJXVk1kNnVodmFpNDRLNjdnIDE4Cm1YK3Z\
                    xaW45bWV2R1owa3FrblFQSyt4dkwrcEU3alpiVERKY2trZS90NDgKLS0tIE1aa2xYa0M4ZXZ3SU42RXRIWT\
                    ZiS0hoQnFPUXBZR0pidlJkallRclRNMlUKZ6syhyKfMUXSbZw3uHR9+9aX0ka/CBILQHmMstLhTfKMXc1oz\
                    GGVYn4d/yA=";
        let file = base64::engine::general_purpose::STANDARD.decode(file).unwrap();
        let key = "aa619c2592f0bd7d8582e39182bc5e0adc2a40f2d63f0368020ae8c6a50878a9";
        let key = std::array::from_fn(|at| u8::from_str_radix(&key[2 * at..][..2], 16).unwrap());
        let stretched = |_: &[u8; 16], cost| {
            assert_eq!(cost, 18);
            cipher(&key)
        };
        let mut bytes = Vec::new();
        let mut opened = Opened::by(&file[..], stretched).unwrap();
        opened.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"made by age\n");
    }

    #[test]
    fn age_a_changed_or_cut_file_is_an_error() {
        let bytes = vec![7u8; 2 * PIECE + 10];
        let file = sealed(&bytes);
        let said = |file: &[u8], passphrase: &str| opened(file, passphrase).unwrap_err().to_string();
        assert!(said(&file, "another passphrase that is long").contains("another passphrase"));
        let payload = file.len() - (2 * PIECE + 10 + 3 * TAG);
        // Cut in a piece, and at the end of one: the last is not marked as the last.
        for end in [file.len() - 1, payload + PIECE + TAG, payload + 5, payload, 30] {
            let why = said(&file[..end], PASSPHRASE);
            assert!(
                why.contains("cut short") || why.contains("ends in its header"),
                "{end}: {why}"
            );
        }
        for at in [payload + 3, file.len() - 1] {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert!(said(&changed, PASSPHRASE).contains("was changed"));
        }
        let text = String::from_utf8_lossy(&file[..200]).into_owned();
        let cost = |cost: u32| text.replacen(&format!(" {COST}\n"), &format!(" {cost}\n"), 1);
        assert!(said(cost(30).as_bytes(), PASSPHRASE).contains("more than the 2^18"));
        assert!(said(b"age-encryption.org/v1\n-> X25519 abc\n", PASSPHRASE).contains("passphrase alone"));
    }
}

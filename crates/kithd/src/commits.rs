//! Who signed a git commit (`spec.git.verifySignedCommits` of a Source): an SSH signature, as git
//! makes one with `gpg.format=ssh`, by one of the keys the Source lists. The commit names its tree,
//! and the tree every file by its hash, so the one signature is of all that is read.
//
// ponytail: ssh-ed25519 keys only, checked here: git would run gpg or ssh-keygen for it, which a
// node need not have. OpenPGP, RSA, ECDSA and security keys (sk-) are refused by name.

use base64::Engine;
use ring::{digest, signature};

/// The one kind of key taken.
const KIND: &str = "ssh-ed25519";
/// What an SSH signature of anything starts with (OpenSSH's PROTOCOL.sshsig).
const MAGIC: &[u8] = b"SSHSIG";

/// The next string of `at`, as SSH writes one: its length in four bytes, and its bytes.
fn string<'a>(at: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = at.split_first_chunk::<4>()?;
    let (string, rest) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
    *at = rest;
    Some(string)
}

/// The 32 bytes of the ed25519 key (or the 64 of its signature) in `blob`: its kind, then those.
fn ed25519(mut blob: &[u8]) -> Option<&[u8]> {
    let kind = string(&mut blob)?;
    let bytes = string(&mut blob)?;
    (kind == KIND.as_bytes() && blob.is_empty()).then_some(bytes)
}

/// The key in a line of a `.pub` file (`ssh-ed25519 AAAA… comment`), as a signature names it.
fn public(line: &str) -> Result<Vec<u8>, String> {
    let mut words = line.split_whitespace();
    let (kind, key) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
    let blob = base64::engine::general_purpose::STANDARD.decode(key).ok();
    let blob = blob.filter(|blob| kind == KIND && ed25519(blob).is_some_and(|key| key.len() == 32));
    blob.ok_or(format!(
        "spec.git.signers: {line:?} is not an {KIND} public key (a line of a .pub file)"
    ))
}

/// Is `commit` (what `git cat-file commit` says) signed by one of `signers`? If not, why.
pub fn signed(commit: &[u8], signers: &[String]) -> Result<(), String> {
    let signers: Vec<Vec<u8>> = signers.iter().map(|line| public(line)).collect::<Result<_, _>>()?;
    if signers.is_empty() {
        return Err(
            "spec.git.verifySignedCommits needs spec.git.signers, the public keys that may sign: add them after \
             every node is updated (what was applied stays until then)"
                .into(),
        );
    }
    // The signature is a header of the commit (its later lines start with a space), and what is
    // signed is the commit without it.
    let head = commit
        .windows(2)
        .position(|two| two == b"\n\n")
        .map_or(commit.len(), |at| at + 1);
    let (mut signed, mut armor) = (Vec::with_capacity(commit.len()), Vec::new());
    // (`gpgsig-sha256` is the signature of the same commit in a repository of the other hash: it is
    // no part of what is signed either.)
    let (mut in_ours, mut in_other) = (false, false);
    for line in commit[..head].split_inclusive(|byte| *byte == b'\n') {
        let more = line.strip_prefix(b" ");
        let first = line.strip_prefix(b"gpgsig ");
        in_ours = first.is_some() || (in_ours && more.is_some());
        in_other = line.starts_with(b"gpgsig-sha256 ") || (in_other && more.is_some());
        match first.or(more).filter(|_| in_ours) {
            Some(part) => armor.extend_from_slice(part),
            None if in_other => {}
            None => signed.extend_from_slice(line),
        }
    }
    signed.extend_from_slice(&commit[head..]);
    if armor.is_empty() {
        return Err("the commit is not signed".into());
    }
    let armor = String::from_utf8_lossy(&armor);
    let inner = armor
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|rest| rest.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or_else(|| format!("the commit is not signed with an SSH key: only an {KIND} one is taken"))?;
    let inner: String = inner.split_whitespace().collect();
    let read = base64::engine::general_purpose::STANDARD.decode(inner).ok();
    let read = read.as_deref().and_then(|blob| checked(blob, &signed, &signers));
    read.unwrap_or_else(|| Err(format!("the commit's signature is not one by an {KIND} key")))
}

/// Does the signature `blob` hold for `message`, by one of `signers`? `None`: it cannot be read.
fn checked(blob: &[u8], message: &[u8], signers: &[Vec<u8>]) -> Option<Result<(), String>> {
    let mut at = blob.strip_prefix(MAGIC)?.strip_prefix(&1u32.to_be_bytes())?;
    let (key, namespace, reserved) = (string(&mut at)?, string(&mut at)?, string(&mut at)?);
    let (hash, sig) = (string(&mut at)?, string(&mut at)?);
    let hashed = match hash {
        b"sha512" => digest::digest(&digest::SHA512, message),
        b"sha256" => digest::digest(&digest::SHA256, message),
        _ => return None,
    };
    let (public, sig) = (ed25519(key)?, ed25519(sig)?);
    // (A signature of a file, or for another program, by the same key is none of a commit.)
    if namespace != b"git" {
        return None;
    }
    if !signers.iter().any(|signer| signer == key) {
        let named = base64::engine::general_purpose::STANDARD.encode(key);
        return Some(Err(format!(
            "the commit is signed by {KIND} {named}, which is not in spec.git.signers"
        )));
    }
    let mut bytes = MAGIC.to_vec();
    for part in [namespace, reserved, hash, hashed.as_ref()] {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    let holds = signature::UnparsedPublicKey::new(&signature::ED25519, public).verify(&bytes, sig);
    Some(holds.map_err(|_| "the commit's signature does not hold".to_string()))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// The one file of the tree [`COMMIT`] names, `a.yaml`.
    pub const FILE: &str =
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: signed }\nspec: { data: { a: b } }\n";
    /// A commit made by `git commit -S` (git 2.56, OpenSSH), and the key it is signed by.
    pub const COMMIT: &str = "tree 3114869ad2d7f1d72ea699a9a16b174e1b9739a4
author t <t@t> 1700000000 +0000
committer t <t@t> 1700000000 +0000
gpgsig -----BEGIN SSH SIGNATURE-----
 U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgjj5bS73VK+QSBG90L9qWmxcZMB
 eyE3rjkkha58ptImQAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
 AAAAQATwu4GD70lZHb+qqeP5V/19F05MFHNtiTrYZhr8tjCqhgJ9YKKheMfDb6/Lk6Cg0g
 AQwP0ATc2ocow+tAKTtgw=
 -----END SSH SIGNATURE-----

signed
";
    pub const SIGNER: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII4+W0u91SvkEgRvdC/alpsXGTAXshN645JIWufKbSJk signer";
    const OTHER: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f other";

    /// A commit is signed only if one of the keys listed signed all of it, and what is wrong is said.
    #[test]
    fn a_commit_is_signed_by_a_listed_key_or_not_at_all() {
        let by = |commit: &str, signers: &[&str]| {
            let signers: Vec<String> = signers.iter().map(|signer| signer.to_string()).collect();
            signed(commit.as_bytes(), &signers).map_or_else(|why| why, |()| "signed".to_string())
        };
        assert_eq!(by(COMMIT, &[OTHER, SIGNER]), "signed");
        let both = COMMIT.replace("SIGNATURE-----\n\n", "SIGNATURE-----\ngpgsig-sha256 x\n y\n\n");
        assert_eq!(
            by(&both, &[SIGNER]),
            "signed",
            "with a signature for the other hash too"
        );
        let not = [
            (by(COMMIT, &[OTHER]), "not in spec.git.signers"),
            (by(COMMIT, &[]), "needs spec.git.signers"),
            (by(COMMIT, &["ssh-rsa AAAA"]), "is not an ssh-ed25519 public key"),
            (by(&COMMIT.replace("tree 3", "tree 4"), &[SIGNER]), "does not hold"),
            (
                by(&COMMIT.replace("\nsigned\n", "\nother\n"), &[SIGNER]),
                "does not hold",
            ),
            (
                by(&COMMIT.replace("AAAADZ2l0", "AAAADZ2l1"), &[SIGNER]),
                "is not one by",
            ),
            (
                by("tree 3\nauthor t\n\ngpgsig in the words\n", &[SIGNER]),
                "is not signed",
            ),
            (
                by("tree 3\ngpgsig -----BEGIN PGP SIGNATURE-----\n x\n\nm\n", &[SIGNER]),
                "not signed with an SSH key",
            ),
        ];
        for (said, wanted) in not {
            assert!(said.contains(wanted), "{said:?} instead of {wanted:?}");
        }
        // Each length in a signature is held to what is there.
        let armor = COMMIT
            .split("SIGNATURE-----")
            .nth(1)
            .unwrap()
            .replace("-----END SSH ", "");
        let armor: String = armor.split_whitespace().collect();
        let blob = base64::engine::general_purpose::STANDARD.decode(armor).unwrap();
        for end in 0..blob.len() {
            assert!(checked(&blob[..end], b"", &[]).is_none(), "cut at {end}");
        }
    }
}

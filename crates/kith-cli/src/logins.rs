//! The login a container tool keeps for a registry (`docker login`, `podman login --authfile`), for
//! `kith package push` and `pull` and `kith source push`: read from `config.json` in `$DOCKER_CONFIG`
//! or `~/.docker`, and sent with the request to kithd, which talks to the registry.
//
// ponytail: only what the file itself holds. One a credential helper keeps is said to be there and is
// not asked for: that runs another program with its own prompts.

use serde_json::Value;

/// What a base64 character stands for.
fn sextet(byte: u8) -> Option<u32> {
    let at = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(at))
}

/// The text that `encoded` is the base64 of, if it is.
fn unbase64(encoded: &str) -> Option<String> {
    let mut bytes = Vec::new();
    for four in encoded.trim().trim_end_matches('=').as_bytes().chunks(4) {
        let bits = four.iter().try_fold(0, |bits, byte| Some(bits << 6 | sextet(*byte)?))?;
        let bits = bits << (6 * (4 - four.len()));
        bytes.extend_from_slice(&bits.to_be_bytes()[1..four.len()]);
    }
    String::from_utf8(bytes).ok()
}

/// The registry a key of the file, or `oci://HOST[:PORT]/PATH`, names: Docker Hub has several names.
fn registry(named: &str) -> &str {
    let rest = named.split_once("://").map_or(named, |(_, rest)| rest);
    match rest.split('/').next().unwrap_or_default() {
        "index.docker.io" | "registry-1.docker.io" => "docker.io",
        host => host,
    }
}

/// Is the registry `url` is in one of the machine that asks it?
pub fn on_this_machine(url: &str) -> bool {
    let host = registry(url);
    let host = match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((v6, _)) => v6,
        None => host.split(':').next().unwrap_or_default(),
    };
    host.eq_ignore_ascii_case("localhost") || host.parse().is_ok_and(|ip: std::net::IpAddr| ip.is_loopback())
}

/// The user name and password that `config` (the file's text) holds for the registry `url` is in.
fn login_in(config: &str, url: &str) -> Result<Option<(String, String)>, String> {
    let config: Value = serde_json::from_str(config).map_err(|e| e.to_string())?;
    let host = registry(url);
    let kept = config["auths"].as_object().into_iter().flatten();
    let kept = kept.filter(|(named, _)| registry(named) == host).map(|(_, kept)| kept);
    let read = |kept: &Value| {
        let auth = kept["auth"].as_str().and_then(unbase64);
        let (name, password) = auth.as_deref()?.split_once(':')?;
        (!name.is_empty()).then(|| (name.to_string(), password.to_string()))
    };
    if let Some(login) = kept.clone().find_map(read) {
        return Ok(Some(login));
    }
    let helper = config["credHelpers"][host].as_str();
    match helper.or(config["credsStore"].as_str().filter(|_| kept.count() > 0)) {
        Some(helper) => Err(format!(
            "the login for {host} is kept by docker-credential-{helper}, which kith does not ask"
        )),
        None => Ok(None),
    }
}

/// The login kept for the registry `url` is in, if one is: what cannot be read is said, and the
/// registry is then asked without one, which it may well take.
pub fn login(url: &str) -> Option<(String, String)> {
    let home = || std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".docker"));
    let dir = std::env::var_os("DOCKER_CONFIG").map(Into::into).or_else(home)?;
    let path = dir.join("config.json");
    // (No file: nobody logged in.)
    let config = std::fs::read_to_string(&path).ok()?;
    login_in(&config, url).unwrap_or_else(|why| {
        eprintln!("warning: {}: {why}; asking without a login", path.display());
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The login of the very registry is found under each way the file names one, and no other's.
    #[test]
    fn a_registrys_login_is_what_docker_login_kept() {
        // (ann:s3cret, ann:other and ann:p:q.)
        let config = r#"{ "auths": {
            "ghcr.example": { "auth": "YW5uOnMzY3JldA==" },
            "https://index.docker.io/v1/": { "auth": "YW5uOm90aGVy" },
            "registry.example:5000": { "auth": "YW5uOnA6cQ==" },
            "kept.example": {}
        }, "credHelpers": { "helped.example": "pass" }, "credsStore": "secretservice" }"#;
        let login = |url: &str| login_in(config, url);
        let ann = |password: &str| Ok(Some(("ann".to_string(), password.to_string())));
        assert_eq!(login("oci://ghcr.example/team/packages"), ann("s3cret"));
        assert_eq!(login("oci://docker.io/team"), ann("other"));
        assert_eq!(login("oci://registry.example:5000/x"), ann("p:q"));
        // Another port or a name that only starts so is another registry.
        for other in [
            "oci://registry.example/x",
            "oci://ghcr.example.evil/x",
            "oci://example/x",
        ] {
            assert_eq!(login(other), Ok(None), "{other}");
        }
        for (url, helper) in [
            ("oci://helped.example/x", "pass"),
            ("oci://kept.example/x", "secretservice"),
        ] {
            let said = login(url).unwrap_err();
            assert!(said.contains(&format!("docker-credential-{helper}")), "{said}");
        }
        assert_eq!(login_in("{}", "oci://ghcr.example/x"), Ok(None));
        for own in [
            "localhost:5000",
            "127.0.0.1",
            "127.8.0.1:5000",
            "[::1]:5000",
            "LOCALHOST",
        ] {
            assert!(on_this_machine(&format!("oci://{own}/x")), "{own}");
        }
        for other in ["ghcr.example", "localhost.example", "192.0.2.1:5000", "[2001:db8::1]"] {
            assert!(!on_this_machine(&format!("oci://{other}/x")), "{other}");
        }
        assert!(login_in("not json", "oci://ghcr.example/x").is_err());
        for bad in ["YW5u", "a", "****", ""] {
            let config = format!(r#"{{ "auths": {{ "h": {{ "auth": "{bad}" }} }} }}"#);
            assert_eq!(login_in(&config, "oci://h/x"), Ok(None), "{bad}");
        }
    }
}

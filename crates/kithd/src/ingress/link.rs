//! A host only a link opens, until a time (`expose.link`, what `kith share` makes).
//!
//! The link carries a key, `https://HOST/PATH?kith-share=KEY`, and the store its SHA-256 only. Who
//! follows it is shown whose page comes next, and says yes; the key is then a cookie of that host
//! and out of the address, also for who follows the link again. Without either, no request reaches the Service. The host itself is no
//! secret: its certificate is in public logs within minutes.

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

/// The key in a link, and what the visitor's yes adds to it.
const KEY: &str = "kith-share";
const YES: &str = "kith-open";
/// (`__Host-`: a browser takes it from this host alone, over TLS, and gives it to no other.)
const COOKIE: &str = "__Host-kith-share";
/// How long after its end a host still says that it ended; then it is served no more.
const SAYS_SO: u64 = 86_400;

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    /// The SHA-256 of the key, in hex.
    pub key: String,
    /// When it ends (seconds since 1970).
    pub until: u64,
}

impl Link {
    pub fn ended(&self, now: u64) -> bool {
        now >= self.until
    }

    /// Whether the host is served at all: it is, for a day after its end, to say so.
    pub fn served(&self, now: u64) -> bool {
        now < self.until.saturating_add(SAYS_SO)
    }

    /// How long a connection may still be open.
    pub fn left(&self, now: u64) -> std::time::Duration {
        std::time::Duration::from_secs(self.until.saturating_sub(now))
    }

    fn opens(&self, key: &str) -> bool {
        let hash = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        crate::pki::hex(hash.as_ref()) == self.key
    }

    /// What a request is answered here, or none if it goes on to the Service, its `headers` then
    /// without the key. `host` is the one TLS was asked for.
    pub fn asks(
        &self,
        method: &Method,
        uri: &mut Uri,
        headers: &mut HeaderMap,
        host: &str,
        now: u64,
    ) -> Option<Response> {
        if self.ended(now) {
            return Some(page(StatusCode::GONE, "This link has ended.", ""));
        }
        let reads = *method == Method::GET || *method == Method::HEAD;
        let said = uri.query().unwrap_or_default();
        let (path, rest) = (uri.path(), without_key(said));
        let mark = if rest.is_empty() { "" } else { "?" };
        // (To this host by name: a path that starts with `//` would name another.)
        let clean = format!("https://{host}{path}{mark}{rest}");
        if self.shown(headers) {
            if rest == said {
                return None;
            }
            // (Who follows the link again has the cookie already: the page's own scripts and the
            // Service's log would have the key. What cannot be sent on has it taken out here.)
            if reads && !headers.contains_key(header::UPGRADE) {
                let mut answer = page(StatusCode::SEE_OTHER, "Opening.", "");
                let to = HeaderValue::try_from(clean).ok()?;
                answer.headers_mut().insert(header::LOCATION, to);
                return Some(answer);
            }
            return match format!("{path}{mark}{rest}").parse() {
                Ok(without) => {
                    *uri = without;
                    None
                }
                Err(_) => Some(page(StatusCode::BAD_REQUEST, "This address cannot be read.", "")),
            };
        }
        let key = said
            .split('&')
            .find_map(|part| part.strip_prefix(KEY)?.strip_prefix('='));
        let Some(key) = key.filter(|key| self.opens(key)) else {
            let why = "This page is shared by a link, and this is not the whole of it. Ask who sent it to you.";
            return Some(page(StatusCode::FORBIDDEN, why, ""));
        };
        if !reads {
            return Some(page(StatusCode::FORBIDDEN, "Open the link in a browser first.", ""));
        }
        if !said.split('&').any(|part| part == YES) {
            let more = format!(
                "<p>Somebody shares it from their own machines, until {}. Kith carries it and knows nothing of what is on \
                 it. Give it no password that you use elsewhere.</p><p><a href=\"{}\">Open it</a></p>",
                until(self.until),
                escaped(&format!("https://{host}{path}?{said}&{YES}"))
            );
            return Some(page(StatusCode::OK, &format!("{host} is not a public website"), &more));
        }
        let cookie = format!(
            "{COOKIE}={key}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
            self.until - now
        );
        let mut answer = page(StatusCode::SEE_OTHER, "Opening.", "");
        for (name, value) in [(header::LOCATION, clean), (header::SET_COOKIE, cookie)] {
            answer.headers_mut().insert(name, HeaderValue::try_from(value).ok()?);
        }
        Some(answer)
    }

    /// Whether the visitor's cookie opens it. It is taken out: the Service has no use for the key.
    fn shown(&self, headers: &mut HeaderMap) -> bool {
        let (mut shown, mut kept) = (false, Vec::new());
        for sent in headers.get_all(header::COOKIE) {
            for part in sent.as_bytes().split(|byte| *byte == b';') {
                let part = part.trim_ascii();
                match part
                    .strip_prefix(COOKIE.as_bytes())
                    .and_then(|rest| rest.strip_prefix(b"="))
                {
                    Some(key) => shown |= std::str::from_utf8(key).is_ok_and(|key| self.opens(key)),
                    None if !part.is_empty() => kept.push(part.to_vec()),
                    None => {}
                }
            }
        }
        headers.remove(header::COOKIE);
        if !kept.is_empty()
            && let Ok(kept) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
        {
            headers.insert(header::COOKIE, kept);
        }
        shown
    }
}

/// The query `said` with neither the key nor the yes in it.
fn without_key(said: &str) -> String {
    let theirs = |part: &&str| *part != YES && !part.strip_prefix(KEY).is_some_and(|rest| rest.starts_with('='));
    said.split('&').filter(theirs).collect::<Vec<_>>().join("&")
}

/// `Tue, 22 Dec 2026 18:04:00 GMT`
fn until(at: u64) -> String {
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at.min(253_402_300_799));
    httpdate::fmt_http_date(at)
}

fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A page of kithd's own on a shared host: `title` is text, `more` is HTML.
fn page(status: StatusCode, title: &str, more: &str) -> Response {
    let title = escaped(title);
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>{title}</title><style>body{{font:1.1rem/1.6 system-ui,sans-serif;max-width:34rem;margin:20vh auto;\
         padding:0 1.5rem;color-scheme:light dark}}a{{display:inline-block;padding:.5rem 1.2rem;border:1px solid;\
         border-radius:.4rem;color:inherit;text-decoration:none}}</style><h1>{title}</h1>{more}</html>"
    );
    let mut answer = (status, html).into_response();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        // (The key is in this page's address: it goes to no other site, and in no frame of one.)
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
        (HeaderName::from_static("x-robots-tag"), "noindex"),
    ] {
        answer.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "q3J5b2xvdmUta2V5LW9mLWEtbGluaw";

    fn link() -> Link {
        let hash = ring::digest::digest(&ring::digest::SHA256, SECRET.as_bytes());
        Link {
            key: crate::pki::hex(hash.as_ref()),
            until: 1000,
        }
    }

    fn asked(uri: &str, cookies: &[&str], now: u64) -> (Option<Response>, HeaderMap) {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(header::COOKIE, HeaderValue::try_from(*cookie).unwrap());
        }
        let mut uri: Uri = uri.parse().unwrap();
        let answer = link().asks(&Method::GET, &mut uri, &mut headers, "demo.example.org", now);
        (answer, headers)
    }

    async fn body(answer: Response) -> String {
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn a_shared_host_asks_for_its_link_then_for_a_yes_then_keeps_a_cookie() {
        for uri in ["/", "/?kith-share=", "/?kith-share=wrong", "/?x=1", "/?kith-open"] {
            assert_eq!(asked(uri, &[], 5).0.unwrap().status(), StatusCode::FORBIDDEN, "{uri}");
        }
        // The link: whose page this is, before anything of the Service.
        let first = asked(&format!("/a?x=1&kith-share={SECRET}"), &[], 5).0.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert!(!first.headers().contains_key(header::SET_COOKIE));
        assert_eq!(first.headers()[header::REFERRER_POLICY], "no-referrer");
        let said = body(first).await;
        assert!(said.contains("Thu, 01 Jan 1970 00:16:40 GMT"), "{said}");
        let next = format!("href=\"https://demo.example.org/a?x=1&amp;kith-share={SECRET}&amp;kith-open\"");
        assert!(said.contains(&next), "{said}");
        // The yes: a cookie, and an address without the key.
        let yes = asked(&format!("/a?x=1&kith-share={SECRET}&kith-open"), &[], 5)
            .0
            .unwrap();
        assert_eq!(yes.status(), StatusCode::SEE_OTHER);
        assert_eq!(yes.headers()[header::LOCATION], "https://demo.example.org/a?x=1");
        let cookie = yes.headers()[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(
            cookie.contains("Secure; HttpOnly; SameSite=Lax; Max-Age=995"),
            "{cookie}"
        );
        // The cookie lets requests through, and does not go on to the Service.
        let ours = cookie.split(';').next().unwrap();
        let (answer, headers) = asked("/a", &[&format!("a=b; {ours};c=d"), "e=f"], 999);
        assert!(answer.is_none());
        assert_eq!(headers[header::COOKIE], "a=b; c=d; e=f");
        let (answer, headers) = asked("/a", &[ours], 5);
        assert!(answer.is_none() && !headers.contains_key(header::COOKIE));
        let refused = asked("/a", &["__Host-kith-share=wrong"], 5).0.unwrap();
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    }

    /// Who follows the link again, with the cookie it gave: the Service is not sent the key, in no way.
    #[test]
    fn a_shared_hosts_key_reaches_no_service_from_who_is_in_already() {
        let cookie = format!("__Host-kith-share={SECRET}");
        let again = asked(&format!("/a?x=1&kith-share={SECRET}&y=2"), &[&cookie], 5)
            .0
            .unwrap();
        assert_eq!(again.status(), StatusCode::SEE_OTHER);
        assert_eq!(again.headers()[header::LOCATION], "https://demo.example.org/a?x=1&y=2");
        assert!(!again.headers().contains_key(header::SET_COOKIE));
        // What a redirect would lose goes on, without it.
        for (method, upgrade) in [(Method::POST, false), (Method::GET, true)] {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, HeaderValue::try_from(&cookie).unwrap());
            if upgrade {
                headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            }
            let mut uri: Uri = format!("/a?kith-share={SECRET}&x=1&kith-open").parse().unwrap();
            assert!(
                link()
                    .asks(&method, &mut uri, &mut headers, "demo.example.org", 5)
                    .is_none()
            );
            assert_eq!(uri, "/a?x=1");
        }
        let mut uri: Uri = "/a?x=kith-share&kith-shares=1".parse().unwrap();
        let mut headers = HeaderMap::from_iter([(header::COOKIE, HeaderValue::try_from(&cookie).unwrap())]);
        assert!(
            link()
                .asks(&Method::GET, &mut uri, &mut headers, "demo.example.org", 5)
                .is_none()
        );
        assert_eq!(uri, "/a?x=kith-share&kith-shares=1", "what is not the key stays");
    }

    /// The end holds for a visitor who is in already, and the host says so for a day.
    #[test]
    fn a_shared_host_ends_for_everyone_at_its_time() {
        let cookie = format!("__Host-kith-share={SECRET}");
        assert!(asked("/", &[&cookie], 999).0.is_none());
        assert_eq!(asked("/", &[&cookie], 1000).0.unwrap().status(), StatusCode::GONE);
        let link = link();
        assert!(link.served(1000 + SAYS_SO - 1) && !link.served(1000 + SAYS_SO));
        assert_eq!((link.left(990).as_secs(), link.left(2000).as_secs()), (10, 0));
    }

    /// Nothing of the address is HTML in the page, and a yes sends nobody to another host.
    #[tokio::test]
    async fn a_shared_hosts_pages_take_nothing_from_the_address() {
        let odd = format!("/'x'?y='&kith-share={SECRET}");
        let said = body(asked(&odd, &[], 5).0.unwrap()).await;
        assert!(said.contains("/&#39;x&#39;?y=&#39;&amp;"), "{said}");
        let away = format!("//evil.example/?kith-share={SECRET}&kith-open");
        let to = asked(&away, &[], 5).0.unwrap().headers()[header::LOCATION].clone();
        assert_eq!(to, "https://demo.example.org//evil.example/");
    }
}

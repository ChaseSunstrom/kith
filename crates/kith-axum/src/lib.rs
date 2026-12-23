//! axum, as kithd uses it (it names this crate `axum` in its Cargo.toml): all of it unchanged,
//! but for [`Json`].
//!
//! axum reads a JSON body through serde_path_to_error, to say in a refusal which field was wrong.
//! That wraps the reader in another type, so kithd held a second `Deserialize` of the Raft entry,
//! the store and every request (94 kB), and followed the path of every entry a leader sent. This
//! `Json` reads with serde_json alone. The path is worked out only once a body is refused, from
//! the place serde_json names. A refused value is refused with axum's status and text. So is a
//! body that is no JSON, but that its path names a key where axum's has a `?`.

pub use axum::*;

/// [`axum::extract`], with this crate's [`Json`](crate::Json).
pub mod extract {
    pub use crate::Json;
    pub use axum::extract::*;
}

/// [`axum::response`], with this crate's [`Json`](crate::Json).
pub mod response {
    pub use crate::Json;
    pub use axum::response::*;
}

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// A JSON body: what a handler takes, or answers with.
#[derive(Debug, Clone, Copy, Default)]
#[must_use]
pub struct Json<T>(pub T);

impl<T> std::ops::Deref for Json<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Json<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> From<T> for Json<T> {
    fn from(inner: T) -> Self {
        Json(inner)
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        axum::Json(self.0).into_response()
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for Json<T> {
    /// What the caller is told.
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        let body = body(req, state).await.map_err(|refused| *refused)?;
        serde_json::from_slice(&body).map(Json).map_err(|e| refusal(&body, &e))
    }
}

async fn body<S: Send + Sync>(req: Request, state: &S) -> Result<Bytes, Box<Response>> {
    if !is_json(req.headers()) {
        let said = "Expected request with `Content-Type: application/json`";
        return Err(Box::new((StatusCode::UNSUPPORTED_MEDIA_TYPE, said).into_response()));
    }
    Bytes::from_request(req, state)
        .await
        .map_err(|refused| Box::new(refused.into_response()))
}

/// `application/json` or `application/SOMETHING+json`, with or without parameters.
fn is_json(headers: &HeaderMap) -> bool {
    let Some(Ok(kind)) = headers.get(header::CONTENT_TYPE).map(|value| value.to_str()) else {
        return false;
    };
    let kind = kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    kind.strip_prefix("application/")
        .is_some_and(|kind| kind == "json" || kind.ends_with("+json"))
}

fn refusal(body: &[u8], error: &serde_json::Error) -> Response {
    let (status, what) = match error.is_data() {
        true => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Failed to deserialize the JSON body into the target type",
        ),
        false => (StatusCode::BAD_REQUEST, "Failed to parse the request body as JSON"),
    };
    (status, format!("{what}: {}", with_path(body, error))).into_response()
}

/// The error, after the path of the field it is about (`[0].metadata.name: …`).
fn with_path(body: &[u8], error: &serde_json::Error) -> String {
    let said = error.to_string();
    // (What follows a whole document is in none of its fields.)
    if said.starts_with("trailing characters") {
        return said;
    }
    // (A field said twice is a fault of the map, not of what the key names.)
    let of_key = !said.starts_with("duplicate field");
    match path_at(body, error.line(), error.column(), of_key) {
        path if path.is_empty() => said,
        path => format!("{path}: {said}"),
    }
}

/// The path of what was being read once `column` bytes of line `line` were: a list's items by
/// their number, a map's by their key. `of_key`: a key whose value is not begun counts too.
fn path_at(body: &[u8], line: usize, column: usize, of_key: bool) -> String {
    enum Inside {
        List(usize),
        /// Its last key, and whether the value of it is begun.
        Map(Option<String>, bool),
    }
    let before: usize = body
        .split_inclusive(|&b| b == b'\n')
        .take(line.saturating_sub(1))
        .map(<[u8]>::len)
        .sum();
    let read = &body[..body.len().min(before + column)];
    let (mut open, mut at) = (Vec::new(), 0);
    while let Some(&byte) = read.get(at) {
        match (byte, open.last_mut()) {
            (b'"', inside) => {
                let start = at;
                at += 1;
                while read.get(at).is_some_and(|&b| b != b'"') {
                    at += if read[at] == b'\\' { 2 } else { 1 };
                }
                if let Some(Inside::Map(key @ None, _)) = inside {
                    *key = serde_json::from_slice(&read[start..read.len().min(at + 1)]).ok();
                }
            }
            (b':', Some(Inside::Map(_, value))) => *value = true,
            (b',', Some(Inside::Map(key, value))) => (*key, *value) = (None, false),
            (b',', Some(Inside::List(item))) => *item += 1,
            (b'[', _) => open.push(Inside::List(0)),
            (b'{', _) => open.push(Inside::Map(None, false)),
            (b']' | b'}', _) => drop(open.pop()),
            _ => {}
        }
        at += 1;
    }
    let mut path = String::new();
    for inside in open {
        match inside {
            Inside::List(item) => path += &format!("[{item}]"),
            Inside::Map(Some(key), value) if value || of_key => {
                if !path.is_empty() {
                    path.push('.');
                }
                path += &key;
            }
            Inside::Map(..) => {}
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code, reason = "read, not looked at")]
    struct Pod {
        name: String,
        labels: Option<BTreeMap<String, String>>,
        ids: Option<BTreeMap<u16, u8>>,
        ports: Option<Vec<Port>>,
        how: Option<How>,
    }
    #[derive(Deserialize, Debug)]
    #[allow(dead_code, reason = "read, not looked at")]
    struct Port {
        number: u16,
        pair: Option<(u8, u8)>,
    }
    #[derive(Deserialize, Debug)]
    #[serde(rename_all = "camelCase")]
    #[allow(dead_code, reason = "read, not looked at")]
    enum How {
        Plain,
        Slow { step: u8 },
    }

    fn asked(kind: Option<&str>, body: &str) -> Request {
        let mut req = Request::builder().method("POST").uri("/");
        if let Some(kind) = kind {
            req = req.header("content-type", kind);
        }
        req.body(Body::from(body.to_owned())).unwrap()
    }

    /// Status, content type and text of a refusal, or None for a body that is taken.
    async fn told<R: FromRequest<()>>(kind: Option<&str>, body: &str) -> Option<(StatusCode, String, String)> {
        let refused = R::from_request(asked(kind, body), &()).await.err()?.into_response();
        let kind = format!("{:?}", refused.headers().get("content-type"));
        let status = refused.status();
        let text = axum::body::to_bytes(refused.into_body(), 10_000).await.unwrap();
        Some((status, kind, String::from_utf8(text.to_vec()).unwrap()))
    }

    /// Every refusal is the one axum's own `Json` gives, to the letter.
    #[tokio::test]
    async fn a_refusal_says_what_axum_says() {
        for body in [
            r#"[{ "name": "a", "ports": [{ "number": 1, "pair": [1, 2] }], "how": "plain" }]"#,
            r#"[{ "name": "a" }, { "name": 5 }]"#,
            r#"[{ "name": "a", "labels": { "x": "1", "y\"z,": 2 } }]"#,
            "[\n  { \"name\": \"a\",\n    \"ports\": [\n { \"number\": 1 },\n { \"number\": 70000 } ] } ]",
            r#"[{ "name": "a", "ports": [{ "number": 1 }, { "pair": null }] }]"#,
            r#"[{ "name": "a", "ports": [{ "number": 1, "pair": ["x", 2] }] }]"#,
            r#"[{ "name": "a", "ports": { "number": 1 } }]"#,
            r#"[{ "name": "a", "how": { "slow": { "step": -1 } } }]"#,
            r#"[{ "name": "a", "how": { "slow": { "step": "é" } } }]"#,
            r#"[{ "name": "a", "more": 1 }]"#,
            r#"[{ "name": "a", "name": "b" }]"#,
            r#"[{ "name": "a", "ids": { "7": 1, "8": 256 } }]"#,
            r#"[{ "labels": {} }]"#,
            r#"{ "name": "a" }"#,
            r#""text""#,
            "",
            "nonsense",
            r#"[] []"#,
        ] {
            let ours = told::<Json<Vec<Pod>>>(Some("application/json"), body).await;
            let axums = told::<axum::Json<Vec<Pod>>>(Some("application/json"), body).await;
            assert_eq!(ours, axums, "{body}");
        }
    }

    #[tokio::test]
    async fn a_body_is_taken_by_its_content_type_as_axum_takes_it() {
        for kind in [
            None,
            Some("application/json"),
            Some("application/json; charset=utf-8"),
            Some("Application/JSON"),
            Some("application/cloudevents+json"),
            Some("text/plain"),
            Some("text/json"),
            Some("application/jsonp"),
            Some(""),
        ] {
            let ours = told::<Json<Vec<u8>>>(kind, "[1]").await;
            let axums = told::<axum::Json<Vec<u8>>>(kind, "[1]").await;
            assert_eq!(ours, axums, "{kind:?}");
        }
    }

    /// A body cut anywhere or with any byte changed is refused or read: finding the path never
    /// panics (in kithd a panic ends kithd), whatever a caller sends. A value of the wrong kind
    /// has the path serde_path_to_error follows to it.
    #[test]
    fn a_path_is_found_in_any_text() {
        let whole = br#"[{ "name": "a\"\\", "labels": { "x": "1" }, "ports": [{ "number": 1 }], "how": "plain" }]"#;
        let read = |text: &[u8]| {
            if let Err(e) = serde_json::from_slice::<Vec<Pod>>(text) {
                let ours = with_path(text, &e);
                let mut reader = serde_json::Deserializer::from_slice(text);
                let theirs = serde_path_to_error::deserialize::<_, Vec<Pod>>(&mut reader);
                match theirs {
                    Err(theirs) if e.is_data() => assert_eq!(ours, theirs.to_string()),
                    _ => assert!(ours.ends_with(&e.to_string()), "{ours}"),
                }
            }
            for line in 0..3 {
                for column in [0, 1, text.len(), text.len() + 5] {
                    path_at(text, line, column, true);
                }
            }
        };
        for at in 0..whole.len() {
            read(&whole[..at]);
            for byte in *b"\"\\:,[]{}\n\x005" {
                let mut text = whole.to_vec();
                text[at] = byte;
                read(&text);
            }
        }
    }

    #[test]
    fn a_path_is_the_one_serde_path_to_error_follows() {
        let text = br#"[{ "name": "a" }, { "name": "b", "ports": [{ "number": 1 }, { "number": true }] }]"#;
        let theirs = serde_path_to_error::deserialize::<_, Vec<Pod>>(&mut serde_json::Deserializer::from_slice(text));
        let ours = serde_json::from_slice::<Vec<Pod>>(text).unwrap_err();
        assert_eq!(with_path(text, &ours), theirs.unwrap_err().to_string());
        assert!(with_path(text, &ours).starts_with("[1].ports[1].number: invalid type"));
    }
}

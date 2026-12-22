//! The web UI (PLAN.md 4.12): a page kithd serves at `/ui/`, and the three questions it
//! asks that the CLI answers for itself: which kinds there are and their schemas
//! (`GET /v1/schemas`), YAML to JSON and back (`POST /v1/convert`), and what an apply would
//! change, as a diff (`POST /v1/diff`). None of them writes: what the page changes it
//! changes with the calls `kith` makes (`/v1/apply`, `DELETE /v1/resources/…`,
//! `/v1/rollback/…`), as the caller it is, in the audit log like anyone.
//!
//! The page's files are in the binary and are the same for everyone, so they are served
//! to whoever asks, certificate or not; everything they then ask for is not.

use crate::Shared;
use crate::access::{Caller, Grants};
use crate::api::{ApiError, Reply};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use kith_api::kinds::Verb;
use kith_api::store::{Action, Error, Store};
use kith_api::{KINDS, Resource};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

// A single allowlist for the shipped files and the uncompressed originals in tests.
// The font is already compressed. Its copyright and licence are in docs/fonts/OFL.txt.
type Files = [(&'static str, &'static str, &'static [u8]); 10];
macro_rules! files {
    ($text:ident) => {
        [
            ("", "text/html; charset=utf-8", $text!("index.html")),
            ("app.css", "text/css; charset=utf-8", $text!("app.css")),
            ("app.js", "text/javascript; charset=utf-8", $text!("app.js")),
            ("views.js", "text/javascript; charset=utf-8", $text!("views.js")),
            ("forms.js", "text/javascript; charset=utf-8", $text!("forms.js")),
            ("install.js", "text/javascript; charset=utf-8", $text!("install.js")),
            ("qr.js", "text/javascript; charset=utf-8", $text!("qr.js")),
            ("dash.js", "text/javascript; charset=utf-8", $text!("dash.js")),
            ("shell.js", "text/javascript; charset=utf-8", $text!("shell.js")),
            (
                "overpass.woff2",
                "font/woff2",
                include_bytes!("../../../docs/fonts/overpass.woff2"),
            ),
        ]
    };
}
macro_rules! compressed {
    ($file:literal) => {
        include_bytes!(concat!(env!("OUT_DIR"), "/", $file, ".gz"))
    };
}
const ASSETS: Files = files!(compressed);

/// The page may run its own script and style, show its own face and talk to where it came
/// from: nothing inline, nothing from elsewhere, nobody's frame. (What it shows is other people's text:
/// names, messages, logs.)
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                      img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; \
                      frame-ancestors 'none'";

/// The page's files, for anyone.
pub fn pages() -> Router {
    // (Relative: the page works under whatever path a forwarder puts in front of it.)
    let slash = || async { (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, "ui/")]) };
    Router::new()
        .route("/ui", get(slash))
        .route("/ui/", get(|headers| page(Path(String::new()), headers)))
        .route("/ui/{file}", get(page))
}

/// An HTTP quality value in thousandths. Treat malformed preferences as zero.
fn quality(value: &str) -> Option<u16> {
    let (key, value) = value.split_once('=')?;
    if !key.trim().eq_ignore_ascii_case("q") {
        return None;
    }
    let value = value.trim();
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match whole {
        "1" if fraction.bytes().all(|b| b == b'0') => Some(1000),
        "0" => Some(
            fraction
                .bytes()
                .zip([100, 10, 1])
                .map(|(b, n)| u16::from(b - b'0') * n)
                .sum(),
        ),
        _ => None,
    }
}

/// Prefer gzip when offered. An explicit coding takes priority over a wildcard.
/// Identity is available by default unless explicitly excluded, including by *;q=0.
fn use_gzip(headers: &HeaderMap, text: bool) -> Option<bool> {
    let (mut gzip, mut identity, mut wildcard) = (None, None, None);
    for line in headers.get_all(header::ACCEPT_ENCODING) {
        for part in line.to_str().unwrap_or_default().split(',') {
            let (name, q) = part
                .split_once(';')
                .map_or((part, 1000), |(name, value)| (name, quality(value).unwrap_or(0)));
            let name = name.trim();
            if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                gzip = Some(q);
            } else if name.eq_ignore_ascii_case("identity") {
                identity = Some(q);
            } else if name == "*" {
                wildcard = Some(q);
            }
        }
    }
    let gzip = gzip.or(wildcard).unwrap_or(0);
    if text && gzip > 0 && gzip >= identity.unwrap_or(0) {
        Some(true)
    } else if identity.map_or(wildcard != Some(0), |q| q > 0) {
        Some(false)
    } else {
        None
    }
}

async fn page(Path(file): Path<String>, request: HeaderMap) -> Response {
    use std::io::Read;
    use std::sync::OnceLock;
    let Some((index, (_, kind, content))) = ASSETS.iter().enumerate().find(|(_, (name, ..))| *name == file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let text = *kind != "font/woff2";
    let Some(gzip) = use_gzip(&request, text) else {
        return (StatusCode::NOT_ACCEPTABLE, [(header::VARY, "Accept-Encoding")]).into_response();
    };
    // Only an identity request allocates space for a plain copy, once per public file.
    type Plain = OnceLock<Option<Box<[u8]>>>;
    static PLAIN: [Plain; ASSETS.len()] = [const { OnceLock::new() }; ASSETS.len()];
    let bytes = if text && !gzip {
        let plain = PLAIN[index].get_or_init(|| {
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(*content).read_to_end(&mut decoded).ok()?;
            Some(decoded.into_boxed_slice())
        });
        let Some(bytes) = plain.as_deref() else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        bytes
    } else {
        *content
    };
    let headers = [
        (header::CONTENT_TYPE, *kind),
        (header::CONTENT_SECURITY_POLICY, POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::VARY, "Accept-Encoding"),
        (header::CACHE_CONTROL, "no-cache"),
    ];
    if gzip {
        (headers, [(header::CONTENT_ENCODING, "gzip")], bytes).into_response()
    } else {
        (headers, bytes).into_response()
    }
}

/// What the page asks that is not a resource; part of the API, behind who is asking.
pub fn router() -> Router<Arc<Shared>> {
    Router::new()
        .route("/v1/schemas", get(schemas))
        // A page's text, not a package: 1 MB is far past any manifest typed into a form.
        .route("/v1/convert", post(convert).layer(DefaultBodyLimit::max(1 << 20)))
        .route("/v1/diff", post(diff))
}

const VERBS: [Verb; 6] = [
    Verb::Get,
    Verb::List,
    Verb::Watch,
    Verb::Apply,
    Verb::Delete,
    Verb::Exec,
];

/// Capture permissions and visible definitions from the same store revision.
/// Expanding the schemas and encoding the reply need no store lock.
struct VisibleKinds {
    own: Vec<(&'static kith_api::KindInfo, Vec<&'static Verb>)>,
    defined: Vec<(String, Value, Vec<&'static Verb>)>,
}

impl VisibleKinds {
    fn read(store: &Store, grants: &Grants) -> Self {
        let may = |kind: &str| {
            let may: Vec<_> = VERBS.iter().filter(|verb| grants.anywhere(verb, Some(kind))).collect();
            (!may.is_empty()).then_some(may)
        };
        let own = KINDS.iter().filter_map(|kind| Some((kind, may(kind.kind)?))).collect();
        let defined = store
            .list(Some("KindDefinition"))
            .filter_map(|definition| {
                let may = may(definition.spec["kind"].as_str().unwrap_or_default())?;
                Some((definition.key(), definition.spec.clone(), may))
            })
            .collect();
        Self { own, defined }
    }

    fn into_rows(self) -> Vec<Value> {
        let schemas = kith_api::Schemas::default();
        let own = self.own.into_iter().map(|(kind, may)| {
            let mut row = json!({
                "kind": kind.kind, "apiVersion": kith_api::API_VERSION, "namespaced": kind.namespaced,
                "about": kind.about, "schema": null, "columns": [], "may": may,
            });
            // Move each expanded schema into place without serializing it a second time.
            row["schema"] = schemas.get(kind);
            row
        });
        let defined = self.defined.into_iter().map(|(key, mut spec, may)| {
            let group = spec["group"].as_str().unwrap_or_default().to_string();
            let version = format!("{group}/{}", spec["version"].as_str().unwrap_or_default());
            // A resource of it is shaped like any other, around the spec its definition describes.
            let mut schema = schemas.get(kith_api::kind("ConfigMap").expect("kith has ConfigMaps"));
            schema["title"] = spec["kind"].clone();
            schema["description"] = version.clone().into();
            schema["properties"]["kind"] = json!({ "const": spec["kind"] });
            schema["properties"]["apiVersion"] = json!({ "const": version });
            schema["properties"]["spec"] = match spec["schema"].take() {
                Value::Null => json!({ "type": "object" }),
                schema => schema,
            };
            if !spec["statusSchema"].is_null() {
                schema["properties"]["status"] = spec["statusSchema"].take();
            }
            // (The form of a resource of another version is drawn from that one's schema.)
            let mut versions = serde_json::Map::new();
            for other in spec["versions"].as_array_mut().into_iter().flatten() {
                let version = format!("{group}/{}", other["version"].as_str().unwrap_or_default());
                let mut schema = schema.clone();
                schema["properties"]["apiVersion"] = json!({ "const": version });
                schema["properties"]["spec"] = other["schema"].take();
                versions.insert(version, schema);
            }
            let mut row = json!({
                "kind": spec["kind"], "apiVersion": version, "namespaced": spec["namespaced"] != false,
                "about": version, "schema": null, "columns": spec["columns"].as_array().map_or(&[][..], Vec::as_slice),
                "definition": key, "may": may,
            });
            row["schema"] = schema;
            row["versions"] = versions.into();
            row
        });
        own.chain(defined).collect()
    }
}

#[derive(serde::Serialize)]
struct SchemaResponse {
    caller: String,
    kinds: Vec<Value>,
}

async fn schemas(State(shared): State<Arc<Shared>>, Extension(caller): Extension<Caller>) -> Json<SchemaResponse> {
    let visible = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        VisibleKinds::read(&state.store, &Grants::of(&caller, &state.store))
    };
    Json(SchemaResponse {
        caller: caller.to_string(),
        kinds: visible.into_rows(),
    })
}

#[derive(Deserialize)]
struct Convert {
    /// YAML, to be read: the documents in it come back as `resources`.
    yaml: Option<String>,
    /// Or JSON values, to be written: they come back as `yaml`, one document each.
    #[serde(default)]
    resources: Vec<Value>,
}

/// YAML read as kith reads it (strictly), or written as kith writes it. Nothing is
/// checked beyond that, and nothing of the cluster is said.
async fn convert(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Json(asked): Json<Convert>,
) -> Reply<Value> {
    // (For those the cluster knows: an Identity bound to nothing has nothing to write here.)
    let known = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let grants = Grants::of(&caller, &state.store);
        [Verb::Get, Verb::List, Verb::Apply]
            .iter()
            .any(|verb| grants.anywhere(verb, None))
    };
    if !known {
        return Err(ApiError::Refused(format!(
            "{caller} may not use this: no Role is bound to it"
        )));
    }
    converted(asked)
}

fn converted(asked: Convert) -> Reply<Value> {
    let Some(yaml) = asked.yaml else {
        let documents: Vec<String> = asked.resources.iter().map(kith_yaml::to_string).collect();
        return Ok(Json(json!({ "yaml": documents.join("---\n") })));
    };
    let invalid = |e: kith_yaml::Error| ApiError::Store(Error::Invalid(e.render("yaml", &yaml)));
    let nodes = kith_yaml::parse(&yaml).map_err(invalid)?;
    let resources: Result<Vec<Value>, _> = nodes.iter().map(kith_yaml::from_node).collect();
    Ok(Json(json!({ "resources": resources.map_err(invalid)? })))
}

/// What applying `resources` would do, one entry each: `{ key, action, diff }`. A dry
/// run in every way (who may, admission, the kinds' checks), said as `kith diff` says it.
async fn diff(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Json(resources): Json<Vec<Resource>>,
) -> Reply<Vec<Value>> {
    let changes = crate::api::plan(&shared, &caller, resources).await?;
    let said = changes.iter().map(|change| {
        let action = match change.action {
            Action::Created => "created",
            Action::Updated => "updated",
            Action::Unchanged => "unchanged",
        };
        json!({ "key": change.after.key(), "action": action, "diff": change.diff() })
    });
    Ok(Json(said.collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! original {
        ($file:literal) => {
            include_bytes!(concat!("../ui/", $file))
        };
    }
    const FILES: Files = files!(original);

    const GAME: &str = "apiVersion: kith.dev/v1\nkind: KindDefinition\nmetadata: { name: gameserver }\nspec:\n  \
        group: games.example.com\n  version: v1\n  kind: GameServer\n  schema:\n    type: object\n    required: [map]\n    \
        properties:\n      map: { type: string }\n      players: { type: integer, maximum: 64 }\n      \
        mode: { enum: [duel, team] }\n      tags: { type: array, items: { type: string } }\n      \
        env: { type: object, additionalProperties: { type: string } }\n  columns:\n    - { name: Map, path: spec.map }\n";

    fn store(yaml: &str) -> Store {
        let mut store = Store::default();
        for resource in Resource::from_source(yaml).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        store
    }

    fn kinds(store: &Store, grants: &Grants) -> Vec<Value> {
        VisibleKinds::read(store, grants).into_rows()
    }

    #[test]
    fn ui_schema_catalogue_preserves_every_builtin_and_isolates_custom_kinds() {
        let games = GAME
            .replace("GameServer", "GameProxy")
            .replace("gameserver", "gameproxy");
        let store = store(&format!("{GAME}---\n{games}"));
        let all = kinds(&store, &Grants::of(&Caller::Admin, &store));
        assert_eq!(all.len(), KINDS.len() + 2);
        for (row, kind) in all.iter().zip(KINDS) {
            assert_eq!(row["kind"], kind.kind);
            assert_eq!(row["schema"].to_string(), kind.schema().to_string(), "{}", kind.kind);
        }
        for name in ["GameServer", "GameProxy"] {
            let row = all.iter().find(|row| row["kind"] == name).unwrap();
            assert_eq!(row["schema"]["title"], name);
            assert_eq!(row["schema"]["properties"]["kind"]["const"], name);
            assert!(row["schema"]["$defs"]["Metadata"].is_object());
        }
    }

    #[test]
    fn ui_schemas_are_the_kinds_one_may_touch() {
        let rules = "---\napiVersion: kith.dev/v1\nkind: Identity\nmetadata: { name: alice }\nspec: {}\n---\n\
            apiVersion: kith.dev/v1\nkind: Role\nmetadata: { name: games }\nspec:\n  rules:\n    \
            - { kinds: [GameServer], verbs: [get, list, apply] }\n    - { kinds: [ConfigMap], verbs: [get] }\n---\n\
            apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: { name: games }\nspec: { role: games, subjects: [alice] }\n";
        let store = store(&format!("{GAME}{rules}"));
        // Everything, for the node's own administrator; a defined kind after kith's, with its columns.
        let all = kinds(&store, &Grants::of(&Caller::Admin, &store));
        assert_eq!(all.len(), KINDS.len() + 1);
        let game = all.last().unwrap();
        assert_eq!(game["apiVersion"], "games.example.com/v1");
        assert_eq!(game["columns"][0]["path"], "spec.map");
        assert_eq!(game["schema"]["properties"]["spec"]["required"][0], "map");
        assert_eq!(game["schema"]["properties"]["kind"]["const"], "GameServer");
        assert!(game["schema"]["$defs"]["Metadata"].is_object());
        assert_eq!(game["may"].as_array().unwrap().len(), VERBS.len());
        // For an Identity: the kinds a Role of its names, with what it may do with each.
        let hers = kinds(&store, &Grants::of(&Caller::Identity("alice".into()), &store));
        let names: Vec<&str> = hers.iter().filter_map(|kind| kind["kind"].as_str()).collect();
        assert_eq!(names, ["ConfigMap", "GameServer"]);
        assert_eq!(hers[0]["may"], json!(["get"]));
        assert_eq!(hers[1]["may"], json!(["get", "list", "apply"]));
        // For one with no Role: nothing.
        assert!(kinds(&store, &Grants::of(&Caller::Identity("mallory".into()), &store)).is_empty());
    }

    /// A kind of several versions gives a form for each, by the apiVersion a resource of it has.
    #[test]
    fn ui_schemas_have_each_version_of_a_kind() {
        let two = format!(
            "{GAME}  statusSchema: {{ type: object, required: [players] }}\n  versions:\n    \
             - {{ version: v2, schema: {{ type: object, required: [maps] }} }}\n"
        );
        let store = store(&two);
        let all = kinds(&store, &Grants::of(&Caller::Admin, &store));
        let game = all.last().unwrap();
        assert_eq!(game["schema"]["properties"]["spec"]["required"], json!(["map"]));
        let other = &game["versions"]["games.example.com/v2"];
        assert_eq!(other["properties"]["spec"]["required"], json!(["maps"]));
        for schema in [&game["schema"], other] {
            assert_eq!(schema["properties"]["status"]["required"], json!(["players"]));
        }
        assert_eq!(other["properties"]["apiVersion"]["const"], "games.example.com/v2");
        assert!(other["$defs"]["Metadata"].is_object());
        assert_eq!(game["versions"].as_object().unwrap().len(), 1);
    }

    #[test]
    fn ui_board_draws_at_every_width() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/board.mjs");
        let run = match std::process::Command::new("node").arg(script).output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipped: no node to run crates/kithd/ui/board.mjs with");
                return;
            }
            result => result.expect("run the board test with node"),
        };
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    }

    /// The page's own functions, run by node over the real schemas (`ui/test.mjs`).
    /// Skipped, with a line saying so, where there is no node.
    #[test]
    fn ui_forms_are_drawn_from_every_schema() {
        let store = store(GAME);
        let kinds = kinds(&store, &Grants::of(&Caller::Admin, &store));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let scratch = crate::scratch::Scratch::new("kith-ui-kinds");
        let file = scratch.join("kinds.json");
        std::fs::write(&file, serde_json::to_vec(&kinds).unwrap()).unwrap();
        let run = std::process::Command::new("node")
            .arg(dir.join("test.mjs"))
            .arg(&file)
            .output();
        let Ok(run) = run else {
            eprintln!("skipped: no node to run crates/kithd/ui/test.mjs with");
            return;
        };
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(run.status.success(), "{said}");
        // Every script the page loads is one node could read.
        for script in [
            "app.js",
            "views.js",
            "forms.js",
            "install.js",
            "qr.js",
            "dash.js",
            "shell.js",
            "fixture.mjs",
        ] {
            let check = std::process::Command::new("node")
                .arg("--check")
                .arg(dir.join(script))
                .output()
                .unwrap();
            assert!(
                check.status.success(),
                "{script}: {}",
                String::from_utf8_lossy(&check.stderr)
            );
        }
    }

    async fn fetch_ui(file: &str, accept: &[&str]) -> Response {
        use hyper::service::Service;
        use hyper_util::service::TowerToHyperService;
        let mut request = hyper::Request::get(format!("/ui/{file}"));
        for value in accept {
            request = request.header(header::ACCEPT_ENCODING, *value);
        }
        let request = request.body(axum::body::Body::empty()).unwrap();
        TowerToHyperService::new(pages()).call(request).await.unwrap()
    }

    #[tokio::test]
    async fn ui_gzip_is_the_original_text_with_the_same_security_headers() {
        use std::io::Read;
        for (name, kind, original) in FILES {
            for encoded in [true, false] {
                let accept = if encoded { "br, gzip" } else { "gzip;q=0, *;q=1" };
                let response = fetch_ui(name, &[accept]).await;
                assert_eq!(response.status(), StatusCode::OK);
                let headers = response.headers();
                assert_eq!(headers[header::CONTENT_TYPE], kind);
                assert_eq!(headers[header::CONTENT_SECURITY_POLICY], POLICY);
                assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
                let gzip = encoded && kind != "font/woff2";
                assert_eq!(headers.contains_key(header::CONTENT_ENCODING), gzip, "{name}");
                if kind != "font/woff2" {
                    assert_eq!(headers[header::VARY], "Accept-Encoding");
                }
                if gzip {
                    assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
                }
                let body = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
                if gzip {
                    assert!(body.len() < original.len());
                    let mut plain = Vec::new();
                    flate2::read::GzDecoder::new(&body[..]).read_to_end(&mut plain).unwrap();
                    assert_eq!(plain.as_slice(), original, "{name}");
                } else {
                    assert_eq!(body.as_ref(), original, "{name}");
                }
            }
        }
    }

    #[tokio::test]
    async fn ui_selects_an_acceptable_encoding() {
        for (accept, gzip) in [
            (&[][..], false),
            (&[""][..], false),
            (&["GZip; q=0.125"][..], true),
            (&["br", "gzip"][..], true),
            (&["*"][..], true),
            (&["br, gzip;q=0.000"][..], false),
            (&["identity;q=0.9, gzip;q=0.3"][..], false),
            (&["*", "gzip; q=0"][..], false),
            (&["gzip;q=oops"][..], false),
            (&["xgzip"][..], false),
        ] {
            let answer = fetch_ui("app.js", accept).await;
            assert_eq!(answer.status(), StatusCode::OK);
            assert_eq!(
                answer.headers().contains_key(header::CONTENT_ENCODING),
                gzip,
                "{accept:?}"
            );
        }
        for (name, accept) in [
            ("app.js", "*;q=0"),
            ("", "br, identity;q=0"),
            ("overpass.woff2", "gzip, identity;q=0"),
        ] {
            assert_eq!(fetch_ui(name, &[accept]).await.status(), StatusCode::NOT_ACCEPTABLE);
        }
        assert_eq!(fetch_ui("unknown.js", &["gzip"]).await.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn ui_pages_are_served_locked_down() {
        for (name, kind, content) in FILES {
            let served = fetch_ui(name, &[]).await;
            assert_eq!(served.status(), StatusCode::OK);
            assert_eq!(served.headers()[header::CONTENT_TYPE], kind);
            assert_eq!(served.headers()[header::CONTENT_SECURITY_POLICY], POLICY);
            // (The face is not text: there is nothing in it to read for these.)
            let Ok(content) = std::str::from_utf8(content) else {
                continue;
            };
            // Nothing inline, nothing from elsewhere: the policy would stop it, and the page would be broken.
            for banned in [
                "style=",
                "onclick=",
                "<style",
                "http://",
                "https://",
                "innerHTML",
                "eval(",
            ] {
                let found = content
                    .lines()
                    .find(|line| line.contains(banned) && !line.contains("www.w3.org"));
                assert_eq!(found, None, "{name} has {banned}");
            }
        }
        assert_eq!(
            page(Path("../Cargo.toml".into()), HeaderMap::new()).await.status(),
            StatusCode::NOT_FOUND
        );
        // What the style sheet loads is a file of the page, and the policy lets it: a face
        // the policy stops is a page in whatever the browser has.
        let css = std::str::from_utf8(FILES[1].2).unwrap();
        let loaded: Vec<&str> = css
            .split("url(")
            .skip(1)
            .filter_map(|rest| rest.split(')').next())
            .collect();
        assert_eq!(loaded, ["overpass.woff2"]);
        assert!(
            FILES
                .iter()
                .any(|(name, kind, _)| *name == "overpass.woff2" && *kind == "font/woff2")
        );
        assert!(POLICY.contains("font-src 'self'"));
    }

    /// What a worker reports (a unit's message, a Workload's notes) is a taken node's to say:
    /// the page shows it as text. No script parses markup, `h` makes every string a text node,
    /// and the words of a status come out of `summary` as they went in.
    #[test]
    fn ui_escapes_what_nodes_say() {
        for (name, _, content) in FILES.iter().filter(|(name, ..)| name.ends_with(".js")) {
            let content = std::str::from_utf8(content).unwrap();
            for sink in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "srcdoc",
                "createContextualFragment",
                "DOMParser",
                "parseFromString",
                "javascript:",
                "new Function",
            ] {
                assert!(!content.contains(sink), "{name} has {sink}");
            }
        }
        let app = std::str::from_utf8(FILES[2].2).unwrap();
        assert!(
            app.contains("el.append(...children.flat(3)"),
            "h's children are not appended as text"
        );
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let check = "const { pathToFileURL } = await import('node:url');\n\
            const { summary } = await import(pathToFileURL(process.argv[1]).href);\n\
            const said = '<img src=x onerror=alert(1)>&amp;<b>';\n\
            const unit = { ready: false, state: 'failed', message: `${said}\\nmore` };\n\
            const workload = { status: { ready: 0, replicas: 1, containers: [unit], notes: [said] } };\n\
            if (summary(workload) !== `0/1 ready: ${said}`) throw new Error(summary(workload));\n\
            const node = { status: { state: 'error', message: said } };\n\
            if (summary(node) !== `error: ${said}`) throw new Error(summary(node));\n\
            console.log('ok');";
        let run = std::process::Command::new("node")
            .args(["--input-type=module", "-e", check])
            .arg(dir.join("forms.js"))
            .output();
        let Ok(run) = run else {
            eprintln!("skipped: no node to run forms.js with");
            return;
        };
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success() && run.stdout.starts_with(b"ok"), "{said}");
    }

    /// The Terminal and Files tabs: the page's own script (no library, which the policy would stop), a shell
    /// asked for as `kubectl exec` asks, the files of a Volume through the two calls `kith volume cp` is
    /// made of, and nothing typed or listed kept in the browser.
    #[test]
    fn ui_has_terminal_and_files_tabs() {
        let text = |name: &str| {
            let (.., content) = FILES.iter().find(|(file, ..)| *file == name).unwrap();
            std::str::from_utf8(content).unwrap()
        };
        let (shell, app) = (text("shell.js"), text("app.js"));
        assert!(
            app.contains("from './shell.js'")
                && app.contains("['terminal', 'Terminal'")
                && app.contains("['files', 'Files'")
        );
        for call in [
            "../v1/exec/",
            "v4.channel.k8s.io",
            "/ls?path=",
            "/files?path=",
            "`${base()}/files`",
        ] {
            assert!(shell.contains(call), "shell.js does not make {call}");
        }
        for kept in [
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "history.",
            "location",
            "indexedDB",
        ] {
            assert!(!shell.contains(kept), "shell.js has {kept}");
        }
        assert!(!shell.contains("import "), "shell.js loads something");
    }

    /// The Install part (a join token, netboot, a recovery key): every place the script draws
    /// into is in the page, the page links to it, what it says once it keeps nowhere, and what
    /// it writes (the `join:` block of kith-install.yaml, a card list) is what the call takes.
    #[test]
    fn ui_install_part_is_in_the_page_and_keeps_no_secret() {
        let text = |name: &str| {
            let (.., content) = FILES.iter().find(|(file, ..)| *file == name).unwrap();
            std::str::from_utf8(content).unwrap()
        };
        let (page, script, app) = (text(""), text("install.js"), text("app.js"));
        assert!(
            page.contains("href=\"#/install\""),
            "the bar has no way into the Install part"
        );
        let mut drawn = 0;
        for call in script.split("$('").skip(1) {
            let id = call.split('\'').next().unwrap();
            drawn += 1;
            assert!(
                page.contains(&format!("id=\"{id}\"")),
                "install.js draws into #{id}, which the page lacks"
            );
        }
        assert!(drawn >= 20, "the script draws into {drawn} places: it is not the part");
        // A token or a key is in a dialog and in a variable of the call that shows it: no storage, no address, no cookie.
        for kept in [
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "history.",
            "location",
            "indexedDB",
        ] {
            assert!(!script.contains(kept), "install.js has {kept}");
        }
        assert!(
            app.contains("$('dialog-body').replaceChildren();"),
            "a closed dialog still holds what it showed"
        );
        // Esc does not close a dialog over a call that goes on (the new key it brings would be
        // shown to no one), and a second question does not take the first's dialog.
        assert!(
            app.contains("if (go.disabled) return;") && app.contains("if (dialog.open) return Promise.reject"),
            "ask() can be closed while its act runs"
        );
        // Who may not is told so up front, and the secret's label is the text's name.
        assert!(script.contains("may('apply', 'NodeKey')") && script.contains("You may not"));
        assert!(script.contains("'aria-labelledby': 'secret-what'") && script.contains("id: 'secret-what'"));
        // The three calls are the ones `kith` makes, and a file goes as its bytes.
        for call in [
            "`tokens?trust=${trust}`",
            "`netboot?${query}`",
            "'netboot'",
            "/recovery`",
        ] {
            assert!(script.contains(call), "install.js does not make {call}");
        }
        assert!(app.contains("'application/octet-stream'"), "a boot file goes as JSON");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let check = "const { pathToFileURL } = await import('node:url');\n\
            const { joinBlock, minutesLeft, cards, reachable } = await import(pathToFileURL(process.argv[1]).href);\n\
            const same = (a, b) => { if (a !== b) throw new Error(`${JSON.stringify(a)} is not ${JSON.stringify(b)}`); };\n\
            same(joinBlock('10.0.0.7:7443', 'kith1.ab'), 'join:\\n  address: \"10.0.0.7:7443\"\\n  token: \"kith1.ab\"\\n');\n\
            same(joinBlock('a:1', 'x\"\\ny'), 'join:\\n  address: \"a:1\"\\n  token: \"x\\\\\"\\\\ny\"\\n');\n\
            for (const good of ['[fd00::7]:7443', 'node-1.example.org:443', '127.0.0.1:65535']) same(reachable(good), true);\n\
            // A node says its own address: what is no host:port, or is a host:port with more, is no address of the block.\n\
            const hostile = ['evil.example:1\\n  token: \"x\"', 'evil.example:1\\n', 'a b:1', 'a:1 # x', 'a:0', 'a:65536', ':80', 'host', '::1:7443',\n\
              '[::1]:80\\nx', 'a:1\"', '{a}:1', 'a/b:1', '-a:1', 'a-:1', '', undefined, null, 7];\n\
            for (const bad of hostile) {\n\
              same(reachable(bad), false);\n\
              same(joinBlock(bad, 't'), 'join:\\n  address: \"ADDRESS:PORT\"\\n  token: \"t\"\\n');\n\
            }\n\
            same(cards(' 52:54:00:12:34:56,\\n  aa:bb:cc:dd:ee:ff ,, '), '52:54:00:12:34:56,aa:bb:cc:dd:ee:ff');\n\
            same(cards(' , '), '');\n\
            same(minutesLeft(40), '40 seconds');\n\
            same(minutesLeft(3600), '60 minutes');\n\
            console.log('ok');";
        let run = std::process::Command::new("node")
            .args(["--input-type=module", "-e", check])
            .arg(dir.join("install.js"))
            .output();
        let Ok(run) = run else {
            eprintln!("skipped: no node to run install.js with");
            return;
        };
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success() && run.stdout.starts_with(b"ok"), "{said}");
    }

    #[test]
    fn ui_yaml_goes_to_json_and_back() {
        let ask = |asked: Value| converted(serde_json::from_value(asked).unwrap());
        let Ok(Json(read)) = ask(json!({ "yaml": "a: 1\nb: [x, 'no']\n---\nc: ~\n" })) else {
            panic!("it is YAML");
        };
        assert_eq!(read["resources"], json!([{ "a": 1, "b": ["x", "no"] }, { "c": null }]));
        let Ok(Json(written)) = ask(json!({ "resources": read["resources"] })) else {
            panic!("it is JSON");
        };
        let Ok(Json(again)) = ask(json!({ "yaml": written["yaml"] })) else {
            panic!("what kith writes, kith reads: {written}");
        };
        assert_eq!(again, read);
        // What is wrong is said with where.
        let Err(ApiError::Store(Error::Invalid(said))) = ask(json!({ "yaml": "a: 1\n b: 2\n" })) else {
            panic!("it is not YAML");
        };
        assert!(said.contains("yaml:2"), "{said}");
    }

    /// The main page is the overview: `#/` goes to it, it is the part in view before a script
    /// runs, every place dash.js draws into is in the page, and what it asks for is
    /// `/v1/metrics` for one of four ranges. It is drawn by node against a kithd that keeps
    /// metrics (`ui/fixture.mjs`) and against ones that answer 404 and 403 (`ui/test.mjs`).
    #[tokio::test]
    async fn ui_dashboard_is_the_main_page() {
        let text = |name: &str| {
            let (.., content) = FILES.iter().find(|(file, ..)| *file == name).unwrap();
            std::str::from_utf8(content).unwrap()
        };
        let (index, dash, app) = (text(""), text("dash.js"), text("app.js"));
        assert_eq!(fetch_ui("dash.js", &[]).await.status(), StatusCode::OK);
        let opening = |id: &str| {
            index
                .lines()
                .find(|line| line.contains(&format!("id=\"{id}\"")))
                .unwrap_or_else(|| panic!("the page has no #{id}"))
        };
        assert!(
            !opening("dash").contains("hidden"),
            "the overview is not in view at first"
        );
        for other in ["events", "install"] {
            assert!(opening(other).contains(" hidden"), "#{other} is in view at first");
        }
        assert!(
            index.contains("<main class=\"board\" hidden>"),
            "a kind's board is in view at first"
        );
        let mut drawn = 0;
        for call in dash.split("$('").skip(1) {
            let id = call.split('\'').next().unwrap();
            drawn += 1;
            assert!(
                index.contains(&format!("id=\"{id}\"")),
                "dash.js draws into #{id}, which the page lacks"
            );
        }
        assert!(drawn >= 8, "dash.js draws into {drawn} places: it is not the overview");
        assert!(app.contains("from './dash.js'"), "app.js does not load the overview");
        assert!(app.contains("name || 'dash'"), "#/ does not go to the overview");
        assert!(dash.contains("api('GET', `metrics?range=${asked}`)"));
        for range in ["'15m'", "'1h'", "'6h'", "'24h'"] {
            assert!(dash.contains(range), "no {range} range");
        }
        let run = std::process::Command::new("node")
            .arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/test.mjs"))
            .output();
        let Ok(run) = run else {
            eprintln!("skipped: no node to draw the overview with");
            return;
        };
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(run.status.success() && said.contains("the dashboard: ok"), "{said}");
    }
}

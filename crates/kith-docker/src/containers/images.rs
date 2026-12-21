//! Docker's images as kith shows them (T-1269): the images the containers' Workloads and Jobs name,
//! and nothing else. A pull is said honestly: kithd pulls an image on the node a container starts
//! on, so nothing is downloaded here, and an image is removed only with the containers that use it.

use super::*;
use std::collections::BTreeSet;

/// The image calls, or None when the call is not one of them.
pub(super) fn route(c: &Containers, method: &str, path: &str, query: &str) -> Option<Out> {
    match (method, path) {
        ("GET", "/images/json") => return Some(c.image_list()),
        ("POST", "/images/create") => return Some(c.image_pull(query)),
        _ => {}
    }
    let name = path.strip_prefix("/images/")?;
    if method == "GET" {
        let name = name.strip_suffix("/json")?;
        return Some(c.image_inspect(&unescape(name)));
    }
    if method == "DELETE" {
        return Some(Err(message(
            400,
            "kith: images are not removed here: a container's image goes when the container does",
        )));
    }
    None
}

/// `name` as Docker names it with its tag: `alpine` is `alpine:latest`.
fn tagged(name: &str) -> String {
    let last = name.rsplit('/').next().unwrap_or(name);
    if last.contains(':') || name.contains('@') {
        name.to_string()
    } else {
        format!("{name}:latest")
    }
}

/// Percent-decoding of one path segment (Docker's clients escape the `/` of `library/alpine`).
fn unescape(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
        match (bytes[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn image_id(tagged: &str) -> String {
    format!("sha256:{}", sha256_hex(&[tagged.as_bytes()]))
}

impl Containers {
    /// The images the Workloads and Jobs name, tagged, each once.
    fn referenced_images(&self) -> Result<BTreeSet<String>, Reply> {
        let mut images = BTreeSet::new();
        for kind in ["Workload", "Job"] {
            for doc in self.store.list(kind, NAMESPACE).map_err(store_failed)? {
                for c in doc["spec"]["template"]["containers"].as_array().into_iter().flatten() {
                    if let Some(image) = c["image"].as_str() {
                        images.insert(tagged(image));
                    }
                }
            }
        }
        Ok(images)
    }

    /// `GET /images/json`.
    fn image_list(&self) -> Out {
        let list: Vec<Value> = self
            .referenced_images()?
            .iter()
            .map(|image| {
                json!({
                    "Id": image_id(image),
                    "ParentId": "",
                    "RepoTags": [image],
                    "RepoDigests": [],
                    "Created": 0,
                    "Size": 0,
                    "SharedSize": -1,
                    "VirtualSize": 0,
                    "Labels": {},
                    "Containers": -1,
                })
            })
            .collect();
        Ok(json_reply(200, Value::Array(list).to_string()))
    }

    /// `GET /images/{name}/json`: an image the containers name, or 404.
    fn image_inspect(&self, name: &str) -> Out {
        let image = tagged(name);
        if !self.referenced_images()?.contains(&image) {
            return Err(message(404, format!("No such image: {name}")));
        }
        let doc = json!({
            "Id": image_id(&image),
            "RepoTags": [image],
            "RepoDigests": [],
            "Created": "",
            "Architecture": "",
            "Os": "linux",
            "Size": 0,
            "Config": {"Image": image, "Env": [], "Labels": {}},
        });
        Ok(json_reply(200, doc.to_string()))
    }

    /// `POST /images/create`: one progress line that says what kith does about the pull.
    fn image_pull(&self, query: &str) -> Out {
        let from = param(query, "fromImage").unwrap_or("");
        if from.is_empty() {
            return Err(message(400, "kith: fromImage is required"));
        }
        let tag = param(query, "tag").unwrap_or("");
        // (A colon in a registry's port is no tag: only the last part of the name may carry one.)
        let last = from.rsplit('/').next().unwrap_or(from);
        let image = if tag.is_empty() || last.contains(':') || from.contains('@') {
            tagged(from)
        } else {
            format!("{from}:{tag}")
        };
        let line = json!({
            "status": format!("{image}: kith pulls the image on a node when a container starts; nothing is downloaded here"),
        });
        Ok(json_reply(200, line.to_string()))
    }
}

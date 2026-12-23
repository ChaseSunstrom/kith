use crate::*;
use serde::Deserialize;
use serde_json::{Value as Json, json};

fn err(src: &str) -> (usize, usize, String) {
    let e = parse(src)
        .and_then(|docs| docs.iter().try_for_each(|d| from_node::<Json>(d).map(drop)))
        .unwrap_err();
    let p = e.pos.expect("error has a position");
    (p.line, p.col, e.msg)
}

#[test]
fn plain_scalars_resolve_strictly() {
    let v: Json = from_str(
        "a: no\nb: on\nc: Yes\nd: 1.0\ne: 012\nf: 0x10\ng: true\nh: ~\ni:\nj: -3\nk: 1e3\nl: '1'\nm: \"true\"\nn: 18446744073709551615\no: True\np: .5\n",
    )
    .unwrap();
    assert_eq!(
        v,
        json!({"a": "no", "b": "on", "c": "Yes", "d": 1.0, "e": "012", "f": "0x10", "g": true, "h": null, "i": null,
               "j": -3, "k": 1000.0, "l": "1", "m": "true", "n": 18446744073709551615u64, "o": "True", "p": ".5"})
    );
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Typed {
    name: String,
    version: String,
    enabled: bool,
    count: Option<u32>,
    mode: Mode,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Mode {
    Rolling,
    Recreate,
    Custom { step: u8 },
}

#[test]
fn string_fields_keep_raw_text() {
    let t: Typed = from_str("name: no\nversion: 1.0\nenabled: true\nmode: rolling\ntags: [1, on, 0x1]\n").unwrap();
    assert_eq!(
        t,
        Typed {
            name: "no".into(),
            version: "1.0".into(),
            enabled: true,
            count: None,
            mode: Mode::Rolling,
            tags: vec!["1".into(), "on".into(), "0x1".into()]
        }
    );
    let t: Typed = from_str("name: a\nversion: v\nenabled: false\ncount: 3\nmode: { custom: { step: 2 } }\n").unwrap();
    assert_eq!((t.count, t.mode), (Some(3), Mode::Custom { step: 2 }));
}

fn typed_err(src: &str) -> (usize, usize, String) {
    let e = from_str::<Typed>(src).unwrap_err();
    let p = e.pos.expect("error has a position");
    (p.line, p.col, e.msg)
}

#[test]
fn typed_errors_point_at_the_offending_node() {
    let base = "name: a\nversion: v\nmode: rolling\n";
    // `no` is not a boolean, and a quoted number is not a number.
    let (l, c, m) = typed_err(&format!("{base}enabled: no\n"));
    assert_eq!((l, c), (4, 10), "{m}");
    assert!(m.contains("expected a boolean"), "{m}");
    let (l, c, m) = typed_err(&format!("{base}enabled: true\ncount: '3'\n"));
    assert_eq!((l, c), (5, 8), "{m}");
    // Unknown field: the key. Missing field: the map. Bad variant: the value.
    let (l, c, m) = typed_err(&format!("{base}enabled: true\n  \nreplicass: 1\n"));
    assert_eq!((l, c), (6, 1), "{m}");
    assert!(m.contains("unknown field `replicass`"), "{m}");
    let (l, c, m) = typed_err("name: a\nversion: v\nmode: rolling\n");
    assert_eq!((l, c), (1, 1), "{m}");
    assert!(m.contains("missing field `enabled`"), "{m}");
    let (l, c, m) = typed_err(&format!("{base}enabled: true\ntags:\n  - ok\n  - [nested]\n"));
    assert_eq!((l, c), (7, 5), "{m}");
    assert_eq!(typed_err("name: a\nversion: v\nenabled: true\nmode: sideways\n").0, 4);
    // A string field does not accept null.
    assert_eq!(typed_err("name:\nversion: v\nenabled: true\nmode: rolling\n").0, 1);
}

#[test]
fn anchors_say_to_expand_them_first() {
    for source in ["a: &x 1\nb: *x\n", "key: &ref [one, two]\n"] {
        let (line, _, why) = err(source);
        assert_eq!(line, 1);
        assert!(
            why.contains("anchors") && why.contains("expand") && why.contains("first"),
            "{why}"
        );
    }
}

#[test]
fn strictness_errors() {
    let (l, c, m) = err("a: 1\nb: 2\na: 3\n");
    assert_eq!((l, c, m.as_str()), (3, 1, "duplicate key `a`"));
    assert_eq!(
        err("x:\n  k: {p: 1, q: 2, p: 3}\n"),
        (2, 19, "duplicate key `p`".into())
    );
    assert!(err("a: &x 1\nb: *x\n").2.contains("anchors"));
    assert!(err("a: 1\nb: *x\n").0 == 2);
    assert!(err("a: !!str 1\n").2.contains("tags"));
    assert!(err("? [a, b]\n: 1\n").2.contains("keys must be scalars"));
    let deep = "[".repeat(200) + &"]".repeat(200);
    assert!(err(&deep).2.contains("levels deep"));
}

#[test]
fn syntax_errors_have_positions() {
    assert_eq!(err("a: 1\nb: [1, 2\nc: 3\n").0, 3);
    assert_eq!(err("a:\n  b: 1\n c: 2\n").0, 3);
    // The scanner reports a tab where the scalar before it began; we point at the tab.
    assert_eq!(
        err("a: 1\n\tb: 2\n"),
        (2, 1, "while scanning a plain scalar, found a tab".into())
    );
    assert_eq!(err("a:\n  b: 1\n  \tc: 2\n").0, 3);
    assert!(err("a: 'unterminated\nb: 2\n").0 >= 1);
}

#[test]
fn documents_and_json() {
    let docs = parse("---\na: 1\n---\n---\n# only a comment\n---\n{\"b\": [true, null, \"x\"]}\n").unwrap();
    assert_eq!(docs.len(), 2);
    assert_eq!(docs[1].pos.line, 7);
    assert_eq!(from_node::<Json>(&docs[1]).unwrap(), json!({"b": [true, null, "x"]}));
    assert!(parse("").unwrap().is_empty());
    assert!(from_str::<Json>("a: 1\n---\nb: 2\n").is_err());
}

#[test]
fn del_and_c1_controls_are_escaped_and_read_back() {
    // DEL, NEL and CSI (U+009B) are written as escapes, a literal backslash before one stays a
    // backslash, and the text reads back as it was.
    let text = "a\u{7f}b\u{85}c\u{9b}31m \\u009b \\\u{9b}";
    let yaml = to_string(&json!({ "v": text }));
    assert!(!yaml.chars().any(|c| ('\u{7f}'..='\u{9f}').contains(&c)), "{yaml:?}");
    assert!(
        yaml.contains("\\u007f") && yaml.contains("\\u0085") && yaml.contains("\\u009b"),
        "{yaml}"
    );
    let docs = parse(&yaml).unwrap();
    assert_eq!(from_node::<Json>(&docs[0]).unwrap(), json!({ "v": text }));
}

#[test]
fn render_shows_file_line_and_caret() {
    let src = "a: 1\nb:\n  c: 1\n  c: 2\n";
    let e = parse(src).unwrap_err();
    assert_eq!(
        e.render("x.yaml", src),
        "x.yaml:4:3: duplicate key `c`\n  |   c: 2\n  |   ^"
    );
    assert_eq!(e.to_string(), "line 4, column 3: duplicate key `c`");
}

#[test]
fn emit_is_readable() {
    let v = json!({
        "apiVersion": "kith.dev/v1",
        "metadata": {"name": "web", "labels": {}},
        "spec": {
            "image": "docker.io/library/nginx:1.27",
            "version": "1.0",
            "answer": "no",
            "ip": "10.0.0.1",
            "args": ["-c", "echo hi"],
            "ports": [{"name": "http", "port": 80}, {"name": "https", "port": 443}],
            "script": "#!/bin/sh\necho hi\n\nexit 0\n",
            "empty": [],
            "nothing": null
        }
    });
    let expected = "apiVersion: kith.dev/v1
metadata:
  name: web
  labels: {}
spec:
  image: docker.io/library/nginx:1.27
  version: \"1.0\"
  answer: \"no\"
  ip: 10.0.0.1
  args:
    - \"-c\"
    - echo hi
  ports:
    - name: http
      port: 80
    - name: https
      port: 443
  script: |
    #!/bin/sh
    echo hi

    exit 0
  empty: []
  nothing: null
";
    assert_eq!(to_string(&v), expected);
    assert_eq!(from_str::<Json>(expected).unwrap(), v);
}

/// Property: whatever we emit parses back to the same value.
#[test]
fn emit_round_trips_random_values() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }
    const WORDS: &[&str] = &[
        "",
        " ",
        "a",
        "no",
        "Yes",
        "~",
        "null",
        "true",
        "1",
        "1.0",
        "-1",
        "0x1f",
        "1e3",
        "012",
        "1:30",
        "1.2.3",
        "a: b",
        "a #b",
        "#c",
        "- x",
        "-",
        "?",
        "x:",
        ":x",
        "é",
        "日本",
        "a\nb",
        "a\nb\n",
        "a\n\nb\n",
        "\n",
        "a\n\n",
        " lead\nx",
        "trail \nx",
        "tab\there",
        "\u{2028}x\ny",
        "{a}",
        "[a]",
        "a,b",
        "'q'",
        "\"dq\"",
        "back\\slash",
        "*star",
        "&amp",
        "!bang",
        "%pct",
        "@at",
        "a b",
        "http://x/y?z=1",
        "2Gi",
        "\r\n",
        "x\ry\n",
        "key with spaces",
        "\u{feff}bom\nx",
        "a\n b\n",
        "a\n\tb",
        "end:",
        "\u{85}nel\nx",
    ];
    fn value(rng: &mut Rng, depth: usize) -> Json {
        match rng.next(if depth > 3 { 6 } else { 9 }) {
            0 => Json::Null,
            1 => Json::Bool(rng.next(2) == 0),
            2 => json!(rng.next(1000) as i64 - 500),
            3 => json!(rng.next(1000) as f64 / 8.0),
            4 | 5 => json!(WORDS[rng.next(WORDS.len())]),
            6 | 7 => {
                let n = rng.next(4);
                Json::Object(
                    (0..n)
                        .map(|_| (WORDS[rng.next(WORDS.len())].to_string(), value(rng, depth + 1)))
                        .collect(),
                )
            }
            _ => {
                let n = rng.next(4);
                Json::Array((0..n).map(|_| value(rng, depth + 1)).collect())
            }
        }
    }
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..5000 {
        let v = value(&mut rng, 0);
        if v.is_null() {
            continue; // an empty document, skipped by parse()
        }
        let text = to_string(&v);
        let back: Json =
            from_str(&text).unwrap_or_else(|e| panic!("{e}\n--- emitted ---\n{text}\n--- from ---\n{v:?}"));
        assert_eq!(back, v, "emitted:\n{text}");
    }
}

/// JSON is read by the same code as YAML, with JSON's types: what serde_json would take,
/// it takes, and what serde_json would refuse it refuses with serde's own words.
#[test]
fn json_is_read_with_its_own_types() {
    let good = json!({ "name": "no", "version": "1.0", "enabled": true, "count": 3,
        "mode": { "custom": { "step": 2 } }, "tags": ["1", "on"] });
    let ours: Typed = from_json(&good).unwrap();
    assert_eq!(ours, serde_json::from_value::<Typed>(good).unwrap());
    let numbers = json!({ "a": 1.0, "b": -3, "c": 18446744073709551615u64, "d": 1e300, "e": "5", "f": null });
    assert_eq!(from_json::<Json>(&numbers).unwrap(), numbers);
    let base = json!({ "name": "a", "version": "v", "enabled": false, "mode": "rolling" });
    for (field, bad) in [
        ("name", json!(5)),
        ("version", json!(1.5)),
        ("name", json!(true)),
        ("enabled", json!("true")),
        ("count", json!("3")),
        ("mode", json!(1)),
        ("tags", json!([1])),
        ("name", json!(null)),
        ("enabled", json!(null)),
        ("mode", json!(null)),
        ("tags", json!(null)),
        ("tags", json!({})),
        ("mode", json!({ "custom": null })),
        ("mode", json!({ "custom": { "step": null } })),
        ("mode", json!({ "custom": { "step": -1 } })),
        ("count", json!(1.5)),
        ("other", json!(1)),
    ] {
        let mut sent = base.clone();
        sent[field] = bad;
        let said = serde_json::from_value::<Typed>(sent.clone()).unwrap_err().to_string();
        let ours = from_json::<Typed>(&sent).unwrap_err().msg;
        assert_eq!(ours, said, "{field}: {sent}");
        assert_eq!(from_value::<Typed>(&sent).unwrap_err().msg, said, "{field}: {sent}");
    }
}

/// What a type has no place for: the log's reader passes over it, as it always did (an entry
/// refused now would leave this node's store unlike the others'); the other refuses it in
/// serde_json's words.
#[test]
fn what_is_left_over_is_the_logs_to_take() {
    let long = json!([1, 2, 3]);
    let said = serde_json::from_value::<(u8, u8)>(long.clone())
        .unwrap_err()
        .to_string();
    assert_eq!(from_json::<(u8, u8)>(&long).unwrap(), (1, 2));
    assert_eq!(from_value::<(u8, u8)>(&long).unwrap_err().msg, said);
    assert_eq!(from_value::<(u8, u8)>(&json!([1, 2])).unwrap(), (1, 2));

    let sent = |mode: Json| json!({ "name": "a", "version": "v", "enabled": false, "mode": mode });
    let plain: Typed = from_json(&sent(json!("rolling"))).unwrap();
    for under in [json!(5), json!(""), json!({ "a": [1] })] {
        let odd = sent(json!({ "rolling": under }));
        assert_eq!(from_json::<Typed>(&odd).unwrap(), plain, "{odd}");
        let said = serde_json::from_value::<Typed>(odd.clone()).unwrap_err().to_string();
        assert_eq!(from_value::<Typed>(&odd).unwrap_err().msg, said, "{odd}");
    }
    let null = sent(json!({ "rolling": null }));
    assert_eq!(from_json::<Typed>(&null).unwrap(), plain);
    assert_eq!(from_value::<Typed>(&null).unwrap(), plain);
}

/// A field read apart: the rest and its faults are what the whole struct's reader would give,
/// the first fault in the document first.
#[test]
fn a_field_is_read_apart_from_its_struct() {
    #[derive(Deserialize, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Whole {
        name: String,
        spec: Option<Vec<u8>>,
        last: Option<bool>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rest {
        name: String,
        #[serde(rename = "spec")]
        _spec: Option<()>,
        last: Option<bool>,
    }
    fn apart(doc: Doc) -> Result<Whole, Error> {
        let mut spec = None;
        let Rest { name, last, .. } = doc.apart("spec", &mut |field| {
            spec = field.read()?;
            Ok(())
        })?;
        Ok(Whole { name, spec, last })
    }
    for source in [
        "name: a\nspec: [1, 2]\nlast: true\n",
        "name: a\n",
        "name: a\nspec: null\n",
        "name: a\nspec: []\n",
        "spec: [1]\n",
        "name: a\nspec: [1, x]\nlast: 3\n",
        "last: 3\nspec: [1, x]\nname: a\n",
        "name: a\nspec: 5\nmore: 1\n",
        "name: a\nmore: 1\nspec: 5\n",
        "name: null\nspec: 5\n",
    ] {
        let node = &parse(source).unwrap()[0];
        assert_eq!(apart(Doc::Yaml(node)), from_node(node), "{source}");
        let json: Json = from_node(node).unwrap();
        assert_eq!(apart(Doc::Json(&json)), from_json(&json), "{json}");
    }
}

/// `from_json` takes what it ever took, and `one_way` refuses what of that another reader would not
/// take, or would take for something else.
#[test]
fn what_reads_in_more_than_one_way_is_refused_by_one_way_alone() {
    let sent = |mode: Json| json!({ "name": "a", "version": "v", "enabled": false, "mode": mode });
    let plain: Typed = from_json(&sent(json!("rolling"))).unwrap();
    one_way::<Typed>(&sent(json!("rolling"))).unwrap();
    one_way::<Typed>(&sent(json!({ "custom": { "step": 2 } }))).unwrap();
    for under in [json!(null), json!(5), json!(""), json!({ "a": [1] })] {
        let odd = sent(json!({ "rolling": under }));
        assert_eq!(from_json::<Typed>(&odd).unwrap(), plain, "{odd}");
        let said = one_way::<Typed>(&odd).unwrap_err().msg;
        assert!(said.starts_with("a name with a value under it"), "{odd}: {said}");
    }
    assert_eq!(from_json::<(u8, u8)>(&json!([1, 2, 3])).unwrap(), (1, 2));
    assert_eq!(
        one_way::<(u8, u8)>(&json!([1, 2, 3])).unwrap_err().msg,
        "a list of 3 where 2 are read"
    );
    one_way::<(u8, u8)>(&json!([1, 2])).unwrap();
    one_way::<Vec<u8>>(&json!([1, 2, 3])).unwrap();
    // What neither reads is refused in the same words.
    for bad in [json!(1), json!({ "custom": null }), json!({ "custom": { "step": -1 } })] {
        let bad = sent(bad);
        assert_eq!(
            one_way::<Typed>(&bad).unwrap_err(),
            from_json::<Typed>(&bad).unwrap_err()
        );
    }
}

/// A file taken apart at random is refused or read: it never panics (in kithd a panic
/// ends kithd) and never takes long, whatever a client sends. 3,000 files from a fixed
/// seed; the one that fails is printed.
#[test]
fn a_file_taken_apart_at_random() {
    const WHOLE: &str = "apiVersion: kith.dev/v1\nkind: Workload\nmetadata:\n  name: web # a comment\n  labels: { app: \"web\", 'tier': front }\nspec:\n  replicas: 2\n  template:\n    containers:\n      - name: c\n        image: busybox:1.36\n        args: [sh, -c, \"echo é𝄞 \\u00e9\"]\n        env: |\n          a\n          b\n        cpu: 0.5\n        on: -1e3\n---\n[1, {a: [b, ~, null, true]}, >-\n  folded\n]\n...\n";
    let pieces = [
        "\"",
        "'",
        "\\",
        "é",
        "𝄞",
        "{",
        "}",
        "[",
        "]",
        ":",
        ": ",
        ",",
        "-",
        "- ",
        "#",
        "\n",
        " ",
        "  ",
        "\t",
        "&a ",
        "*a",
        "!!str ",
        "!x ",
        "|",
        ">",
        "---",
        "...",
        "?",
        "%YAML 1.2\n",
        "\\u",
        "\\U0010FFFF",
        "0x1",
        "1e9999",
        "\r",
        "\u{feff}",
        "\u{0}",
    ];
    // (An LCG: the same files every run.)
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = |below: usize| {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % below
    };
    let begun = std::time::Instant::now();
    for _ in 0..3000 {
        let mut src: Vec<char> = WHOLE.chars().collect();
        for _ in 0..1 + next(4) {
            let at = next(src.len().max(1));
            match next(4) {
                0 if at < src.len() => drop(src.remove(at)),
                0 | 1 => src
                    .splice(at.min(src.len())..at.min(src.len()), pieces[next(pieces.len())].chars())
                    .for_each(drop),
                2 => src.extend(std::iter::repeat_n('[', next(300))),
                _ => src.truncate(at.max(1)),
            }
        }
        let src: String = src.into_iter().collect();
        let one = std::time::Instant::now();
        let read = std::panic::catch_unwind(|| {
            if let Ok(docs) = parse(&src) {
                for doc in &docs {
                    if let Ok(json) = from_node::<Json>(doc) {
                        let again = to_string(&json);
                        let back = from_str::<Json>(&again);
                        assert_eq!(back.as_ref().ok(), Some(&json), "written as {again:?}");
                    }
                }
            }
        });
        assert!(read.is_ok(), "this file panics: {src:?}");
        assert!(one.elapsed() < std::time::Duration::from_secs(1), "slow: {src:?}");
    }
    assert!(
        begun.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        begun.elapsed()
    );
}

use super::*;

fn example() -> Package {
    Package::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/web"))).unwrap()
}

const SHOP: Release<'static> = Release {
    name: "shop",
    namespace: "store",
};

#[test]
fn a_package_renders_to_resources() {
    let package = example();
    assert_eq!(
        (package.meta.name.as_str(), package.meta.version.as_str()),
        ("web", "0.1.0")
    );
    assert_eq!(package.lint(), Vec::<String>::new());

    // The defaults: a Workload, a Service and the page, named for the release, in its
    // namespace, labelled as its own.
    let rendered = package.render(SHOP, &[]).unwrap();
    let keys: Vec<String> = rendered.resources.iter().map(Resource::key).collect();
    assert_eq!(
        keys,
        [
            "Service/store/shop-web",
            "ConfigMap/store/shop-web-page",
            "Workload/store/shop-web"
        ]
    );
    let workload = &rendered.resources[2];
    assert_eq!(workload.metadata.labels[LABEL_RELEASE], "shop");
    assert_eq!(workload.metadata.labels[LABEL_PACKAGE], "web");
    assert_eq!(workload.metadata.labels["app"], "shop-web");
    assert_eq!(workload.spec["replicas"], 1);
    assert_eq!(
        workload.spec["template"]["containers"][0]["image"],
        "docker.io/nginxinc/nginx-unprivileged:1.27-alpine"
    );
    assert!(rendered.resources[0].spec.get("expose").is_none());
    assert!(rendered.notes.unwrap().contains("curl http://shop-web.store.kith/"));

    // Values in layers: the later one wins, key by key; what they turn off is not rendered.
    let layers = [
        json!({ "replicas": 3, "expose": { "host": "shop.example.org" }, "env": { "MODE": "a: b" } }),
        json!({ "replicas": 2, "page": "" }),
    ];
    let rendered = package.render(Release { name: "web", ..SHOP }, &layers).unwrap();
    let keys: Vec<String> = rendered.resources.iter().map(Resource::key).collect();
    assert_eq!(keys, ["Service/store/web", "Workload/store/web"]);
    assert_eq!(rendered.resources[0].spec["expose"]["host"], "shop.example.org");
    assert_eq!(rendered.resources[1].spec["replicas"], 2);
    let env = &rendered.resources[1].spec["template"]["containers"][0]["env"][0];
    assert_eq!(
        (env["name"].as_str(), env["value"].as_str()),
        (Some("MODE"), Some("a: b"))
    );
    assert!(rendered.notes.unwrap().contains("2 copies"));
}

/// kith runs a container with a read-only root, as 65534: the web package's server must
/// start so (the unprivileged nginx build: port 8080, writes only /tmp), serve the page the
/// package makes (mounted at the web root) and say when it listens.
#[test]
fn web_package_runs_read_only_as_non_root() {
    for package in [example(), twin()] {
        let rendered = package.render(SHOP, &[]).unwrap();
        let container = &rendered.resources[2].spec["template"]["containers"][0];
        assert_eq!(container["image"], "docker.io/nginxinc/nginx-unprivileged:1.27-alpine");
        assert_eq!(container["ports"][0]["port"], 8080);
        assert_eq!(
            container["volumeMounts"],
            json!([{ "configMap": "shop-web-page", "path": "/usr/share/nginx/html" }])
        );
        assert_eq!(container["readiness"], json!({ "tcp": { "port": "http" } }));
        // It asks for nothing that defaults take away: no root, no writable root.
        for key in ["runAsUser", "readOnlyRoot", "runAsNonRoot"] {
            assert!(container.get(key).is_none(), "{key}");
        }
        // The Service answers on 80 and reaches the container's named port.
        assert_eq!(rendered.resources[0].spec["ports"][0]["targetPort"], "http");
        // No page, no mount of a ConfigMap that is not there.
        let bare = package.render(SHOP, &[json!({ "page": "" })]).unwrap();
        let container = &bare.resources[1].spec["template"]["containers"][0];
        assert!(container.get("volumeMounts").is_none(), "{container}");
    }
}

#[test]
fn what_is_wrong_is_said_with_its_place() {
    let package = example();
    // Values the schema does not allow: all of them, by name.
    let wrong = package
        .render(SHOP, &[json!({ "replicas": "many", "port": 0, "colour": "red" })])
        .unwrap_err();
    assert!(
        wrong.contains("values.replicas: must be integer, not \"many\""),
        "{wrong}"
    );
    assert!(wrong.contains("values.port: it must be at least 1"), "{wrong}");
    assert!(
        wrong.contains("values.colour: is not a field the schema has"),
        "{wrong}"
    );

    let with = |path: &str, source: &str| {
        let mut package = example();
        package.schema = None;
        package.templates.insert(path.into(), source.into());
        package
    };
    // A template that does not parse, one that uses what is not there, one that asks for
    // a value, one that never ends: the file (and line) each time.
    let broken = with("templates/bad.yaml", "a: 1\n{% if %}\n")
        .render(SHOP, &[])
        .unwrap_err();
    assert!(broken.contains("templates/bad.yaml:2"), "{broken}");
    let missing = with("templates/bad.yaml", "a: 1\nb: {{ values.nothing.here }}\n")
        .render(SHOP, &[])
        .unwrap_err();
    assert!(missing.contains("templates/bad.yaml:2"), "{missing}");
    let asked = with(
        "templates/bad.yaml",
        "a: {{ required(values.expose.token | default(none), 'expose.token is needed') }}\n",
    );
    assert!(asked.render(SHOP, &[]).unwrap_err().contains("expose.token is needed"));
    let endless = with(
        "templates/bad.yaml",
        "{% for a in range(100000) %}{% for b in range(100000) %}{% endfor %}{% endfor %}",
    );
    assert!(endless.render(SHOP, &[]).unwrap_err().contains("fuel"));
    // What renders to something that is no resource: the rendered text's line.
    let odd = with(
        "templates/bad.yaml",
        "apiVersion: kith.dev/v1\nkind: Workload\nmetadata: { name: {{ name }}-x }\nspec: { replicas: lots }\n",
    );
    let odd = odd.render(SHOP, &[]).unwrap_err();
    assert!(odd.contains("templates/bad.yaml:4"), "{odd}");
    // The same resource twice.
    let twice = with("templates/again.yaml", "{% include 'templates/workload.yaml' %}")
        .render(SHOP, &[])
        .unwrap_err();
    assert!(twice.contains("Workload/store/shop-web is rendered twice"), "{twice}");
    // A template cannot read outside its package.
    let outside = with("templates/bad.yaml", "{% include '/etc/hostname' %}")
        .render(SHOP, &[])
        .unwrap_err();
    assert!(outside.contains("/etc/hostname"), "{outside}");

    // Lint: the version, the name, schema keywords that would be passed over.
    let mut package = example();
    package.meta.version = "one".into();
    package.meta.name = "Web Server".into();
    package.meta.kith_version = Some("nonsense".into());
    package.schema = Some(json!({ "type": "object", "properties": { "image": { "pattern": "^a" } } }));
    let lint = package.lint().join("\n");
    assert!(lint.contains("version `one` is not like 1.2.3"), "{lint}");
    assert!(lint.contains("invalid name `Web Server`"), "{lint}");
    assert!(lint.contains("kithVersion `nonsense` is not a version range"), "{lint}");
    // (A pre-release kith counts as its release.)
    package.meta.kith_version = Some(">=1.2".into());
    assert_eq!(package.meta.kith_mismatch("1.2.0-rc1"), None);
    assert!(
        lint.contains("values.schema.json.image: `pattern` is not a keyword kith checks"),
        "{lint}"
    );

    let no_meta = Package::from_files(BTreeMap::new()).unwrap_err();
    assert_eq!(no_meta, "no package.yaml");
    let files = BTreeMap::from([(
        "package.yaml".to_string(),
        "name: a\nversion: 1.0.0\nlicence: x\n".to_string(),
    )]);
    assert!(Package::from_files(files).unwrap_err().contains("package.yaml:3"));
}

/// Lint says what the resource a package makes cannot be (`<name>-<version>`), not only the name and the
/// version apart: a `+` in the version, or a long name with a version, is refused at install, so lint says it.
#[test]
fn lint_says_what_the_resource_name_cannot_be() {
    let mut package = example();
    package.meta.version = "1.2.3+build5".into();
    assert!(package.resource().is_err());
    let lint = package.lint().join("\n");
    assert!(lint.contains("+build5") && lint.contains("invalid name"), "{lint}");
    // Each part is a fine name alone; joined with the version, the name is 66 long, one over the limit.
    let mut long = example();
    long.meta.name = "a".repeat(60);
    long.meta.version = "1.2.3".into();
    assert!(long.resource().is_err());
    // (The template that renders the resource says it too, as it does for any name it makes; the
    // package's own line is said once.)
    let lint = long.lint().join("\n");
    assert_eq!(lint.matches("package.yaml: invalid name").count(), 1, "{lint}");
}

#[test]
fn values_merge_and_toyaml() {
    let mut base = json!({ "a": { "b": 1, "c": [1, 2] }, "d": 1 });
    merge(&mut base, &json!({ "a": { "c": [3], "e": null }, "d": { "f": 1 } }));
    assert_eq!(base, json!({ "a": { "b": 1, "c": [3], "e": null }, "d": { "f": 1 } }));
    assert_eq!(full_name("shop", "web"), "shop-web");
    assert_eq!(full_name("my-web", "web"), "my-web");
    assert_eq!(full_name(&"a".repeat(62), "web").len(), 62);

    let files = BTreeMap::from([
        ("package.yaml".to_string(), "name: maps\nversion: 1.0.0\n".to_string()),
        ("values.yaml".to_string(), "data: { a: 'x: y', b: \"2\" }\n".to_string()),
        (
            "templates/map.yaml".to_string(),
            "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata:\n  name: {{ name }}\n  labels:\n    {{ labels | toYaml | indent(4) }}\nspec:\n  data:\n    {{ values.data | toYaml | indent(4) }}\n".to_string(),
        ),
    ]);
    let rendered = Package::from_files(files).unwrap().render(SHOP, &[]).unwrap();
    assert_eq!(rendered.resources[0].spec["data"], json!({ "a": "x: y", "b": "2" }));
    assert_eq!(rendered.notes, None);
}

/// A values schema kith cannot check is linted, as a KindDefinition's is refused: a tuple `items`, a
/// `false` property, and a type name kith does not know.
#[test]
fn lint_examples_fill_only_missing_required_values_and_never_ship_as_defaults() {
    let mut package = example();
    package.defaults.as_object_mut().unwrap().remove("image");
    assert!(!package.lint().is_empty());
    package.schema.as_mut().unwrap()["properties"]["image"]["examples"] = json!(["", "web:1"]);
    assert!(!package.lint().is_empty(), "a bad first example must fail validation");
    package.schema.as_mut().unwrap()["properties"]["image"]["examples"] = json!(["web:1"]);
    assert_eq!(package.lint(), Vec::<String>::new());
    assert!(package.values(&[]).unwrap_err().contains("values.image: is required"));
    assert!(package.render(SHOP, &[]).is_err());
    assert!(package.render(SHOP, &[json!({"image": "mine:1"})]).is_ok());

    // Neither an invalid default nor an optional setting should be filled in from examples.
    for bad in [json!(null), json!("")] {
        package.defaults["image"] = bad;
        assert!(!package.lint().is_empty());
    }
    package.defaults["image"] = json!("web:1");
    package.schema.as_mut().unwrap()["properties"]["optional"] = json!({"type": "string", "examples": [false]});
    assert_eq!(package.lint(), Vec::<String>::new());
}

#[test]
fn a_values_schema_kith_cannot_check_is_linted() {
    for schema in [
        json!({ "items": [{ "type": "string" }] }),
        json!({ "properties": { "a": false } }),
        json!({ "type": "int" }),
    ] {
        let mut package = example();
        package.schema = Some(schema.clone());
        let lint = package.lint().join("\n");
        assert!(lint.contains("values.schema.json"), "{schema} lints clean: {lint}");
    }
}

#[test]
fn the_schema_check_by_keyword() {
    let said = |schema: Value, value: Value| {
        let mut wrong = Vec::new();
        check(&schema, &value, "v", &mut wrong);
        wrong
    };
    let fine = |schema: Value, value: Value| said(schema, value).is_empty();
    assert!(fine(json!({ "type": ["string", "null"] }), json!(null)));
    assert!(fine(json!({ "type": "number" }), json!(1.5)) && !fine(json!({ "type": "integer" }), json!(1.5)));
    assert!(fine(json!({ "type": "integer" }), json!(2.0)) && !fine(json!({ "type": "boolean" }), json!("true")));
    assert!(fine(json!({ "enum": ["a", 1] }), json!(1)) && !fine(json!({ "enum": ["a", 1] }), json!("b")));
    assert!(!fine(json!({ "maxLength": 2 }), json!("äöü")) && fine(json!({ "maxLength": 3 }), json!("äöü")));
    let list =
        json!({ "type": "array", "minItems": 1, "maxItems": 2, "items": { "type": "object", "required": ["port"] } });
    assert_eq!(
        said(list.clone(), json!([])),
        ["v: the number of items must be at least 1"]
    );
    assert_eq!(
        said(list.clone(), json!([{ "port": 1 }, {}])),
        ["v[1].port: is required"]
    );
    assert_eq!(said(list, json!([{}, {}, {}])).len(), 4);
    let open = json!({ "properties": { "a": { "type": "string" } }, "additionalProperties": { "type": "integer" } });
    assert_eq!(said(open, json!({ "a": 1, "b": "x", "c": 2 })).len(), 2);
    // A schema that is no object, or says nothing, allows everything.
    assert!(fine(json!(true), json!(1)) && fine(json!({}), json!({ "a": [1] })));
    let mut found = Vec::new();
    unknown_keywords(
        &json!({ "items": { "oneOf": [] }, "properties": { "a": { "format": "x" } } }),
        "s",
        &mut found,
    );
    assert_eq!(
        found,
        [
            "s[]: `oneOf` is not a keyword kith checks",
            "s.a: `format` is not a keyword kith checks"
        ]
    );
}

#[test]
fn a_package_stays_in_bounds() {
    // Names are names: nothing that could say more in the YAML they are written into.
    let package = example();
    for name in ["x\n  namespace: kith-system", "Shop", "", &"é".repeat(32)] {
        let wrong = package.render(Release { name, ..SHOP }, &[]).unwrap_err();
        assert!(wrong.starts_with("the release's name"), "{wrong}");
    }
    assert!(
        package
            .render(
                Release {
                    namespace: "a b",
                    ..SHOP
                },
                &[]
            )
            .is_err()
    );
    // A value that tries to be more than a value is still one.
    let image = "nginx\n  command: [sh]";
    let rendered = package.render(SHOP, &[json!({ "image": image })]).unwrap();
    let container = &rendered.resources[2].spec["template"]["containers"][0];
    assert!(container["image"] == image && container.get("command").is_none());

    // A template that writes without end; a package of too many files.
    let mut big = example();
    let line = format!("{{% for a in range(300000) %}}{}{{% endfor %}}", "a".repeat(100));
    big.templates.insert("templates/big.yaml".into(), line);
    assert!(big.render(SHOP, &[]).is_err());
    let files: BTreeMap<String, String> = (0..300)
        .map(|n| (format!("templates/{n}.yaml"), String::new()))
        .collect();
    assert!(Package::from_files(files).unwrap_err().contains("more than 200 files"));

    // A link in a package's directory is not followed.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/linked");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("templates")).unwrap();
    std::fs::write(dir.join("package.yaml"), "name: linked\nversion: 1.0.0\n").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", dir.join("NOTES")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", dir.join("templates/host.yaml")).unwrap();
    let linked = Package::load(&dir).unwrap();
    assert!(linked.notes.is_none() && linked.templates.is_empty());

    let mut found = Vec::new();
    unknown_keywords(&json!({ "required": "image", "minimum": "1" }), "s", &mut found);
    assert_eq!(found.len(), 2, "{found:?}");
}

/// A render gives at most 2000 resources and 4 MiB of text, each said by name past it;
/// the duplicate check is one pass (2000 distinct resources render at once).
#[test]
fn a_render_is_held_to_its_resources_and_its_text() {
    let map = "{% for n in range(COUNT) %}---\napiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: m{{ n }} }\n{% endfor %}";
    let mut many = example();
    many.templates
        .insert("templates/many.yaml".into(), map.replace("COUNT", "1990"));
    let at_most = many.render(SHOP, &[]).unwrap();
    assert!(at_most.resources.len() <= 2000, "{}", at_most.resources.len());
    many.templates
        .insert("templates/many.yaml".into(), map.replace("COUNT", "2001"));
    let past = many.render(SHOP, &[]).unwrap_err();
    assert!(past.contains("more than 2000 resources"), "{past}");
    // Five templates of 900 KiB each: under the per-template limit, past the whole's.
    let mut wide = example();
    for n in 0..5 {
        let text = format!("# {}\n", "a".repeat(900 << 10));
        wide.templates.insert(format!("templates/wide{n}.yaml"), text);
    }
    let past = wide.render(SHOP, &[]).unwrap_err();
    assert!(past.contains("more than 4194304 bytes"), "{past}");
}

#[test]
fn deep_values_do_not_end_the_process() {
    let with = |source: String| {
        let mut deep = example();
        deep.templates.insert("templates/deep.yaml".into(), source);
        deep.render(SHOP, &[])
    };
    // Nothing a loop could nest a value in itself with; nor is one written out by hand.
    let nest = "{% set ns = namespace(a=[]) %}{% for i in range(50000) %}{% set ns.a = [ns.a] %}{% endfor %}a: {{ ns.a | toYaml }}";
    assert!(with(nest.into()).unwrap_err().contains("namespace"));
    assert!(
        with(format!(
            "a: {{{{ {}{} | toYaml }}}}",
            "[".repeat(50000),
            "]".repeat(50000)
        ))
        .is_err()
    );
    assert!(with("{% macro m(a) %}{{ m([a]) }}{% endmacro %}a: {{ m([]) }}".into()).is_err());
}

#[test]
fn debug_is_not_a_template_function() {
    // (debug() writes out the whole context, at no cost in fuel.)
    let mut package = example();
    package
        .templates
        .insert("templates/said.yaml".into(), "a: {{ debug() | tojson }}".into());
    let err = package.render(SHOP, &[]).unwrap_err();
    assert!(err.contains("unknown function"), "{err}");
}

#[test]
fn desktop_packages_lint_and_render() {
    let load = |name: &str| {
        let dir = format!("{}/../../packages/{name}", env!("CARGO_MANIFEST_DIR"));
        Package::load(Path::new(&dir)).unwrap()
    };
    let office = Release {
        name: "office",
        namespace: "desktop",
    };
    for name in ["hyprland", "gnome", "kiosk"] {
        let package = load(name);
        assert_eq!(package.lint(), Vec::<String>::new(), "{name}");
        // No seat named: it asks for `seat0`, and waits until there is one; an empty name is refused.
        assert_eq!(package.render(office, &[]).unwrap().resources[0].spec["seat"], "seat0");
        assert!(package.render(office, &[json!({ "seat": "" })]).is_err(), "{name}");
        let values = json!({ "seat": "office-pc-seat0", "env": { "LANG": "en_GB.UTF-8" } });
        let rendered = package.render(office, &[values]).unwrap();
        let keys: Vec<String> = rendered.resources.iter().map(Resource::key).collect();
        let full = format!("office-{name}");
        assert_eq!(
            keys,
            [
                format!("DeviceClaim/desktop/{full}"),
                format!("Workload/desktop/{full}")
            ]
        );
        assert_eq!(rendered.resources[0].spec["seat"], "office-pc-seat0");
        let template = &rendered.resources[1].spec["template"];
        assert_eq!(template["deviceClaims"][0], full.as_str());
        assert_eq!(template["containers"][0]["resources"]["memory"], "4Gi");
        // The seat's reserve comes off its node already (the holder's guarantee). A container's
        // cpu is a hard cpu.max, so the session is not given it: only its memory is rendered,
        // with the default CPUs and with a values file that names some.
        assert!(template["containers"][0]["resources"].get("cpu").is_none(), "{name}");
        let named = package
            .render(office, &[json!({ "seat": "s", "reserve": { "cpu": "4" } })])
            .unwrap();
        let resources = &named.resources[1].spec["template"]["containers"][0]["resources"];
        assert_eq!(resources, &json!({ "memory": "4Gi" }), "{name}");
        // Its sockets go to the seat's directory, where the seat's apps find them.
        let env = template["containers"][0]["env"].as_array().unwrap();
        assert!(
            env.contains(&json!({ "name": "XDG_RUNTIME_DIR", "value": "/run/seat" })),
            "{name}"
        );
        assert!(rendered.notes.unwrap().contains("office-pc-seat0"));
    }
    let kiosk = load("kiosk").render(office, &[json!({ "seat": "s", "command": ["foot"] })]);
    assert_eq!(
        kiosk.unwrap().resources[1].spec["template"]["containers"][0]["command"][0],
        "foot"
    );
    let panel = load("kith-panel");
    assert_eq!(panel.lint(), Vec::<String>::new());
    // The panel is a window of a seat's session: a client of the seat, so on its node.
    let rendered = panel.render(office, &[json!({ "seat": "office-pc-seat0" })]).unwrap();
    assert_eq!(
        rendered.resources[0].spec,
        json!({ "seat": "office-pc-seat0", "access": "client" })
    );
    let template = &rendered.resources[1].spec["template"];
    assert_eq!(template["deviceClaims"][0], "office-kith-panel");
    assert_eq!(template["containers"][0]["env"][0]["value"], "office-pc-seat0");
}

fn twin() -> Package {
    Package::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packages/web-kith"
    )))
    .unwrap()
}

/// packages/web-kith is packages/web with `.kith` files for templates: whatever the
/// values, the two give the same resources.
#[test]
fn kith_templates_give_what_the_yaml_templates_give() {
    assert_eq!(twin().lint(), Vec::<String>::new());
    let values = [
        json!({}),
        json!({ "replicas": 3, "expose": { "host": "shop.example.org" }, "env": { "MODE": "fast", "B": "2" } }),
        json!({ "page": "", "image": "example.org/web:2", "port": 9090 }),
    ];
    for values in values {
        let layers = [values];
        let (yaml, kith) = (
            example().render(SHOP, &layers).unwrap(),
            twin().render(SHOP, &layers).unwrap(),
        );
        let said = |rendered: &Rendered| serde_json::to_value(&rendered.resources).unwrap();
        assert_eq!(said(&kith), said(&yaml), "with {}", layers[0]);
    }
}

/// A package's `.kith` files are held as its templates are, see only the package, and
/// say where a mistake was written.
#[test]
fn kith_templates_are_held_and_see_only_the_package() {
    let package = |file: &str| {
        let files = [
            ("package.yaml", "name: p\nversion: 1.0.0\n"),
            ("values.yaml", "replicas: two\n"),
            ("templates/a.kith", file),
            ("templates/_lib.kith", "{ twice: |n| n * 2 }\n"),
            (
                "templates/b.yaml",
                "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: b }\nspec: { data: { a: b } }\n",
            ),
        ];
        let files = files
            .into_iter()
            .map(|(name, text)| (name.to_string(), text.to_string()));
        Package::from_files(files.collect()).unwrap().render(SHOP, &[])
    };
    let map =
        |extra: &str| format!("ConfigMap {{ metadata: {{ name: \"a\" }}, spec: {{ data: {{ a: {extra} }} }} }}\n");

    // Beside a YAML template, importing a file of the package, with a template's names.
    let rendered = package(&map(
        "\"${(import \"./_lib.kith\").twice(21)} ${release.name} ${package.version}\"",
    ))
    .unwrap();
    let keys: Vec<String> = rendered.resources.iter().map(Resource::key).collect();
    assert_eq!(keys, ["ConfigMap/store/a", "ConfigMap/store/b"]);
    assert_eq!(rendered.resources[0].spec["data"]["a"], "42 shop 1.0.0");
    assert_eq!(rendered.resources[0].metadata.labels[LABEL_RELEASE], "shop");

    // A file that never ends stops; one outside the package is not read; the same
    // resource from two files is said; a wrong value is refused where it was written.
    let never = package("fn again(n) = again(n + 1);\nagain(0)\n").unwrap_err();
    assert!(never.contains("templates/a.kith:1:"), "{never}");
    for outside in ["../values.yaml", "/etc/hostname", "../../package.yaml", "./values.kith"] {
        let refused = package(&format!("import \"{outside}\"\n")).unwrap_err();
        assert!(refused.contains("templates/a.kith:1:"), "{outside}: {refused}");
    }
    let twice = package(&map("\"x\"").replace("\"a\"", "\"b\"")).unwrap_err();
    assert!(twice.contains("ConfigMap/store/b is rendered twice"), "{twice}");
    let wrong = package(
        "Workload {\n  metadata: { name: \"a\" },\n  spec: { replicas: values.replicas, template: { exec: [{ name: \"a\", command: [\"true\"] }] } },\n}\n",
    );
    let wrong = wrong.unwrap_err();
    assert!(
        wrong.contains("templates/a.kith:3:") && wrong.contains("Workload.spec.replicas"),
        "{wrong}"
    );
}

/// `lookup(kind, namespace, name)` is the live resource's spec, or an empty map; the keys it
/// was asked for come back, found or not.
#[test]
fn lookup_by_hand_finds_nothing_and_does_not_stop_a_render() {
    let mut files = BTreeMap::new();
    files.insert("package.yaml".to_string(), "name: peek\nversion: 0.1.0\n".to_string());
    files.insert(
        "templates/a.yaml".to_string(),
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: copy }\nspec:\n  data:\n    \
         port: \"{{ lookup('Service', release.namespace, 'db').port | default('none') }}\"\n"
            .to_string(),
    );
    let package = Package::from_files(files).unwrap();
    assert_eq!(
        package.render(SHOP, &[]).unwrap().resources[0].spec["data"]["port"],
        "none"
    );
    assert_eq!(package.lint(), Vec::<String>::new());
}

#[test]
fn lookup_finds_a_live_resource_and_is_empty_when_absent() {
    let mut files = BTreeMap::new();
    files.insert("package.yaml".to_string(), "name: peek\nversion: 0.1.0\n".to_string());
    files.insert(
        "templates/a.yaml".to_string(),
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: { name: copy }\nspec:\n  data:\n    \
         port: \"{{ lookup('Service', release.namespace, 'db').port | default('none') }}\"\n    \
         empty: \"{{ 'empty' if not lookup('Service', release.namespace, 'nope') else 'full' }}\"\n"
            .to_string(),
    );
    let package = Package::from_files(files).unwrap();
    let mut live = Live::default();
    live.specs.insert("Service/store/db".into(), json!({ "port": 5432 }));
    let rendered = package.render_live(SHOP, &[], &live).unwrap();
    let data = &rendered.resources[0].spec["data"];
    assert_eq!(
        (data["port"].as_str(), data["empty"].as_str()),
        (Some("5432"), Some("empty"))
    );
    let looked: Vec<&str> = rendered.looked.iter().map(String::as_str).collect();
    assert_eq!(looked, ["Service/store/db", "Service/store/nope"]);

    // With nothing live (`render`, lint): everything is absent.
    let rendered = package.render(SHOP, &[]).unwrap();
    assert_eq!(rendered.resources[0].spec["data"]["port"], "none");
    assert_eq!(package.lint(), Vec::<String>::new());

    // Another namespace is not seen (said, not an empty map taken for absence); and a
    // snapshot that was refused says why when it is asked.
    let mut files = package.files.clone();
    files.insert(
        "templates/a.yaml".into(),
        "x: {{ lookup('Secret', 'other', 's') }}\n".into(),
    );
    let elsewhere = Package::from_files(files.clone()).unwrap();
    let said = elsewhere.render_live(SHOP, &[], &live).unwrap_err();
    assert!(said.contains("only its own namespace (store)"), "{said}");
    let refused = Live {
        refused: Some("too big".into()),
        ..Live::default()
    };
    files.insert(
        "templates/a.yaml".into(),
        "x: {{ lookup('Secret', 'store', 's') }}\n".into(),
    );
    let said = Package::from_files(files).unwrap().render_live(SHOP, &[], &refused);
    assert!(said.unwrap_err().contains("too big"));
}

#[test]
fn package_directory_stops_at_the_total_before_decoding_another_template() {
    let tmp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let dir = tmp.join(format!("package-limits-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let templates = dir.join("templates");
    std::fs::create_dir(&templates).unwrap();
    let manifest = "name: limits\nversion: 1.0.0\n";
    for (name, text) in [
        ("package.yaml", manifest),
        ("values.yaml", "{}"),
        ("values.schema.json", "{}"),
        (NOTES, ""),
    ] {
        let mut bytes = text.as_bytes().to_vec();
        bytes.resize(FILE_LIMIT as usize, b' ');
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    // The four regular files fill the byte budget exactly. Empty files still fit.
    for i in 4..FILES_LIMIT {
        std::fs::write(templates.join(i.to_string()), []).unwrap();
    }
    Package::load(&dir).unwrap();
    let last = templates.join("4");
    std::fs::write(&last, [b'a', 0xff]).unwrap();
    let too_big = Package::load(&dir).unwrap_err();
    std::fs::write(&last, []).unwrap();
    std::fs::write(templates.join("extra"), []).unwrap();
    let too_many = Package::load(&dir).unwrap_err();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(too_big.contains("more than 4194304 bytes"), "{too_big}");
    assert!(too_many.contains("more than 200 files"), "{too_many}");
}

#[test]
fn package_read_stops_after_one_probe_byte() {
    use std::io::Cursor;
    for limit in [0, 17, FILE_LIMIT as usize] {
        let mut input = Cursor::new(vec![b'x'; limit + 64]);
        let mut left = if limit == FILE_LIMIT as usize {
            PACKAGE_LIMIT
        } else {
            limit
        };
        let error = read_package_file(&mut input, &mut left).unwrap_err();
        assert_eq!(input.position(), limit as u64 + 1);
        if limit == FILE_LIMIT as usize {
            assert!(error.contains("bigger than 1048576 bytes"), "{error}");
        } else {
            assert!(error.contains("more than 4194304 bytes"), "{error}");
        }
    }
    let mut left = 2;
    assert_eq!(read_package_file("é".as_bytes(), &mut left).unwrap(), "é");
    assert_eq!(left, 0);
    assert!(read_package_file(&[0xff][..], &mut 1).is_err());
}

/// A file whose text a cluster keeps as a blob is never rendered as the name of it: this kith says
/// where the text is, and one from before it stops at the statement, whatever the file is for.
#[test]
fn a_file_kept_as_a_blob_is_refused_and_an_older_kith_stops_at_it() {
    let name = "0a".repeat(31);
    let standing = artifact::kept_as(&name);
    assert_eq!(artifact::kept(&standing), Some(name.as_str()));
    assert_eq!(artifact::kept(&format!("{standing}\n")), None);
    for path in ["templates/_big.json", "values.yaml", "NOTES"] {
        let meta = ("package.yaml".to_string(), "name: web\nversion: 1.0.0\n".to_string());
        let files = std::collections::BTreeMap::from([meta, (path.to_string(), standing.clone())]);
        let refused = Package::from_files(files).err().unwrap();
        assert!(
            refused.contains(path) && refused.contains("its text is not here"),
            "{refused}"
        );
    }
    // (What an older one does with it: as a template, or one that is included; and as values.)
    let mut environment = minijinja::Environment::new();
    let stopped = environment.add_template("_big.json", &standing).unwrap_err();
    assert!(
        format!("{stopped:#}").contains("only_a_newer_kith_reads"),
        "{stopped:#}"
    );
    assert!(kith_yaml::parse(&standing).is_err());
}

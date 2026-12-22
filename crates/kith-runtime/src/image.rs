    /// A whiteout deletes what the layers below hold, never what its own layer wrote, whatever
    /// order the tar lists them in: a file before its directory's opaque marker, and a file
    /// before the single-name marker of the same name.
    #[test]
    fn a_whiteout_spares_what_its_own_layer_wrote() {
        let (dir, rootfs) = sandbox("whiteout-own-layer");
        let base = [
            E::Dir("dir", 0o755),
            E::File("dir/old", "o"),
            E::Dir("dir/sub", 0o755),
            E::File("dir/sub/lower", "l"),
            E::File("x", "from below"),
        ];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        let top = [
            E::File("dir/new", "n"),
            E::File("dir/sub/deep", "d"),
            E::File("dir/.wh..wh..opq", ""),
            E::File("x", "from this layer"),
            E::File(".wh.x", ""),
        ];
        unpack_layer(&layer(&dir, "2.tar", &top), TAR, &rootfs).unwrap();
        assert_eq!(
            fs::read_to_string(rootfs.join("dir/new")).unwrap(),
            "n",
            "written before the marker"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("dir/sub/deep")).unwrap(),
            "d",
            "under a directory it wrote"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("x")).unwrap(),
            "from this layer",
            "before its own whiteout"
        );
        assert!(
            !rootfs.join("dir/old").exists(),
            "what the layers below held is deleted"
        );
        assert!(
            !rootfs.join("dir/sub/lower").exists(),
            "under a directory the layers below held"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An unpacked image is made durable before its marker says it is whole, and renamed into
    /// place after: the tree, then the marker, then its directory, then the rename, then the
    /// directory it lands in.
    #[test]
    fn an_unpacked_image_is_made_durable_before_it_takes_its_name() {
        let (dir, _) = sandbox("durable-order");
        let blob = layer(&dir, "1.tar", &[E::File("bin/hello", "hello")]);
        DURABLE.with(|log| log.take());
        unpack_image(
            &[(blob, TAR.to_string())],
            &dir.join("staging"),
            &dir.join("image"),
            None,
            Budget::IMAGE,
        )
        .unwrap();
        let steps = DURABLE.with(|log| log.take());
        assert_eq!(
            steps,
            ["tree", "config", "dir", "renamed", "images"],
            "the order it was made durable in"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An image whose layers, as declared, pass Budget::IMAGE (32 GiB) is refused before any layer
    /// is asked for: one declared past it, or two that together pass it. The registry holds no
    /// layer blob, so a request for one would fail with another reason.
    #[tokio::test]
    async fn an_image_whose_declared_layers_pass_the_budget_is_refused_before_download() {
        let limit = Budget::IMAGE.bytes;
        for declared in [vec![limit + 1], vec![limit / 2 + 1, limit / 2 + 1]] {
            let (dir, _) = sandbox("declared-budget");
            let registry = Registry::start(false);
            let layer = {
                let mut tar = tar::Builder::new(Vec::new());
                let mut h = tar::Header::new_gnu();
                h.set_size(5);
                h.set_mode(0o644);
                tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
                tar.into_inner().unwrap()
            };
            registry.publish_layer("1", "/bin/one", layer.clone(), 1024);
            let digest = sha(&layer);
            let key = "/v2/team/hello/manifests/1";
            {
                let mut files = registry.files.lock().unwrap();
                let mut manifest: serde_json::Value = serde_json::from_slice(&files[key].1).unwrap();
                manifest["layers"] = declared
                    .iter()
                    .map(|size| serde_json::json!({ "mediaType": TAR, "digest": digest, "size": size }))
                    .collect::<Vec<_>>()
                    .into();
                files.get_mut(key).unwrap().1 = manifest.to_string().into_bytes();
                files.remove(&format!("/v2/team/hello/blobs/{digest}"));
            }
            let store = ImageStore::new(dir.join("store")).unwrap();
            let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
            let Ok(result) =
                tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
            else {
                panic!("the pull was still going after 20 s");
            };
            let Err(reason) = result else {
                panic!("pulled an image declared at {declared:?} bytes against a budget of {limit}");
            };
            assert!(reason.to_string().contains(&limit.to_string()), "{reason}");
            let hex = sha256_hex(&digest).unwrap();
            assert!(!dir.join("store/blobs/sha256").join(hex).exists(), "a layer was kept");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A stored layer that is damaged is found by the pull that unpacks it, and let go there, so
    /// the next pull of the image fetches it again and succeeds.
    #[tokio::test]
    async fn a_damaged_stored_layer_is_let_go_and_fetched_again() {
        let (dir, _) = sandbox("damaged-layer");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store.pull(&reference, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        fs::write(&blob, vec![b'x'; body.len()]).unwrap();
        fs::remove_dir_all(image.rootfs.parent().unwrap()).unwrap();
        let refused = store.pull(&reference, PullPolicy::Always).await;
        assert!(refused.is_err(), "a damaged layer was unpacked");
        assert!(!blob.exists(), "the damaged layer is still stored");
        let again = store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(again.rootfs.join("bin/hello").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two opaque markers in one directory of one layer: what the layer wrote between them stays,
    /// and what the layers below held there goes, as it does under one marker.
    #[test]
    fn a_repeated_opaque_marker_keeps_what_its_layer_wrote() {
        let (dir, rootfs) = sandbox("opaque-twice");
        let base = [E::Dir("d", 0o755), E::File("d/old", "o")];
        unpack_layer(&layer(&dir, "1.tar", &base), TAR, &rootfs).unwrap();
        let top = [
            E::File("d/.wh..wh..opq", ""),
            E::File("d/mine", "m"),
            E::File("d/.wh..wh..opq", ""),
        ];
        unpack_layer(&layer(&dir, "2.tar", &top), TAR, &rootfs).unwrap();
        assert!(!rootfs.join("d/old").exists(), "what the layers below held is deleted");
        assert_eq!(fs::read_to_string(rootfs.join("d/mine")).unwrap(), "m");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The marker of an unpacked image says which unpack made it, so a later version can tell
    /// the trees an earlier one left (see `UNPACK_VERSION`).
    #[test]
    fn an_unpacked_image_says_which_unpack_made_it() {
        let (dir, _) = sandbox("unpack-version");
        let blob = layer(&dir, "1.tar", &[E::File("bin/hello", "hello")]);
        unpack_image(
            &[(blob, TAR.to_string())],
            &dir.join("staging"),
            &dir.join("image"),
            None,
            Budget::IMAGE,
        )
        .unwrap();
        let marker: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("image/config.json")).unwrap()).unwrap();
        assert_eq!(marker["unpack"].as_u64(), Some(u64::from(UNPACK_VERSION)), "{marker}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A stored layer with bytes past its descriptor's size is not the layer its digest names: the
    /// pull that finds it let it go, as it does a damaged one, and the next pull fetches it again.
    #[tokio::test]
    async fn a_stored_layer_longer_than_its_descriptor_is_let_go() {
        let (dir, _) = sandbox("longer-layer");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store.pull(&reference, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        fs::OpenOptions::new()
            .append(true)
            .open(&blob)
            .unwrap()
            .write_all(b"trailing bytes")
            .unwrap();
        fs::remove_dir_all(image.rootfs.parent().unwrap()).unwrap();
        let why = store
            .pull(&reference, PullPolicy::Always)
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("let go"), "{why}");
        assert!(!blob.exists(), "the longer layer is still stored");
        let again = store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(again.rootfs.join("bin/hello").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two images share a stored layer, and the second names its digest with a size too small.
    /// The layer is good, so the pull that refuses the second keeps it: a manifest's size is its
    /// own word, and it is not a reason to let a layer another image uses go.
    #[tokio::test]
    async fn a_manifest_with_a_wrong_size_does_not_let_go_a_good_shared_layer() {
        let (dir, _) = sandbox("shared-wrong-size");
        let body = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&body, 0)], &[]);
        registry.publish("2", &[(&body, 0)], &[]);
        {
            let mut files = registry.files.lock().unwrap();
            let key = "/v2/team/hello/manifests/2";
            let mut manifest: serde_json::Value = serde_json::from_slice(&files[key].1).unwrap();
            manifest["layers"][0]["size"] = 10.into();
            files.get_mut(key).unwrap().1 = manifest.to_string().into_bytes();
        }
        let store = ImageStore::new(dir.join("store")).unwrap();
        let first = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let second = format!("127.0.0.1:{}/team/hello:2", registry.port);
        store.pull(&first, PullPolicy::Always).await.unwrap();
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&sha(&body)).unwrap());
        let why = store.pull(&second, PullPolicy::Always).await.unwrap_err().to_string();
        assert!(why.contains("wrong size"), "{why}");
        assert!(blob.exists(), "a good layer another image uses was let go: {why}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose entry path holds the words of another layer's digest error does not get that
    /// layer let go: what decides it is the bytes of each stored layer, never the error's text.
    #[tokio::test]
    async fn an_entry_path_saying_a_digest_is_wrong_does_not_let_go_that_layer() {
        let (dir, _) = sandbox("crafted-path");
        let good = {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let good_digest = sha(&good);
        let crafted = {
            let mut tar = tar::Builder::new(Vec::new());
            // The tar crate will not write a `..` path, so the name is written as a GNU long name, as a
            // hostile layer would carry it, and the entry's header holds its first hundred bytes.
            let path = format!("../{}", not_what_it_names(&good_digest));
            let mut long = tar::Header::new_gnu();
            long.set_path("././@LongLink").unwrap();
            long.set_entry_type(tar::EntryType::new(b'L'));
            long.set_mode(0o644);
            long.set_size(path.len() as u64 + 1);
            long.set_cksum();
            let mut name = path.clone().into_bytes();
            name.push(0);
            tar.append(&long, &name[..]).unwrap();
            let mut h = tar::Header::new_gnu();
            h.as_old_mut().name[..100].copy_from_slice(&path.as_bytes()[..100]);
            h.set_size(1);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append(&h, &b"x"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let registry = Layers::start();
        registry.publish("1", &[(&good, 0), (&crafted, 0)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let why = store.pull(&reference, PullPolicy::Always).await.unwrap_err().to_string();
        assert!(why.contains("escapes"), "{why}");
        let blob = dir.join("store/blobs/sha256").join(sha256_hex(&good_digest).unwrap());
        assert!(blob.exists(), "a good layer was let go by the text of another layer's entry: {why}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer may be several gzip members in a row (eStargz and parallel compressors write
    /// them): the one tar is unpacked whole, not only up to the end of its first member. The
    /// tar is `first` (512 bytes of header, 512 of body) then `second` (header at 1024, body at
    /// 1536), split where the first member ends on an entry's boundary, and where it ends after
    /// the second's header, inside its body.
    #[test]
    fn a_layer_of_several_gzip_members_is_unpacked_whole() {
        let (dir, rootfs) = sandbox("gz-members");
        let plain = fs::read(layer(&dir, "m.tar", &[E::File("first", "1"), E::File("second", "2")])).unwrap();
        for cut in [1024, 1536] {
            let mut bytes = Vec::new();
            for part in [&plain[..cut], &plain[cut..]] {
                let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                gz.write_all(part).unwrap();
                bytes.extend(gz.finish().unwrap());
            }
            fs::write(dir.join("m.tgz"), &bytes).unwrap();
            let _ = fs::remove_dir_all(&rootfs);
            fs::create_dir_all(&rootfs).unwrap();
            unpack_layer(
                &dir.join("m.tgz"),
                "application/vnd.oci.image.layer.v1.tar+gzip",
                &rootfs,
            )
            .unwrap_or_else(|e| panic!("split at {cut}: {e}"));
            assert_eq!(fs::read_to_string(rootfs.join("first")).unwrap(), "1", "split at {cut}");
            assert_eq!(
                fs::read_to_string(rootfs.join("second")).unwrap(),
                "2",
                "split at {cut}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A gzip layer is named by the digest of the bytes as they lie on disk (the compressed
    /// ones), not by its tar's: the file that matches passes, the same file under the inner
    /// tar's digest is refused.
    #[test]
    fn a_gzip_layer_is_named_by_its_compressed_bytes() {
        let (dir, _) = sandbox("gz-digest");
        let plain = fs::read(layer(&dir, "l.tar", &[E::File("zipped", "z")])).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        fs::write(dir.join("l.tgz"), &gz).unwrap();
        let manifest = |named: &[u8]| {
            format!(
                r#"{{"schemaVersion":2,"config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{c}","size":2}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{d}","size":{n}}}]}}"#,
                c = "c".repeat(64),
                d = crate::outside::digest_of(named),
                n = gz.len(),
            )
        };
        let unpack = |store: &ImageStore, text: &str| {
            store.unpack(
                &crate::outside::digest_of(text.as_bytes()),
                text,
                vec![File::open(dir.join("l.tgz")).unwrap()],
            )
        };
        let store = ImageStore::new(dir.join("store")).unwrap();
        let wrong = manifest(&plain);
        let e = unpack(&store, &wrong).unwrap_err();
        assert!(e.to_string().contains("is not what its digest names"), "{e}");
        let at = |text: &str| {
            dir.join("store/images")
                .join(crate::outside::digest_of(text.as_bytes()).trim_start_matches("sha256:"))
        };
        assert!(!at(&wrong).exists(), "nothing is published");
        let right = manifest(&gz);
        unpack(&store, &right).unwrap();
        let rootfs = at(&right).join("rootfs");
        assert_eq!(fs::read_to_string(rootfs.join("zipped")).unwrap(), "z");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The node's own registry is two names at one port and nothing that looks like them:
    /// the password goes nowhere else, and an Image's namespace is read from no other.
    #[test]
    fn the_nodes_own_registry_is_its_two_names_at_its_port_and_nothing_else() {
        let local = Local {
            port: 5000,
            password: "p".into(),
            certificate: Arc::new(|| Ok(Vec::new())),
        };
        for own in ["localhost:5000", "127.0.0.1:5000"] {
            assert!(local.is(own), "{own}");
            let of = local.namespace(&format!("{own}/team/hello:1"));
            assert_eq!(of.as_deref(), Some("team"), "{own}");
        }
        for other in [
            "localhost",
            "localhost:5001",
            "localhost:50000",
            "127.0.0.1",
            "127.0.0.2:5000",
            "[::1]:5000",
            "localhost.example.org:5000",
            "localhost:5000.example.org",
            "example.org",
            "LOCALHOST:5000",
            "0.0.0.0:5000",
        ] {
            assert!(!local.is(other), "{other}");
            assert_eq!(local.namespace(&format!("{other}/team/hello:1")), None, "{other}");
        }
        // (Not an Image's name: the registry has nothing there, and the pull says so.)
        assert_eq!(local.namespace("localhost:5000/hello:1"), None);
        assert_eq!(local.namespace("docker.io/team/hello:1"), None);
    }

    /// Whatever listens on the node's registry port without its certificate is shown a
    /// TLS handshake and no password; and a registry that is not the node's own is asked
    /// as before, with none.
    #[tokio::test]
    async fn the_registry_password_is_shown_to_the_nodes_own_registry_only() {
        use std::io::Write;
        let (dir, _) = sandbox("local-password");
        let heard = |listener: std::net::TcpListener| {
            let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let into = heard.clone();
            std::thread::spawn(move || {
                for mut stream in listener.incoming().flatten() {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
                    let mut said = vec![0; 4096];
                    let n = stream.read(&mut said).unwrap_or(0);
                    into.lock().unwrap().extend_from_slice(&said[..n]);
                    let _ = stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            });
            heard
        };
        let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, far) = (
            squatter.local_addr().unwrap().port(),
            other.local_addr().unwrap().port(),
        );
        let (squatted, asked) = (heard(squatter), heard(other));
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        // (Somebody's certificate for `localhost`, made for this test and its key thrown
        // away: what the node's registry would have shown, and the squatter cannot.)
        let certificate = "MIIBejCCASCgAwIBAgIUeB0Ob+IUKMsyzojHgFVmKdxIbzgwCgYIKoZIzj0EAwIw\
            FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTExNDEzMTAwMVoYDzIxMjYxMDIx\
            MTMxMDAxWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\
            PQMBBwNCAASemNdrUoBlAEh3pDAfln2GeFxSD58qyJsodvGQwHokep/TNITm0gEc\
            JQ2HJ/9ADMuLuqsXxCNIi28RTHguK4xuo04wTDAdBgNVHQ4EFgQUBVWGeBlQwQFA\
            EPE2hy5k7nDZ8X4wDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhv\
            c3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIgJ7+DxgUL05UX018RauiWDrv57XiZ\
            kSKcG5ltxXmnZxMCIQDVSGK947WkxHyq5NIweKHgaf2GQNp8BU3fWPQ44u+doA==";
        let certificate = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, certificate).unwrap();
        store.local = Some(Local {
            port,
            password: "open-sesame".into(), // pragma: allowlist secret
            certificate: Arc::new(move || Ok(certificate.clone())),
        });
        let secret = |heard: &std::sync::Mutex<Vec<u8>>| {
            let heard = String::from_utf8_lossy(&heard.lock().unwrap()).to_lowercase();
            // (`kithd:open-sesame`, as Basic sends it.)
            heard.contains("authorization") || heard.contains("a2l0aGQ6b3Blbi1zZXNhbWU")
        };
        for name in ["localhost", "127.0.0.1"] {
            let pulled = store
                .pull(&format!("{name}:{port}/team/hello:1"), PullPolicy::Always)
                .await;
            assert!(pulled.is_err(), "{name}: nothing there shows the node's certificate");
        }
        // (A TLS hello and nothing after it: 0x16 is a handshake record.)
        assert_eq!(
            squatted.lock().unwrap().first(),
            Some(&0x16),
            "it was asked for its certificate"
        );
        assert!(!secret(&squatted), "whoever took the port was told the password");
        // Another registry on this machine, which asks for a password: it is not given this one.
        let pulled = store
            .pull(&format!("127.0.0.1:{far}/team/hello:1"), PullPolicy::Always)
            .await;
        assert!(pulled.is_err());
        assert!(!asked.lock().unwrap().is_empty(), "it was asked");
        assert!(!secret(&asked), "another registry was told the password");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Only a registry on this machine is asked without TLS.
    #[test]
    fn image_pulls_use_plain_http_for_this_machine_only() {
        use oci_client::client::ClientProtocol::{Http, Https};
        for local in ["localhost:5000", "127.0.0.1:5000", "localhost", "[::1]:5000", "[::1]"] {
            assert!(matches!(protocol(local), Http), "{local}");
        }
        for far in [
            "registry.example:5000",
            "docker.io",
            "localhost.example.org",
            "127.0.0.1.example:80",
            "10.0.0.1:5000",
        ] {
            assert!(matches!(protocol(far), Https), "{far}");
        }
    }

    /// nixpkgs' dockerTools names entries from `/` (`/nix/store/…`), as tar allows: they land
    /// under the rootfs, as in Docker; `/..` still does not get out.
    #[test]
    fn a_name_from_the_root_lands_in_the_rootfs() {
        let (dir, rootfs) = sandbox("from-root");
        unpack_layer(&layer(&dir, "nix.tar", &[E::Raw("/nix/store/hello")]), TAR, &rootfs).unwrap();
        assert_eq!(fs::read_to_string(rootfs.join("nix/store/hello")).unwrap(), "x");
        let e = unpack_layer(&layer(&dir, "up.tar", &[E::Raw("/../outside")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_layers_cannot_leave_the_rootfs() {
        let (dir, rootfs) = sandbox("hostile");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim"), "safe").unwrap();

        // `..` in a name.
        let e = unpack_layer(&layer(&dir, "dots.tar", &[E::Raw("../outside/victim")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");
        let e = unpack_layer(&layer(&dir, "wh.tar", &[E::Raw("../outside/.wh.victim")]), TAR, &rootfs).unwrap_err();
        assert!(e.to_string().contains("escapes the image"), "{e}");

        // A symlink planted by one layer, then used by the next to write, delete or clear
        // outside. The link is followed as the container would follow it, with the
        // rootfs as `/`, so all of it happens inside and the real target is untouched.
        let out = outside.to_str().unwrap();
        unpack_layer(
            &layer(&dir, "link.tar", &[E::Link("evil", out), E::Link("up", "../../../..")]),
            TAR,
            &rootfs,
        )
        .unwrap();
        for attack in [
            E::Raw("evil/victim"),
            E::Raw("evil/.wh.victim"),
            E::Raw("evil/.wh..wh..opq"),
            E::Raw("up/planted"),
            E::Raw("evil"), // replaces the link itself; never writes through it
        ] {
            unpack_layer(&layer(&dir, "attack.tar", &[attack]), TAR, &rootfs).unwrap();
            assert_eq!(fs::read_to_string(outside.join("victim")).unwrap(), "safe");
            let around: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert!(!around.iter().any(|n| n == "planted"), "{around:?}");
        }
        assert_eq!(
            fs::read_to_string(rootfs.join("planted")).unwrap(),
            "x",
            "`..` stops at the root"
        );
        assert!(rootfs.join("evil").is_file());
        fs::write(rootfs.join("evil"), "").unwrap();
        fs::remove_file(rootfs.join("evil")).unwrap();
        std::os::unix::fs::symlink(out, rootfs.join("evil")).unwrap();

        // Entries that would delete or replace the rootfs itself, lower layers included.
        for attack in [E::Raw(".wh."), E::Raw(".wh.."), E::Raw("./")] {
            assert!(unpack_layer(&layer(&dir, "root.tar", &[attack]), TAR, &rootfs).is_err());
            assert!(rootfs.join("evil").is_symlink(), "the lower layer is still there");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn digests_are_checked_before_becoming_file_names() {
        let good = format!("sha256:{}", "a1".repeat(32));
        assert_eq!(sha256_hex(&good).unwrap().len(), 64);
        for bad in [
            "sha256:../../etc/passwd",
            "sha256:abc",
            "sha512:00",
            &good.to_uppercase(),
            "",
        ] {
            assert!(sha256_hex(bad).is_err(), "{bad}");
        }
    }

    type Files = Arc<std::sync::Mutex<std::collections::HashMap<String, (String, Vec<u8>)>>>;
    /// The kind of a file sent a byte every 200 ms, for as long as the client stays.
    const TRICKLE: &str = "trickle";

    // (A test-only certificate for `localhost` and 127.0.0.1, valid for a hundred years and not
    // a CA, with its key below, made with openssl: nothing trusts it but these tests' clients,
    // which are told it by hand.)
    const REGISTRY_CERTIFICATE: &str = "MIIBhDCCASqgAwIBAgIUQSHn5qa3SOvSNwHc/zDY+GlIP7MwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTExNTA2MzI0M1oYDzIxMjYxMDIyMDYzMjQzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATpxnpqkmfgCLaqxTLOdv1xxDiweTwOFG3jF2FaCkR4hVGagoDe3hu/JTJD806s3Y9/9PDt6EiF7SrPOnBnNFjAo1gwVjAdBgNVHQ4EFgQUQpZJwqh1DYSEgKBb1HmdJg9Lg1YwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAwGA1UdEwEB/wQCMAAwCwYDVR0PBAQDAgeAMAoGCCqGSM49BAMCA0gAMEUCIEPXA9/RZwGM8VCZN/nY7RqxkR7HEDQUvV//jVG/rfSVAiEAwx4OjM7eaEMMDJmppsbKbm+yo1pXs9+RNuTT7RbpMfU="; // pragma: allowlist secret
    const REGISTRY_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpDvOyGoDPU2RfuNInjEEFAnwdX1/8mIVbtEL4zcvi2WhRANCAATpxnpqkmfgCLaqxTLOdv1xxDiweTwOFG3jF2FaCkR4hVGagoDe3hu/JTJD806s3Y9/9PDt6EiF7SrPOnBnNFjA"; // pragma: allowlist secret

    /// A registry for these tests, over TLS with the certificate above (as the node's own
    /// registry has one) or over plain HTTP. It serves `/v2/` and whatever `files` holds; any
    /// other path is a 404, as an Image deleted with its namespace is. `asked` counts the
    /// requests it answered (a handshake that fails answers none).
    struct Registry {
        port: u16,
        certificate: Vec<u8>,
        files: Files,
        asked: Arc<std::sync::atomic::AtomicUsize>,
        sent: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Registry {
        fn start(tls: bool) -> Registry {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let decode = |text: &str| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, text).unwrap();
            let certificate = decode(REGISTRY_CERTIFICATE);
            let config = tls.then(|| {
                let key = rustls::pki_types::PrivatePkcs8KeyDer::from(decode(REGISTRY_KEY));
                let config =
                    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![rustls::pki_types::CertificateDer::from(decode(REGISTRY_CERTIFICATE))],
                            key.into(),
                        )
                        .unwrap();
                Arc::new(config)
            });
            let files: Files = Arc::default();
            let asked = Arc::new(AtomicUsize::new(0));
            let sent = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let (serve_files, serve_asked, serve_sent, serve_stop) =
                (files.clone(), asked.clone(), sent.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                while !serve_stop.load(Ordering::SeqCst) {
                    let Ok((mut tcp, _)) = listener.accept() else {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    // (A client that stops reading is given up on, not waited for.)
                    let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(10)));
                    match &config {
                        Some(config) => {
                            if let Ok(conn) = rustls::ServerConnection::new(config.clone()) {
                                let mut tls = rustls::StreamOwned::new(conn, tcp);
                                serve_one(&mut tls, &serve_files, &serve_asked, &serve_sent, &serve_stop);
                            }
                        }
                        None => serve_one(&mut tcp, &serve_files, &serve_asked, &serve_sent, &serve_stop),
                    }
                }
            });
            Registry {
                port,
                certificate,
                files,
                asked,
                sent,
                stop,
                thread: Some(thread),
            }
        }

        /// The node's own registry as its kithd would have made it: this certificate, this password.
        fn local(&self) -> Local {
            let certificate = self.certificate.clone();
            Local {
                port: self.port,
                password: "open-sesame".into(), // pragma: allowlist secret
                certificate: Arc::new(move || Ok(certificate.clone())),
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// The bytes of response bodies handed to a client so far (a client that closes early
        /// gets fewer than were there).
        fn sent(&self) -> usize {
            self.sent.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Publishes `team/hello` at `tag` with this entrypoint, and returns its manifest digest.
        /// Its one layer holds `bin/hello`, so an Image pulled again unchanged has a layer to not fetch.
        fn publish(&self, tag: &str, entrypoint: &str) -> String {
            let mut tar = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o755);
            tar.append_data(&mut h, "bin/hello", &b"hello"[..]).unwrap();
            let layer = tar.into_inner().unwrap();
            let size = layer.len();
            self.publish_layer(tag, entrypoint, layer, size)
        }

        /// As `publish`, with `layer` as the one layer and a descriptor that says it is `size` bytes.
        fn publish_layer(&self, tag: &str, entrypoint: &str, layer: Vec<u8>, size: usize) -> String {
            let layer_digest = sha(&layer);
            let config = serde_json::json!({
                "architecture": "amd64", "os": "linux",
                "config": { "Entrypoint": [entrypoint] },
                "rootfs": { "type": "layers", "diff_ids": [] },
            })
            .to_string()
            .into_bytes();
            let config_digest = sha(&config);
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest, "size": config.len(),
                },
                "layers": [{ "mediaType": TAR, "digest": layer_digest, "size": size }],
            })
            .to_string()
            .into_bytes();
            let digest = sha(&manifest);
            let json = "application/vnd.oci.image.manifest.v1+json";
            let mut files = self.files.lock().unwrap();
            files.insert(
                format!("/v2/team/hello/blobs/{config_digest}"),
                ("application/octet-stream".into(), config),
            );
            files.insert(
                format!("/v2/team/hello/blobs/{layer_digest}"),
                ("application/octet-stream".into(), layer),
            );
            files.insert(
                format!("/v2/team/hello/manifests/{tag}"),
                (json.into(), manifest.clone()),
            );
            files.insert(format!("/v2/team/hello/manifests/{digest}"), (json.into(), manifest));
            digest
        }

        /// The namespace `team` is deleted: nothing under it is served any more.
        fn delete_namespace(&self) {
            self.files
                .lock()
                .unwrap()
                .retain(|path, _| !path.starts_with("/v2/team/"));
        }

        /// The registry is down: it answers nothing, and its port refuses.
        fn stop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for Registry {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn sha(bytes: &[u8]) -> String {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256:{hex}")
    }

    #[test]
    fn registry_stops_during_a_trickle() {
        let mut registry = Registry::start(false);
        registry
            .files
            .lock()
            .unwrap()
            .insert("/slow".into(), (TRICKLE.into(), vec![0; 12]));
        let mut conn = std::net::TcpStream::connect(("127.0.0.1", registry.port)).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        conn.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        conn.read_exact(&mut [0]).unwrap(); // The server has started the reply.
        registry.stop();
        assert!(registry.sent() < 12, "finished a response after shutdown");
    }

    /// Answers one request on `conn`, then closes it.
    fn serve_one<S: Read + Write>(
        conn: &mut S,
        files: &Files,
        asked: &std::sync::atomic::AtomicUsize,
        sent: &std::sync::atomic::AtomicUsize,
        stop: &std::sync::atomic::AtomicBool,
    ) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            match conn.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return,
            }
        }
        asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let head = String::from_utf8_lossy(&head).into_owned();
        let target = head.split_whitespace().nth(1).unwrap_or("");
        let path = target.split('?').next().unwrap_or("").to_string();
        let found = files.lock().unwrap().get(&path).cloned();
        let (status, kind, body, digest) = if path == "/v2/" {
            ("200 OK", "application/json".to_string(), b"{}".to_vec(), None)
        } else if let Some((kind, body)) = found {
            let digest = sha(&body);
            ("200 OK", kind, body, Some(digest))
        } else {
            let body = br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"gone"}]}"#.to_vec();
            ("404 Not Found", "application/json".to_string(), body, None)
        };
        let mut reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(digest) = digest {
            reply.push_str(&format!("Docker-Content-Digest: {digest}\r\n"));
        }
        reply.push_str("\r\n");
        let _ = conn.write_all(reply.as_bytes());
        // Counted as it goes: a client that closes early stops the count there.
        let trickle = kind == TRICKLE;
        for chunk in body.chunks(if trickle { 1 } else { 64 << 10 }) {
            if trickle {
                std::thread::sleep(Duration::from_millis(200));
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
            }
            if conn.write_all(chunk).is_err() {
                break;
            }
            sent.fetch_add(chunk.len(), std::sync::atomic::Ordering::SeqCst);
        }
        let _ = conn.flush();
    }

    /// A body of `head` (a JSON object, whole) and then spaces, to `total` bytes or its own length.
    fn padded(head: &str, total: usize) -> Vec<u8> {
        let mut body = head.as_bytes().to_vec();
        body.resize(total.max(body.len()), b' ');
        body
    }

    /// Puts `config` at its digest, and a manifest of it at `tag` that is `manifest_size` bytes.
    fn publish_manifest(registry: &Registry, tag: &str, config: &[u8], manifest_size: usize) {
        let config_digest = sha(config);
        let manifest = padded(
            &format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config_digest}","size":{}}},"layers":[]}}"#,
                config.len()
            ),
            manifest_size,
        );
        let mut files = registry.files.lock().unwrap();
        files.insert(
            format!("/v2/team/hello/blobs/{config_digest}"),
            ("application/octet-stream".into(), config.to_vec()),
        );
        files.insert(
            format!("/v2/team/hello/manifests/{tag}"),
            ("application/vnd.oci.image.manifest.v1+json".into(), manifest),
        );
    }

    /// Timeouts short enough for a test: a stall is cut at 1.5 s, a trickle of a byte a second
    /// is not an idle read, and the whole metadata fetch is at 3 s.
    fn short_patience() -> Patience {
        Patience {
            connect: Duration::from_millis(500),
            read: Duration::from_millis(1500),
            metadata: Duration::from_secs(3),
        }
    }

    const POLICIES: [PullPolicy; 3] = [PullPolicy::IfNotPresent, PullPolicy::Always, PullPolicy::Never];

    /// A cached reference of the node's own registry is asked for its manifest on every
    /// pull, whatever the policy, and an unchanged Image is not unpacked again.
    #[tokio::test]
    async fn own_registry_is_asked_on_every_pull_and_an_unchanged_image_is_not_unpacked_again() {
        use std::os::unix::fs::MetadataExt;
        let (dir, _) = sandbox("own-registry-unchanged");
        let registry = Registry::start(true);
        let digest = registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        let first = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert_eq!(first.digest, digest);
        assert_eq!(first.downloaded, 1, "the first pull did not fetch its layer");
        let unpacked = fs::metadata(&first.rootfs).unwrap().ino();
        for policy in POLICIES {
            let before = registry.asked();
            let again = store
                .pull(&reference, policy)
                .await
                .unwrap_or_else(|e| panic!("{policy:?}: {e}"));
            assert!(
                !again.from_cache,
                "{policy:?}: answered from the store, not the registry"
            );
            assert_eq!(again.digest, digest, "{policy:?}");
            assert_eq!(again.downloaded, 0, "{policy:?}: a layer was downloaded again");
            assert!(registry.asked() > before, "{policy:?}: the registry was not asked");
            assert_eq!(
                fs::metadata(&again.rootfs).unwrap().ino(),
                unpacked,
                "{policy:?}: unpacked again"
            );
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An Image deleted with its namespace, and made again, is not started from the store's copy.
    #[tokio::test]
    async fn own_registry_fails_a_start_whose_image_it_no_longer_has() {
        let (dir, _) = sandbox("own-registry-deleted");
        let registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        registry.delete_namespace();
        for policy in POLICIES {
            let before = registry.asked();
            let failed = store.pull(&reference, policy).await;
            let Err(reason) = failed else {
                panic!("{policy:?}: started a deleted Image from the store");
            };
            assert!(registry.asked() > before, "{policy:?}: the registry was not asked");
            assert!(reason.to_string().contains("team/hello:1"), "{policy:?}: {reason}");
            // The registry's refusal, in the words its 404 gave (the envelope is read, not a bare status).
            assert!(
                reason.to_string().contains("OCI API error: gone"),
                "{policy:?}: {reason}"
            );
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A tag that moved under the node's own registry starts as the new Image, whatever the policy.
    #[tokio::test]
    async fn own_registry_starts_a_changed_tag_as_the_new_image() {
        let (dir, _) = sandbox("own-registry-changed");
        let registry = Registry::start(true);
        let old = registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        let new = registry.publish("1", "/bin/two");
        assert_ne!(old, new);
        for policy in POLICIES {
            let image = store
                .pull(&reference, policy)
                .await
                .unwrap_or_else(|e| panic!("{policy:?}: {e}"));
            assert_eq!(image.digest, new, "{policy:?}");
            assert_eq!(image.entrypoint, ["/bin/two"], "{policy:?}");
        }
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The node's own registry being down fails the start with the reason, not with the cached copy.
    #[tokio::test]
    async fn own_registry_being_down_fails_the_start_with_its_reason() {
        let (dir, _) = sandbox("own-registry-down");
        let mut registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        let reference = format!("localhost:{}/team/hello:1", registry.port);
        store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        registry.stop();
        for policy in POLICIES {
            let failed = store.pull(&reference, policy).await;
            let Err(reason) = failed else {
                panic!("{policy:?}: started with the registry down");
            };
            assert!(reason.to_string().contains(&reference), "{policy:?}: {reason}");
            assert!(
                reason.to_string().contains("error sending request"),
                "{policy:?}: {reason}"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Another registry's reference keeps its policy: IfNotPresent answers from the store
    /// without asking, and only Always asks.
    #[tokio::test]
    async fn own_registry_leaves_another_registrys_policy_as_it_was() {
        let (dir, _) = sandbox("own-registry-other");
        let own = Registry::start(true);
        let other = Registry::start(false);
        other.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(own.local());
        let reference = format!("127.0.0.1:{}/team/hello:1", other.port);
        store.pull(&reference, PullPolicy::Always).await.unwrap();
        let before = other.asked();
        let cached = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(cached.from_cache, "another registry was asked under IfNotPresent");
        assert_eq!(other.asked(), before, "another registry was asked under IfNotPresent");
        store.pull(&reference, PullPolicy::Always).await.unwrap();
        assert!(other.asked() > before, "Always did not ask");
        drop((own, other));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Other names for the node's registry's port are not it: they are sent no request at all
    /// (no password either), and leave nothing in the store.
    #[tokio::test]
    async fn own_registry_names_at_its_port_that_are_not_its_own_pull_nothing() {
        let (dir, _) = sandbox("own-registry-names");
        let registry = Registry::start(true);
        registry.publish("1", "/bin/one");
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(registry.local());
        for name in ["[::1]", "LOCALHOST", "localhost.", "127.1"] {
            let reference = format!("{name}:{}/team/hello:1", registry.port);
            for policy in POLICIES {
                assert!(store.pull(&reference, policy).await.is_err(), "{reference} {policy:?}");
            }
        }
        assert_eq!(
            registry.asked(),
            0,
            "a name that is not the node's own was sent a request"
        );
        assert_eq!(
            fs::read_dir(dir.join("store/refs")).unwrap().count(),
            0,
            "a ref file was left"
        );
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry that accepts a connection and never answers fails the start with its reason
    /// within the own registry's timeouts, rather than holding the start for as long as it stalls.
    #[tokio::test]
    async fn own_registry_that_accepts_and_never_answers_fails_the_start_in_time() {
        let (dir, _) = sandbox("own-registry-stalls");
        // The kernel accepts a connection to it; nothing ever reads it or answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let certificate =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, REGISTRY_CERTIFICATE).unwrap();
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.local = Some(Local {
            port,
            password: "open-sesame".into(), // pragma: allowlist secret
            certificate: Arc::new(move || Ok(certificate.clone())),
        });
        store.patience = Patience {
            connect: Duration::from_millis(200),
            read: Duration::from_millis(200),
            ..Patience::default()
        };
        let reference = format!("localhost:{port}/team/hello:1");
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the start was still waiting on a registry that never answers after 20 s");
        };
        let Err(reason) = result else {
            panic!("started from a registry that never answered");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        drop(silent);
        fs::remove_dir_all(&dir).unwrap();
    }

    const SIXTY_FOUR_MIB: usize = 64 << 20;

    /// A manifest of 64 MiB from an outside registry is refused naming the limit, and not more
    /// than the limit (and a buffer or two) of it is taken from the registry.
    #[tokio::test]
    async fn outside_capped_manifest_is_refused_naming_the_limit_and_takes_no_more() {
        let (dir, _) = sandbox("outside-capped-manifest");
        let registry = Registry::start(false);
        let config = br#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/bin/one"]}}"#;
        publish_manifest(&registry, "1", config, SIXTY_FOUR_MIB);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still reading the manifest after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a manifest of 64 MiB");
        };
        assert!(reason.to_string().contains("4 MiB"), "{reason}");
        let sent = registry.sent();
        assert!(
            sent <= 16 << 20,
            "{sent} bytes of the manifest were sent before it was refused"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same for a config of 64 MiB, behind a small manifest.
    #[tokio::test]
    async fn outside_capped_config_is_refused_naming_the_limit_and_takes_no_more() {
        let (dir, _) = sandbox("outside-capped-config");
        let registry = Registry::start(false);
        let config = padded(
            r#"{"architecture":"amd64","os":"linux","config":{"Entrypoint":["/bin/one"]}}"#,
            SIXTY_FOUR_MIB,
        );
        publish_manifest(&registry, "1", &config, 0);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still reading the config after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a config of 64 MiB");
        };
        assert!(reason.to_string().contains("4 MiB"), "{reason}");
        let sent = registry.sent();
        assert!(
            sent <= 16 << 20,
            "{sent} bytes of the config were sent before it was refused"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry that accepts a connection and never answers fails a pull with its reason in
    /// time, rather than holding the pull for as long as it stalls.
    #[tokio::test]
    async fn outside_patience_accept_and_never_answer_fails_in_time() {
        let (dir, _) = sandbox("outside-stalls");
        // The kernel accepts a connection to it; nothing ever reads it or answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", silent.local_addr().unwrap().port());
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a registry that never answers after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a registry that never answered");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        drop(silent);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Answers `/v2/`, and then any other request with a manifest of a thousand bytes sent a byte
    /// a second, for as long as the client stays.
    fn trickle(mut stream: std::net::TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
            head.push(byte[0]);
        }
        let target = String::from_utf8_lossy(&head)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        if target == "/v2/" {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            return;
        }
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n",
        );
        for _ in 0..1000 {
            std::thread::sleep(Duration::from_secs(1));
            if stream.write_all(b" ").is_err() {
                return;
            }
        }
    }

    /// A registry that trickles its manifest a byte a second fails the pull in time. (That is no
    /// idle read, so the read timeout does not catch it: the metadata's deadline does.)
    #[tokio::test]
    async fn outside_patience_trickle_one_byte_a_second_fails_in_time() {
        let (dir, _) = sandbox("outside-trickles");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", listener.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || trickle(stream));
            }
        });
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a trickling manifest after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled from a manifest that trickled");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(reason.to_string().contains(&reference), "{reason}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose registry sends more than its descriptor says is refused at the descriptor's
    /// size, and nothing of it is kept.
    #[tokio::test]
    async fn outside_blob_layer_more_than_its_descriptor_is_refused() {
        let (dir, _) = sandbox("outside-blob");
        let registry = Registry::start(false);
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(64 << 10);
        h.set_mode(0o644);
        tar.append_data(&mut h, "bin/hello", &vec![b'x'; 64 << 10][..]).unwrap();
        let layer = tar.into_inner().unwrap();
        // The descriptor says a kibibyte; its digest is of what is sent, so only the size is wrong.
        registry.publish_layer("1", "/bin/one", layer.clone(), 1024);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still storing the layer after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled a layer of {} bytes as one of 1024", layer.len());
        };
        assert!(reason.to_string().contains("1024"), "{reason}");
        let blobs = dir.join("store/blobs/sha256");
        assert_eq!(
            fs::read_dir(&blobs).unwrap().count(),
            0,
            "a layer past its size was kept"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer whose registry sends a byte every 200 ms (no idle read, so the read timeout does not
    /// catch it) fails its pull at its deadline: the metadata wait, here 3 s, and its size at the
    /// floor, and not when the trickle would end (1024 bytes is 205 s of it).
    #[tokio::test]
    async fn outside_blob_layer_that_trickles_fails_in_its_deadline() {
        let (dir, _) = sandbox("outside-trickle-layer");
        let registry = Registry::start(false);
        let layer = vec![b'x'; 1024];
        let layer_digest = sha(&layer);
        registry.publish_layer("1", "/bin/one", layer.clone(), layer.len());
        registry
            .files
            .lock()
            .unwrap()
            .get_mut(&format!("/v2/team/hello/blobs/{layer_digest}"))
            .unwrap()
            .0 = TRICKLE.into();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let mut store = ImageStore::new(dir.join("store")).unwrap();
        store.patience = short_patience();
        let started = std::time::Instant::now();
        let Ok(result) =
            tokio::time::timeout(Duration::from_secs(20), store.pull(&reference, PullPolicy::Always)).await
        else {
            panic!("the pull was still waiting on a trickling layer after 20 s");
        };
        let Err(reason) = result else {
            panic!("pulled a layer that trickled");
        };
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        let said = reason.to_string();
        assert!(said.contains(&layer_digest) && said.contains("1024 bytes"), "{said}");
        assert!(said.contains("no answer in"), "{said}");
        assert_eq!(
            fs::read_dir(dir.join("store/blobs/sha256")).unwrap().count(),
            0,
            "a layer that trickled was kept"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A file of a finished tree, as unpacking leaves one.
    fn put(root: &Path, path: &str, bytes: &str, mode: u32, mtime: u64) -> PathBuf {
        let file = root.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes).unwrap();
        let opened = File::options().write(true).open(&file).unwrap();
        opened
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(mtime))
            .unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        file
    }

    fn ino(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().ino()
    }

    fn links(path: &Path) -> u64 {
        fs::symlink_metadata(path).unwrap().nlink()
    }

    /// What the index holds, but for its lock.
    fn entries(index: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(index)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    fn hard_link(from: &Path, to: &Path) -> std::io::Result<()> {
        fs::hard_link(from, to)
    }

    /// Sets `name` on `file` as this process can: directly, or as root of a user namespace
    /// of its own (a capability may be set on a file only by someone who could hold it).
    fn set_xattr(file: &Path, name: &str, value: &[u8]) -> bool {
        if rustix::fs::setxattr(file, name, value, rustix::fs::XattrFlags::empty()).is_ok() {
            return true;
        }
        let hex: String = value.iter().map(|b| format!("{b:02x}")).collect();
        std::process::Command::new("unshare")
            .args(["-Ur", "setfattr", "-n", name, "-v"])
            .arg(format!("0x{hex}"))
            .arg(file)
            .status()
            .is_ok_and(|status| status.success())
    }

    /// Equal files of two images are one inode; a file that differs in anything that
    /// matters, or that has an extended attribute, is its own; nothing's bytes or mode change.
    #[test]
    fn shared_files_are_one_where_everything_matches() {
        let (dir, _) = sandbox("shared-same");
        let (a, b, index) = (dir.join("a"), dir.join("b"), dir.join("shared"));
        let both = [
            ("bin/tool", "tool", 0o755, 100),
            ("etc/conf", "conf", 0o644, 100),
            ("empty", "", 0o644, 100),
            ("setuid", "s", 0o4755, 100),
            ("all-bits", "s", 0o7755, 100),
        ];
        for (path, bytes, mode, mtime) in both {
            put(&a, path, bytes, mode, mtime);
            put(&b, path, bytes, mode, mtime);
        }
        // The same within one image too.
        put(&a, "bin/tool-too", "tool", 0o755, 100);
        // One thing apart, each.
        let apart = [
            ("bytes", ("one", 0o644, 100), ("two", 0o644, 100)),
            ("mode", ("m", 0o644, 100), ("m", 0o640, 100)),
            ("setuid-bit", ("s", 0o4755, 100), ("s", 0o755, 100)),
            ("setgid-bit", ("s", 0o2755, 100), ("s", 0o755, 100)),
            ("sticky-bit", ("s", 0o1755, 100), ("s", 0o755, 100)),
            ("changed", ("t", 0o644, 100), ("t", 0o644, 200)),
        ];
        for (path, (x, xm, xt), (y, ym, yt)) in apart {
            put(&a, path, x, xm, xt);
            put(&b, path, y, ym, yt);
        }
        // Equal in all of it, but for an extended attribute: never shared, not even with each other.
        let mut capable = true;
        for root in [&a, &b] {
            assert!(set_xattr(&put(root, "user-x", "x", 0o644, 100), "user.x", b"1"));
            // VFS_CAP_REVISION_2, effective, CAP_NET_RAW permitted.
            let cap = [1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            capable &= set_xattr(&put(root, "capable", "c", 0o755, 100), "security.capability", &cap);
        }
        if !capable {
            eprintln!("could not set security.capability here; user.x was tried");
        }
        fs::create_dir_all(a.join("dir")).unwrap();
        std::os::unix::fs::symlink("bin/tool", a.join("link")).unwrap();
        std::os::unix::fs::symlink("bin/tool", b.join("link")).unwrap();
        let look = |root: &Path| -> Vec<_> {
            let mut all = Vec::new();
            for path in ["bin/tool", "etc/conf", "empty", "setuid", "all-bits", "bytes", "mode"] {
                let meta = fs::symlink_metadata(root.join(path)).unwrap();
                all.push((path, fs::read(root.join(path)).unwrap(), meta.mode(), meta.mtime()));
            }
            all
        };
        let before = (look(&a), look(&b));

        share(&a, &index, hard_link);
        share(&b, &index, hard_link);

        assert_eq!((look(&a), look(&b)), before, "a shared file changed");
        for (path, ..) in both {
            assert_eq!(ino(&a.join(path)), ino(&b.join(path)), "{path} is two files");
        }
        assert_eq!(ino(&a.join("bin/tool")), ino(&a.join("bin/tool-too")));
        assert_eq!(links(&a.join("bin/tool")), 4, "two images, one index entry");
        for (path, ..) in apart {
            assert_ne!(ino(&a.join(path)), ino(&b.join(path)), "{path} is one file");
        }
        // (Where no capability could be set, `capable` is a plain file like any other.)
        for path in ["user-x", "capable"].into_iter().take(1 + usize::from(capable)) {
            assert_ne!(ino(&a.join(path)), ino(&b.join(path)), "{path} is one file");
            assert_eq!(links(&a.join(path)), 1, "{path} went into the index");
        }
        assert!(a.join("link").is_symlink() && a.join("dir").is_dir());
        // Two files apart in owner are two names in the index: their own files.
        let differ = |uid, gid| shared_name("ab", (0o644, uid, gid, 100, 0, 1));
        assert!(differ(0, 0) != differ(1, 0) && differ(0, 0) != differ(0, 1));
        if nix::unistd::getuid().is_root() {
            let (x, y) = (put(&a, "owner", "o", 0o644, 100), put(&b, "owner", "o", 0o644, 100));
            std::os::unix::fs::chown(&y, Some(1), None).unwrap();
            let (u, v) = (put(&a, "group", "g", 0o644, 100), put(&b, "group", "g", 0o644, 100));
            std::os::unix::fs::chown(&v, None, Some(1)).unwrap();
            share(&a, &index, hard_link);
            share(&b, &index, hard_link);
            assert!(ino(&x) != ino(&y) && ino(&u) != ino(&v));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A link that cannot be made (too many links already, another file system) leaves the
    /// file as it was, and nothing of the attempt behind.
    #[test]
    fn shared_files_stay_plain_where_no_link_can_be_made() {
        fn too_many(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(nix::libc::EMLINK))
        }
        fn elsewhere(_: &Path, _: &Path) -> std::io::Result<()> {
            Err(std::io::Error::from_raw_os_error(nix::libc::EXDEV))
        }
        /// Into the index, yes; out of it, no.
        fn not_out(from: &Path, to: &Path) -> std::io::Result<()> {
            match to
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'))
            {
                true => too_many(from, to),
                false => fs::hard_link(from, to),
            }
        }
        let (dir, _) = sandbox("shared-plain");
        for (n, link) in [too_many as fn(&Path, &Path) -> _, elsewhere, not_out]
            .into_iter()
            .enumerate()
        {
            let (a, b, index) = (
                dir.join(format!("a{n}")),
                dir.join(format!("b{n}")),
                dir.join(format!("i{n}")),
            );
            let files = [put(&a, "f", "same", 0o755, 1), put(&b, "f", "same", 0o755, 1)];
            share(&a, &index, link);
            share(&b, &index, link);
            assert_ne!(ino(&files[0]), ino(&files[1]), "{n}");
            for file in &files {
                assert_eq!(fs::read_to_string(file).unwrap(), "same", "{n}");
                assert_eq!(fs::symlink_metadata(file).unwrap().mode() & 0o7777, 0o755);
            }
            assert_eq!(
                fs::read_dir(&b).unwrap().count(),
                1,
                "{n}: a scratch name was left behind"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Many files alike in one tree, shared on several threads at once and in more than one
    /// round: each is whole and all are one, with one entry (whichever thread made it, the
    /// others were linked to it), and nothing else is left in the tree or the index.
    #[test]
    fn shared_files_alike_in_one_tree_are_one() {
        let (dir, _) = sandbox("shared-alike");
        let (tree, index) = (dir.join("tree"), dir.join("shared"));
        let files: Vec<PathBuf> = (0..5000)
            .map(|n| put(&tree, &format!("d{}/f{n}", n % 7), "alike", 0o644, 100))
            .collect();
        share(&tree, &index, hard_link);
        assert_eq!(entries(&index).len(), 1, "{:?}", entries(&index));
        for file in &files {
            assert_eq!(ino(file), ino(&files[0]));
            assert_eq!(fs::read_to_string(file).unwrap(), "alike");
        }
        assert_eq!(links(&files[0]), 5001);
        let names = |dir: &Path| fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name());
        assert_eq!(names(&index).count(), 2, "the lock and the entry");
        for n in 0..7 {
            let within = tree.join(format!("d{n}"));
            assert!(names(&within).all(|name| name.to_string_lossy().starts_with('f')));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Sharing runs on the finished tree: what a lower layer had and a later one replaced
    /// never reaches the index, and an image unpacked later shares what is left.
    #[test]
    fn shared_files_are_shared_once_the_tree_is_finished() {
        let (dir, _) = sandbox("shared-finished");
        let index = dir.join("shared");
        let lower = layer(&dir, "1.tar", &[E::File("a", "first"), E::File("b", "kept")]);
        let upper = layer(&dir, "2.tar", &[E::File("a", "second")]);
        let one = [(lower, TAR.to_string()), (upper, TAR.to_string())];
        unpack_image(&one, &dir.join("s1"), &dir.join("one"), Some(&index), Budget::IMAGE).unwrap();
        assert_eq!(entries(&index).len(), 2, "{:?}", entries(&index));
        for name in entries(&index) {
            assert_ne!(fs::read_to_string(index.join(name)).unwrap(), "first");
        }
        let again = layer(&dir, "3.tar", &[E::File("a", "second"), E::File("b", "kept")]);
        let two = [(again, TAR.to_string())];
        unpack_image(&two, &dir.join("s2"), &dir.join("two"), Some(&index), Budget::IMAGE).unwrap();
        for file in ["rootfs/a", "rootfs/b"] {
            assert_eq!(ino(&dir.join("one").join(file)), ino(&dir.join("two").join(file)));
        }
        assert_eq!(fs::read_to_string(dir.join("two/rootfs/a")).unwrap(), "second");
        assert_eq!(entries(&index).len(), 2);
        // Unpacked with no index, nothing is shared.
        unpack_image(&two, &dir.join("s3"), &dir.join("three"), None, Budget::IMAGE).unwrap();
        assert_eq!(links(&dir.join("three/rootfs/a")), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Removing an image leaves the other's files whole; the sweep then removes what only the
    /// index still holds, and waits for an unpack that is sharing.
    #[test]
    fn shared_files_outlive_an_image_and_the_sweep_takes_what_is_left() {
        let (dir, _) = sandbox("shared-sweep");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let index = dir.join("store/shared");
        let images = dir.join("store/images");
        let common = layer(
            &dir,
            "common.tar",
            &[E::File("lib", "library"), E::File("etc", "settings")],
        );
        let own = layer(&dir, "own.tar", &[E::File("only-a", "mine")]);
        let a = [(common.clone(), TAR.to_string()), (own, TAR.to_string())];
        let b = [(common, TAR.to_string())];
        unpack_image(&a, &images.join("sa"), &images.join("a"), Some(&index), Budget::IMAGE).unwrap();
        unpack_image(&b, &images.join("sb"), &images.join("b"), Some(&index), Budget::IMAGE).unwrap();
        assert_eq!(entries(&index).len(), 3);
        assert_eq!(store.sweep_shared().unwrap(), 0, "the sweep took what images still use");

        fs::remove_dir_all(images.join("a")).unwrap();
        assert_eq!(fs::read_to_string(images.join("b/rootfs/lib")).unwrap(), "library");
        assert_eq!(fs::read_to_string(images.join("b/rootfs/etc")).unwrap(), "settings");
        assert_eq!(links(&images.join("b/rootfs/lib")), 2);
        assert_eq!(store.sweep_shared().unwrap(), 1, "only-a's entry was kept");
        assert_eq!(entries(&index).len(), 2);
        assert_eq!(fs::read_to_string(images.join("b/rootfs/lib")).unwrap(), "library");

        // The sweep waits for the lock an unpack holds while it shares.
        let held = lock(&index).unwrap();
        let sweeping = std::thread::spawn({
            let index = index.clone();
            move || sweep(&index)
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!sweeping.is_finished(), "the sweep ran while an unpack was sharing");
        drop(held);
        assert_eq!(sweeping.join().unwrap().unwrap().0, 0);

        fs::remove_dir_all(images.join("b")).unwrap();
        assert_eq!(store.sweep_shared().unwrap(), 2);
        assert!(entries(&index).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    thread_local! {
        /// The index, and the files that check the cut entry before the repair that is
        /// running now (see `meet`), in order.
        static MEETING: std::cell::RefCell<(PathBuf, std::collections::VecDeque<PathBuf>)> =
            const { std::cell::RefCell::new((PathBuf::new(), std::collections::VecDeque::new())) };
    }

    /// The `Link` of the tests that meet a cut entry at once. A repair's scratch link is the
    /// point after its check of the entry and before its rename: there the next file of
    /// MEETING shares first, nested, as another thread would at that point. So every file
    /// checks the cut entry before any repair lands; the outermost repair lands last.
    fn meet(from: &Path, to: &Path) -> std::io::Result<()> {
        if to
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with('.'))
        {
            let next = MEETING.with(|m| {
                let mut m = m.borrow_mut();
                let index = m.0.clone();
                m.1.pop_front().map(|other| (other, index))
            });
            if let Some((other, index)) = next {
                share_one(&other, &index, meet, &mut vec![0; 64 << 10]);
            }
        }
        fs::hard_link(from, to)
    }

    /// `count` files of one body, alike in all of `Same`, and the index entry they share cut
    /// short to three bytes: what a stopped unpack leaves.
    fn cut_entry_for(dir: &Path, count: usize) -> (PathBuf, PathBuf, Vec<PathBuf>) {
        let index = dir.join("shared");
        fs::create_dir_all(&index).unwrap();
        let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let files: Vec<PathBuf> = (0..count)
            .map(|n| {
                let file = dir.join(format!("file-{n}"));
                fs::write(&file, "file 1").unwrap();
                File::options()
                    .write(true)
                    .open(&file)
                    .unwrap()
                    .set_modified(when)
                    .unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
                file
            })
            .collect();
        let (ours, hex) = fingerprint(&files[0], &mut vec![0; 64 << 10]).unwrap();
        let cut = index.join(shared_name(&hex, same(&ours)));
        fs::write(&cut, "fil").unwrap();
        (index, cut, files)
    }

    /// Two files of one body meet their cut entry at once: each checks it before either
    /// repairs it. Both repair it in turn, so the two stay two files, each whole, and the
    /// entry is the first one's (it repaired last).
    #[test]
    fn a_cut_short_entry_met_by_two_files_before_either_repairs_it_leaves_two_files_each_whole() {
        let (dir, _) = sandbox("cut-met-two");
        let (index, cut, files) = cut_entry_for(&dir, 2);
        let (p, q) = (&files[0], &files[1]);
        MEETING.with(|m| *m.borrow_mut() = (index.clone(), [q.clone()].into()));
        share_one(p, &index, meet, &mut vec![0; 64 << 10]);
        for file in [p, q] {
            assert_eq!(fs::read_to_string(file).unwrap(), "file 1");
        }
        assert_ne!(ino(p), ino(q), "two files that met the cut entry are one inode");
        assert_eq!(ino(&cut), ino(p), "the entry is not the file that repaired it last");
        assert_eq!(entries(&index).len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Four files meet their cut entry at once, as f1 and f151 of two unpacks may: each
    /// checks it before any repairs it, so four inodes, each whole, the entry one of them.
    #[test]
    fn a_cut_short_entry_met_by_four_files_before_any_repairs_it_leaves_four_inodes_each_whole() {
        let (dir, _) = sandbox("cut-met-four");
        let (index, cut, files) = cut_entry_for(&dir, 4);
        MEETING.with(|m| *m.borrow_mut() = (index.clone(), files[1..].iter().cloned().collect()));
        share_one(&files[0], &index, meet, &mut vec![0; 64 << 10]);
        for file in &files {
            assert_eq!(fs::read_to_string(file).unwrap(), "file 1");
        }
        let mut inodes: Vec<u64> = files.iter().map(|file| ino(file)).collect();
        inodes.sort_unstable();
        inodes.dedup();
        assert_eq!(inodes.len(), 4, "four files that met the cut entry");
        assert_eq!(ino(&cut), ino(&files[0]));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Two unpacks at once into one index, which an earlier stop left an entry in that nothing
    /// links and one that is not whole: every file is whole, and equal files are one. (Except
    /// the cut-short entry: f1 and f151 of both unpacks may each find it unusable before any
    /// of them repairs it, and each replace it, as `share_all` says. Those four are up to four
    /// inodes, the entry one of them, each whole; see the two tests above that meet it so.)
    #[test]
    fn shared_files_two_unpacks_at_once_and_stray_entries() {
        let (dir, _) = sandbox("shared-at-once");
        let index = dir.join("shared");
        // What a stop left: the entry for `f0`, nothing else linking it; and `f1`'s, cut short.
        let seed = dir.join("seed");
        unpack_image(
            &[(
                layer(&dir, "seed.tar", &[E::File("f0", "file 0"), E::File("f1", "file 1")]),
                TAR.to_string(),
            )],
            &dir.join("seed-staging"),
            &seed,
            Some(&index),
            Budget::IMAGE,
        )
        .unwrap();
        let stray = ino(&seed.join("rootfs/f0"));
        let cut = index.join(
            entries(&index)
                .into_iter()
                .find(|name| ino(&index.join(name)) == ino(&seed.join("rootfs/f1")))
                .unwrap(),
        );
        fs::remove_dir_all(&seed).unwrap();
        File::options().write(true).open(&cut).unwrap().set_len(3).unwrap();
        let short = ino(&cut);
        // Kept, so the cut entry's inode is not freed, and its number reused by a file of the
        // other unpack, once a repair has replaced it.
        fs::hard_link(&cut, dir.join("cut")).unwrap();

        let bodies: Vec<String> = (0..300).map(|n| format!("file {}", n % 150)).collect();
        let files: Vec<(String, &str)> = bodies
            .iter()
            .enumerate()
            .map(|(n, b)| (format!("f{n}"), b.as_str()))
            .collect();
        let tar: Vec<E> = files.iter().map(|(name, body)| E::File(name, body)).collect();
        let blob = layer(&dir, "many.tar", &tar);
        let unpacks: Vec<_> = ["x", "y"]
            .map(|name| {
                let (blob, dir, index) = (blob.clone(), dir.clone(), index.clone());
                std::thread::spawn(move || {
                    let layers = [(blob, TAR.to_string())];
                    let staging = dir.join(format!("staging-{name}"));
                    unpack_image(&layers, &staging, &dir.join(name), Some(&index), Budget::IMAGE)
                })
            })
            .into();
        for unpack in unpacks {
            unpack.join().unwrap().unwrap();
        }
        let (x, y) = (dir.join("x/rootfs"), dir.join("y/rootfs"));
        for (name, body) in &files {
            for root in [&x, &y] {
                assert_eq!(&fs::read_to_string(root.join(name)).unwrap(), body, "{name}");
            }
        }
        assert_eq!(ino(&x.join("f0")), stray, "the stray entry was not used");
        assert_eq!(ino(&y.join("f150")), stray);
        for root in [&x, &y] {
            assert_ne!(ino(&root.join("f1")), short, "linked to an entry cut short");
        }
        // Whichever of the four repaired the entry last, it is whole.
        assert_eq!(fs::read_to_string(&cut).unwrap(), "file 1");
        for n in 1..150 {
            let four = [
                x.join(format!("f{n}")),
                x.join(format!("f{}", n + 150)),
                y.join(format!("f{n}")),
                y.join(format!("f{}", n + 150)),
            ]
            .map(|path| ino(&path));
            if n == 1 {
                let mut distinct = four.to_vec();
                distinct.sort_unstable();
                distinct.dedup();
                assert!(distinct.len() <= 4, "f1: {four:?}");
                assert!(distinct.contains(&ino(&cut)), "f1: the entry is none of the four");
            } else {
                assert!(four.iter().all(|&i| i == four[0]), "f{n}");
            }
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// T-0175's trial, on this machine: three images of one base, unpacked as they would be
    /// with and without sharing. Prints the disk they take (each inode counted once), the
    /// middle of three unpack times, and the machine's load; fails if the disk falls by less
    /// than a tenth. Pulls from mirror.gcr.io; nothing else is asked.
    #[tokio::test]
    async fn shared_files_measured() {
        if std::env::var_os("KITH_E2E").is_none() {
            eprintln!("skipped: set KITH_E2E=1 to run");
            return;
        }
        let references = [
            "mirror.gcr.io/library/nginx:1.27-alpine",
            "mirror.gcr.io/library/nginx:1.27-alpine-perl",
            "mirror.gcr.io/library/nginx:1.27-alpine-otel",
        ];
        let (dir, _) = sandbox("shared-measured");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let client = oci_client::Client::try_from(oci_client::client::ClientConfig::default()).unwrap();
        let mut images = Vec::new();
        for reference in references {
            store.pull(reference, PullPolicy::Always).await.unwrap();
            let (manifest, _) = client
                .pull_image_manifest(&reference.parse().unwrap(), &RegistryAuth::Anonymous)
                .await
                .unwrap();
            let layers: Vec<(PathBuf, String)> = manifest
                .layers
                .iter()
                .map(|l| {
                    (
                        dir.join("store/blobs/sha256").join(sha256_hex(&l.digest).unwrap()),
                        l.media_type.clone(),
                    )
                })
                .collect();
            images.push(layers);
        }
        let load = || {
            fs::read_to_string("/proc/loadavg")
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        eprintln!(
            "load before: {} ({} cores)",
            load(),
            std::thread::available_parallelism().map_or(0, |n| n.get())
        );
        let mut times: [Vec<Duration>; 2] = [Vec::new(), Vec::new()];
        let mut disk = [0u64; 2];
        // Taken in turns, so a change in the machine's load falls on both alike.
        for round in 0..3 {
            for (shared, time) in times.iter_mut().enumerate() {
                let at = dir.join(format!("run-{round}-{shared}"));
                let index = at.join("shared");
                let started = std::time::Instant::now();
                for (n, layers) in images.iter().enumerate() {
                    let target = at.join(format!("image-{n}"));
                    let staging = at.join(format!("staging-{n}"));
                    unpack_image(
                        layers,
                        &staging,
                        &target,
                        (shared == 1).then_some(&*index),
                        Budget::IMAGE,
                    )
                    .unwrap();
                }
                time.push(started.elapsed());
                let mut seen = std::collections::HashSet::new();
                let mut bytes = 0;
                let mut todo = vec![at.clone()];
                while let Some(path) = todo.pop() {
                    let meta = fs::symlink_metadata(&path).unwrap();
                    if seen.insert((meta.dev(), meta.ino())) {
                        bytes += meta.blocks() * 512;
                    }
                    if meta.is_dir() {
                        todo.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                    }
                }
                disk[shared] = bytes;
                fs::remove_dir_all(&at).unwrap();
            }
        }
        eprintln!("load after: {}", load());
        for time in &mut times {
            time.sort();
        }
        let (before, after) = (times[0][1], times[1][1]);
        let mb = |bytes: u64| bytes as f64 / 1e6;
        eprintln!(
            "disk: {:.1} MB -> {:.1} MB ({:+.1}%)",
            mb(disk[0]),
            mb(disk[1]),
            100.0 * (disk[1] as f64 / disk[0] as f64 - 1.0)
        );
        eprintln!(
            "unpack, middle of three: {before:?} -> {after:?} ({:+.1}%); all: {:?}",
            100.0 * (after.as_secs_f64() / before.as_secs_f64() - 1.0),
            times
        );
        assert!(disk[1] * 10 <= disk[0] * 9, "the disk fell by less than a tenth");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Stores an image as a pull would: each layer a blob named by its character repeated (as
    /// if fetched a day ago), the image unpacked as `manifest`'s, and `reference` noted as
    /// resolving to it. Its digest.
    fn stored(store: &ImageStore, reference: &str, manifest: char, layers: &[(char, &[E])]) -> String {
        let blobs = store.root.join("blobs/sha256");
        let layers: Vec<(PathBuf, String)> = layers
            .iter()
            .map(|(c, entries)| (layer(&blobs, &c.to_string().repeat(64), entries), TAR.to_string()))
            .collect();
        let (hex, images) = (manifest.to_string().repeat(64), store.root.join("images"));
        let staging = images.join(format!("{hex}.unpacking-test"));
        let index = store.root.join(SHARED);
        unpack_image(&layers, &staging, &images.join(&hex), Some(&index), Budget::IMAGE).unwrap();
        for (blob, _) in &layers {
            written(blob, 86400);
        }
        let digest = format!("sha256:{hex}");
        let note = serde_json::json!({ "digest": digest, "entrypoint": [], "cmd": [], "env": [], "user": null });
        fs::write(store.ref_file(&reference.parse().unwrap()).unwrap(), note.to_string()).unwrap();
        digest
    }

    fn marker(store: &ImageStore, digest: &str) -> PathBuf {
        let hex = sha256_hex(digest).unwrap();
        store.root.join("images").join(hex).join("config.json")
    }

    /// The image `digest` was last used `secs` ago.
    fn aged(store: &ImageStore, digest: &str, secs: u64) {
        written(&marker(store, digest), secs);
    }

    /// The file `path` was last written `secs` ago.
    fn written(path: &Path, secs: u64) {
        let file = File::options().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - Duration::from_secs(secs))
            .unwrap();
    }

    /// No floor: each image's time is when it was last used.
    const EVER: SystemTime = SystemTime::UNIX_EPOCH;

    fn since(store: &ImageStore, digest: &str) -> SystemTime {
        fs::metadata(marker(store, digest)).unwrap().modified().unwrap()
    }

    fn digests(unused: &[(String, SystemTime)]) -> Vec<&str> {
        unused.iter().map(|(digest, _)| digest.as_str()).collect()
    }

    /// An image nothing uses goes whole: its tree, the layer only it named and the shared file
    /// only it linked. A layer and a shared file another image has stay, and that image whole.
    #[test]
    fn image_removal_takes_an_unused_image_whole_with_what_only_it_named() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-removal");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let common: &[E] = &[E::File("lib", "library")];
        let a = stored(
            &store,
            "a:1",
            'a',
            &[('1', common), ('2', &[E::File("only-a", "mine")])],
        );
        let b = stored(&store, "b:1", 'b', &[('1', common)]);
        let blob = |c: char| store.root.join("blobs/sha256").join(c.to_string().repeat(64));
        let (index, images) = (store.root.join(SHARED), store.root.join("images"));
        assert_eq!(entries(&index).len(), 2);
        aged(&store, &a, 3600);
        assert_eq!(
            digests(&store.unused(&[], EVER).unwrap()),
            [a.as_str(), b.as_str()],
            "oldest first"
        );
        let refs = store.root.join("refs");
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 2);
        let own = fs::metadata(blob('2')).unwrap().blocks() * 512;

        let hour = SystemTime::now() - Duration::from_secs(60);
        let freed = store
            .remove_image(&a, hour)
            .unwrap()
            .expect("an image past its time was kept");
        assert!(freed > own, "{freed} bytes freed, less than its own layer's {own}");
        assert!(!images.join(sha256_hex(&a).unwrap()).exists());
        assert!(
            store.cached(&"a:1".parse().unwrap()).unwrap().is_none(),
            "a start would take what is gone"
        );
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 1, "its note stayed");
        assert_eq!(
            store.noted(&"b:1".parse().unwrap()).unwrap(),
            sha256_hex(&b).ok().map(String::from)
        );
        assert!(!blob('2').exists(), "the layer only it named stayed");
        assert!(blob('1').exists(), "the layer the other image names went");
        assert_eq!(entries(&index).len(), 1, "the shared file only it linked stayed");
        let lib = images.join(sha256_hex(&b).unwrap()).join("rootfs/lib");
        assert_eq!(fs::read_to_string(&lib).unwrap(), "library");
        assert_eq!(links(&lib), 2);
        assert_eq!(digests(&store.unused(&[], EVER).unwrap()), [b.as_str()]);

        let later = SystemTime::now() + Duration::from_secs(60);
        assert!(store.remove_image(&b, later).unwrap().is_some());
        assert!(!blob('1').exists() && entries(&index).is_empty());
        let mut left: Vec<_> = fs::read_dir(&images)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        left.sort();
        assert_eq!(left, [".lock"], "the removal left something in images/");
        assert_eq!(fs::read_dir(&refs).unwrap().count(), 0, "a note stayed");
        assert_eq!(
            store.remove_image(&b, later).unwrap(),
            None,
            "a second removal found something"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An image a unit's reference resolves to, or a container's bundle names, is in use, and
    /// marked used now; one used since `before` stays, and so does every image while a pull
    /// holds the store. An image of a kithd from before layers were noted goes with no layer.
    #[test]
    fn image_removal_keeps_what_is_in_use_or_within_grace() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-kept");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let file: &[E] = &[E::File("f", "file")];
        let a = stored(&store, "a:1", 'a', &[('1', file)]);
        let b = stored(&store, "b:1", 'b', &[('2', file)]);
        let c = stored(&store, "c:1", 'c', &[('3', file)]);
        for digest in [&a, &b, &c] {
            aged(&store, digest, 86400);
        }
        // c runs, under a tag that names another image since.
        let rootfs = store.root.join("images").join(sha256_hex(&c).unwrap()).join("rootfs");
        fs::create_dir_all(store.root.join("containers/x")).unwrap();
        let bundle = serde_json::json!({ "root": { "path": rootfs } }).to_string();
        fs::write(store.root.join("containers/x/config.json"), bundle).unwrap();
        fs::create_dir_all(store.root.join("containers/half-made")).unwrap();
        let now = SystemTime::now();
        let unused = store.unused(&["b:1".into(), "not a reference!".into()], EVER).unwrap();
        assert_eq!(digests(&unused), [a.as_str()]);
        let minute = now - Duration::from_secs(60);
        assert!(
            since(&store, &b) > minute && since(&store, &c) > minute,
            "in use, not marked used"
        );
        assert!(since(&store, &a) < minute, "unused, marked used");

        assert_eq!(store.remove_image(&b, now - Duration::from_secs(3600)).unwrap(), None);
        assert!(marker(&store, &b).exists(), "an image used within its grace went");
        let pulling = store.images_lock().unwrap();
        pulling.lock_shared().unwrap();
        assert_eq!(store.remove_image(&a, now).unwrap(), None, "removed under a pull");
        assert!(marker(&store, &a).exists());
        drop(pulling);

        // Unpacked by a kithd from before: what layers it was made of is not known.
        let old = "d".repeat(64);
        fs::create_dir_all(store.root.join("images").join(&old).join("rootfs")).unwrap();
        fs::write(store.root.join("images").join(&old).join("config.json"), "{}").unwrap();
        aged(&store, &format!("sha256:{old}"), 3600);
        assert!(store.remove_image(&a, now).unwrap().is_some());
        let blob = |c: char| store.root.join("blobs/sha256").join(c.to_string().repeat(64));
        assert!(
            blob('1').exists(),
            "a layer went that an image of unknown layers may name"
        );
        assert!(store.remove_image(&format!("sha256:{old}"), now).unwrap().is_some());
        // Every image left says its layers: the one none of them names goes with it.
        assert!(!blob('1').exists() && blob('2').exists() && blob('3').exists());
        assert!(store.remove_image("sha256:../../etc", now).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A removal that stops halfway has taken the image out of `images/` first: no start takes
    /// what is left of it, and the next look (`tidy`) removes the rest, not the store's opening.
    #[test]
    fn image_removal_cut_halfway_leaves_no_half_image() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-cut");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let entries: &[E] = &[E::Dir("stuck", 0o755), E::File("stuck/f", "x"), E::File("g", "y")];
        let a = stored(&store, "a:1", 'a', &[('1', entries)]);
        let images = store.root.join("images");
        let stuck = images.join(sha256_hex(&a).unwrap()).join("rootfs/stuck");
        fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();
        // (Root removes from it all the same: then the removal just ends.)
        let holds = fs::write(stuck.join("probe"), "").is_err();
        let removed = store.remove_image(&a, SystemTime::now() + Duration::from_secs(60));
        let aside: Vec<PathBuf> = fs::read_dir(&images)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|path| path.to_string_lossy().contains(".removing-"))
            .collect();
        assert_eq!(
            (removed.is_err(), aside.len()),
            (holds, usize::from(holds)),
            "{removed:?}"
        );
        assert!(!marker(&store, &a).exists() && !stuck.exists());
        assert!(
            store.cached(&"a:1".parse().unwrap()).unwrap().is_none(),
            "a start would take half an image"
        );
        assert!(store.unused(&[], EVER).unwrap().is_empty());
        for left in &aside {
            fs::set_permissions(left.join("rootfs/stuck"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = ImageStore::new(&store.root).unwrap();
        assert!(aside.iter().all(|left| left.exists()), "the start was held removing it");
        // (A look that takes no layer, as with no grace, all the same.)
        store.tidy(None);
        assert!(aside.iter().all(|left| !left.exists()), "the next look left it");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// No image is unused from before the floor (kithd's start: a store from before, or the
    /// time it was down), whenever it was last used; one used since keeps its own time.
    #[test]
    fn image_removal_counts_no_image_unused_from_before_the_floor() {
        let (dir, _) = sandbox("image-floor");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let a = stored(&store, "a:1", 'a', &[('1', &[E::File("f", "file")])]);
        let b = stored(&store, "b:1", 'b', &[('2', &[E::File("f", "file")])]);
        aged(&store, &a, 30 * 86400);
        aged(&store, &b, 60);
        let start = SystemTime::now() - Duration::from_secs(3600);
        let unused = store.unused(&[], start).unwrap();
        assert_eq!(digests(&unused), [a.as_str(), b.as_str()]);
        assert_eq!(unused[0].1, start, "unused since it was unpacked, a month ago");
        assert_eq!(unused[1].1, since(&store, &b), "used since the start, not by its time");
        assert!(since(&store, &a) < start, "a look marked it used");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The layers no image names go at each look (an image from before layers were noted, a
    /// removal cut between its rename and its layers), once as old as an image must be to go,
    /// but not while an image of unknown layers is here, nor under a pull, nor with no grace;
    /// nor one a pull cut short fetched lately, nor what is not a layer, nor the cluster's own
    /// blobs beside the store, which the node's registry serves its Images from.
    #[test]
    fn image_removal_takes_the_layers_no_image_names() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-unnamed");
        let store = ImageStore::new(dir.join("state/runtime")).unwrap();
        let a = stored(&store, "a:1", 'a', &[('1', &[E::File("f", "file")])]);
        let blobs = store.root.join("blobs/sha256");
        let blob = |c: char| blobs.join(c.to_string().repeat(64));
        fs::write(blob('9'), "a layer of a removal cut short").unwrap();
        written(&blob('9'), 3600);
        fs::write(blob('7'), "a layer of a pull cut short").unwrap();
        let cut = Some(SystemTime::now() - Duration::from_secs(120));
        let partial = blobs.join(format!("{}.partial-1", "8".repeat(64)));
        fs::write(&partial, "a pull's").unwrap();
        // `<state>/blobs`: the Blobs the node's registry serves.
        let cluster = dir.join("state/blobs");
        fs::create_dir_all(&cluster).unwrap();
        fs::write(cluster.join("9".repeat(62)), "an Image's layer").unwrap();
        fs::write(dir.join("state/blobs").join("9".repeat(64)), "named like a layer").unwrap();

        let old = store.root.join("images").join("d".repeat(64));
        fs::create_dir_all(old.join("rootfs")).unwrap();
        fs::write(old.join("config.json"), "{}").unwrap();
        assert_eq!(store.tidy(cut), 0);
        assert!(blob('9').exists(), "went while an image of unknown layers is here");
        fs::remove_dir_all(&old).unwrap();

        let pulling = store.images_lock().unwrap();
        pulling.lock_shared().unwrap();
        assert_eq!(store.tidy(cut), 0);
        assert!(blob('9').exists(), "went under a pull");
        drop(pulling);
        assert_eq!(store.tidy(None), 0);
        assert!(blob('9').exists(), "went with no grace");

        assert!(store.tidy(cut) > 0);
        assert!(!blob('9').exists(), "a layer no image names stayed");
        assert!(blob('7').exists(), "a layer fetched lately went");
        assert!(blob('1').exists() && marker(&store, &a).exists());
        assert!(partial.exists());
        assert_eq!(
            fs::read_dir(&cluster).unwrap().count(),
            2,
            "the cluster's blobs were touched"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A pull answered from the store marks the image used; an image removed is pulled again
    /// in full, its layer fetched and unpacked anew.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // (a test on one thread: nothing else waits on it but forks)
    async fn image_removal_an_image_removed_is_pulled_again() {
        let _forks = no_forks();
        let (dir, _) = sandbox("image-pulled-again");
        let registry = Registry::start(false);
        let digest = registry.publish("1", "/bin/one");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let first = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        aged(&store, &digest, 3600);
        let cached = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(cached.from_cache);
        let minute = SystemTime::now() - Duration::from_secs(60);
        assert!(
            since(&store, &digest) > minute,
            "a pull from the store did not mark it used"
        );
        aged(&store, &digest, 3600);
        for blob in fs::read_dir(store.root.join("blobs/sha256")).unwrap() {
            written(&blob.unwrap().path(), 3600);
        }
        assert!(store.remove_image(&digest, minute).unwrap().is_some());
        assert!(!first.rootfs.exists());
        let again = store.pull(&reference, PullPolicy::IfNotPresent).await.unwrap();
        assert!(!again.from_cache);
        assert_eq!(again.downloaded, 1, "its layer was not fetched again");
        assert_eq!(fs::read_to_string(again.rootfs.join("bin/hello")).unwrap(), "hello");
        drop(registry);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A registry on 127.0.0.1 that answers each connection on a thread of its own, so layers can
    /// be asked for side by side. A blob is held `delay` before it is sent; `peak` is the most
    /// held at once.
    /// What a path of the registry answers: how long to hold it, and its body.
    type Served = Arc<Mutex<std::collections::HashMap<String, (Duration, Vec<u8>)>>>;

    struct Layers {
        port: u16,
        files: Served,
        live: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        blobs: Arc<AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Layers {
        fn start() -> Layers {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let me = Layers {
                port: listener.local_addr().unwrap().port(),
                files: Arc::default(),
                live: Arc::default(),
                peak: Arc::default(),
                blobs: Arc::default(),
                stop: Arc::default(),
            };
            let (files, live, peak, blobs, stop) = (
                me.files.clone(),
                me.live.clone(),
                me.peak.clone(),
                me.blobs.clone(),
                me.stop.clone(),
            );
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let Ok((mut tcp, _)) = listener.accept() else {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let (files, live, peak, blobs) = (files.clone(), live.clone(), peak.clone(), blobs.clone());
                    std::thread::spawn(move || {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                            match tcp.read(&mut byte) {
                                Ok(1) => head.push(byte[0]),
                                _ => return,
                            }
                        }
                        let head = String::from_utf8_lossy(&head).into_owned();
                        let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                        let found = files.lock().unwrap().get(&path).cloned();
                        let (status, delay, body) = match (path.as_str(), found) {
                            ("/v2/", _) => ("200 OK", Duration::ZERO, b"{}".to_vec()),
                            (_, Some((delay, body))) => ("200 OK", delay, body),
                            _ => ("404 Not Found", Duration::ZERO, b"{}".to_vec()),
                        };
                        let blob = path.contains("/blobs/") && !delay.is_zero();
                        if blob {
                            blobs.fetch_add(1, Ordering::SeqCst);
                            peak.fetch_max(live.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                            std::thread::sleep(delay);
                            live.fetch_sub(1, Ordering::SeqCst);
                        }
                        let reply = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nDocker-Content-Digest: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            sha(&body)
                        );
                        let _ = tcp.write_all(reply.as_bytes());
                        let _ = tcp.write_all(&body);
                    });
                }
            });
            me
        }

        /// Publishes `team/hello:tag` of `layers` (each a body and how long its blob is held); a
        /// layer named in `corrupt` is served as other bytes of its length.
        fn publish(&self, tag: &str, layers: &[(&[u8], u64)], corrupt: &[usize]) {
            let mut files = self.files.lock().unwrap();
            let mut put = |name: String, delay: u64, body: Vec<u8>| {
                files.insert(format!("/v2/team/hello/{name}"), (Duration::from_millis(delay), body));
            };
            let config =
                br#"{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#;
            put(format!("blobs/{}", sha(config)), 0, config.to_vec());
            let mut described = Vec::new();
            for (at, (body, delay)) in layers.iter().enumerate() {
                let sent = if corrupt.contains(&at) {
                    vec![b'x'; body.len()]
                } else {
                    body.to_vec()
                };
                put(format!("blobs/{}", sha(body)), *delay, sent);
                described.push(format!(
                    r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}"#,
                    sha(body),
                    body.len()
                ));
            }
            let manifest = format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{}]}}"#,
                sha(config),
                config.len(),
                described.join(",")
            );
            put(format!("manifests/{tag}"), 0, manifest.into_bytes());
        }
    }

    impl Drop for Layers {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    /// What unpacks in these tests: the layer files read in order into `seen`, and an image made empty.
    fn unpacking(
        store: &ImageStore,
        seen: &Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> impl Fn(String, String, Vec<File>) -> Unpacking {
        let (root, seen) = (store.root.clone(), seen.clone());
        move |digest, _, files| {
            for mut file in files {
                let mut body = Vec::new();
                file.read_to_end(&mut body).unwrap();
                seen.lock().unwrap().push(body);
            }
            let dir = root.join("images").join(sha256_hex(&digest).unwrap());
            fs::create_dir_all(dir.join("rootfs")).unwrap();
            fs::write(dir.join("config.json"), "{}").unwrap();
            Box::pin(async { Ok(()) })
        }
    }

    /// Layers are fetched side by side, four at most, and unpacked in the image's order.
    #[tokio::test]
    async fn pull_layers_parallel_four_at_once_and_unpacked_in_order() {
        let (dir, _) = sandbox("pull-layers-parallel");
        let registry = Layers::start();
        let bodies: Vec<Vec<u8>> = (0..6).map(|n| format!("layer number {n}").into_bytes()).collect();
        let layers: Vec<(&[u8], u64)> = bodies.iter().map(|b| (b.as_slice(), 300)).collect();
        registry.publish("1", &layers, &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let image = store
            .pull_with(&reference, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await
            .unwrap();
        assert_eq!(image.downloaded, 6);
        // The layers were in flight side by side: the peak is the proof, not how long the pull took.
        assert_eq!(registry.peak.load(Ordering::SeqCst), LAYERS_AT_ONCE, "layers at once");
        assert_eq!(*seen.lock().unwrap(), bodies, "unpacked out of order");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A layer that fails stops the others, and no layer is stored half: the one that failed, and
    /// those still arriving, leave no file; those that were not begun are not asked for.
    #[tokio::test]
    async fn pull_layers_parallel_a_failed_layer_stops_the_rest_and_leaves_no_partial() {
        let (dir, _) = sandbox("pull-layers-failed");
        let registry = Layers::start();
        let bodies: Vec<Vec<u8>> = (0..6).map(|n| format!("layer number {n}").into_bytes()).collect();
        // The second is bad once it arrives (at 100 ms); the rest are still arriving then (at 3 s).
        let layers: Vec<(&[u8], u64)> = bodies
            .iter()
            .enumerate()
            .map(|(at, b)| (b.as_slice(), if at == 1 { 100 } else { 3000 }))
            .collect();
        registry.publish("1", &layers, &[1]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:1", registry.port);
        let started = std::time::Instant::now();
        let failed = store
            .pull_with(&reference, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await;
        assert!(failed.is_err(), "a corrupt layer was taken");
        assert!(started.elapsed() < Duration::from_millis(2500), "waited for the rest");
        assert!(seen.lock().unwrap().is_empty(), "unpacked");
        let left: Vec<_> = fs::read_dir(dir.join("store/blobs/sha256")).unwrap().collect();
        assert!(left.is_empty(), "files left: {left:?}");
        assert!(
            registry.blobs.load(Ordering::SeqCst) <= LAYERS_AT_ONCE,
            "layers past the four were asked for"
        );
        assert!(
            store.pull_progress(&reference).is_none(),
            "a failed pull is still listed"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// While layers are fetched the pull says how many of them and how many bytes are done, those
    /// the store had already counted from the start; when it ends, it says nothing.
    #[tokio::test]
    async fn pull_progress_says_layers_and_bytes_while_it_fetches() {
        let (dir, _) = sandbox("pull-progress");
        let registry = Layers::start();
        let (a, b, c, d): (&[u8], &[u8], &[u8], &[u8]) = (b"aaaaaaaaaa", b"bbbbbbbbbbbb", b"cccc", b"dddddd");
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let (first, second) = (
            format!("127.0.0.1:{}/team/hello:1", registry.port),
            format!("127.0.0.1:{}/team/hello:2", registry.port),
        );
        registry.publish("1", &[(a, 10), (b, 10)], &[]);
        registry.publish("2", &[(a, 10), (b, 10), (c, 200), (d, 400)], &[]);
        assert!(store.pull_progress(&first).is_none(), "no pull yet");
        store
            .pull_with(&first, PullPolicy::Always, &[], &unpacking(&store, &seen))
            .await
            .unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        let unpack = unpacking(&store, &seen);
        let (image, said) = tokio::join!(
            async {
                let image = store.pull_with(&second, PullPolicy::Always, &[], &unpack).await;
                done.store(true, Ordering::SeqCst);
                image
            },
            async {
                let mut said = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    said.extend(store.pull_progress(&second));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                said
            }
        );
        assert_eq!(image.unwrap().downloaded, 2);
        let total = (a.len() + b.len() + c.len() + d.len()) as u64;
        let (first_said, last_said) = (said.first().unwrap(), said.last().unwrap());
        assert_eq!((first_said.layers, first_said.layers_total), (2, 4), "{said:?}");
        assert_eq!(first_said.bytes_total, total);
        assert!(
            first_said.bytes >= (a.len() + b.len()) as u64,
            "stored layers were not counted: {said:?}"
        );
        assert!(
            said.iter().any(|p| p.layers == 3 && p.bytes == total - d.len() as u64),
            "{said:?}"
        );
        // The last look may come just before the last layer is renamed into place.
        assert!(
            last_said.layers >= 3 && last_said.bytes >= total - d.len() as u64,
            "{said:?}"
        );
        assert!(
            said.iter().all(|p| p.layers_total == 4 && p.bytes_total == total),
            "{said:?}"
        );
        assert!(
            said.windows(2)
                .all(|w| w[0].layers <= w[1].layers && w[0].bytes <= w[1].bytes),
            "{said:?}"
        );
        assert!(store.pull_progress(&second).is_none(), "an ended pull is still listed");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A digest an image lists twice is not counted done before it is fetched: its two entries
    /// count together once it is stored.
    #[tokio::test]
    async fn pull_progress_a_digest_listed_twice_is_done_when_stored() {
        let (dir, _) = sandbox("pull-progress-twice");
        let registry = Layers::start();
        let (a, c): (&[u8], &[u8]) = (b"aaaaaaaaaa", b"cccccccccccc");
        registry.publish("3", &[(a, 300), (a, 300), (c, 700)], &[]);
        let store = ImageStore::new(dir.join("store")).unwrap();
        let seen = Arc::default();
        let reference = format!("127.0.0.1:{}/team/hello:3", registry.port);
        let done = std::sync::atomic::AtomicBool::new(false);
        let unpack = unpacking(&store, &seen);
        let (image, said) = tokio::join!(
            async {
                let image = store.pull_with(&reference, PullPolicy::Always, &[], &unpack).await;
                done.store(true, Ordering::SeqCst);
                image
            },
            async {
                let mut said = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    said.extend(store.pull_progress(&reference));
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                said
            }
        );
        assert_eq!(image.unwrap().downloaded, 2);
        let first = said.first().unwrap();
        assert_eq!((first.layers, first.layers_total), (0, 3), "{said:?}");
        assert!(first.bytes < 2 * a.len() as u64, "{said:?}");
        assert!(said.iter().all(|p| p.layers != 1), "{said:?}");
        assert!(said.iter().any(|p| p.layers == 2), "{said:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The index lock, likewise: a sweep after an unpack is not held up by a forked child.
    #[test]
    fn index_lock_a_forked_child_does_not_keep_it_held() {
        let (dir, _) = sandbox("index-lock-forked");
        let index = dir.join("index");
        let held = lock(&index).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::from(held.try_clone().unwrap()))
            .spawn()
            .unwrap();
        drop(held);
        let again = File::open(index.join(".lock")).unwrap();
        let got = again.try_lock();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(got.is_ok(), "the index lock stayed held by the child's copy");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A child forked while the lock is held keeps a copy of its descriptor (here as its
    /// stdin); the lock belongs to the open file, so releasing it must not wait for that copy
    /// to close, or a removal started right after is told "busy" for nothing.
    #[test]
    fn image_lock_a_forked_child_does_not_keep_it_held() {
        let (dir, _) = sandbox("image-lock-forked");
        let store = ImageStore::new(dir.join("store")).unwrap();
        for shared in [false, true] {
            let held = store.images_lock().unwrap();
            if shared {
                held.lock_shared().unwrap();
            } else {
                held.lock().unwrap();
            }
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::from(held.try_clone().unwrap()))
                .spawn()
                .unwrap();
            drop(held);
            let again = store.images_lock().unwrap();
            let got = again.try_lock();
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(
                got.is_ok(),
                "the lock stayed held by the child's copy (shared: {shared})"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}

//! What a root part that is a process of its own does and refuses (`kithd --split`), over the
//! sockets its serving part has.

use super::*;
use crate::confine::SERVING_ID;
use crate::root_part::more::{Leave, Replica, Tell};

/// What [`Holding`] has, for a test: no runtime, and nothing held yet.
#[derive(Default)]
struct Held3 {
    pods: Mutex<Pods>,
    units: socket::Units<Made>,
    rest: Rest,
}

impl Held3 {
    fn root<'a>(&'a self, book: &'a Book) -> Direct<'a, Today<'a>> {
        let today = Today {
            pods: Some(&self.pods),
            runtime: None,
            units: Some(&self.units),
            rest: Some(&self.rest),
        };
        Direct::with(today, book).under(policy(""))
    }
}

fn confined() -> Limits {
    Limits {
        confined: true,
        ..Limits::default()
    }
}

fn more(more: More) -> Request {
    Request::More(Box::new(more))
}

/// Asked, and what it came to; its descriptors are dropped.
fn told(socket: &Socket, ask: More, files: Vec<File>) -> Result<Said, String> {
    match socket.request_with(more(ask), files)? {
        Reply::More(said, _) => Ok(said),
        other => panic!("{other:?}"),
    }
}

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// An image as a serving part that lies would send it: its root is a directory of the node's.
fn lying(digest: &str) -> Image {
    Image {
        digest: digest.into(),
        rootfs: "/".into(),
        ..Image::default()
    }
}

fn stored(state: &Path, digest: &str) -> PathBuf {
    let hex = digest.strip_prefix("sha256:").unwrap();
    let rootfs = state.join("runtime/images").join(hex).join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    rootfs
}

#[test]
fn a_confined_peers_unit_is_made_from_what_the_root_part_has_and_not_from_what_it_says() {
    let (_, state) = book("confined-grounds");
    let state = state.canonicalize().unwrap();
    let rootfs = stored(&state, DIGEST);
    let data = on_disk(state.join("volumes/shop/data"));
    let mut image = lying(DIGEST);
    let mut unit = Unit {
        mounts: vec![
            mount(&data, "/data"),
            mount(&on_disk(state.join("replicas/w_a_b_0/files/c/x")), "/etc/x"),
        ],
        ..plain()
    };
    socket::own_grounds(&state, false, &mut image, &mut unit, &[]).unwrap();
    assert_eq!(image.rootfs, rootfs, "the root it said was taken");
    // Each is held by a descriptor opened here, the Volume and what is none.
    assert!(unit.mounts.iter().all(|mount| mount.held.is_some()));

    // No image of that digest here, and no digest at all: nothing of the node's is its root.
    for digest in [
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "../../..",
        "",
    ] {
        let why = socket::own_grounds(&state, false, &mut lying(digest), &mut plain(), &[]).unwrap_err();
        assert!(why.contains("not on this node") || why.contains("digest"), "{why}");
    }
    // The serving part's own user is no unit's: said by the unit, or by the image alone.
    let as_user = |user| Unit { user, ..plain() };
    let says = |user: &str| Image {
        user: Some(user.into()),
        ..lying(DIGEST)
    };
    for (mut image, mut unit) in [
        (lying(DIGEST), as_user(Some(SERVING_ID))),
        (says("4100"), plain()),
        (says("4100:0"), plain()),
    ] {
        let why = socket::own_grounds(&state, false, &mut image, &mut unit, &[]).unwrap_err();
        assert!(why.contains("4100"), "{why}");
    }
    // (What the unit says is what it runs as.)
    assert!(socket::own_grounds(&state, false, &mut says("4100"), &mut as_user(Some(5)), &[]).is_ok());
}

/// With hostPaths on an admin's path may have links on the way, which a container may have put there: none
/// leads to what any kithd on the machine has in memory, this one's or another's.
#[test]
fn a_link_to_another_kithds_folder_in_memory_is_no_mount_of_a_unit() {
    let (_, state) = book("confined-links");
    let state = state.canonicalize().unwrap();
    stored(&state, DIGEST);
    let (_, other) = book("confined-links-other");
    let Ok(theirs) = crate::memory::made(&other) else {
        eprintln!("skipped: no directory in memory here");
        return;
    };
    std::fs::write(theirs.join("key"), "theirs").unwrap();
    let kith = theirs.parent().unwrap().parent().unwrap();
    let (_, shared) = book("confined-links-shared");
    let ask = |host: &Path| {
        let mut unit = Unit {
            mounts: vec![mount(host, "/data")],
            ..plain()
        };
        socket::own_grounds(&state, true, &mut lying(DIGEST), &mut unit, &[])
    };
    let mut said = Vec::new();
    for (name, to) in [("folder", theirs.as_path()), ("all", kith)] {
        let link = shared.join(name);
        std::os::unix::fs::symlink(to, &link).unwrap();
        said.push((name, ask(&link)));
    }
    said.push(("below", ask(&shared.join("folder/key"))));
    // (A link elsewhere is an admin's, and so is a path that says itself where it is.)
    let elsewhere = shared.join("elsewhere");
    std::os::unix::fs::symlink("/etc", &elsewhere).unwrap();
    let open = (ask(&elsewhere), ask(&theirs.canonicalize().unwrap()));
    crate::memory::end(&other);
    for (name, said) in said {
        let why = said.expect_err(name);
        assert!(why.contains("a link into"), "{name}: {why}");
    }
    assert_eq!(open, (Ok(()), Ok(())));
}

/// A file of the peer's own, open to write: what a unit's output goes to.
fn written() -> File {
    more::carried(&"").unwrap()
}

/// The output is given to the unit's user by root, so it is not whatever the peer could open to read.
#[test]
fn a_confined_peers_output_is_what_it_may_write_and_no_file_it_can_only_read() {
    let (book, state) = book("confined-output");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let root = Direct::with(Fake::default(), &book).under(policy(""));
    let (read, write) = std::io::pipe().unwrap();
    let (read, write) = (File::from(OwnedFd::from(read)), File::from(OwnedFd::from(write)));
    let path_only = File::from(kith_dm_sys::open_path(Path::new("/etc/passwd"), 0).unwrap());
    over_socket(&root, &confined(), |socket| {
        let image = lying(DIGEST);
        let ask = |id: &str, out: File, err: File| {
            let unit = &plain();
            let made = socket.create(Create {
                id,
                image: &image,
                unit,
                out,
                err,
            });
            made.map(drop)
        };
        for (out, err) in [
            (File::open("/etc/passwd").unwrap(), written()),
            (written(), File::open("/etc/passwd").unwrap()),
            (path_only, written()),
            (read, written()),
        ] {
            let why = ask("w_a_b_0_c", out, err).unwrap_err();
            assert!(why.contains("not open for writing"), "{why}");
        }
        let why = socket.exec("w_a_b_0_x", &plain(), regular(), written()).unwrap_err();
        assert!(why.contains("not open for writing"), "{why}");
        assert_eq!(ask("w_a_b_0_c", written(), write), Ok(()));
    });
    assert_eq!(root.hands.reached(), ["create"]);
}

#[test]
fn no_directory_crosses_to_or_from_a_confined_peer() {
    let (book, state) = book("confined-dirs");
    let state = state.canonicalize().unwrap();
    stored(&state, DIGEST);
    let data = on_disk(state.join("volumes/shop/data"));
    let root = Direct::with(Fake::default(), &book).under(policy(""));
    over_socket(&root, &confined(), |socket| {
        for ask in volume_asks(place("shop", "data", "")) {
            let why = socket.request(ask).unwrap_err();
            assert!(why.contains("no directory"), "{why}");
        }
        let image = lying(DIGEST);
        let create = |mount: Mount| {
            socket.create(Create {
                id: "w_a_b_0_c",
                image: &image,
                unit: &Unit {
                    mounts: vec![mount],
                    ..plain()
                },
                out: written(),
                err: written(),
            })
        };
        let why = create(held_mount(&data, &data)).unwrap_err();
        assert!(why.contains("brings no directory"), "{why}");
        // By its path alone it is made, held here.
        assert!(create(mount(&data, "/data")).is_ok());
    });
    assert_eq!(root.hands.reached(), ["create", "create_held"]);
}

/// Played as a serving part that was taken plays it: it says a directory of its own as the source of a
/// mount, with a link there that it turns about between the check and the mount.
#[test]
fn a_taken_peers_link_is_the_source_of_no_mount_whenever_it_is_put_there() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let (book, state) = book("confined-links");
    let state = state.canonicalize().unwrap();
    stored(&state, DIGEST);
    let data = on_disk(state.join("volumes/shop/data"));
    let own = on_disk(state.join("raft"));
    let root = |words: &str| Direct::with(Fake::default(), &book).under(policy(words));
    let ask = |root: &Direct<Fake>, host: &Path| {
        let mut said = Ok(());
        over_socket(root, &confined(), |socket| {
            let unit = &Unit {
                mounts: vec![mount(host, "/data")],
                ..plain()
            };
            let image = &lying(DIGEST);
            let (out, err) = (written(), written());
            let id = "w_a_b_0_c";
            said = socket
                .create(Create {
                    id,
                    image,
                    unit,
                    out,
                    err,
                })
                .map(drop);
        });
        (said, root.hands.reached())
    };
    // A link to what a unit may mount, as the last step or on the way: it would pass the check, and be
    // another by the time it is mounted.
    symlink(&data, own.join("last")).unwrap();
    symlink(state.join("volumes"), own.join("way")).unwrap();
    let shut = root("no-host-paths");
    for host in [own.join("last"), own.join("way/shop/data")] {
        let (said, reached) = ask(&shut, &host);
        assert!(said.is_err(), "{} was mounted", host.display());
        assert!(reached.is_empty(), "{reached:?}");
    }
    // The directory itself is not a unit's to mount.
    assert!(ask(&shut, &own).0.is_err());
    // Where hostPaths is on, a path of the node's leads anywhere but into kithd's own directories.
    let open = root("");
    let outside = crate::scratch::Scratch::new("kithd-links-outside");
    symlink(state.join("volumes"), outside.join("in")).unwrap();
    let why = ask(&open, &outside.join("in/shop/data")).0.unwrap_err();
    assert!(why.contains("kithd's own directories"), "{why}");
    assert_eq!(ask(&open, &outside).0, Ok(()));

    // What was opened is what is mounted, whatever its path leads to by then.
    let mut unit = Unit {
        mounts: vec![mount(&data, "/data")],
        ..plain()
    };
    socket::own_grounds(&state, false, &mut lying(DIGEST), &mut unit, &[]).unwrap();
    let ino = std::fs::metadata(&data).unwrap().ino();
    std::fs::rename(&data, state.join("volumes/shop/was")).unwrap();
    symlink("/etc", &data).unwrap();
    let held = unit.mounts[0].held.as_ref().unwrap().fd().try_clone_to_owned().unwrap();
    assert_eq!(File::from(held).metadata().unwrap().ino(), ino);
    // And it is refused, for it is not what the unit says any more.
    let ground = ground(&state, "no-host-paths");
    assert!(refused(&unit, &ground).is_some());
}

/// The files of a map are root's to write while the container runs: one that had them writable would put
/// a link where root writes next.
#[test]
fn a_taken_peers_unit_never_has_kithds_own_files_to_write() {
    let (book, state) = book("confined-files");
    let state = state.canonicalize().unwrap();
    stored(&state, DIGEST);
    let map = on_disk(state.join("replicas/w_a_b_0/files/c/conf"));
    let one = on_disk(map.join("..1/site.conf"));
    let root = Direct::with(Fake::default(), &book).under(policy(""));
    over_socket(&root, &confined(), |socket| {
        let ask = |host: &Path, read_only: bool, give: bool| {
            let mount = Mount {
                read_only,
                give,
                ..mount(host, "/data")
            };
            let unit = &Unit {
                mounts: vec![mount],
                ..plain()
            };
            let image = &lying(DIGEST);
            let (out, err) = (written(), written());
            let made = socket.create(Create {
                id: "w_a_b_0_c",
                image,
                unit,
                out,
                err,
            });
            made.map(drop)
        };
        for host in [&map, &one] {
            for give in [false, true] {
                let why = ask(host, false, give).unwrap_err();
                assert!(why.contains("read-only"), "{}: {why}", host.display());
            }
        }
        // As the controller mounts it: given to its user, and read.
        assert_eq!(ask(&one, true, true), Ok(()));
        // An exec unit runs on the node itself and has no mounts to be judged.
        let unit = &Unit {
            mounts: vec![mount(&map, "/data")],
            ..plain()
        };
        let why = socket.exec("w_a_b_0_x", unit, written(), written()).unwrap_err();
        assert!(why.contains("mounts nothing"), "{why}");
    });
    assert_eq!(root.hands.reached(), ["create", "create_held"]);
}

#[test]
fn a_unit_made_by_one_lane_is_held_for_the_others_and_outlives_none_of_them() {
    let (book, state) = book("lanes");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let root = Direct::with(Fake::default(), &book).under(policy(""));
    let units = socket::Units::default();
    let (ours, theirs): (Vec<_>, Vec<_>) = (0..5).map(|_| socketpair().unwrap()).unzip();
    let lanes = <[OwnedFd; 5]>::try_from(ours).unwrap();
    let id = "w_a_b_0_c";
    std::thread::scope(|scope| {
        for end in theirs {
            let (root, units) = (&root, &units);
            scope.spawn(move || socket::serve_units(root, end, &confined(), units));
        }
        // (Dropped at the end of the scope's closure: every lane's thread ends with its socket.)
        let socket = Socket::lanes(lanes);
        let image = lying(DIGEST);
        let made = socket.create(Create {
            id,
            image: &image,
            unit: &plain(),
            out: written(),
            err: written(),
        });
        let mut made = socket.start(made.unwrap(), id, "ab12").unwrap();
        // A kill goes by another socket than what made it.
        assert_eq!(socket.kill(&mut made, id), Ok(()));
        assert!(socket.delete(made, id).is_ok());
        assert!(!units.has(id));
    });
    assert_eq!(root.hands.reached(), ["create", "start", "kill", "delete"]);
}

/// A serving part that ended is followed by another (T-0568): what runs is told to it by what it was started
/// as and is a unit still, and so is what ended meanwhile, with how: a Job that is done is not run again. What
/// was not started is gone. A stop that finds no serving part ends them all.
#[test]
fn the_next_serving_part_takes_back_what_runs_and_what_ended() {
    let (book, state) = book("taken-again");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let root = Direct::with(Fake::default(), &book).under(policy(""));
    root.hands.adopting(["w_old_b_0_c"]);
    let units = socket::Units::default();
    let life = |then: &dyn Fn(&Socket)| {
        let (socket, end) = Socket::pair(Duration::from_secs(30)).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| socket::serve_units(&root, end, &confined(), &units));
            then(&socket);
            drop(socket);
        });
    };
    let image = lying(DIGEST);
    let made = |socket: &Socket, id: &str| {
        let (unit, out, err) = (&plain(), written(), written());
        let (id, image) = (id, &image);
        socket
            .create(Create {
                id,
                image,
                unit,
                out,
                err,
            })
            .unwrap()
    };
    life(&|socket| {
        assert_eq!(socket.adopt().into_keys().collect::<Vec<_>>(), ["w_old_b_0_c"]);
        for id in ["w_runs_b_0_c", "w_ends_b_0_c"] {
            socket.start(made(socket, id), id, "ab12").unwrap();
        }
        made(socket, "w_half_b_0_c");
    });
    root.hands.adopting([]);
    // (As the thread that collects each end says it, whether or not a serving part hears.)
    units.each(|id, _| {
        if id == "w_ends_b_0_c" {
            units.over(id, 3);
        }
    });
    for _ in 0..2 {
        life(&|socket| {
            let mut taken = socket.adopt();
            let marks: Vec<(&str, &str)> = taken.iter().map(|(id, (_, mark))| (&**id, &**mark)).collect();
            assert_eq!(
                marks,
                [
                    ("w_ends_b_0_c", "ab12"),
                    ("w_old_b_0_c", "mark"),
                    ("w_runs_b_0_c", "ab12")
                ]
            );
            assert_eq!(socket.facts("w_ends_b_0_c").ended, Some(3));
            assert_eq!(socket.facts("w_runs_b_0_c").ended, None);
            assert!(socket.remains().is_empty());
            // It is a unit made here: one that is asked for again is refused, and it is killed as before.
            let (mut held, _) = taken.remove("w_runs_b_0_c").unwrap();
            assert_eq!(socket.kill(&mut held, "w_runs_b_0_c"), Ok(()));
        });
    }
    assert!(!units.has("w_half_b_0_c") && units.has("w_ends_b_0_c") && units.has("w_runs_b_0_c"));
    let deleted = || root.hands.reached().iter().filter(|call| **call == "delete").count();
    let before = deleted();
    socket::end_all(&root, &units);
    assert!(
        ["w_ends_b_0_c", "w_old_b_0_c", "w_runs_b_0_c"]
            .iter()
            .all(|id| !units.has(id))
    );
    assert_eq!((before, deleted()), (1, 4));
}

/// What a node is is told once. A later serving part that tells it otherwise may be the honest one, after
/// one that lied: neither is believed, and both parts end.
#[test]
fn a_later_serving_part_that_tells_another_node_ends_both() {
    let (book, _state) = book("at-odds");
    let held = Held3::default();
    let root = held.root(&book);
    let node = |name: &str| {
        more(More::Tell(Tell::Node {
            prefix: "fd12:3456:789a::".parse().unwrap(),
            name: name.into(),
        }))
    };
    let odds = || held.rest.at_odds.load(Ordering::Relaxed);
    assert!(root.request(node("desk")).is_ok());
    assert!(
        root.request(node("other")).is_err() && !odds(),
        "the first one is only refused"
    );
    held.rest.stopping.store(true, Ordering::Relaxed);
    held.rest.again();
    assert!(!held.rest.stopping.load(Ordering::Relaxed), "it does not begin stopped");
    assert!(root.request(node("desk")).is_ok() && !odds());
    assert!(root.request(node("other")).is_err() && odds());
}

/// The five sockets of a serving part, each served by `root` in a thread of its own while `then` runs.
fn over_lanes(root: &Direct<Fake>, then: impl FnOnce(&Socket)) {
    let units = socket::Units::default();
    let (ours, theirs): (Vec<_>, Vec<_>) = (0..5).map(|_| socketpair().unwrap()).unzip();
    let lanes = <[OwnedFd; 5]>::try_from(ours).unwrap();
    std::thread::scope(|scope| {
        for end in theirs {
            let units = &units;
            scope.spawn(move || socket::serve_units(root, end, &confined(), units));
        }
        // (Dropped at the end: every lane's thread ends with its socket.)
        then(&Socket::lanes(lanes));
    });
}

/// A program entered behind one that hangs is sent only with all the time it may take itself.
#[test]
fn a_program_entered_after_a_slow_one_has_its_whole_time() {
    let lanes = [(); 5].map(|()| socketpair().unwrap().0);
    let (wait, left) = Socket::lanes(lanes).times(socket::Lane::Enter);
    // (The runtime's wait for the container's program and for its own helper.)
    let longest = Duration::from_secs(10 + 60);
    assert!(left > longest && wait - left > longest, "{wait:?}, {left:?}");
}

/// A create that was given up on is done all the same, and its unit is held with nobody to delete it:
/// each try after it was refused, for as long as kithd ran.
#[test]
fn a_unit_made_too_late_for_its_answer_is_deleted_before_it_is_made_again() {
    let (book, state) = book("late-create");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let hands = Fake {
        took: Some(Duration::from_millis(400)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    let create = |socket: &Socket, id: &str| {
        let (image, unit) = (&lying(DIGEST), &plain());
        let (out, err) = (written(), written());
        socket
            .create(Create {
                id,
                image,
                unit,
                out,
                err,
            })
            .map(drop)
    };
    over_socket(&root, &confined(), |mut socket| {
        root.hands.fail("create_late", true);
        socket.deadline = Duration::from_millis(100);
        let why = create(&socket, "w_a_b_0_c").unwrap_err();
        assert!(why.contains("in time"), "{why}");
        // (While it is still being made it is not made again.)
        let why = create(&socket, "w_a_b_0_c").unwrap_err();
        assert!(why.contains("not deleted yet"), "{why}");
        root.hands.fail("create_late", false);
        socket.deadline = Duration::from_secs(30);
        assert_eq!(create(&socket, "w_a_b_0_c"), Ok(()));
        // One whose Workload is gone is never made again: it goes once the pods that stay are told.
        root.hands.fail("create_late", true);
        socket.deadline = Duration::from_millis(100);
        assert!(create(&socket, "w_a_b_1_c").is_err());
        socket.deadline = Duration::from_secs(30);
        let _ = socket.request(more(More::PodsKeep { pods: BTreeSet::new() }));
    });
    assert_eq!(root.hands.reached(), ["create", "delete", "create", "create", "delete"]);
}

/// A delete that was refused unread is no delete: taken for one, its unit would run on with nobody who
/// knows of it, and another could be started beside it on the same data.
#[test]
fn a_delete_that_was_not_begun_leaves_the_unit_with_who_holds_it() {
    let (book, state) = book("late-delete");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let hands = Fake {
        took: Some(Duration::from_millis(900)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    let create = |socket: &Socket, id: &str| {
        let (image, unit) = (&lying(DIGEST), &plain());
        let (out, err) = (written(), written());
        socket.create(Create {
            id,
            image,
            unit,
            out,
            err,
        })
    };
    // (A call has to wait longer than this behind another, and on a busy machine less where none is before it.)
    let limits = Limits {
        wait: Duration::from_millis(400),
        queue: 1,
        ..confined()
    };
    over_socket(&root, &limits, |mut socket| {
        let made = create(&socket, "w_a_b_0_c").unwrap();
        // Another create holds the lane for longer than a call may wait in the queue.
        let slow = |socket: &mut Socket, id: &str| {
            root.hands.fail("create_late", true);
            socket.deadline = Duration::from_millis(30);
            create(socket, id).unwrap_err();
            socket.deadline = Duration::from_secs(30);
        };
        slow(&mut socket, "w_a_b_1_c");
        let (kept, why) = socket.delete(made.clone(), "w_a_b_0_c").unwrap_err();
        assert!(why.contains("past its deadline"), "{why}");
        assert_eq!(kept.as_ref(), Some(&made), "taken for gone while it runs");

        // The same of a unit whose making was not answered: it is not struck off before it is deleted.
        slow(&mut socket, "w_a_b_2_c");
        let why = create(&socket, "w_a_b_2_c").unwrap_err();
        assert!(why.contains("not deleted yet"), "{why}");
        root.hands.fail("create_late", false);
        assert!(create(&socket, "w_a_b_2_c").is_ok());

        // And of one that found the queue full.
        slow(&mut socket, "w_a_b_3_c");
        socket.deadline = Duration::from_millis(30);
        socket.delete(made.clone(), "w_a_b_0_c").unwrap_err();
        socket.deadline = Duration::from_secs(30);
        let (kept, why) = socket.delete(made.clone(), "w_a_b_0_c").unwrap_err();
        assert!(why.contains("queue is full"), "{why}");
        assert!(kept.is_some(), "taken for gone while it runs");
        assert!(book.units.lock().unwrap().contains("w_a_b_0_c"));
        while !book.units.lock().unwrap().contains("w_a_b_3_c") {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(socket.delete(made, "w_a_b_0_c").is_ok());
        assert!(!book.units.lock().unwrap().contains("w_a_b_0_c"));
    });
}

/// A kill goes by another lane than a delete: a unit that is in its hand is not one that is gone.
#[test]
fn a_unit_in_another_lanes_hand_is_not_gone() {
    let (book, state) = book("hand-delete");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let hands = Fake {
        took: Some(Duration::from_millis(300)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    over_lanes(&root, |socket| {
        let (image, unit) = (&lying(DIGEST), &plain());
        let id = "w_a_b_0_c";
        let (out, err) = (written(), written());
        let made = socket
            .create(Create {
                id,
                image,
                unit,
                out,
                err,
            })
            .unwrap();
        root.hands.fail("kill_late", true);
        std::thread::scope(|scope| {
            let mut other = made.clone();
            let killed = scope.spawn(move || socket.kill(&mut other, id));
            while !root.hands.reached().contains(&"kill") {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                socket.delete(made, id).map_err(|(kept, why)| (kept.is_some(), why)),
                Ok(())
            );
            assert_eq!(killed.join().unwrap(), Ok(()));
        });
        // (One kill's hand is waited for; and where it lasts, the answer is that the unit is there.)
        let (out, err) = (written(), written());
        let made = socket
            .create(Create {
                id,
                image,
                unit,
                out,
                err,
            })
            .unwrap();
        root.hands.fail("kill_long", true);
        std::thread::scope(|scope| {
            let mut other = made.clone();
            let killed = scope.spawn(move || socket.kill(&mut other, id));
            while root.hands.reached().iter().filter(|call| **call == "kill").count() < 2 {
                std::thread::sleep(Duration::from_millis(1));
            }
            let (kept, why) = socket.delete(made, id).unwrap_err();
            assert!(kept.is_some() && why.contains("another call's hand"), "{why}");
            assert_eq!(killed.join().unwrap(), Ok(()));
        });
    });
}
/// A big volume whose owner changes is walked for minutes: by a call of its own, beside which other units
/// are made, and never twice.
#[test]
fn a_big_volume_is_given_beside_the_other_units_and_before_its_own_is_made() {
    let (book, state) = book("long-give");
    let state = state.canonicalize().unwrap();
    stored(&state, DIGEST);
    let data = on_disk(state.join("volumes/shop/data"));
    let hands = Fake {
        took: Some(Duration::from_millis(600)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    root.hands.fail("gives_long", true);
    over_lanes(&root, |socket| {
        let create = |id: &str, mounts: Vec<Mount>| {
            let (image, unit) = (&lying(DIGEST), &Unit { mounts, ..plain() });
            let (out, err) = (written(), written());
            socket
                .create(Create {
                    id,
                    image,
                    unit,
                    out,
                    err,
                })
                .map(drop)
        };
        let big = Mount {
            give: true,
            ..mount(&data, "/data")
        };
        std::thread::scope(|scope| {
            let long = scope.spawn(|| create("w_a_b_0_c", vec![big]));
            while !root.hands.reached().contains(&"give") {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(create("w_a_b_1_c", Vec::new()), Ok(()));
            assert!(!long.is_finished(), "the other unit waited for the volume");
            assert_eq!(long.join().unwrap(), Ok(()));
        });
        // What may not be made is given nothing either.
        let pki = on_disk(state.join("pki"));
        let theirs = Mount {
            give: true,
            ..mount(&pki, "/data")
        };
        assert!(create("w_a_b_2_c", vec![theirs]).is_err());
    });
    assert_eq!(root.hands.reached(), ["give", "create", "create", "create_held"]);
}

/// A probe's time runs while it waits: it does not wait for a container that is being made.
#[test]
fn a_program_is_run_in_a_container_while_another_is_made() {
    let (book, state) = book("enter-lane");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let hands = Fake {
        took: Some(Duration::from_millis(600)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    root.hands.fail("create_late", true);
    over_lanes(&root, |socket| {
        std::thread::scope(|scope| {
            let made = scope.spawn(|| {
                let (image, unit) = (&lying(DIGEST), &plain());
                let (id, out, err) = ("w_a_b_0_c", written(), written());
                socket
                    .create(Create {
                        id,
                        image,
                        unit,
                        out,
                        err,
                    })
                    .map(drop)
            });
            while root.hands.reached().is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
            // (These hands enter nothing: that it is answered at all is what is asked here.)
            let enter = more(More::Enter {
                id: "w_a_b_1_c".into(),
                argv: vec!["true".into()],
                options: kith_runtime::Options::default(),
            });
            assert!(socket.request(enter).is_err());
            assert!(!made.is_finished(), "it waited for the container that is being made");
            assert_eq!(made.join().unwrap(), Ok(()));
        });
    });
}

/// The process of a unit that is in a lane's hand is in no list, and its end is not for the one that
/// collects what nobody waits for.
#[test]
fn nothing_is_collected_as_nobodys_while_a_unit_is_in_hand() {
    let units = socket::Units::<String>::default();
    let (one, other) = (units.in_hand(), units.in_hand());
    assert!(units.still().is_none());
    drop(one);
    assert!(units.still().is_none());
    drop(other);
    assert!(units.still().is_some());

    // And each call that takes or makes one has it in hand.
    let (book, state) = book("in-hand");
    stored(&state.canonicalize().unwrap(), DIGEST);
    let hands = Fake {
        took: Some(Duration::from_millis(300)),
        ..Fake::default()
    };
    let root = Direct::with(hands, &book).under(policy(""));
    root.hands.fail("create_late", true);
    let units = socket::Units::default();
    let (socket, end) = Socket::pair(Duration::from_secs(30)).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| socket::serve_units(&root, end, &confined(), &units));
        let making = scope.spawn(move || {
            let (image, unit) = (&lying(DIGEST), &plain());
            let (id, out, err) = ("w_a_b_0_c", written(), written());
            socket
                .create(Create {
                    id,
                    image,
                    unit,
                    out,
                    err,
                })
                .map(drop)
        });
        while root.hands.reached().is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(units.still().is_none(), "a unit that is being made is in no list");
        assert_eq!(making.join().unwrap(), Ok(()));
    });
    assert!(units.still().is_some());
}

#[test]
fn what_is_asked_beyond_the_requests_is_refused_by_what_it_says() {
    let own = BTreeSet::from([7443]);
    let check = |ask: More| more::check(&ask, &own).err();
    let open = |address: &str, port| More::Open {
        address: address.parse().unwrap(),
        port,
        proto: Proto::Tcp,
    };
    let at = |replica: &str, container: &str, name: &str| Replica {
        replica: replica.into(),
        container: container.into(),
        name: name.into(),
        memory: false,
    };
    let scratch = |replica: &str, name: &str| More::Scratch {
        replica: replica.into(),
        name: name.into(),
        memory: false,
        private: false,
    };
    let enter = |id: &str, argv: &[&str]| More::Enter {
        id: id.into(),
        argv: argv.iter().map(|word| word.to_string()).collect(),
        options: kith_runtime::Options::default(),
    };
    let many: BTreeSet<String> = (0..9000).map(|n| format!("w_a_b_{n}")).collect();
    for good in [
        open("0.0.0.0", 443),
        More::Files {
            at: at("w_a_b_0", "c", "map"),
            mode: 0o644,
        },
        More::File {
            at: at("w_a_b_0", "c", "map"),
            path: "nginx/site.conf".into(),
        },
        scratch("w_a_b_0", "tmp"),
        enter("w_a_b_0_c", &["sh"]),
        More::Clock { us: 1, rtc: true },
        More::Nvidia {
            address: "0000:01:00.0".into(),
        },
        More::Volume(place("shop", "data", "a/b")),
    ] {
        assert_eq!(check(good.clone()), None, "{good:?}");
    }
    for bad in [
        More::Nvidia {
            address: "../../../x".into(),
        },
        // A port kithd serves on, no port, and what is no address of a machine.
        open("0.0.0.0", 7443),
        open("0.0.0.0", OWN_PORTS[0]),
        open("0.0.0.0", 0),
        open("224.0.0.1", 443),
        // Names that are paths.
        More::Files {
            at: at("../..", "c", "map"),
            mode: 0o644,
        },
        More::Files {
            at: at("w_a_b_0", "..", "map"),
            mode: 0o644,
        },
        More::Files {
            at: at("w_a_b_0", "c", "a/b"),
            mode: 0o644,
        },
        More::Files {
            at: at("w_a_b_0", "c", "map"),
            mode: 0o4755,
        },
        More::File {
            at: at("w_a_b_0", "c", "map"),
            path: "../../../pki/mesh.key".into(),
        },
        More::File {
            at: at("w_a_b_0", "c", "map"),
            path: "/etc/shadow".into(),
        },
        scratch("..", "tmp"),
        scratch("w_a_b_0", ".."),
        More::Aside {
            pod: "../..".into(),
            sweep: true,
        },
        More::Project {
            pod: "a/b".into(),
            limit: None,
        },
        More::Volume(place("..", "data", "")),
        More::Volume(place("shop", "data", "../../other")),
        More::PodBack {
            unit: "w_a_b_0_c".into(),
            pod: "../x".into(),
            owner: String::new(),
            egress: None,
        },
        More::Tell(Tell::Node {
            prefix: Ipv6Addr::LOCALHOST,
            name: "a/b".into(),
        }),
        enter("../x", &["sh"]),
        enter("w_a_b_0_c", &[]),
        enter("w_a_b_0_c", &["a\0b"]),
        More::Clock { us: 0, rtc: false },
        More::PodsKeep { pods: many.clone() },
        More::ReplicasKeep { replicas: many },
    ] {
        assert!(check(bad.clone()).is_some(), "not refused: {bad:?}");
    }
}

#[test]
fn the_files_of_a_replica_are_written_by_the_root_part_under_the_names_asked() {
    let (book, state) = book("more-files");
    let state = state.canonicalize().unwrap();
    let held = Held3::default();
    let root = held.root(&book);
    let at = |replica: &str| Replica {
        replica: replica.into(),
        container: "c".into(),
        name: "map".into(),
        memory: false,
    };
    over_socket(&root, &confined(), |socket| {
        let map = BTreeMap::from([("site.conf".to_string(), "listen 80;\n".to_string())]);
        let files = || vec![more::carried(&map).unwrap()];
        let write = |replica: &str, files| {
            told(
                &socket,
                More::Files {
                    at: at(replica),
                    mode: 0o640,
                },
                files,
            )
        };
        let Ok(Said::Path(dir)) = write("w_a_b_0", files()) else {
            panic!("not written")
        };
        assert_eq!(dir, state.join("replicas/w_a_b_0/files/c/map"));
        assert_eq!(std::fs::read_to_string(dir.join("site.conf")).unwrap(), "listen 80;\n");
        let one = More::File {
            at: at("w_a_b_0"),
            path: "site.conf".into(),
        };
        let Ok(Said::Path(one)) = told(&socket, one, Vec::new()) else {
            panic!("not one file")
        };
        assert_eq!(std::fs::read_to_string(one).unwrap(), "listen 80;\n");
        // A file that climbs is refused where it is written too: its name came beside the request.
        let climbs = BTreeMap::from([("../../up".to_string(), String::new())]);
        assert!(write("w_a_b_0", vec![more::carried(&climbs).unwrap()]).is_err());
        assert!(!state.join("replicas/w_a_b_0/files/up").exists());
        // None beside it, one too many, and one that would never end.
        assert!(write("w_a_b_0", Vec::new()).is_err());
        assert!(write("w_a_b_0", [files(), files()].into_iter().flatten().collect()).is_err());
        let (read, _write) = std::io::pipe().unwrap();
        assert!(write("w_a_b_0", vec![File::from(OwnedFd::from(read))]).is_err());

        // Those not named go, and those named stay.
        assert!(write("w_a_b_1", files()).is_ok());
        let keep = |ids: &[&str]| More::ReplicasKeep {
            replicas: ids.iter().map(|id| id.to_string()).collect(),
        };
        assert!(matches!(
            told(&socket, keep(&["w_a_b_1"]), Vec::new()),
            Ok(Said::Yes(true))
        ));
        assert!(matches!(
            told(&socket, More::RemoveGone, Vec::new()),
            Ok(Said::Yes(false))
        ));
        assert!(!state.join("replicas/w_a_b_0").exists() && state.join("replicas/w_a_b_1").exists());
    });
    assert!(book.crossed(Kind::More) > 0);
}

/// A Secret's files and scratch in memory, asked of the root part: in the folder of its own state directory
/// (T-1842), of which it has the lock; none where another kithd has that; and cleared there as on the disk.
#[test]
fn what_is_in_memory_is_made_by_the_root_part_in_the_folder_it_has() {
    let (book, state) = book("more-memory");
    let state = state.canonicalize().unwrap();
    /// Takes back what the test made in this machine's memory, however it ends.
    struct Ends<'a>(&'a Path);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            crate::memory::end(self.0);
        }
    }
    let _ends = Ends(&state);
    if crate::memory::made(&state).is_err() {
        return eprintln!("no directory in memory on this machine: not checked here");
    }
    let folder = crate::memory::dir(&state).unwrap();
    let held = Held3::default();
    let root = held.root(&book);
    over_socket(&root, &confined(), |socket| {
        let map = BTreeMap::from([("key".to_string(), "of this state".to_string())]);
        let write = || {
            let at = Replica {
                replica: "w_a_b_0".into(),
                container: "c".into(),
                name: "0".into(),
                memory: true,
            };
            told(
                &socket,
                More::Files { at, mode: 0o444 },
                vec![more::carried(&map).unwrap()],
            )
        };
        let Ok(Said::Path(dir)) = write() else {
            panic!("not written")
        };
        assert_eq!(dir, folder.join("replicas/w_a_b_0/files/c/0"));
        assert_eq!(std::fs::read_to_string(dir.join("key")).unwrap(), "of this state");
        let scratch = More::Scratch {
            replica: "w_a_b_0".into(),
            name: "tmp".into(),
            memory: true,
            private: false,
        };
        let Ok(Said::Path(made)) = told(&socket, scratch, Vec::new()) else {
            panic!("no scratch")
        };
        assert_eq!(made, folder.join("replicas/w_a_b_0/scratch/tmp"));
        let none = More::ReplicasKeep {
            replicas: Default::default(),
        };
        assert!(matches!(told(&socket, none, Vec::new()), Ok(Said::Yes(true))));
        assert!(matches!(
            told(&socket, More::RemoveGone, Vec::new()),
            Ok(Said::Yes(false))
        ));
        assert!(!folder.join("replicas/w_a_b_0").exists());
        // Another kithd has the folder of a state directory at this path: nothing is written into it.
        crate::memory::end(&state);
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let theirs = File::create(folder.join("lock")).unwrap();
        theirs.try_lock().unwrap();
        let why = write().unwrap_err();
        assert!(why.contains("another kithd runs on this state directory"), "{why}");
        assert!(!folder.join("replicas").exists());
        drop(theirs);
        assert!(write().is_ok());
    });
}

#[test]
fn a_root_part_that_is_no_process_of_its_own_does_none_of_it() {
    let (book, _state) = book("more-whole");
    let pods = Mutex::default();
    let today = Today {
        pods: Some(&pods),
        runtime: None,
        units: None,
        rest: None,
    };
    let root = Direct::with(today, &book).under(policy(""));
    let why = root.request(more(More::RemoveGone)).unwrap_err();
    assert!(why.contains("no process of its own"), "{why}");
}

#[test]
fn an_entered_program_is_only_of_a_unit_made_here_and_a_token_nobody_has_is_nothing() {
    let (book, _state) = book("more-enter");
    let (tell, _told) = std::sync::mpsc::channel();
    let held = Held3 {
        rest: Rest::new(BTreeSet::new(), "kith0".into(), tell),
        ..Held3::default()
    };
    let root = held.root(&book);
    over_socket(&root, &confined(), |socket| {
        let enter = More::Enter {
            id: "w_a_b_9_c".into(),
            argv: vec!["sh".into()],
            options: kith_runtime::Options::default(),
        };
        let why = told(&socket, enter, Vec::new()).unwrap_err();
        assert!(why.contains("not a unit made here"), "{why}");
        for how in [Leave::Hangup, Leave::End, Leave::Gone] {
            let gone = told(&socket, More::Entered { token: 7, how }, Vec::new());
            assert!(matches!(gone, Ok(Said::Done)), "{gone:?}");
        }
    });
    assert!(held.rest.entered.lock().unwrap().is_empty());
}

#[test]
fn a_pods_network_on_the_mesh_is_this_nodes_own_and_told_once() {
    let rest = Rest::default();
    let prefix: Ipv6Addr = "fd12:3456:789a::".parse().unwrap();
    let ours = kith_mesh::node_net(prefix, "desk");
    // Told of no node, it makes none on the mesh.
    assert!(rest.own_pod(Some(ours), false).is_err());
    assert!(rest.own_pod(None, false).is_ok());
    let (book, _state) = book("own-pod");
    let held = Held3 {
        rest,
        ..Held3::default()
    };
    let root = held.root(&book);
    let node = |name: &str| {
        more(More::Tell(Tell::Node {
            prefix,
            name: name.into(),
        }))
    };
    assert!(root.request(node("desk")).is_ok());
    assert!(root.request(node("desk")).is_ok());
    let why = root.request(node("other")).unwrap_err();
    assert!(why.contains("desk"), "{why}");
    let rest = &held.rest;
    assert!(rest.own_pod(Some(ours), false).is_ok());
    let another = kith_mesh::node_net(prefix, "other");
    assert!(
        rest.own_pod(Some(another), false)
            .unwrap_err()
            .contains("not this node's")
    );
    assert!(rest.own_pod(Some(ours), true).unwrap_err().contains("--split"));
}

#[test]
fn a_node_started_without_people_makes_no_device_for_them() {
    let (book, _state) = book("no-people");
    let held = Held3::default();
    let root = held.root(&book);
    let up = More::PeopleUp {
        mesh: "fd12:3456:789a::".parse().unwrap(),
        people: "fd98:7654:3210::".parse().unwrap(),
        name: "desk".into(),
    };
    assert!(root.request(more(up)).unwrap_err().contains("without --people"));
    assert!(
        root.request(more(More::PeopleGone))
            .unwrap_err()
            .contains("without --people")
    );
    assert!(root.request(more(More::People)).is_err(), "it comes with what is asked");
}

/// `--people` on a node with no pod has the guard and the forwarding made, and before the people's table:
/// whether the root part is asked for the device, or the one process makes it.
#[test]
fn people_on_a_node_with_no_pod_have_the_guard_and_forwarding_first_in_both_modes() {
    let (book, state) = book("people-no-pod");
    std::fs::create_dir_all(state.join("pki")).unwrap();
    let (mesh, people) = crate::levels::tests::ids();
    // Two processes. (No table is made here, so what is made before it is all there is.)
    let mut held = Held3 {
        pods: Mutex::new(crate::pods::laid_pods()),
        ..Held3::default()
    };
    held.rest.people = Some(Mutex::new(crate::levels::tests::no_table()));
    let up = |people| {
        more(More::PeopleUp {
            mesh,
            people,
            name: "desk".into(),
        })
    };
    let root = held.root(&book);
    let laid = || held.pods.lock().unwrap().laid();
    assert!(root.request(up(mesh)).is_err(), "no range of the people's");
    assert_eq!(laid(), 0, "refused: this node passes nothing on for it");
    let why = root.request(up(people)).unwrap_err();
    assert!(why.contains("no table"), "{why}");
    assert_eq!(laid(), 2, "before the table, and again after it");
    let no_guard = || Err(std::io::Error::other("no guard"));
    let why = crate::levels::tests::no_table()
        .up(&state, (mesh, people), no_guard)
        .unwrap_err();
    assert_eq!(why, "no guard");
    // One process.
    let mut pods = crate::pods::laid_pods();
    let forward = || pods.pass_on().and(Err(std::io::Error::other("no further")));
    let why = crate::people::up(&state, 51821, "kith0", people, forward).unwrap_err();
    assert_eq!((why.to_string().as_str(), pods.laid()), ("no further", 1));
}

/// The keeper of the lock record behind the socket: every answer it has, as the bytes that cross.
#[test]
fn no_reply_of_the_root_part_carries_the_states_key_or_the_records_secret() {
    use crate::crypt::lock::tests::{all_asked, has_none, keeper};
    let (book, _state) = book("lock-crosses");
    let (keeper, secrets, _dir) = keeper();
    let asked = all_asked(&keeper);
    let mut held = Held3::default();
    held.rest.lock = Some(Mutex::new(keeper));
    let root = held.root(&book);
    serving(&root, &confined(), |end| {
        let end = raw(end);
        for (at, ask) in asked.into_iter().enumerate() {
            raw_ask(&end, at as u64, &as_call(more(More::Lock(ask))), &[]);
            let mut back = vec![0; 256 << 10];
            let (n, fds) = kith_dm_sys::recv_fds(end.as_fd(), &mut back, 4).unwrap();
            assert!(fds.is_empty());
            has_none(&back[..n], &secrets);
            let back: Value = serde_json::from_slice(&back[..n]).unwrap();
            assert!(back["said"]["Ok"]["More"][0]["Locked"] != Value::Null, "{back}");
        }
    });
    // A node whose state is not encrypted has no keeper to ask.
    let plain = Held3::default();
    let why = plain
        .root(&book)
        .request(more(More::Lock(crate::crypt::Lock::Recovery)));
    assert!(why.unwrap_err().contains("not encrypted"));
}

/// Played as a serving part that was taken: the next key of the mesh is one it knows, put where the root
/// part had its own, by a file it may write and did not make, or by one of root's. The mesh does not go over
/// to it, and what is so put under the name of the mesh's key is not read for it.
#[test]
fn a_taken_peer_does_not_choose_the_meshs_key() {
    use std::os::unix::fs::PermissionsExt;
    let (book, state) = book("chosen-key");
    let holding = Held3::default();
    let root = holding.root(&book);
    let mode = |path: &Path, mode: u32| std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    let pki = on_disk(state.join("pki"));
    mode(&pki, 0o1770);
    let (key, next) = (pki.join("mesh.key"), pki.join("mesh.next"));
    let known = "ab".repeat(32);
    let use_it = || {
        for step in [KeyStep::Use, KeyStep::Commit] {
            let why = root.hands.mesh_key(step, &key).unwrap_err();
            assert!(why.contains("made no key"), "{why}");
        }
        [crate::mesh::read_key(&next).unwrap_err().to_string()]
    };
    // The lock of the images, which is root's and of the peer's group, by a second name.
    let lock = on_disk(state.join("runtime/images")).join(".lock");
    std::fs::write(&lock, &known).unwrap();
    mode(&lock, 0o660);
    std::fs::hard_link(&lock, &next).unwrap();
    for why in use_it() {
        assert!(why.contains("not root's alone"), "{why}");
    }
    // The same once it has no other name; and one whose mode says nothing, by its second name.
    std::fs::remove_file(&lock).unwrap();
    assert!(use_it().iter().all(|why| why.contains("not root's alone")));
    std::fs::remove_file(&next).unwrap();
    std::fs::write(&next, &known).unwrap();
    mode(&next, 0o600);
    std::fs::hard_link(&next, state.join("raft")).unwrap();
    assert!(use_it().iter().all(|why| why.contains("not root's alone")));
    std::fs::remove_file(state.join("raft")).unwrap();
    // A container's log moved there, as the runtime leaves it: its user's, and the peer's group's to write.
    std::fs::remove_file(&next).unwrap();
    let log = on_disk(state.join("logs")).join("w_a_b_0_c.out");
    std::fs::write(&log, &known).unwrap();
    mode(&log, 0o660);
    std::fs::rename(&log, &next).unwrap();
    assert!(use_it().iter().all(|why| why.contains("not root's alone")));
    // A link, and a pipe that would be waited on.
    std::fs::remove_file(&next).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &next).unwrap();
    use_it();
    std::fs::remove_file(&next).unwrap();
    nix::unistd::mkfifo(&next, nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(use_it().iter().all(|why| why.contains("not root's alone")));
    std::fs::remove_file(&next).unwrap();
    // A file of root's that nobody else may write, moved there by the one name it has left: read as root's, and
    // still no key that this root part made.
    std::fs::write(&next, &known).unwrap();
    mode(&next, 0o644);
    assert!(crate::mesh::read_key(&next).is_ok());
    for step in [KeyStep::Use, KeyStep::Commit] {
        assert!(root.hands.mesh_key(step, &key).unwrap_err().contains("made no key"));
    }
    assert!(!key.exists());
}

//! A delete does not block on an init that cannot end yet: while a tenant it left is a zombie in its
//! pid namespace, the init waits for that zombie to be taken, and what takes it (kithd's
//! `reap_orphans`, run after the delete) must not be needed for the delete to return. In a process of
//! its own (this file), since a reaper in another test takes the children of this one early.

use kith_runtime::{Image, Runtime, Unit, enter, reap_orphans};
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

#[test]
fn delete_does_not_wait_for_an_init_held_by_a_tenants_zombie() {
    if kith_runtime::skip_without_cgroup() {
        return;
    }
    let root = std::env::temp_dir().join(format!("kith-enter-del-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let runtime = Runtime::new(root.join("runtime")).unwrap();
    host_rootfs(&root.join("rootfs"), &["sleep", "true"]);
    let image = Image {
        rootfs: root.join("rootfs"),
        entrypoint: vec!["/bin/sleep".into(), "300".into()],
        ..Image::default()
    };
    let (out, err) = (
        File::create(root.join("out")).unwrap(),
        File::create(root.join("err")).unwrap(),
    );
    let mut handle = match runtime.create("enterdel1", &image, &Unit::default(), out, err) {
        Err(e) if e.to_string().contains("cgroup error") => {
            let _ = fs::remove_dir_all(&root);
            return kith_runtime::skip_note(&format!("this host's cgroup takes no container ({e})"));
        }
        made => made.unwrap(),
    };
    handle.start().unwrap();
    // Wait for exec before entering. Until then the init's namespaces can still
    // be inaccessible, especially on a busy runner.
    let until = Instant::now() + Duration::from_secs(10);
    while !fs::read_link(format!("/proc/{}/exe", handle.pid())).is_ok_and(|exe| exe.ends_with("sleep"))
        && Instant::now() < until
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    // A tenant that ended, with no one to take its status: a zombie of the init's pid namespace.
    let tenant = enter(&root.join("runtime"), "enterdel1", &["/bin/true".into()]).unwrap();
    let pid = tenant.pid();
    let zombie = || {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| stat.rsplit(')').next().is_some_and(|r| r.trim_start().starts_with('Z')))
    };
    // The tenant has ended in well under a second on a loaded host; 10 s is the bound for it to show.
    let until = Instant::now() + Duration::from_secs(10);
    while !zombie() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(zombie(), "the tenant ended and is waiting to be taken");
    drop(tenant);
    let (done, said) = std::sync::mpsc::channel();
    let deleting = std::thread::spawn(move || done.send(handle.delete().is_ok()));
    // The delete returns on its own: its wait for the init is bounded by `finish`, a second at most. The
    // 60 s here is for a loaded host's scheduling and cgroup removal, and is not a wait that is endless.
    let finished = said.recv_timeout(Duration::from_secs(60));
    // (What kithd's reaper does next: the init ends once the zombie is taken.)
    let until = Instant::now() + Duration::from_secs(120);
    while !deleting.is_finished() && Instant::now() < until {
        reap_orphans(&[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    reap_orphans(&[]);
    let _ = fs::remove_dir_all(&root);
    assert!(
        finished.is_ok(),
        "the delete waited for an init that the reaper after it was to free"
    );
}

/// A rootfs of this host's own programs: each of `bins` under `/bin`, and the libraries `ldd` names for
/// it at the same paths.
fn host_rootfs(rootfs: &Path, bins: &[&str]) {
    for dir in [
        "dev", "etc", "proc", "run", "sys", "tmp", "bin", "lib", "lib64", "usr/lib",
    ] {
        fs::create_dir_all(rootfs.join(dir)).unwrap();
    }
    for bin in bins {
        let from = Path::new("/usr/bin").join(bin);
        fs::copy(&from, rootfs.join("bin").join(bin)).unwrap();
        let listed = Command::new("ldd").arg(&from).output().unwrap();
        for lib in String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter_map(|line| line.split_whitespace().find(|word| word.starts_with('/')))
        {
            let to = rootfs.join(lib.trim_start_matches('/'));
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            let _ = fs::copy(lib, to);
        }
    }
}

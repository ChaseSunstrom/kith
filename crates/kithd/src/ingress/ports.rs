//! Who listens on ports 443 and 80 of a node with `--ingress`. The ingress takes them on every
//! address, and the proxy of the Services (`services::run`) would take them on the Services' own:
//! a listener on one address leaves no room for one on all of them, so the two agree here on who has
//! them. Another process may have one as well, for a moment or for good: the ingress then goes without,
//! the proxy serves the Services' ports as on any other node, and the ingress tries again.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long the ingress waits before it tries again for ports it could not have.
pub(super) const AGAIN: Duration = Duration::from_secs(30);
/// How long it waits for the proxy to let go of them (a round of the proxy's, which a slow store write
/// may hold up), and after that for the proxy's threads to drop their last handles.
const LET_GO: Duration = Duration::from_secs(10);
const DROPPED: Duration = Duration::from_secs(2);

/// The two ports, and who has them.
pub struct Ports {
    /// HTTPS and HTTP (a test has two others).
    at: [u16; 2],
    /// Whether the ingress has them, or is about to take them: the proxy listens on neither then.
    ingress: watch::Sender<bool>,
    /// Where the proxy listens on them.
    proxy: watch::Sender<BTreeSet<SocketAddr>>,
    /// Why the ingress has not got them, while it tries: said in this node's status (`serves.waiting`).
    waiting: watch::Sender<Option<String>>,
}

impl Ports {
    /// Ports 443 and 80, the ingress's from the start where this node has one.
    pub fn new(ingress: bool) -> Ports {
        Ports::of([443, 80], ingress)
    }

    pub(super) fn of(at: [u16; 2], ingress: bool) -> Ports {
        Ports {
            at,
            ingress: watch::Sender::new(ingress),
            proxy: watch::Sender::default(),
            waiting: watch::Sender::default(),
        }
    }

    /// Whether the ingress has the ports, and each change of that.
    pub fn ingress(&self) -> watch::Receiver<bool> {
        self.ingress.subscribe()
    }

    /// Why the ingress waits for its ports, and each change of that.
    pub fn waiting(&self) -> watch::Receiver<Option<String>> {
        self.waiting.subscribe()
    }

    /// The ingress is about to take the ports: the proxy is to let them go.
    pub fn ask(&self) {
        self.ingress.send_replace(true);
    }

    /// The ingress is gone, or goes without: the ports are the proxy's.
    pub fn give(&self) {
        self.ingress.send_if_modified(std::mem::take);
    }

    /// What the proxy listens on now, of all its keys: the ingress waits until none is one of its ports.
    pub fn proxy_has<'a>(&self, keys: impl Iterator<Item = &'a (IpAddr, u16)>) {
        let ours = keys.filter(|(_, port)| self.at.contains(port));
        let now: BTreeSet<SocketAddr> = ours.map(|(at, port)| SocketAddr::new(*at, *port)).collect();
        self.proxy.send_if_modified(|had| {
            let moved = *had != now;
            *had = now;
            moved
        });
    }

    /// Listens on both ports of every address, or on neither.
    pub(super) async fn bind(&self) -> std::io::Result<[TcpListener; 2]> {
        let listen = async |port: u16| {
            let bound = TcpListener::bind(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)).await;
            bound.map_err(|e| std::io::Error::new(e.kind(), format!("port {port}: {e}")))
        };
        Ok([listen(self.at[0]).await?, listen(self.at[1]).await?])
    }

    /// The ingress goes without its ports for now, because of `why`: said once for each reason.
    pub(super) fn wait(&self, why: String) {
        self.give();
        if self.waiting.borrow().as_ref() != Some(&why) {
            eprintln!(
                "kithd: no ingress yet: {why} (tried again every {} s; binding ports under 1024 takes CAP_NET_BIND_SERVICE)",
                AGAIN.as_secs()
            );
            self.waiting.send_replace(Some(why));
        }
    }

    /// Tries for the ports every `again`, until they are had.
    pub(super) async fn take(&self, again: Duration) -> [TcpListener; 2] {
        loop {
            tokio::time::sleep(again).await;
            // (While another process has one, the proxy is not asked to let go: each time it does, the
            // Services' ports are closed for a moment, for nothing.)
            if let Some(at) = self.others() {
                self.wait(format!("port {}: another process listens on {at}", at.port()));
                continue;
            }
            // (Nor where this process may not bind them at all, which its letting go does not change.)
            match self.bind().await {
                Ok(listeners) => return self.had(listeners),
                Err(e) if e.kind() != std::io::ErrorKind::AddrInUse => {
                    self.wait(e.to_string());
                    continue;
                }
                Err(_) => {}
            }
            self.ask();
            let mut proxy = self.proxy.subscribe();
            let _ = tokio::time::timeout(LET_GO, proxy.wait_for(BTreeSet::is_empty)).await;
            let until = Instant::now() + DROPPED;
            loop {
                match self.bind().await {
                    Ok(listeners) => return self.had(listeners),
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < until => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(e) => {
                        self.wait(e.to_string());
                        break;
                    }
                }
            }
        }
    }

    /// The ingress has its ports: the proxy listens on neither from now on, and nothing is waited for.
    fn had(&self, listeners: [TcpListener; 2]) -> [TcpListener; 2] {
        self.ask();
        self.waiting.send_replace(None);
        listeners
    }

    /// Where a listener that is not the proxy's keeps the ingress from one of the ports, if one does.
    /// (Where the kernel's table cannot be read, none is known of, and binding says it.)
    fn others(&self) -> Option<SocketAddr> {
        let proxy = self.proxy.borrow().clone();
        ["/proc/net/tcp6", "/proc/net/tcp"]
            .iter()
            .filter_map(|table| std::fs::read_to_string(table).ok())
            .flat_map(|table| listeners(&table))
            .find(|at| self.at.contains(&at.port()) && !proxy.contains(at))
    }
}

/// The addresses listened on in a table of the kernel's (`/proc/net/tcp` or `tcp6`): each line is a
/// socket, with its own address second (each word of it in the machine's order, in hex) and its state
/// fourth (`0A`: it listens).
fn listeners(table: &str) -> Vec<SocketAddr> {
    let one = |line: &str| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (own, state) = (fields.next()?, fields.nth(1)?);
        let (address, port) = own.split_once(':').filter(|_| state == "0A")?;
        let word = |at: usize| {
            Some(
                u32::from_str_radix(address.get(at * 8..at * 8 + 8)?, 16)
                    .ok()?
                    .to_ne_bytes(),
            )
        };
        let address = match address.len() {
            8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
            32 => {
                let mut octets = [0; 16];
                for (at, part) in octets.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                    *part = word(at)?;
                }
                IpAddr::from(octets)
            }
            _ => return None,
        };
        Some(SocketAddr::new(address, u16::from_str_radix(port, 16).ok()?))
    };
    table.lines().filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const SOON: Duration = Duration::from_millis(20);

    /// Two ports nothing listens on, on any address.
    async fn free() -> [u16; 2] {
        let one = TcpListener::bind("[::]:0").await.unwrap();
        let two = TcpListener::bind("[::]:0").await.unwrap();
        [one.local_addr().unwrap().port(), two.local_addr().unwrap().port()]
    }

    /// The kernel's table as it writes it on a little-endian machine: only what listens is taken, and
    /// each address is read in full. The heading, a broken line and a connection are none.
    #[cfg(target_endian = "little")]
    #[test]
    fn listeners_are_read_from_the_kernels_table() {
        let four = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            \x20  0: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n\
            \x20  1: 0100007F:0050 0100007F:A001 01 00000000:00000000 00:00000000 00000000     0        0 2 1\n\
            \x20  2: 0100\n";
        assert_eq!(listeners(four), ["127.0.0.1:443".parse().unwrap()]);
        let six = "   0: 000000FD000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0 0 0\n";
        assert_eq!(listeners(six), ["[fd00::1]:80".parse().unwrap()]);
    }

    /// The proxy says where it listens on the two ports, and on no other.
    #[test]
    fn only_the_proxys_listeners_on_the_two_ports_are_waited_for() {
        let ports = Ports::new(true);
        let at = |port| (IpAddr::from([10, 0, 0, 1]), port);
        ports.proxy_has([at(443), at(8080)].iter());
        assert_eq!(*ports.proxy.borrow(), BTreeSet::from(["10.0.0.1:443".parse().unwrap()]));
        let mut told = ports.proxy.subscribe();
        ports.proxy_has([at(443), at(9090)].iter());
        assert!(
            !told.has_changed().unwrap(),
            "nothing the ingress waits for has changed"
        );
        ports.proxy_has([at(9090)].iter());
        assert!(told.has_changed().unwrap() && told.borrow_and_update().is_empty());
    }

    /// Another process holds a port: the ingress waits, says who, and leaves the proxy its ports. When
    /// that process lets go, the ingress has them by itself.
    #[tokio::test]
    async fn the_ingress_takes_its_ports_once_another_process_lets_go() {
        let at = free().await;
        let other = TcpListener::bind(("127.0.0.1", at[1])).await.unwrap();
        let ports = Arc::new(Ports::of(at, true));
        ports.wait(ports.bind().await.unwrap_err().to_string());
        assert!(!*ports.ingress.borrow(), "the ports are the proxy's meanwhile");
        let mut asked = ports.ingress();
        let mut waiting = ports.waiting();
        let taking = tokio::spawn({
            let ports = ports.clone();
            async move { ports.take(SOON).await }
        });
        let said = format!("port {}: another process listens on 127.0.0.1:{}", at[1], at[1]);
        let told = waiting.wait_for(|why| why.as_ref() == Some(&said));
        tokio::time::timeout(Duration::from_secs(20), told)
            .await
            .expect("it says who has the port")
            .unwrap();
        tokio::time::sleep(5 * SOON).await;
        assert!(
            !asked.has_changed().unwrap(),
            "the proxy is not asked to let go for nothing"
        );
        drop(other);
        let had = tokio::time::timeout(Duration::from_secs(20), taking)
            .await
            .expect("the ports are had once they are free")
            .unwrap();
        assert_eq!(had.map(|listener| listener.local_addr().unwrap().port()), at);
        assert!(*asked.borrow_and_update() && ports.waiting.borrow().is_none());
    }

    /// A process that may not bind the ports at all goes on trying (it may be given the right), and the
    /// proxy is never asked to let go of its own for it.
    #[tokio::test]
    async fn the_proxy_keeps_its_ports_where_the_ingress_may_not_have_them() {
        let ports = Ports::new(false);
        if ports.bind().await.is_ok() {
            eprintln!("skipped: this process may bind ports 443 and 80");
            return;
        }
        let asked = ports.ingress();
        let taken = tokio::time::timeout(10 * SOON, ports.take(SOON)).await;
        assert!(taken.is_err() && ports.waiting.borrow().is_some());
        assert!(
            !asked.has_changed().unwrap(),
            "asked for ports the ingress may not have"
        );
    }

    /// The proxy took the ports at the Services' addresses while the ingress went without: it is asked to
    /// let them go, and its listener is not taken for another process's.
    #[tokio::test]
    async fn the_proxy_lets_go_of_the_ports_before_the_ingress_takes_them() {
        let at = free().await;
        let ports = Arc::new(Ports::of(at, false));
        let service = (IpAddr::from([127, 0, 0, 1]), at[0]);
        let held = TcpListener::bind(service).await.unwrap();
        ports.proxy_has([service].iter());
        let mut asked = ports.ingress();
        let proxy = tokio::spawn({
            let ports = ports.clone();
            async move {
                asked.wait_for(|ingress| *ingress).await.unwrap();
                // (As the proxy's threads: said to be let go, and dropped a moment later.)
                ports.proxy_has([].iter());
                tokio::time::sleep(5 * SOON).await;
                drop(held);
            }
        });
        let had = tokio::time::timeout(Duration::from_secs(20), ports.take(SOON))
            .await
            .expect("the proxy let go");
        assert_eq!(had[0].local_addr().unwrap().port(), at[0]);
        proxy.await.unwrap();
    }
}

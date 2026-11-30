//! The driver: the one place where rnet meets a real clock and a real
//! device. It reads what the device has, lets the stack and the
//! application react, sends what they produced, and sleeps in poll(2)
//! until the next frame or the next timer.

use crate::config::Config;
use crate::dev::{self, DevSpec, Device, NetDev, Rss, RssPorts};
use crate::stack::Stack;
use crate::time::{Duration, Instant, earliest};
use std::io;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Frames taken from the device per wakeup before the stack gets to run
/// its timers and the application gets a turn. At least as many as one
/// flush can write (the TAP's 256 transmit slots): every frame we write
/// makes the kernel's TCP answer into the TAP's queue (txqueuelen, 1000
/// frames), and a smaller batch lets those answers pile up until the
/// kernel drops them (chapter 13, txroom.sh).
pub const RX_BATCH: usize = 256;

/// What the application wants after its turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Wake me when a frame arrives or a stack timer fires.
    Continue,
    /// Also wake me at this time.
    WakeAt(Instant),
    /// Stop the loop.
    Done,
}

/// The real clock, as rnet `Instant`s counted from `Clock::new`.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    start: std::time::Instant,
    wall_start: Duration,
}

impl Default for Clock {
    fn default() -> Clock {
        Clock::new()
    }
}

impl Clock {
    pub fn new() -> Clock {
        Clock {
            start: std::time::Instant::now(),
            wall_start: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        }
    }

    pub fn now(&self) -> Instant {
        let us = self.start.elapsed().as_micros();
        Instant::from_micros(u64::try_from(us).unwrap_or(u64::MAX))
    }

    /// `t` as Unix time with microseconds, the form `tcpdump -tt` prints,
    /// so rnet's trace lines up with a capture.
    pub fn wall(&self, t: Instant) -> String {
        let w = self.wall_start + Duration::from_micros(t.micros());
        format!("{}.{:06}", w.as_secs(), w.subsec_micros())
    }
}

/// Runs `stack` on `dev` until `app` returns `Step::Done`. `app` is called
/// once per wakeup, after the received frames have been handled.
pub fn run<D: Device>(
    dev: &mut D,
    stack: &mut Stack,
    clock: &Clock,
    mut app: impl FnMut(&mut Stack, Instant) -> Step,
) -> io::Result<()> {
    loop {
        let now = clock.now();
        dev.recv(RX_BATCH, &mut |frame, tx| stack.receive(now, frame, tx))?;
        // Received frames first, then what the application says about
        // them, then what goes out.
        print_trace(stack, clock);
        let step = app(stack, now);
        stack.poll(now, dev.tx());
        dev.flush()?;
        print_trace(stack, clock);
        let wake = match step {
            Step::Done => return Ok(()),
            Step::Continue => None,
            Step::WakeAt(t) => Some(t),
        };
        let timeout = earliest(stack.poll_at(), wake)
            .map(|deadline| deadline.since(clock.now()));
        if timeout != Some(Duration::ZERO) {
            dev::wait_readable(dev.as_raw_fd(), timeout)?;
        }
    }
}

/// Prints the stack's trace lines: time, direction, frame.
pub fn print_trace(stack: &mut Stack, clock: &Clock) {
    for l in stack.take_trace() {
        println!("{} {} {}", clock.wall(l.at), l.dir, l.text);
    }
}

/// The options every rnet application takes, with what is left over for
/// the application itself.
#[derive(Debug, Clone)]
pub struct NetArgs {
    /// `tap0`, `tap:NAME` or `xsk:IFACE:QUEUE[:zc|copy]` (dev::DevSpec).
    pub dev: String,
    pub cfg: Config,
    /// Print the ARP cache and the counters at exit (`--stats`).
    pub stats: bool,
    /// Chapter 15: the CPU for each queue's thread (`--cpus 0,1,2,3`).
    pub cpus: Vec<usize>,
    /// Chapter 15: choose local ports by the NIC's RSS hash when there
    /// is more than one queue (`--rss-ports on|off`, on by default).
    pub rss_ports: bool,
    pub rest: Vec<String>,
}

pub const NET_USAGE: &str = "\
  -i, --dev DEV    TAP device NAME or tap:NAME (tap0), or AF_XDP on a
                   NIC queue: xsk:IFACE:QUEUE[:zc|copy] (zc by default);
                   xsk:IFACE:FIRST-LAST: a thread and a stack per queue
  --cpus LIST      pin queue i's thread to the i-th CPU of LIST (0,1,..)
  --rss-ports on|off  connect from ports whose replies come back to our
                   queue (the NIC's RSS key and table; on)
  --ip ADDR        our address (10.0.0.2)
  --prefix LEN     on-link prefix length (24)
  --gw ADDR|none   default gateway (10.0.0.1)
  --mac MAC        our MAC (02:00:00:00:00:02)
  --gw-mac MAC     the gateway's MAC, fixed: no ARP for it (Google Cloud)
  --mtu BYTES      link MTU (1500)
  --seed N         random seed (default: from getrandom)
  -v, -vv, -vvv    trace every frame (-vv: IP fields, -vvv: MACs)
  --stats          print the ARP cache and counters at exit
  --tcp K=V[,K=V]  TCP switches (TcpConfig::apply: isn, mss, rto_min, ...);
                   RNET_TCP in the environment sets them first";

fn value<T: std::str::FromStr>(
    flag: &str,
    v: Option<String>,
) -> Result<T, String> {
    let v = v.ok_or(format!("{flag} needs a value"))?;
    v.parse().map_err(|_| format!("{flag}: bad value {v:?}"))
}

/// Takes rnet's own options out of `args` (without the program name).
pub fn parse_args(
    args: impl IntoIterator<Item = String>,
) -> Result<NetArgs, String> {
    let mut a = NetArgs {
        dev: "tap0".into(),
        cfg: Config::default(),
        stats: false,
        cpus: Vec::new(),
        rss_ports: true,
        rest: Vec::new(),
    };
    // RNET_TCP: switches applied before any --tcp, so that an earlier
    // chapter's script runs every program with the TCP of its chapter
    // (chapter 8's: RNET_TCP=cc=none,sack=off,timestamps=off).
    if let Ok(spec) = std::env::var("RNET_TCP") {
        a.cfg.tcp.apply(&spec)?;
    }
    let (mut seed, mut gw_mac) = (None, None);
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-i" | "--dev" => a.dev = value(&arg, it.next())?,
            "--ip" => a.cfg.ip = value(&arg, it.next())?,
            "--prefix" => a.cfg.prefix_len = value(&arg, it.next())?,
            "--mac" => {
                a.cfg.mac = value(&arg, it.next())
                    .map_err(|_| format!("{arg}: bad MAC"))?
            }
            "--gw-mac" => {
                gw_mac = Some(
                    value(&arg, it.next())
                        .map_err(|_| format!("{arg}: bad MAC"))?,
                )
            }
            "--mtu" => a.cfg.mtu = value(&arg, it.next())?,
            "--seed" => seed = Some(value(&arg, it.next())?),
            "--gw" => {
                let v: String = value(&arg, it.next())?;
                a.cfg.gateway = if v == "none" {
                    None
                } else {
                    Some(v.parse::<Ipv4Addr>().map_err(|_| "--gw: bad")?)
                };
            }
            "-v" => a.cfg.trace = 1,
            "-vv" => a.cfg.trace = 2,
            "-vvv" => a.cfg.trace = 3,
            "--stats" => a.stats = true,
            "--cpus" => {
                let v: String = value(&arg, it.next())?;
                a.cpus = v
                    .split(',')
                    .map(|c| c.parse())
                    .collect::<Result<_, _>>()
                    .map_err(|_| format!("--cpus: bad list {v:?}"))?;
            }
            "--rss-ports" => {
                a.rss_ports = match value::<String>(&arg, it.next())?.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return Err("--rss-ports: on or off".into()),
                }
            }
            "--tcp" => a.cfg.tcp.apply(&value::<String>(&arg, it.next())?)?,
            _ => a.rest.push(arg),
        }
    }
    if a.cfg.prefix_len > 32 || a.cfg.mtu < 576 || a.cfg.mtu > 65535 {
        return Err("--prefix must be 0-32, --mtu 576-65535".into());
    }
    if let Some(mac) = gw_mac {
        let gw = a.cfg.gateway.ok_or("--gw-mac needs a gateway")?;
        a.cfg.arp.static_entries.push((gw, mac));
    }
    a.cfg.seed = match seed {
        Some(s) => s,
        None => dev::random_seed().map_err(|e| e.to_string())?,
    };
    Ok(a)
}

impl NetArgs {
    /// Opens the device `--dev` names and a stack with our config. An
    /// AF_XDP device says what it got (zero-copy or copy) on stdout and,
    /// with `--stats`, prints its ring counters when it is dropped.
    pub fn open(&self) -> io::Result<(NetDev, Stack)> {
        let spec: DevSpec = self
            .dev
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dev = NetDev::open(&spec, self.cfg.mtu, self.stats)?;
        if let Some(d) = dev.describe() {
            println!("{d}");
        }
        Ok((dev, Stack::new(self.cfg.clone())))
    }
}

/// What `--stats` prints: the ARP cache, then the counters that moved.
/// One `print!`, so that the reports of several stacks (chapter 15) do
/// not interleave.
pub fn report(stack: &Stack, now: Instant) {
    use std::fmt::Write;
    let mut o = String::from("arp cache:\n");
    for (ip, mac, left) in stack.arp_entries(now) {
        if left == Duration::MAX {
            let _ = writeln!(o, "  {ip:<15} {mac}  static");
        } else {
            let s = left.as_secs();
            let _ = writeln!(o, "  {ip:<15} {mac}  expires in {s}s");
        }
    }
    o.push_str("counters:\n");
    for line in stack.stats().to_string().lines() {
        let _ = writeln!(o, "  {line}");
    }
    print!("{o}");
}

/// One stack's share of a multi-queue device (chapter 15): its queue,
/// the CPU its thread runs on, and its own copy of the options, with
/// `dev` naming that one queue.
#[derive(Debug, Clone)]
pub struct Lane {
    pub index: usize,
    pub queue: u32,
    pub cpu: Option<usize>,
    pub args: NetArgs,
}

impl NetArgs {
    /// Splits `--dev xsk:IFACE:FIRST-LAST[:MODE]` into one lane per
    /// queue. Anything else is one lane. With more than one queue and
    /// `--rss-ports on`, each lane connects only from ports whose
    /// replies the NIC hashes to its queue, which needs the NIC's RSS
    /// key and table; a driver that does not show them gets a warning,
    /// and its outgoing connections may land on another lane's queue.
    pub fn lanes(&self) -> Result<Vec<Lane>, String> {
        let parts: Vec<&str> = self.dev.split(':').collect();
        let range = match parts.as_slice() {
            ["xsk", _, q, ..] => q.split_once('-'),
            _ => None,
        };
        let Some((first, last)) = range else {
            return Ok(vec![Lane {
                index: 0,
                queue: 0,
                cpu: self.cpus.first().copied(),
                args: self.clone(),
            }]);
        };
        let bad = || format!("--dev {}: bad queue range", self.dev);
        let first: u32 = first.parse().map_err(|_| bad())?;
        let last: u32 = last.parse().map_err(|_| bad())?;
        if first > last || last - first >= 64 {
            return Err(bad());
        }
        let queues: Vec<u32> = (first..=last).collect();
        if !self.cpus.is_empty() && self.cpus.len() != queues.len() {
            return Err("--cpus needs one CPU per queue".into());
        }
        let rss = if self.rss_ports && queues.len() > 1 {
            rss_for(parts[1], &queues)?
        } else {
            None
        };
        let lanes = queues.iter().enumerate().map(|(i, &q)| {
            let mut args = self.clone();
            let mut p = parts.clone();
            let qs = q.to_string();
            p[2] = &qs;
            args.dev = p.join(":");
            // Each stack its own seed: its own ISN secret and port walk.
            args.cfg.seed = self.cfg.seed.wrapping_add(u64::from(q));
            args.cfg.tcp.rss_ports =
                rss.clone().map(|rss| RssPorts { rss, queue: q });
            Lane {
                index: i,
                queue: q,
                cpu: self.cpus.get(i).copied(),
                args,
            }
        });
        Ok(lanes.collect())
    }
}

/// The NIC's RSS settings, if its driver shows them, checked against the
/// queues we serve: a table entry for a queue without a stack would
/// send flows where nobody listens.
fn rss_for(iface: &str, queues: &[u32]) -> Result<Option<Rss>, String> {
    match Rss::read(iface) {
        Ok(rss) => {
            if let Some(q) = rss.table.iter().find(|q| !queues.contains(q)) {
                return Err(format!(
                    "{iface}: the RSS table sends flows to queue {q}, which \
                     has no stack here"
                ));
            }
            println!(
                "rss: {iface} key {} ({} bytes), table of {} entries over \
                 queues {:?}",
                hex(&rss.key),
                rss.key.len(),
                rss.table.len(),
                queues
            );
            Ok(Some(rss))
        }
        Err(e) => {
            println!(
                "rss: {iface} does not show its RSS key ({e}); outgoing \
                 connections may get their replies on another queue"
            );
            Ok(None)
        }
    }
}

fn hex(b: &[u8]) -> String {
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    h.join(":")
}

/// Runs `f` once per lane, each in its own thread pinned to the lane's
/// CPU, and returns what each returned, in lane order. The threads share
/// nothing: each opens its own device and builds its own stack inside
/// `f` (rnet's AF_XDP socket holds its rings behind an `Rc`, so it must
/// be opened in the thread that uses it).
pub fn on_lanes<T: Send>(
    lanes: Vec<Lane>,
    f: impl Fn(&Lane) -> io::Result<T> + Sync,
) -> io::Result<Vec<T>> {
    let f = &f;
    std::thread::scope(|s| {
        let threads: Vec<_> = lanes
            .into_iter()
            .map(|lane| {
                s.spawn(move || {
                    if let Some(cpu) = lane.cpu {
                        dev::pin_to_cpu(cpu)?;
                    }
                    f(&lane)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| {
                t.join()
                    .unwrap_or_else(|_| Err(io::Error::other("lane panicked")))
            })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn a_lane_per_queue() {
        let a = parse_args(args(
            "--dev xsk:ens3:0-3:zc --cpus 0,1,2,3 --rss-ports off --seed 7",
        ))
        .unwrap();
        let lanes = a.lanes().unwrap();
        let devs: Vec<&str> =
            lanes.iter().map(|l| l.args.dev.as_str()).collect();
        assert_eq!(
            devs,
            [
                "xsk:ens3:0:zc",
                "xsk:ens3:1:zc",
                "xsk:ens3:2:zc",
                "xsk:ens3:3:zc"
            ]
        );
        assert_eq!(lanes[3].cpu, Some(3));
        assert_eq!(lanes[3].args.cfg.seed, 10);
        assert!(lanes.iter().all(|l| l.args.cfg.tcp.rss_ports.is_none()));
        let one = parse_args(args("--dev tap0 --seed 1")).unwrap();
        assert_eq!(one.lanes().unwrap().len(), 1);
        let bad = parse_args(args("--dev xsk:e:0-3 --cpus 1 --seed 1"));
        assert!(bad.unwrap().lanes().is_err());
    }

    #[test]
    fn common_flags_and_leftovers() {
        let a = parse_args(args(
            "-c 3 --ip 10.0.0.9 -vv --gw none 10.0.0.1 --seed 5",
        ))
        .unwrap();
        assert_eq!(a.cfg.ip, Ipv4Addr::new(10, 0, 0, 9));
        assert_eq!((a.cfg.trace, a.cfg.gateway, a.cfg.seed), (2, None, 5));
        assert_eq!(a.rest, args("-c 3 10.0.0.1"));
        assert!(parse_args(args("--mtu 100 --seed 1")).is_err());
        assert!(parse_args(args("--ip")).is_err());
        let gcp = "--gw 10.128.0.1 --gw-mac 42:01:0a:80:00:01 --seed 1";
        let a = parse_args(args(gcp)).unwrap();
        let gw = (Ipv4Addr::new(10, 128, 0, 1), "42:01:0a:80:00:01".parse());
        assert_eq!(a.cfg.arp.static_entries, vec![(gw.0, gw.1.unwrap())]);
        assert!(
            parse_args(args("--gw none --gw-mac 42:01:0a:80:00:01")).is_err()
        );
    }
}

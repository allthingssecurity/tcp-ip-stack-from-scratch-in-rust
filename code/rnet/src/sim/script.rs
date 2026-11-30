//! A packetdrill-style script runner (chapter 18). A script plays the
//! peer of one TCP connection: it injects segments (`<`), states the
//! segments the stack under test must answer with (`>`), and makes the
//! socket calls of the stack's application (`listen`, `accept`, `write`,
//! ...), each line at a time relative to the one before. The stack under
//! test is a `Target`: rnet in virtual time here, the Linux kernel on
//! tap0 in `apps/rdrill`. The same file runs against both, so where the
//! two differ the script says on which line and how.
//!
//! ```text
//! %option sack=off            # rnet switches; Linux: sysctls checked
//! 0      listen 8080
//! +0     < S 0:0(0) win 65535 <mss 1460>
//! +0     > S. 0:0(0) ack 1 <mss 1460>
//! +0.01  < . 1:1(0) ack 1 win 65535
//! +0     accept
//! +0     < P. 1:101(100) ack 1 win 65535
//! +0     > . 1:1(0) ack 101
//! ```
//!
//! As in packetdrill, sequence numbers are relative: the peer's to its
//! ISN (`PEER_ISN`), the stack's to the ISN of its first SYN. Times are
//! absolute (`0.1`), after the previous event (`+0.1`), a range (`+0~+1`)
//! or any (`*`), and every one has `tolerance` of slack either way.
//! Fields left out of an expected segment (`win`, the option list) are
//! not checked; `*` matches any value and `a~b` a range.

use crate::arp::{ArpPacket, OP_REPLY, OP_REQUEST};
use crate::buf::FrameQueue;
use crate::config::Config;
use crate::eth::{self, ETHERTYPE_ARP, ETHERTYPE_IPV4, MacAddr};
use crate::ipv4::{Ipv4Header, PROTO_TCP};
use crate::socket::Error;
use crate::stack::Stack;
use crate::tcp::Seq;
use crate::tcp::segment::{
    self, ACK, CWR, ECE, FIN, Header, Options, PSH, RST, SYN, URG,
};
use crate::time::{Duration, Instant};
use crate::{SocketAddrV4, TcpHandle};
use std::collections::VecDeque;
use std::fmt::Write;
use std::net::Ipv4Addr;

/// The stack under test sits where the kernel sits on tap0; the script
/// plays rnet's usual place.
pub const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub const STACK_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
pub const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
pub const PEER_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);
/// The peer's ISN: relative sequence number 0 on the wire.
pub const PEER_ISN: u32 = 1_000_000;

// ---- the script --------------------------------------------------------

/// A value in an expected segment: any, exactly, or a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V {
    Any,
    Is(u32),
    Range(u32, u32),
}

impl V {
    fn matches(self, x: u32) -> bool {
        match self {
            V::Any => true,
            V::Is(v) => v == x,
            V::Range(a, b) => a <= x && x <= b,
        }
    }

    fn value(self) -> Option<u32> {
        match self {
            V::Is(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opt {
    Mss(V),
    Wscale(V),
    SackOk,
    Ts(V, V),
    Sack(Vec<(u32, u32)>),
}

/// A segment line: flags, `seq:end(len)`, and what else it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seg {
    pub flags: u8,
    pub seq: u32,
    pub end: u32,
    pub ack: Option<u32>,
    pub win: Option<V>,
    /// `None`: no option list given (not checked; none sent).
    pub opts: Option<Vec<Opt>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Listen(u16),
    Accept,
    Connect(u16),
    Write(usize),
    Read(usize),
    Shutdown,
    Close,
    Nodelay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Inject(Seg),
    Expect(Seg),
    /// `> data A:B`: data segments covering A..B in order, cut any way,
    /// PSH or not (segment sizes differ between stacks for dull reasons).
    ExpectData(u32, u32),
    /// A socket call; `true`: it must fail (`read 1 = error`).
    Call(Call, bool),
}

/// When a line happens: `base` plus `lo..=hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    Start,
    Prev,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub no: usize,
    pub text: String,
    pub base: Base,
    pub lo: Duration,
    pub hi: Duration,
    pub event: Event,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub lines: Vec<Line>,
    /// `%option` items, `key=value` as `TcpConfig::apply` takes them.
    pub options: Vec<String>,
    pub tolerance: Duration,
}

fn secs(s: &str) -> Result<Duration, String> {
    let s = s.trim_end_matches('s');
    let f: f64 = s.parse().map_err(|_| format!("bad time {s:?}"))?;
    if f < 0.0 {
        return Err(format!("negative time {s:?}"));
    }
    Ok(Duration::from_micros((f * 1e6).round() as u64))
}

/// "10ms", "500us", "0.2s" or "0.2".
pub fn dur(s: &str) -> Result<Duration, String> {
    if let Some(x) = s.strip_suffix("ms") {
        secs(x).map(|d| d / 1000)
    } else if let Some(x) = s.strip_suffix("us") {
        secs(x).map(|d| d / 1_000_000)
    } else {
        secs(s)
    }
}

fn num(s: &str) -> Result<u32, String> {
    s.parse().map_err(|_| format!("bad number {s:?}"))
}

fn value(s: &str) -> Result<V, String> {
    if s == "*" {
        return Ok(V::Any);
    }
    if let Some((a, b)) = s.split_once('~') {
        return Ok(V::Range(num(a)?, num(b)?));
    }
    Ok(V::Is(num(s)?))
}

fn flags(s: &str) -> Result<u8, String> {
    let mut f = 0;
    for c in s.chars() {
        f |= match c {
            'S' => SYN,
            'F' => FIN,
            'R' => RST,
            'P' => PSH,
            '.' => ACK,
            'U' => URG,
            'E' => ECE,
            'W' => CWR,
            _ => return Err(format!("bad flag {c:?} in {s:?}")),
        };
    }
    Ok(f)
}

fn options(s: &str) -> Result<Vec<Opt>, String> {
    let mut v = Vec::new();
    for o in s.split(',').map(str::trim).filter(|o| !o.is_empty()) {
        let w: Vec<&str> = o.split_whitespace().collect();
        match w.as_slice() {
            ["nop"] | ["eol"] => {}
            ["sackOK"] => v.push(Opt::SackOk),
            ["mss", m] => v.push(Opt::Mss(value(m)?)),
            ["wscale", m] => v.push(Opt::Wscale(value(m)?)),
            ["TS", "val", a, "ecr", b] => v.push(Opt::Ts(value(a)?, value(b)?)),
            ["sack", blocks @ ..] => {
                let mut bs = Vec::new();
                for b in blocks {
                    let (l, r) =
                        b.split_once(':').ok_or(format!("bad block {b}"))?;
                    bs.push((num(l)?, num(r)?));
                }
                v.push(Opt::Sack(bs));
            }
            _ => return Err(format!("unknown option {o:?}")),
        }
    }
    Ok(v)
}

fn segment_line(rest: &str) -> Result<Seg, String> {
    let (main, opts) = match rest.split_once('<') {
        Some((m, o)) => {
            let o = o.trim_end().strip_suffix('>').ok_or("no closing >")?;
            (m, Some(options(o)?))
        }
        None => (rest, None),
    };
    let w: Vec<&str> = main.split_whitespace().collect();
    let [fl, range, more @ ..] = w.as_slice() else {
        return Err("a segment needs flags and seq:end(len)".into());
    };
    let (se, len) = range.split_once('(').ok_or("no (len)")?;
    let (s, e) = se.split_once(':').ok_or("no seq:end")?;
    let (seq, end) = (num(s)?, num(e)?);
    let len = num(len.trim_end_matches(')'))?;
    if end.wrapping_sub(seq) != len {
        return Err(format!("{range}: end - seq is not len"));
    }
    let mut seg = Seg {
        flags: flags(fl)?,
        seq,
        end,
        ack: None,
        win: None,
        opts,
    };
    let mut it = more.iter();
    while let Some(k) = it.next() {
        let v = it.next().ok_or(format!("{k} needs a value"))?;
        match *k {
            "ack" => seg.ack = Some(num(v)?),
            "win" => seg.win = Some(value(v)?),
            _ => return Err(format!("unknown field {k}")),
        }
    }
    Ok(seg)
}

fn call(w: &[&str]) -> Result<Call, String> {
    let n = |i: usize| {
        w.get(i)
            .ok_or("missing argument")
            .and_then(|s| s.parse::<usize>().map_err(|_| "bad argument"))
    };
    Ok(match w.first().copied() {
        Some("listen") => Call::Listen(n(1)? as u16),
        Some("accept") => Call::Accept,
        Some("connect") => Call::Connect(n(1)? as u16),
        Some("write") => Call::Write(n(1)?),
        Some("read") => Call::Read(n(1)?),
        Some("shutdown") => Call::Shutdown,
        Some("close") => Call::Close,
        Some("nodelay") => Call::Nodelay,
        _ => return Err(format!("unknown event {:?}", w.join(" "))),
    })
}

impl Script {
    pub fn parse(text: &str) -> Result<Script, String> {
        let mut s = Script {
            lines: Vec::new(),
            options: Vec::new(),
            tolerance: Duration::from_millis(10),
        };
        for (i, raw) in text.lines().enumerate() {
            let no = i + 1;
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let err = |e: String| format!("line {no}: {e}");
            if let Some(rest) = line.strip_prefix('%') {
                let (k, v) = rest.split_once(' ').unwrap_or((rest, ""));
                match k {
                    "option" => s
                        .options
                        .extend(v.split(',').map(|o| o.trim().to_string())),
                    "tolerance" => s.tolerance = dur(v.trim()).map_err(err)?,
                    _ => return Err(err(format!("unknown directive %{k}"))),
                }
                continue;
            }
            let (t, rest) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| err("a line is TIME EVENT".into()))?;
            let rest = rest.trim();
            let (base, lo, hi) = if t == "*" {
                (Base::Any, Duration::ZERO, Duration::ZERO)
            } else {
                let rel = t.starts_with('+');
                let (a, b) = t.split_once('~').unwrap_or((t, t));
                let a = secs(a.trim_start_matches('+')).map_err(err)?;
                let b = secs(b.trim_start_matches('+')).map_err(err)?;
                (if rel { Base::Prev } else { Base::Start }, a, b)
            };
            let event = if let Some(r) = rest.strip_prefix('<') {
                Event::Inject(segment_line(r).map_err(err)?)
            } else if let Some(r) = rest.strip_prefix('>') {
                let r = r.trim();
                if let Some(d) = r.strip_prefix("data ") {
                    let (a, b) = d
                        .trim()
                        .split_once(':')
                        .ok_or_else(|| err("data needs A:B".into()))?;
                    Event::ExpectData(
                        num(a).map_err(err)?,
                        num(b).map_err(err)?,
                    )
                } else {
                    Event::Expect(segment_line(r).map_err(err)?)
                }
            } else {
                let (c, fails) = match rest.split_once('=') {
                    Some((c, "error")) | Some((c, " error")) => (c, true),
                    Some(_) => {
                        let e = "only `= error` after a call";
                        return Err(err(e.into()));
                    }
                    None => (rest, false),
                };
                let w: Vec<&str> = c.split_whitespace().collect();
                Event::Call(call(&w).map_err(err)?, fails)
            };
            s.lines.push(Line {
                no,
                text: rest.to_string(),
                base,
                lo,
                hi,
                event,
            });
        }
        Ok(s)
    }
}

// ---- the stack under test ----------------------------------------------

/// A stack the script can talk to.
pub trait Target {
    /// What the report calls it ("rnet", "linux 7.0.0-1018-gcp").
    fn name(&self) -> String;
    fn now(&mut self) -> Instant;
    /// Hands the stack one frame from the peer.
    fn send(&mut self, frame: &[u8]);
    /// The next frame the stack sends, waiting until `until` at most.
    fn recv(&mut self, until: Instant) -> Option<(Instant, Vec<u8>)>;
    /// One socket call of the stack's application; a call that has to
    /// wait (accept, read) may wait until `until`.
    fn call(&mut self, c: &Call, until: Instant) -> Result<String, String>;
}

/// The bytes `write N` sends and `read N` expects: a, b, c, ...
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
}

/// rnet as the stack under test, in virtual time.
pub struct RnetTarget {
    pub stack: Stack,
    q: FrameQueue,
    now: Instant,
    out: VecDeque<(Instant, Vec<u8>)>,
    listener: Option<TcpHandle>,
    conn: Option<TcpHandle>,
}

impl RnetTarget {
    /// rnet at 10.0.0.1 with its defaults, then `options` applied.
    pub fn config(options: &[String]) -> Result<Config, String> {
        let mut c = Config {
            mac: STACK_MAC,
            ip: STACK_IP,
            gateway: None,
            seed: 1,
            ..Config::default()
        };
        for o in options {
            c.tcp.apply(o)?;
        }
        Ok(c)
    }

    pub fn new(cfg: Config) -> RnetTarget {
        let frame = (cfg.mtu + 14).max(60);
        RnetTarget {
            stack: Stack::new(cfg),
            q: FrameQueue::new(1024, frame),
            now: Instant::ZERO,
            out: VecDeque::new(),
            listener: None,
            conn: None,
        }
    }

    fn poll(&mut self) {
        self.stack.poll(self.now, &mut self.q);
        while let Some(f) = self.q.pop_vec() {
            self.out.push_back((self.now, f));
        }
    }

    /// Runs the stack's timers up to `until`, or until it sends a frame.
    fn advance(&mut self, until: Instant) -> bool {
        let mut spins = 0;
        while self.out.is_empty() {
            let Some(t) = self.stack.poll_at().map(|t| t.max(self.now)) else {
                break;
            };
            if t > until {
                break;
            }
            spins = if t == self.now { spins + 1 } else { 0 };
            let msg = "rnet: poll_at says now, poll sends nothing";
            assert!(spins < 100_000, "{msg}");
            self.now = t;
            self.poll();
        }
        if self.out.is_empty() && until > self.now {
            self.now = until;
        }
        !self.out.is_empty()
    }

    fn conn(&self) -> Result<TcpHandle, String> {
        self.conn.ok_or("no connection yet".into())
    }
}

impl Target for RnetTarget {
    fn name(&self) -> String {
        "rnet".into()
    }

    fn now(&mut self) -> Instant {
        self.now
    }

    fn send(&mut self, frame: &[u8]) {
        self.stack.receive(self.now, frame, &mut self.q);
        self.poll();
    }

    fn recv(&mut self, until: Instant) -> Option<(Instant, Vec<u8>)> {
        self.advance(until);
        self.out.pop_front()
    }

    fn call(&mut self, c: &Call, until: Instant) -> Result<String, String> {
        let e = |e: Error| format!("{e:?}");
        let s = &mut self.stack;
        let r = match *c {
            Call::Listen(p) => {
                self.listener = Some(s.tcp_listen(p, 8).map_err(e)?);
                "ok".into()
            }
            Call::Accept => {
                let l = self.listener.ok_or("accept without listen")?;
                loop {
                    match self.stack.tcp_accept(l) {
                        Ok(h) => {
                            self.conn = Some(h);
                            break;
                        }
                        Err(Error::WouldBlock) => {
                            let t = self.stack.poll_at();
                            if !t.is_some_and(|t| t <= until) {
                                return Err("nothing to accept".into());
                            }
                            self.now = t.unwrap_or(until).max(self.now);
                            self.poll();
                        }
                        Err(x) => return Err(e(x)),
                    }
                }
                "ok".into()
            }
            Call::Connect(p) => {
                let to = SocketAddrV4::new(PEER_IP, p);
                self.conn = Some(s.tcp_connect(0, to).map_err(e)?);
                "ok".into()
            }
            Call::Write(n) => {
                let h = self.conn()?;
                let n2 = self.stack.tcp_send(h, &pattern(n)).map_err(e)?;
                if n2 != n {
                    return Err(format!("wrote {n2} of {n}"));
                }
                format!("{n}")
            }
            Call::Read(n) => {
                let h = self.conn()?;
                let mut buf = vec![0u8; n];
                let mut got = 0;
                while got < n {
                    match self.stack.tcp_recv(h, &mut buf[got..]) {
                        Ok(0) => break,
                        Ok(k) => got += k,
                        Err(Error::WouldBlock) => {
                            let t = self.stack.poll_at();
                            if !t.is_some_and(|t| t <= until) {
                                break;
                            }
                            self.now = t.unwrap_or(until).max(self.now);
                            self.poll();
                        }
                        Err(x) => return Err(e(x)),
                    }
                }
                if got != n {
                    return Err(format!("read {got} of {n}"));
                }
                format!("{n}")
            }
            Call::Shutdown => {
                let h = self.conn()?;
                self.stack.tcp_shutdown(h).map_err(e)?;
                "ok".into()
            }
            Call::Close => {
                let h = self.conn()?;
                self.stack.tcp_close(h).map_err(e)?;
                "ok".into()
            }
            Call::Nodelay => {
                let h = self.conn()?;
                self.stack.tcp_set_nodelay(h, true).map_err(e)?;
                "ok".into()
            }
        };
        // The application's call is followed by a poll, as in the
        // driver loop: what it queued leaves now.
        self.poll();
        Ok(r)
    }
}

// ---- running a script --------------------------------------------------

/// What a run printed, and the first line that failed.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub target: String,
    pub log: Vec<String>,
    pub failure: Option<(usize, String)>,
}

impl Outcome {
    pub fn passed(&self) -> bool {
        self.failure.is_none()
    }

    pub fn text(&self) -> String {
        let mut s = String::new();
        for l in &self.log {
            let _ = writeln!(s, "{l}");
        }
        match &self.failure {
            None => {
                let _ = writeln!(s, "PASS ({})", self.target);
            }
            Some((no, why)) => {
                let _ = writeln!(s, "FAIL line {no} ({}): {why}", self.target);
            }
        }
        s
    }
}

struct Run<'a> {
    t: &'a mut dyn Target,
    tol: Duration,
    t0: Instant,
    prev: Instant,
    iss: Option<u32>,
    stack_port: Option<u16>,
    peer_port: u16,
    /// The stack's latest TSval, and the latest ACK it sent (its RCV.NXT).
    ts_val: u32,
    last_ack: Option<u32>,
    ip_id: u16,
    log: Vec<String>,
    failure: Option<(usize, String)>,
    /// After the first failure the run goes on without checking, and
    /// logs what the stack sends, so the report shows the whole story.
    observing: bool,
}

/// A segment the stack sent: header and data length.
type Got = (Instant, Header, usize);

impl Run<'_> {
    fn rel(&self, t: Instant) -> String {
        let d = t.since(self.t0);
        format!("{}.{:06}", d.as_secs(), d.subsec_micros())
    }

    /// The segment as a script line would write it (relative numbers).
    fn show(&self, h: &Header, len: usize) -> String {
        let mut f = String::new();
        for (bit, c) in [
            (SYN, 'S'),
            (FIN, 'F'),
            (RST, 'R'),
            (PSH, 'P'),
            (URG, 'U'),
            (ECE, 'E'),
            (CWR, 'W'),
            (ACK, '.'),
        ] {
            if h.has(bit) {
                f.push(c);
            }
        }
        let iss = self.iss.unwrap_or(h.seq.0);
        let seq = h.seq.0.wrapping_sub(iss);
        let end = seq.wrapping_add(len as u32);
        let mut s = format!("> {f} {seq}:{end}({len})");
        if h.has(ACK) {
            let _ = write!(s, " ack {}", h.ack.0.wrapping_sub(PEER_ISN));
        }
        let _ = write!(s, " win {}", h.window);
        let o = &h.options;
        let mut v = Vec::new();
        if let Some(m) = o.mss {
            v.push(format!("mss {m}"));
        }
        if o.sack_permitted {
            v.push("sackOK".into());
        }
        if let Some((a, b)) = o.timestamps {
            v.push(format!("TS val {a} ecr {b}"));
        }
        if let Some(w) = o.window_scale {
            v.push(format!("wscale {w}"));
        }
        if o.sack_len > 0 {
            let bs: Vec<String> = o
                .sack_blocks()
                .iter()
                .map(|(l, r)| {
                    format!(
                        "{}:{}",
                        l.0.wrapping_sub(PEER_ISN),
                        r.0.wrapping_sub(PEER_ISN)
                    )
                })
                .collect();
            v.push(format!("sack {}", bs.join(" ")));
        }
        if !v.is_empty() {
            let _ = write!(s, " <{}>", v.join(","));
        }
        s
    }

    fn fail(&mut self, no: usize, why: String) {
        if self.failure.is_none() {
            self.log.push(format!("      ^ {why}"));
            self.failure = Some((no, why));
            self.observing = true;
        }
    }

    /// Answers ARP for the peer; returns the TCP segments of our
    /// connection and logs anything else.
    fn classify(&mut self, at: Instant, frame: &[u8]) -> Option<Got> {
        let f = eth::Frame::parse(frame).ok()?;
        if f.ethertype == ETHERTYPE_ARP {
            let p = ArpPacket::parse(f.payload).ok()?;
            if p.op == OP_REQUEST && p.target_ip == PEER_IP {
                let reply = ArpPacket {
                    op: OP_REPLY,
                    sender_mac: PEER_MAC,
                    sender_ip: PEER_IP,
                    target_mac: p.sender_mac,
                    target_ip: p.sender_ip,
                };
                let mut out = vec![0u8; 60];
                let to = p.sender_mac;
                eth::write_header(&mut out, to, PEER_MAC, ETHERTYPE_ARP);
                reply.write(&mut out[14..]);
                self.t.send(&out);
            }
            return None;
        }
        if f.ethertype != ETHERTYPE_IPV4 {
            return None;
        }
        let (ip, payload) = Ipv4Header::parse(f.payload).ok()?;
        if ip.proto != PROTO_TCP || ip.src != STACK_IP || ip.dst != PEER_IP {
            return None;
        }
        let Ok((h, data)) = Header::parse_checked(payload, ip.src, ip.dst)
        else {
            self.log
                .push(format!("{} ? bad TCP checksum", self.rel(at)));
            return None;
        };
        let ours = h.dst_port == self.peer_port
            && self.stack_port.is_none_or(|p| p == h.src_port);
        if !ours {
            self.log.push(format!(
                "{} (ignored: another connection, {} > {})",
                self.rel(at),
                h.src_port,
                h.dst_port
            ));
            return None;
        }
        self.stack_port = Some(h.src_port);
        if h.has(SYN) {
            self.iss = Some(h.seq.0);
        }
        if let Some((v, _)) = h.options.timestamps {
            self.ts_val = v;
        }
        if h.has(ACK) {
            self.last_ack = Some(h.ack.0);
        }
        Some((at, h, data.len()))
    }

    /// The next segment of our connection, by `until` at most.
    fn next(&mut self, until: Instant) -> Option<Got> {
        loop {
            let (at, f) = self.t.recv(until)?;
            if let Some(g) = self.classify(at, &f) {
                return Some(g);
            }
        }
    }

    /// Waits until `t`; a segment of ours on the way is unexpected.
    fn quiet_until(&mut self, no: usize, t: Instant) {
        while let Some((at, h, len)) = self.next(t) {
            let s = self.show(&h, len);
            self.log.push(format!("{:>4} {}  {s}", "", self.rel(at)));
            if !self.observing {
                let why = format!("unexpected segment at {}", self.rel(at));
                self.fail(no, why);
            }
        }
    }

    fn frame(&mut self, seg: &Seg) -> Result<Vec<u8>, String> {
        let iss = self.iss;
        let rel = |n: u32| {
            iss.map(|i| i.wrapping_add(n))
                .ok_or("an ack before the stack's SYN".to_string())
        };
        let mut o = Options::default();
        for opt in seg.opts.iter().flatten() {
            match opt {
                Opt::Mss(v) => o.mss = v.value().map(|m| m as u16),
                Opt::Wscale(v) => o.window_scale = v.value().map(|w| w as u8),
                Opt::SackOk => o.sack_permitted = true,
                Opt::Ts(a, b) => {
                    let ecr = b.value().unwrap_or(self.ts_val);
                    o.timestamps = Some((a.value().unwrap_or(0), ecr));
                }
                Opt::Sack(bs) => {
                    for (i, (l, r)) in bs.iter().take(4).enumerate() {
                        o.sack[i] = (Seq(rel(*l)?), Seq(rel(*r)?));
                    }
                    o.sack_len = bs.len().min(4) as u8;
                }
            }
        }
        let h = Header {
            src_port: self.peer_port,
            dst_port: self.stack_port.ok_or("no port for the stack yet")?,
            seq: Seq(PEER_ISN.wrapping_add(seg.seq)),
            ack: Seq(if seg.flags & ACK != 0 {
                rel(seg.ack.unwrap_or(0))?
            } else {
                0
            }),
            flags: seg.flags,
            window: seg.win.and_then(V::value).unwrap_or(65535) as u16,
            options: o,
            ..Header::default()
        };
        let data = pattern(seg.end.wrapping_sub(seg.seq) as usize);
        let tl = segment::segment_len(&h.options, data.len());
        let mut ip = Ipv4Header::new(PEER_IP, STACK_IP, PROTO_TCP, 64, tl);
        ip.id = self.ip_id;
        ip.dont_fragment = true;
        self.ip_id = self.ip_id.wrapping_add(1);
        let mut f = vec![0u8; eth::frame_len(20 + tl)];
        eth::write_header(&mut f, STACK_MAC, PEER_MAC, ETHERTYPE_IPV4);
        ip.write(&mut f[14..]);
        segment::write(&mut f[34..], &h, PEER_IP, STACK_IP, &data);
        Ok(f)
    }

    /// Does the stack's segment match the script's?
    fn matches(
        &self,
        want: &Seg,
        h: &Header,
        len: usize,
    ) -> Result<(), String> {
        let iss = self.iss.unwrap_or(h.seq.0);
        let seq = h.seq.0.wrapping_sub(iss);
        if h.flags != want.flags {
            return Err("flags differ".into());
        }
        if seq != want.seq || len as u32 != want.end.wrapping_sub(want.seq) {
            return Err("sequence numbers differ".into());
        }
        if let Some(a) = want.ack
            && h.ack.0.wrapping_sub(PEER_ISN) != a
        {
            return Err("ack differs".into());
        }
        if let Some(w) = want.win
            && !w.matches(u32::from(h.window))
        {
            return Err("window differs".into());
        }
        let Some(opts) = &want.opts else {
            return Ok(());
        };
        let o = &h.options;
        let mut seen = Options::default();
        for opt in opts {
            let ok = match opt {
                Opt::Mss(v) => {
                    seen.mss = o.mss;
                    o.mss.is_some_and(|m| v.matches(u32::from(m)))
                }
                Opt::Wscale(v) => {
                    seen.window_scale = o.window_scale;
                    o.window_scale.is_some_and(|w| v.matches(u32::from(w)))
                }
                Opt::SackOk => {
                    seen.sack_permitted = true;
                    o.sack_permitted
                }
                Opt::Ts(a, b) => {
                    seen.timestamps = o.timestamps;
                    let ok = |(x, y): (u32, u32)| a.matches(x) && b.matches(y);
                    o.timestamps.is_some_and(ok)
                }
                Opt::Sack(bs) => {
                    seen.sack_len = o.sack_len;
                    let got: Vec<(u32, u32)> = o
                        .sack_blocks()
                        .iter()
                        .map(|(l, r)| {
                            let rel = |s: Seq| s.0.wrapping_sub(PEER_ISN);
                            (rel(*l), rel(*r))
                        })
                        .collect();
                    got == *bs
                }
            };
            if !ok {
                return Err("options differ".into());
            }
        }
        let extra = (o.mss.is_some() && seen.mss.is_none())
            || (o.window_scale.is_some() && seen.window_scale.is_none())
            || (o.sack_permitted && !seen.sack_permitted)
            || (o.timestamps.is_some() && seen.timestamps.is_none())
            || (o.sack_len > 0 && seen.sack_len == 0);
        if extra {
            return Err("an option the script does not list".into());
        }
        Ok(())
    }

    fn line(&mut self, l: &Line) {
        let tol = self.tol;
        let (want, lo, hi) = match l.base {
            Base::Start => (self.t0 + l.lo, self.t0 + l.lo, self.t0 + l.hi),
            Base::Prev => {
                let p = self.prev;
                (p + l.lo, p + l.lo, p + l.hi)
            }
            Base::Any => {
                let p = self.prev;
                (p, p, p + Duration::from_secs(10))
            }
        };
        let early = if l.base == Base::Any {
            Instant::ZERO
        } else {
            let t = tol.as_micros() as u64;
            Instant::from_micros(lo.micros().saturating_sub(t))
        };
        let late = if l.base == Base::Any { hi } else { hi + tol };
        match &l.event {
            Event::Inject(seg) => {
                self.quiet_until(l.no, want);
                let at = self.t.now();
                match self.frame(seg) {
                    Ok(f) => self.t.send(&f),
                    Err(e) => self.fail(l.no, e),
                }
                let text = l.text[1..].trim();
                let line = format!("{:>4} {}  < {text}", l.no, self.rel(at));
                self.log.push(line);
                self.prev = at;
            }
            Event::Call(c, fails) => {
                self.quiet_until(l.no, want);
                let at = self.t.now();
                let until = at + Duration::from_secs(2);
                let r = self.t.call(c, until);
                let name = l.text.split('=').next().unwrap_or("").trim();
                let text = match &r {
                    Ok(v) => format!("{name} = {v}"),
                    Err(e) => format!("{name} = error ({e})"),
                };
                self.log
                    .push(format!("{:>4} {}  {text}", l.no, self.rel(at)));
                match r {
                    Err(e) if !fails => self.fail(l.no, e),
                    Ok(_) if *fails => {
                        self.fail(l.no, "the call should have failed".into())
                    }
                    _ => {}
                }
                if let Call::Listen(p) = c {
                    self.stack_port = Some(*p);
                }
                if let Call::Connect(p) = c {
                    self.peer_port = *p;
                    self.stack_port = None;
                }
                self.prev = self.t.now();
            }
            Event::Expect(seg) => self.expect(l, seg, want, early, late),
            Event::ExpectData(from, to) => {
                self.expect_data(l, (*from, *to), early, late)
            }
        }
    }

    /// One expected segment, due between `early` and `late`.
    fn expect(
        &mut self,
        l: &Line,
        seg: &Seg,
        want: Instant,
        early: Instant,
        late: Instant,
    ) {
        let Some((at, h, len)) = self.next(late) else {
            let by = self.rel(late);
            self.log.push(format!("{:>4} {by}  (nothing)", l.no));
            if !self.observing {
                let why = format!("expected {} by {by}, nothing came", l.text);
                self.fail(l.no, why);
            }
            self.prev = late;
            return;
        };
        let s = self.show(&h, len);
        self.log.push(format!("{:>4} {}  {s}", l.no, self.rel(at)));
        self.prev = at;
        if self.observing {
            return;
        }
        if at < early {
            let at = self.rel(want);
            let why = format!("expected {} at {at}, came early", l.text);
            self.fail(l.no, why);
        } else if let Err(why) = self.matches(seg, &h, len) {
            self.fail(l.no, format!("{why}: expected {}", l.text));
        }
    }

    /// Data segments covering `from..to`, the first one due between
    /// `early` and `late`, each later one within the tolerance of the
    /// one before.
    fn expect_data(
        &mut self,
        l: &Line,
        (from, to): (u32, u32),
        early: Instant,
        late: Instant,
    ) {
        let mut next = from;
        let (mut first, mut n) = (true, 0);
        let mut last = late;
        while next != to {
            let until = if first { late } else { last + self.tol };
            let Some((at, h, len)) = self.next(until) else {
                if !self.observing {
                    let by = self.rel(until);
                    let why = format!("data {next}:{to} did not come by {by}");
                    self.fail(l.no, why);
                }
                break;
            };
            let s = self.show(&h, len);
            self.log.push(format!("{:>4} {}  {s}", l.no, self.rel(at)));
            self.prev = at;
            last = at;
            first = false;
            if self.observing {
                continue;
            }
            let seq = h.seq.0.wrapping_sub(self.iss.unwrap_or(0));
            let end = seq.wrapping_add(len as u32);
            let bad = h.flags & (SYN | FIN | RST) != 0
                || !h.has(ACK)
                || len == 0
                || seq != next
                || end.wrapping_sub(from) > to.wrapping_sub(from);
            if n == 0 && at < early {
                self.fail(l.no, format!("data {from}:{to} came early"));
                break;
            }
            if bad {
                self.fail(l.no, format!("expected data {next}:{to}"));
                break;
            }
            n += 1;
            next = end;
        }
        if !self.observing {
            let line = format!("{:14}({n} segments: data {from}:{to})", "");
            self.log.push(line);
        }
    }
}

/// Runs `script` against `target`. After the last line the connection
/// is reset (a RST at the stack's RCV.NXT), so nothing is left behind.
pub fn run(
    script: &Script,
    target: &mut dyn Target,
    peer_port: u16,
) -> Outcome {
    let t0 = target.now();
    let name = target.name();
    let mut r = Run {
        t: target,
        tol: script.tolerance,
        t0,
        prev: t0,
        iss: None,
        stack_port: None,
        peer_port,
        ts_val: 0,
        last_ack: None,
        ip_id: 1,
        log: Vec::new(),
        failure: None,
        observing: false,
    };
    for l in &script.lines {
        r.line(l);
    }
    if let (Some(ack), Some(_)) = (r.last_ack, r.stack_port) {
        let rst = Seg {
            flags: RST,
            seq: ack.wrapping_sub(PEER_ISN),
            end: ack.wrapping_sub(PEER_ISN),
            ack: None,
            win: Some(V::Is(0)),
            opts: None,
        };
        if let Ok(f) = r.frame(&rst) {
            r.t.send(&f);
        }
    }
    Outcome {
        target: name,
        log: r.log,
        failure: r.failure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_packetdrill_shapes() {
        let s = Script::parse(
            "%option sack=off\n\
             0 listen 8080\n\
             +0 < S 0:0(0) win 65535 <mss 1460,sackOK,nop,wscale 7>\n\
             +0~+0.2 > S. 0:0(0) ack 1 win * <mss *,wscale 7>\n\
             * > data 1:14601\n",
        )
        .unwrap();
        assert_eq!(s.options, ["sack=off"]);
        assert_eq!(s.lines.len(), 4);
        let Event::Inject(syn) = &s.lines[1].event else {
            panic!()
        };
        assert_eq!(syn.flags, SYN);
        assert_eq!(syn.opts.as_ref().unwrap().len(), 3);
        assert_eq!(s.lines[2].hi, Duration::from_millis(200));
        assert_eq!(s.lines[3].event, Event::ExpectData(1, 14601));
        assert!(Script::parse("0 < S 0:5(0)").is_err());
    }
}

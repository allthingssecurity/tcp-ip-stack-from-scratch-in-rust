//! rflow: the twin of the kernel reference tool (code/ref-kernel/
//! reftool.py) on rnet, for chapters 9 and 10. The same modes, the same
//! log lines, so that one experiment can run with the kernel on both
//! ends, or with rnet on one of them:
//!
//!   rflow serve PORT MODE [ARG]     one connection, then exit
//!   rflow connect HOST PORT MODE [ARG]
//!
//! With `--states` it prints every state change of every rnet socket,
//! closed ones included, and `--linger SECS` keeps the stack running
//! after the application is done, so that TIME-WAIT and the last ACKs
//! are still handled.

use rnet::dev::Device;
use rnet::run::{self, Clock, NetArgs, Step};
use rnet::tcp::State;
use rnet::time::{Duration, Instant, earliest};
use rnet::trace::Dir;
use rnet::{Error, SocketAddrV4, Stack, TcpHandle};
use std::process::ExitCode;

const USAGE: &str = "usage: rflow [options] serve PORT MODE [ARG]
       rflow [options] connect HOST PORT MODE [ARG]
serve modes:
  sink              read until EOF, report bytes and time, close
  echo              echo every read back; close on EOF
  reply N           read 100-byte requests, answer each with N bytes
  stall SECS        do not read for SECS, then drain and close
  unread SECS       wait SECS, close without reading (RST)
  halfclose SECS    read until EOF, wait SECS, send 2000 bytes, close
  slowread N        read at most N bytes every 10 ms, until EOF
  holdecho SECS     echo the first read, close SECS after it
  closeafter SECS   read for SECS, drain what is there, close
connect modes:
  hold SECS         send 5 bytes, read the echo, wait SECS, close
  send NBYTES       send NBYTES, shut down, wait for EOF
  wwr ITER          ITER x (write 50, write 50, read 100)
  halfclose SECS    send 1000 bytes, shut down, read until EOF
  linger0           send 1000 bytes, wait 0.2 s, abort (RST)
  readreset         send 1000 bytes, then read: expect a reset
options:
  --nodelay         turn Nagle off on the connection (TCP_NODELAY)
  --info            print the connection like ss -ti before closing
  --states          print every state change of every rnet socket
  --linger SECS     keep the stack running SECS after the end
  -w SECS           give up after SECS seconds (default 120)
rnet options:";

#[derive(Debug, Clone, Copy, PartialEq)]
enum Mode {
    Sink,
    Echo,
    Reply(usize),
    Stall(Duration),
    Unread(Duration),
    HalfcloseServer(Duration),
    SlowRead(usize),
    HoldEcho(Duration),
    CloseAfter(Duration),
    Hold(Duration),
    Send(usize),
    Wwr(u32),
    HalfcloseClient(Duration),
    Linger0,
    ReadReset,
}

#[derive(Clone, Copy)]
struct Opts {
    serve: Option<u16>,
    remote: Option<SocketAddrV4>,
    mode: Mode,
    nodelay: bool,
    info: bool,
    states: bool,
    linger: Duration,
    deadline: Duration,
}

fn secs(v: Option<&String>) -> Result<Duration, String> {
    v.and_then(|s| s.parse::<f64>().ok())
        .filter(|s| *s >= 0.0)
        .map(Duration::from_secs_f64)
        .ok_or_else(|| "needs a number of seconds".to_string())
}

fn count(v: Option<&String>) -> Result<usize, String> {
    v.and_then(|s| s.parse().ok())
        .ok_or_else(|| "needs a number".to_string())
}

fn parse(rest: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        serve: None,
        remote: None,
        mode: Mode::Sink,
        nodelay: false,
        info: false,
        states: false,
        linger: Duration::ZERO,
        deadline: Duration::from_secs(120),
    };
    let mut pos = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--nodelay" => o.nodelay = true,
            "--info" => o.info = true,
            "--states" => o.states = true,
            "--linger" => o.linger = secs(it.next())?,
            "-w" => o.deadline = secs(it.next())?,
            _ if a.starts_with('-') => return Err(format!("unknown {a}")),
            _ => pos.push(a.clone()),
        }
    }
    let (role, rest) = pos.split_first().ok_or("serve or connect?")?;
    let at = match role.as_str() {
        "serve" => {
            let p = rest.first().and_then(|p| p.parse().ok());
            o.serve = Some(p.ok_or("serve PORT MODE")?);
            1
        }
        "connect" => {
            let (Some(h), Some(p)) = (rest.first(), rest.get(1)) else {
                return Err("connect HOST PORT MODE".into());
            };
            let ip = h.parse().map_err(|_| format!("bad host {h}"))?;
            let port = p.parse().map_err(|_| format!("bad port {p}"))?;
            o.remote = Some(SocketAddrV4::new(ip, port));
            2
        }
        _ => return Err(format!("{role}: serve or connect?")),
    };
    let name = rest.get(at).ok_or("no MODE")?;
    let arg = rest.get(at + 1);
    let server = o.serve.is_some();
    o.mode = match (name.as_str(), server) {
        ("sink", true) => Mode::Sink,
        ("echo", true) => Mode::Echo,
        ("reply", true) => Mode::Reply(count(arg)?),
        ("stall", true) => Mode::Stall(secs(arg)?),
        ("unread", true) => Mode::Unread(secs(arg)?),
        ("halfclose", true) => Mode::HalfcloseServer(secs(arg)?),
        ("slowread", true) => Mode::SlowRead(count(arg)?),
        ("holdecho", true) => Mode::HoldEcho(secs(arg)?),
        ("closeafter", true) => Mode::CloseAfter(secs(arg)?),
        ("hold", false) => Mode::Hold(secs(arg)?),
        ("send", false) => Mode::Send(count(arg)?),
        ("wwr", false) => Mode::Wwr(count(arg)? as u32),
        ("halfclose", false) => Mode::HalfcloseClient(secs(arg)?),
        ("linger0", false) => Mode::Linger0,
        ("readreset", false) => Mode::ReadReset,
        _ => return Err(format!("no mode {name} for {role}")),
    };
    Ok(o)
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let opts = match parse(&args.rest) {
        Ok(o) => o,
        Err(e) => return usage(&e),
    };
    match main_loop(&args, &opts) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("rflow: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!("rflow: {e}\n{USAGE}\n{}", run::NET_USAGE);
    ExitCode::from(2)
}

/// Where the application is in its script.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Phase {
    Waiting,
    Running,
    /// Done with the connection at this time; the stack lingers.
    Done(Instant),
}

/// One run of one mode: the connection and the script's progress.
struct App {
    o: Opts,
    t0: Instant,
    role: &'static str,
    conn: Option<TcpHandle>,
    phase: Phase,
    /// When the current step started (accept, connect, a wait).
    mark: Instant,
    /// The slow reader's next read.
    next: Instant,
    step: u32,
    sent: usize,
    got: usize,
    pending: usize,
    req: Instant,
    times: Vec<f64>,
    ok: bool,
    buf: Vec<u8>,
}

impl App {
    fn log(&self, now: Instant, msg: &str) {
        let t = (now - self.t0).as_secs_f64();
        println!("[{t:8.3}] {}: {msg}", self.role);
    }

    /// Reads what there is. Returns Some(n) bytes, or None at EOF or on
    /// an error (logged).
    fn read(&mut self, stack: &mut Stack, now: Instant, max: usize) -> Read {
        let h = self.conn.expect("connected");
        let max = max.min(self.buf.len());
        match stack.tcp_recv(h, &mut self.buf[..max]) {
            Ok(0) => Read::Eof,
            Ok(n) => {
                self.got += n;
                Read::Data(n)
            }
            Err(Error::WouldBlock) => Read::Nothing,
            Err(e) => {
                self.log(now, &errname(e));
                if e == Error::TimedOut {
                    self.ok = false;
                }
                Read::Failed
            }
        }
    }

    fn send(&mut self, stack: &mut Stack, byte: u8, n: usize) -> usize {
        let h = self.conn.expect("connected");
        let chunk = vec![byte; n.min(65536)];
        stack.tcp_send(h, &chunk).unwrap_or(0)
    }

    fn finish(&mut self, stack: &mut Stack, now: Instant) {
        if let Some(h) = self.conn {
            if self.o.info
                && let Ok(i) = stack.tcp_info(h)
            {
                println!("rnet: {i}");
            }
            let _ = stack.tcp_close(h);
        }
        self.log(now, "closed");
        self.phase = Phase::Done(now);
    }
}

enum Read {
    Data(usize),
    Nothing,
    Eof,
    Failed,
}

fn errname(e: Error) -> String {
    match e {
        Error::ConnectionReset => "ECONNRESET (reset by peer)".into(),
        Error::ConnectionRefused => "ECONNREFUSED".into(),
        Error::TimedOut => "ETIMEDOUT".into(),
        e => format!("error: {e}"),
    }
}

/// One turn of the server's script. Returns when to wake up next.
fn serve_turn(a: &mut App, stack: &mut Stack, now: Instant) -> Option<Instant> {
    let h = a.conn.expect("accepted");
    match a.o.mode {
        Mode::Sink | Mode::Echo | Mode::SlowRead(_) => {
            let max = match a.o.mode {
                Mode::SlowRead(n) => n,
                _ => usize::MAX,
            };
            if let Mode::SlowRead(_) = a.o.mode
                && now < a.next
            {
                return Some(a.next);
            }
            loop {
                match a.read(stack, now, max) {
                    Read::Data(n) => {
                        if a.o.mode == Mode::Echo {
                            let data = a.buf[..n].to_vec();
                            let _ = stack.tcp_send(h, &data);
                        }
                        if let Mode::SlowRead(_) = a.o.mode {
                            a.next = now + Duration::from_millis(10);
                            return Some(a.next);
                        }
                    }
                    Read::Nothing => return None,
                    Read::Eof => {
                        let t = (now - a.mark).as_secs_f64();
                        let msg = match a.o.mode {
                            Mode::Echo => "EOF".to_string(),
                            _ => {
                                let n = a.got;
                                format!("EOF after {n} bytes in {t:.3} s")
                            }
                        };
                        a.log(now, &msg);
                        a.finish(stack, now);
                        return None;
                    }
                    Read::Failed => {
                        a.finish(stack, now);
                        return None;
                    }
                }
            }
        }
        Mode::Reply(n) => loop {
            let want = 100 - (a.got % 100);
            match a.read(stack, now, want) {
                Read::Data(_) => {
                    if a.got.is_multiple_of(100) {
                        a.send(stack, b'r', n);
                    }
                }
                Read::Nothing => return None,
                Read::Eof => {
                    a.log(now, "EOF");
                    a.finish(stack, now);
                    return None;
                }
                Read::Failed => {
                    a.finish(stack, now);
                    return None;
                }
            }
        },
        Mode::Stall(d) => {
            if a.step == 0 {
                a.log(now, &format!("not reading for {} s", d.as_secs_f64()));
                a.step = 1;
            }
            if now < a.mark + d {
                return Some(a.mark + d);
            }
            if a.step == 1 {
                a.log(now, "reading now");
                a.step = 2;
            }
            loop {
                match a.read(stack, now, usize::MAX) {
                    Read::Data(_) => {}
                    Read::Nothing => return None,
                    Read::Eof => {
                        a.log(now, &format!("EOF after {} bytes", a.got));
                        a.finish(stack, now);
                        return None;
                    }
                    Read::Failed => {
                        a.finish(stack, now);
                        return None;
                    }
                }
            }
        }
        Mode::HoldEcho(d) => {
            if a.step == 0 {
                if let Read::Data(n) = a.read(stack, now, usize::MAX) {
                    let data = a.buf[..n].to_vec();
                    let _ = stack.tcp_send(h, &data);
                    a.log(now, &format!("echoed {n} bytes"));
                    a.step = 1;
                    a.mark = now;
                } else {
                    return None;
                }
            }
            if now < a.mark + d {
                return Some(a.mark + d);
            }
            a.finish(stack, now);
            None
        }
        Mode::CloseAfter(d) => {
            loop {
                match a.read(stack, now, usize::MAX) {
                    Read::Data(_) => {}
                    Read::Nothing => break,
                    Read::Eof | Read::Failed => {
                        a.finish(stack, now);
                        return None;
                    }
                }
            }
            if now < a.mark + d {
                return Some(a.mark + d);
            }
            a.log(now, &format!("read {} bytes, closing", a.got));
            a.finish(stack, now);
            None
        }
        Mode::Unread(d) => {
            if now < a.mark + d {
                return Some(a.mark + d);
            }
            let unread = stack.tcp_info(h).map_or(0, |i| i.unread);
            a.log(now, &format!("close() with {unread} unread bytes"));
            a.finish(stack, now);
            None
        }
        Mode::HalfcloseServer(d) => {
            if a.step == 0 {
                loop {
                    match a.read(stack, now, usize::MAX) {
                        Read::Data(_) => {}
                        Read::Nothing => return None,
                        Read::Eof => break,
                        Read::Failed => {
                            a.finish(stack, now);
                            return None;
                        }
                    }
                }
                a.log(
                    now,
                    &format!(
                        "EOF after {} bytes; still sending for {} s",
                        a.got,
                        d.as_secs_f64()
                    ),
                );
                a.step = 1;
                a.mark = now;
            }
            if now < a.mark + d {
                return Some(a.mark + d);
            }
            if a.step == 1 {
                a.send(stack, b's', 2000);
                a.log(now, "sent 2000 bytes, closing");
                a.step = 2;
            }
            a.finish(stack, now);
            None
        }
        _ => None,
    }
}

/// One turn of the client's script.
fn connect_turn(
    a: &mut App,
    stack: &mut Stack,
    now: Instant,
) -> Option<Instant> {
    let h = a.conn.expect("connected");
    match a.o.mode {
        Mode::Send(total) => {
            while a.sent < total {
                let n = a.send(stack, b'x', total - a.sent);
                if n == 0 {
                    break;
                }
                a.sent += n;
            }
            if a.sent == total && a.step == 0 {
                let t = (now - a.mark).as_secs_f64();
                a.log(now, &format!("send({total}) queued after {t:.3} s"));
                let _ = stack.tcp_shutdown(h);
                a.step = 1;
            }
            loop {
                match a.read(stack, now, usize::MAX) {
                    Read::Data(_) => {}
                    Read::Nothing => return None,
                    Read::Eof => {
                        let t = (now - a.mark).as_secs_f64();
                        let msg = format!("EOF from server after {t:.3} s");
                        a.log(now, &msg);
                        a.finish(stack, now);
                        return None;
                    }
                    Read::Failed => {
                        a.finish(stack, now);
                        return None;
                    }
                }
            }
        }
        Mode::Wwr(iter) => {
            // Each write is its own turn, so the first 50 bytes have
            // left before the second write comes, as with two send(2)
            // calls on a kernel socket.
            match a.step {
                0 => {
                    a.req = now;
                    a.send(stack, b'h', 50);
                    a.step = 1;
                    Some(now)
                }
                1 => {
                    a.send(stack, b'b', 50);
                    a.step = 2;
                    a.pending = 100;
                    None
                }
                _ => {
                    while a.pending > 0 {
                        match a.read(stack, now, a.pending) {
                            Read::Data(n) => a.pending -= n,
                            Read::Nothing => return None,
                            Read::Eof | Read::Failed => {
                                a.finish(stack, now);
                                return None;
                            }
                        }
                    }
                    let ms = (now - a.req).as_secs_f64() * 1000.0;
                    a.times.push(ms);
                    let i = a.times.len();
                    a.log(now, &format!("request {i:2}: {ms:7.3} ms"));
                    if i as u32 == iter {
                        let mut t = a.times.clone();
                        t.sort_by(f64::total_cmp);
                        let msg = format!(
                            "min {:.3} ms, median {:.3} ms, max {:.3} ms",
                            t[0],
                            t[t.len() / 2],
                            t[t.len() - 1]
                        );
                        a.log(now, &msg);
                        a.finish(stack, now);
                        return None;
                    }
                    a.step = 0;
                    Some(now)
                }
            }
        }
        Mode::Hold(d) => match a.step {
            0 => {
                a.send(stack, b'h', 5);
                a.step = 1;
                None
            }
            1 => {
                if let Read::Data(_) = a.read(stack, now, 100) {
                    a.log(now, "echo b'hello'");
                    a.step = 2;
                    a.mark = now;
                    return Some(now + d);
                }
                None
            }
            _ => {
                if now < a.mark + d {
                    return Some(a.mark + d);
                }
                a.finish(stack, now);
                None
            }
        },
        Mode::HalfcloseClient(_) => {
            if a.step == 0 {
                a.send(stack, b'c', 1000);
                let _ = stack.tcp_shutdown(h);
                a.log(now, "sent 1000 bytes, shutdown (FIN)");
                a.step = 1;
            }
            loop {
                match a.read(stack, now, usize::MAX) {
                    Read::Data(_) => {}
                    Read::Nothing => return None,
                    Read::Eof => {
                        a.log(now, &format!("read {} bytes, then EOF", a.got));
                        a.finish(stack, now);
                        return None;
                    }
                    Read::Failed => {
                        a.finish(stack, now);
                        return None;
                    }
                }
            }
        }
        Mode::ReadReset => {
            if a.step == 0 {
                a.send(stack, b'c', 1000);
                a.log(now, "sent 1000 bytes, reading");
                a.step = 1;
            }
            match a.read(stack, now, 100) {
                Read::Nothing => None,
                Read::Data(n) => {
                    a.log(now, &format!("read {n} bytes"));
                    None
                }
                Read::Eof => {
                    a.log(now, "EOF");
                    a.finish(stack, now);
                    None
                }
                Read::Failed => {
                    a.finish(stack, now);
                    None
                }
            }
        }
        Mode::Linger0 => {
            if a.step == 0 {
                a.send(stack, b'c', 1000);
                a.step = 1;
                a.mark = now;
            }
            let at = a.mark + Duration::from_millis(200);
            if now < at {
                return Some(at);
            }
            a.log(now, "abort (SO_LINGER {1, 0} and close)");
            let _ = stack.tcp_abort(h);
            a.conn = None;
            a.finish(stack, now);
            None
        }
        _ => None,
    }
}

/// A server mode as reftool.py prints it: `reply 100`, `stall 15`.
fn mode_text(m: Mode) -> String {
    let s = |d: Duration| d.as_secs_f64();
    match m {
        Mode::Sink => "sink".into(),
        Mode::Echo => "echo".into(),
        Mode::Reply(n) => format!("reply {n}"),
        Mode::Stall(d) => format!("stall {}", s(d)),
        Mode::Unread(d) => format!("unread {}", s(d)),
        Mode::HalfcloseServer(d) => format!("halfclose {}", s(d)),
        Mode::SlowRead(n) => format!("slowread {n}"),
        Mode::HoldEcho(d) => format!("holdecho {}", s(d)),
        Mode::CloseAfter(d) => format!("closeafter {}", s(d)),
        m => format!("{m:?}"),
    }
}

/// `run::run`, except that the trace (on with `--states`) is not printed
/// frame by frame: only the TCP state changes, in the log's clock.
fn drive<D: Device>(
    dev: &mut D,
    stack: &mut Stack,
    clock: &Clock,
    t0: Instant,
    mut app: impl FnMut(&mut Stack, Instant) -> Step,
) -> std::io::Result<()> {
    let events = |stack: &mut Stack| {
        for l in stack.take_trace() {
            // Listeners' changes (remote 0.0.0.0) are not interesting.
            if l.dir == Dir::Event && !l.text.contains("> 0.0.0.0.0") {
                let t = (l.at - t0).as_secs_f64();
                println!("[{t:8.3}] rnet: {}", l.text);
            }
        }
    };
    loop {
        let now = clock.now();
        dev.recv(run::RX_BATCH, &mut |f, tx| stack.receive(now, f, tx))?;
        events(stack);
        let step = app(stack, now);
        stack.poll(now, dev.tx());
        dev.flush()?;
        events(stack);
        let wake = match step {
            Step::Done => return Ok(()),
            Step::Continue => None,
            Step::WakeAt(t) => Some(t),
        };
        let timeout = earliest(stack.poll_at(), wake)
            .map(|deadline| deadline.since(clock.now()));
        if timeout != Some(Duration::ZERO) {
            rnet::dev::wait_readable(dev.as_raw_fd(), timeout)?;
        }
    }
}

fn main_loop(args: &NetArgs, o: &Opts) -> std::io::Result<bool> {
    let mut args = args.clone();
    if o.states {
        args.cfg.trace = 1;
    }
    let (mut dev, mut stack) = args.open()?;
    let clock = Clock::new();
    let t0 = clock.now();
    let mut a = App {
        o: *o,
        t0,
        role: if o.serve.is_some() {
            "server"
        } else {
            "client"
        },
        conn: None,
        phase: Phase::Waiting,
        mark: t0,
        next: t0,
        step: 0,
        sent: 0,
        got: 0,
        pending: 0,
        req: t0,
        times: Vec::new(),
        ok: true,
        buf: vec![0u8; 65536],
    };
    let listener = match o.serve {
        Some(p) => {
            let l = stack.tcp_listen(p, 16).map_err(std::io::Error::other)?;
            let m = mode_text(o.mode);
            a.log(t0, &format!("listening on {p}, mode {m}"));
            Some(l)
        }
        None => {
            let r = o.remote.expect("connect has a remote");
            let h = stack.tcp_connect(0, r).map_err(std::io::Error::other)?;
            a.conn = Some(h);
            None
        }
    };
    drive(&mut dev, &mut stack, &clock, t0, |stack, now| {
        if now - t0 > o.deadline {
            a.log(now, "time is up");
            a.ok = false;
            return Step::Done;
        }
        let mut wake = None;
        match a.phase {
            Phase::Waiting => {
                if let Some(l) = listener {
                    if let Ok(h) = stack.tcp_accept(l) {
                        let peer = stack.tcp_info(h).map(|i| i.remote);
                        let _ = stack.tcp_close(l);
                        a.conn = Some(h);
                        a.mark = now;
                        a.phase = Phase::Running;
                        if let Ok(p) = peer {
                            a.log(now, &format!("accepted {p}"));
                        }
                        // The reply server answers at once, as reftool's
                        // does (TCP_NODELAY there too).
                        let nd = o.nodelay || matches!(o.mode, Mode::Reply(_));
                        let _ = stack.tcp_set_nodelay(h, nd);
                        // The first turn now: data that came in the same
                        // batch as the handshake's ACK is read and
                        // answered before the poll, so the answer carries
                        // the ACK. Left for the next turn, the poll in
                        // between acknowledges it on its own, or not,
                        // depending on whether both segments were read in
                        // one batch.
                        wake = serve_turn(&mut a, stack, now);
                    }
                } else if let Some(h) = a.conn {
                    match stack.tcp_state(h) {
                        Ok(State::Established) => {
                            let ms = (now - t0).as_secs_f64() * 1000.0;
                            a.log(now, &format!("connected in {ms:.3} ms"));
                            let _ = stack.tcp_set_nodelay(h, o.nodelay);
                            a.mark = now;
                            a.phase = Phase::Running;
                            wake = Some(now);
                        }
                        Ok(State::Closed) => {
                            let e = stack.tcp_error(h).ok().flatten();
                            let e = e.map_or("closed".into(), errname);
                            a.log(now, &format!("connect failed: {e}"));
                            a.ok = false;
                            return Step::Done;
                        }
                        _ => {}
                    }
                }
            }
            Phase::Running => {
                wake = if o.serve.is_some() {
                    serve_turn(&mut a, stack, now)
                } else {
                    connect_turn(&mut a, stack, now)
                };
            }
            Phase::Done(at) => {
                if now >= at + o.linger {
                    return Step::Done;
                }
                wake = Some(at + o.linger);
            }
        }
        if let Phase::Done(at) = a.phase {
            wake = Some(at + o.linger);
        }
        match wake {
            Some(t) => Step::WakeAt(t),
            None => Step::WakeAt(t0 + o.deadline + Duration::from_millis(1)),
        }
    })?;
    if args.stats {
        run::report(&stack, clock.now());
    }
    Ok(a.ok)
}

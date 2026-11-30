//! rginx: an nginx-style server on rnet. Static files served from memory
//! (read from `root` at start), HTTP/1.1 keep-alive and pipelining, and
//! a location proxied to kvring: GET /kv/KEY becomes a RESP `GET KEY` on
//! one of a pool of upstream connections. One process is one executor,
//! one stack and one device, with nothing shared, so chapter 15's
//! driver can run one copy per core, each on its own NIC queue.

#![deny(unsafe_code)]

use rginx::{
    Conf, Counters, File, Keep, Reply, Site, UpstreamConf, add, head,
    parse_reply, percent_decode, push_get, text, value_head,
};
use rhttpd::{DateCache, Parsed, Refusal, Request, parse};
use rnet::exec::{DevDriver, Executor, Net, TcpStream};
use rnet::run::{self, Clock};
use rnet::time::Duration;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

const USAGE: &str = "usage: rginx [options]
  -c FILE           configuration file (see rginx.conf in code/ch16-rginx)
  -p PORT           listen on PORT (the file's listen, else 80)
  --root DIR        load DIR into memory and serve it
  --kv ADDR:PORT    upstream kv at ADDR:PORT, location /kv/ proxied to it
  --pool N          connections to that upstream (8)
  --set 'DIRECTIVE ARGS'  any configuration line, after the file
  --worker N        this copy's number, to label its output when copies
                    run as separate processes; with --dev xsk:IF:0-3
                    rginx runs one lane per queue itself (chapter 15)
  --max-sockets N   rnet's TCP socket table, TIME-WAIT included (1024)
  -w SECS           stop after SECS seconds and print the counters
rnet options:";

/// Bodies at least this long are written straight from the file, not
/// copied into the connection's output buffer behind the head.
const BIG: usize = 32 * 1024;
/// RFC 9112 9.6: after our FIN, read what the client still sends for a
/// while, so that a RST cannot destroy the response (nginx:
/// lingering_close, lingering_time).
const LINGER: Duration = Duration::from_secs(2);
/// An upstream exchange that takes longer is answered 504 (nginx:
/// proxy_read_timeout, 60 s; kvring answers in microseconds).
const UP_TIMEOUT: Duration = Duration::from_secs(5);
/// Consecutive pipelined /kv/ requests sent upstream in one write.
const KV_BATCH: usize = 64;

struct Server {
    conf: Conf,
    site: Site,
    ups: Vec<Upstream>,
    date: RefCell<DateCache>,
    c: Counters,
}

fn main() -> ExitCode {
    rnet::dev::default_sigpipe();
    let mut args = match run::parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => return usage(&e),
    };
    let (conf, worker, secs, max_sockets) = match options(&args.rest) {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    if let Some(n) = max_sockets {
        args.cfg.tcp.max_sockets = n;
    }
    let lanes = match args.lanes() {
        Ok(l) => l,
        Err(e) => return usage(&e),
    };
    let n = lanes.len();
    // Chapter 15's model: one thread, device, stack and executor per NIC
    // queue, each with its own copy of the site and its own upstream
    // pool, sharing nothing; all listen on the same address and port.
    let served = run::on_lanes(lanes, |l| {
        let me = match (n > 1, worker) {
            (true, _) => format!("rginx[{}]", l.queue),
            (false, Some(w)) => format!("rginx[{w}]"),
            (false, None) => "rginx".to_string(),
        };
        serve(&l.args, conf.clone(), &me, secs).map_err(|e| {
            eprintln!("{me}: {e}");
            std::io::Error::other(e)
        })
    });
    match served {
        Ok(v) => {
            if n > 1 {
                let (c, r) =
                    v.iter().fold((0, 0), |a, x| (a.0 + x.0, a.1 + x.1));
                println!("rginx: {n} queues, {c} connections, {r} requests");
            }
            ExitCode::SUCCESS
        }
        Err(_) => ExitCode::FAILURE,
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!("rginx: {e}\n{USAGE}\n{}", run::NET_USAGE);
    ExitCode::from(2)
}

type Options = (Conf, Option<usize>, Option<Duration>, Option<usize>);

/// The configuration file first, then the flags on top of it.
fn options(rest: &[String]) -> Result<Options, String> {
    let mut it = rest.iter();
    let (mut file, mut sets, mut kv, mut pool) = (None, vec![], None, None);
    let (mut worker, mut secs, mut max) = (None, None, None);
    while let Some(a) = it.next() {
        let v = it.next().ok_or(format!("{a} needs a value"))?;
        let n = || v.parse::<u64>().map_err(|_| format!("{a}: bad {v}"));
        match a.as_str() {
            "-c" => file = Some(v.clone()),
            "-p" => sets.push(format!("listen {v}")),
            "--root" => sets.push(format!("root {v}")),
            "--set" => sets.push(v.clone()),
            "--kv" => kv = Some(v.clone()),
            "--pool" => pool = Some(n()?),
            "--worker" => worker = Some(n()? as usize),
            "-w" => secs = Some(Duration::from_secs(n()?)),
            "--max-sockets" => max = Some(n()? as usize),
            _ => return Err(format!("bad option {a}")),
        }
    }
    let mut conf = match file {
        Some(f) => {
            let t =
                std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?;
            Conf::parse(&t).map_err(|e| format!("{f}: {e}"))?
        }
        None => Conf::default(),
    };
    for s in &sets {
        let w: Vec<&str> = s.split_whitespace().collect();
        if let Some((k, a)) = w.split_first() {
            conf.set(k, a)?;
        }
    }
    if let Some(addr) = kv {
        let pool = pool.unwrap_or(8).to_string();
        conf.set("upstream", &["kv", addr.as_str(), pool.as_str()])?;
        conf.add_location("/kv/", "kv")?;
    } else if let Some(p) = pool {
        for u in &mut conf.upstreams {
            u.pool = p.clamp(1, 1024) as usize;
        }
    }
    Ok((conf, worker, secs, max))
}

/// One lane: its own executor, stack and device. Returns its
/// connections and requests.
fn serve(
    args: &run::NetArgs,
    conf: Conf,
    me: &str,
    secs: Option<Duration>,
) -> Result<(u64, u64), String> {
    let site = match &conf.root {
        Some(r) => Site::load(r, &conf.index)?,
        None => Site::default(),
    };
    let (dev, stack) = args.open().map_err(|e| e.to_string())?;
    let mut ex = Executor::new(DevDriver::new(dev, Clock::new()), stack);
    let net = ex.net();
    let ups = conf.upstreams.iter().cloned().map(Upstream::new).collect();
    let srv = Rc::new(Server {
        conf,
        site,
        ups,
        date: RefCell::new(DateCache::default()),
        c: Counters::default(),
    });
    let port = srv.conf.listen;
    let l = net.listen(port, 511).map_err(|e| e.to_string())?;
    println!(
        "{me}: listening on {}:{port}, {} files ({} bytes) in memory",
        args.cfg.ip,
        srv.site.len(),
        srv.site.bytes
    );
    for (prefix, i) in &srv.conf.locations {
        let u = &srv.conf.upstreams[*i];
        println!("{me}: {prefix} -> {} ({}, pool {})", u.addr, u.name, u.pool);
    }
    let accept_loop = async {
        loop {
            let s = match l.accept().await {
                Ok(s) => s,
                Err(e) => return Err::<(), rnet::Error>(e),
            };
            let c = &srv.c;
            add(&c.accepted, 1);
            if c.active.get() >= srv.conf.worker_connections as u64 {
                add(&c.refused, 1);
                net.spawn(refuse(net.clone(), s, srv.clone()));
                continue;
            }
            add(&c.handled, 1);
            add(&c.active, 1);
            net.spawn(connection(net.clone(), s, srv.clone()));
        }
    };
    let r: Option<Result<(), rnet::Error>> = match secs {
        Some(d) => ex.block_on(net.timeout(d, accept_loop)),
        None => ex.block_on(accept_loop).map(Some),
    }
    .map_err(|e| e.to_string())?;
    if let Some(Err(e)) = r {
        return Err(e.to_string());
    }
    let c = &srv.c;
    println!(
        "{me}: {} connections ({} refused), {} requests",
        c.accepted.get(),
        c.refused.get(),
        c.requests.get()
    );
    println!("{me}: {c}");
    // What the stack still holds: closed connections stay in TIME-WAIT
    // for 60 s, and they take room in rnet's socket table.
    let mut states = std::collections::BTreeMap::new();
    for i in net.with_stack(|s| s.tcp_sockets()) {
        *states.entry(i.state.to_string()).or_insert(0) += 1;
    }
    let list: Vec<String> =
        states.iter().map(|(k, v)| format!("{k} {v}")).collect();
    println!("{me}: sockets at exit: {}", list.join(", "));
    if args.stats {
        println!("executor: {}", ex.stats());
        let now = net.now();
        net.with_stack(|s| run::report(s, now));
    }
    Ok((c.accepted.get(), c.requests.get()))
}

// ---- client connections ----------------------------------------------

/// Counts a connection as active until its task ends, however it ends.
struct Active<'a>(&'a Counters);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.active.set(self.0.active.get() - 1);
    }
}

/// A gauge (waiting, writing) held up while a future runs.
async fn gauge<F: Future>(c: &Cell<u64>, f: F) -> F::Output {
    add(c, 1);
    let v = f.await;
    c.set(c.get() - 1);
    v
}

/// One /kv/ request waiting for its upstream round trip.
struct KvReq {
    key: Vec<u8>,
    head_only: bool,
    keep: Keep,
}

enum Route<'a> {
    File(&'a File),
    Kv(usize, Vec<u8>),
    Status,
    Code(u16),
}

impl Server {
    fn route(&self, req: &Request) -> Route<'_> {
        if req.method != "GET" && req.method != "HEAD" {
            return Route::Code(405);
        }
        let path = req.target.split('?').next().unwrap_or("/");
        if self.conf.status.as_deref() == Some(path) {
            return Route::Status;
        }
        for (prefix, up) in &self.conf.locations {
            if let Some(k) = path.strip_prefix(prefix.as_str()) {
                return match percent_decode(k) {
                    Some(key) if !key.is_empty() => Route::Kv(*up, key),
                    _ => Route::Code(400),
                };
            }
        }
        let file = percent_decode(path)
            .and_then(|p| String::from_utf8(p).ok())
            .and_then(|p| self.site.get(&p));
        match file {
            Some(f) => Route::File(f),
            None => Route::Code(404),
        }
    }

    fn date(&self) -> std::cell::RefMut<'_, DateCache> {
        self.date.borrow_mut()
    }

    /// A short answer that rginx writes itself.
    fn text(&self, out: &mut Vec<u8>, code: u16, body: &str, k: Keep) {
        text(out, code, self.date().now(), body, k);
        self.c.answered(code);
    }
}

/// Writes `out` and then `body` (if any), and empties `out`.
async fn send(
    s: &TcpStream,
    c: &Counters,
    out: &mut Vec<u8>,
    body: &[u8],
) -> Result<(), rnet::Error> {
    add(&c.bytes_out, (out.len() + body.len()) as u64);
    gauge(&c.writing, async {
        s.write_all(out).await?;
        s.write_all(body).await
    })
    .await?;
    out.clear();
    Ok(())
}

/// One connection: read, answer every whole request in what arrived (in
/// order: RFC 9112 9.3.2), write the answers, repeat.
async fn connection(net: Net, s: TcpStream, srv: Rc<Server>) {
    let srv = &*srv;
    let _active = Active(&srv.c);
    // nginx's tcp_nodelay on: a response leaves when it is written.
    let _ = net.with_stack(|st| st.tcp_set_nodelay(s.handle(), true));
    let idle = Duration::from_secs(srv.conf.keepalive_timeout);
    let mut buf = vec![0u8; 16384];
    let mut have = 0;
    let mut out = Vec::with_capacity(16384);
    let mut kv: Vec<KvReq> = Vec::new();
    let mut served = 0u64;
    loop {
        // rhttpd's parser refuses heads over 8 KiB and bodies over 1 MiB,
        // so the buffer stops growing.
        if have == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let read = net.timeout(idle, s.read(&mut buf[have..]));
        let r = if have == 0 {
            gauge(&srv.c.waiting, read).await
        } else {
            read.await
        };
        match r {
            Some(Ok(n)) if n > 0 => have += n,
            // Idle too long, the client closed, or the connection broke.
            _ => return,
        }
        let mut used = 0;
        let mut open = true;
        let mut up = 0;
        while open {
            let (req, len) = match parse(&buf[used..have]) {
                Ok(Parsed::Request(r, len)) if have - used >= len => (r, len),
                // Not all of it yet (the head, or the body after it).
                Ok(_) => break,
                Err(Refusal(code)) => {
                    // Whatever follows a request we cannot parse cannot be
                    // framed either: answer, then close (as rhttpd does).
                    if run_kv(&net, srv, up, &mut kv, &mut out).await.is_err() {
                        return;
                    }
                    let k = Keep {
                        open: false,
                        minor: 1,
                    };
                    srv.text(&mut out, code, rginx::reason(code), k);
                    used = have;
                    open = false;
                    break;
                }
            };
            used += len;
            served += 1;
            let keep = Keep {
                open: req.keep_alive && served < srv.conf.keepalive_requests,
                minor: req.minor,
            };
            open = keep.open;
            let head_only = req.method == "HEAD";
            let route = srv.route(&req);
            if let Route::Kv(u, key) = route {
                let flush = u != up || kv.len() >= KV_BATCH;
                if flush
                    && run_kv(&net, srv, up, &mut kv, &mut out).await.is_err()
                {
                    return;
                }
                up = u;
                kv.push(KvReq {
                    key,
                    head_only,
                    keep,
                });
                continue;
            }
            if run_kv(&net, srv, up, &mut kv, &mut out).await.is_err() {
                return;
            }
            match route {
                Route::File(f) => {
                    head(&mut out, 200, srv.date().now(), &f.fixed, keep);
                    srv.c.answered(200);
                    if head_only {
                        continue;
                    }
                    if f.body.len() < BIG {
                        out.extend_from_slice(&f.body);
                    } else if send(&s, &srv.c, &mut out, &f.body).await.is_err()
                    {
                        return;
                    }
                }
                Route::Status => {
                    let page = srv.c.status_page();
                    srv.text(&mut out, 200, &page, keep);
                }
                Route::Code(code) => {
                    srv.text(&mut out, code, rginx::reason(code), keep);
                }
                Route::Kv(..) => {}
            }
        }
        if run_kv(&net, srv, up, &mut kv, &mut out).await.is_err() {
            return;
        }
        buf.copy_within(used..have, 0);
        have -= used;
        if !out.is_empty() && send(&s, &srv.c, &mut out, &[]).await.is_err() {
            return;
        }
        if !open {
            linger(&net, s).await;
            return;
        }
    }
}

/// Over `worker_connections`: 503 and close (nginx's limit_conn answer).
async fn refuse(net: Net, s: TcpStream, srv: Rc<Server>) {
    let mut out = Vec::new();
    let k = Keep {
        open: false,
        minor: 1,
    };
    srv.text(&mut out, 503, "Service Unavailable", k);
    if send(&s, &srv.c, &mut out, &[]).await.is_ok() {
        linger(&net, s).await;
    }
}

/// Our FIN, then whatever the client still sends is read and dropped
/// until it closes too, or for at most `LINGER`.
async fn linger(net: &Net, s: TcpStream) {
    if s.shutdown().is_err() {
        return;
    }
    let mut buf = [0u8; 4096];
    let drain = async {
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    };
    net.timeout(LINGER, drain).await;
}

// ---- the upstream pool -----------------------------------------------

/// Connections to one kvring, at most `pool` of them, opened when first
/// needed and kept while they work. A task that finds them all busy
/// waits in line; a connection given back wakes the first in line.
struct Upstream {
    conf: UpstreamConf,
    idle: RefCell<Vec<UpConn>>,
    open: Cell<usize>,
    line: RefCell<VecDeque<(u64, Waker)>>,
    tickets: Cell<u64>,
}

struct UpConn {
    s: TcpStream,
    rbuf: Vec<u8>,
    have: usize,
    wbuf: Vec<u8>,
}

/// A connection taken from the pool. Dropped without `give_back` (an
/// error, or the exchange cancelled by its timeout), it is closed and
/// its place in the pool is free again.
struct Lease<'a> {
    up: &'a Upstream,
    conn: Option<UpConn>,
    /// Whether this lease still holds a place in the pool.
    holds: bool,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if self.holds {
            self.up.open.set(self.up.open.get() - 1);
            self.up.wake_one();
        }
    }
}

impl Lease<'_> {
    fn give_back(mut self) {
        if let Some(c) = self.conn.take() {
            self.holds = false;
            self.up.idle.borrow_mut().push(c);
            self.up.wake_one();
        }
    }
}

/// Waiting in line for a connection. Leaving the line early (the
/// waiting future dropped) takes the ticket out, so a wakeup is never
/// spent on a task that stopped waiting.
struct InLine<'a> {
    up: &'a Upstream,
    ticket: Option<u64>,
}

impl Future for InLine<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let up = self.up;
        let mut line = up.line.borrow_mut();
        match self.ticket {
            None => {
                let t = up.tickets.get();
                up.tickets.set(t + 1);
                line.push_back((t, cx.waker().clone()));
                drop(line);
                self.ticket = Some(t);
                Poll::Pending
            }
            Some(t) => match line.iter_mut().find(|(x, _)| *x == t) {
                // Still in line: woken for some other reason.
                Some((_, w)) => {
                    w.clone_from(cx.waker());
                    Poll::Pending
                }
                None => {
                    drop(line);
                    self.ticket = None;
                    Poll::Ready(())
                }
            },
        }
    }
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket {
            self.up.line.borrow_mut().retain(|(x, _)| *x != t);
        }
    }
}

impl Upstream {
    fn new(conf: UpstreamConf) -> Upstream {
        Upstream {
            conf,
            idle: RefCell::new(Vec::new()),
            open: Cell::new(0),
            line: RefCell::new(VecDeque::new()),
            tickets: Cell::new(0),
        }
    }

    fn wake_one(&self) {
        let first = self.line.borrow_mut().pop_front();
        if let Some((_, w)) = first {
            w.wake();
        }
    }

    async fn take(&self, net: &Net, c: &Counters) -> Result<Lease<'_>, ()> {
        let mut waited = false;
        loop {
            let idle = self.idle.borrow_mut().pop();
            if let Some(conn) = idle {
                return Ok(Lease {
                    up: self,
                    conn: Some(conn),
                    holds: true,
                });
            }
            if self.open.get() < self.conf.pool {
                self.open.set(self.open.get() + 1);
                add(&c.up_connects, 1);
                // From here the lease owns the place in the pool, so a
                // failed or cancelled connect gives it back.
                let mut lease = Lease {
                    up: self,
                    conn: None,
                    holds: true,
                };
                let s = net.connect(self.conf.addr).await.map_err(drop)?;
                let _ =
                    net.with_stack(|st| st.tcp_set_nodelay(s.handle(), true));
                lease.conn = Some(UpConn {
                    s,
                    rbuf: vec![0; 16384],
                    have: 0,
                    wbuf: Vec::new(),
                });
                return Ok(lease);
            }
            if !waited {
                add(&c.up_waits, 1);
                waited = true;
            }
            InLine {
                up: self,
                ticket: None,
            }
            .await;
        }
    }
}

/// Sends the waiting /kv/ requests to upstream `up` and appends their
/// answers to `out`, in order. Err only when writing to the client
/// fails; upstream trouble becomes 502 or 504 answers.
async fn run_kv(
    net: &Net,
    srv: &Server,
    up: usize,
    kv: &mut Vec<KvReq>,
    out: &mut Vec<u8>,
) -> Result<(), ()> {
    if kv.is_empty() {
        return Ok(());
    }
    let Some(u) = srv.ups.get(up) else {
        kv.clear();
        return Ok(());
    };
    let c = &srv.c;
    add(&c.kv_requests, kv.len() as u64);
    add(&c.up_exchanges, 1);
    let mut done = 0;
    let mut tries = 0;
    let r = loop {
        let x = exchange(net, srv, u, kv, out, &mut done);
        let r = net.timeout(UP_TIMEOUT, x).await;
        tries += 1;
        // A pooled connection that kvring has closed fails before the
        // first reply; one more try opens a new one (nginx:
        // proxy_next_upstream). GET is safe to send twice.
        if matches!(r, Some(Err(()))) && done == 0 && tries < 2 {
            continue;
        }
        break r;
    };
    let code = match r {
        Some(Ok(())) => 0,
        Some(Err(())) => {
            add(&c.up_errors, 1);
            502
        }
        None => {
            add(&c.up_timeouts, 1);
            504
        }
    };
    for q in kv.get(done..).unwrap_or(&[]) {
        srv.text(out, code, rginx::reason(code), q.keep);
    }
    kv.clear();
    Ok(())
}

/// One round trip: every GET in one write, then the replies as they
/// come. `done` counts the requests answered, for the caller to answer
/// the rest if this fails half way.
async fn exchange(
    net: &Net,
    srv: &Server,
    u: &Upstream,
    kv: &[KvReq],
    out: &mut Vec<u8>,
    done: &mut usize,
) -> Result<(), ()> {
    let mut lease = u.take(net, &srv.c).await?;
    let Some(conn) = lease.conn.as_mut() else {
        return Err(());
    };
    conn.wbuf.clear();
    for q in kv {
        push_get(&mut conn.wbuf, &q.key);
    }
    conn.s.write_all(&conn.wbuf).await.map_err(drop)?;
    let mut at = 0;
    while *done < kv.len() {
        match parse_reply(&conn.rbuf[at..conn.have]) {
            Ok(Some((reply, n))) => {
                let q = &kv[*done];
                answer(srv, out, &conn.rbuf[at..at + n], reply, q);
                at += n;
                *done += 1;
                continue;
            }
            Ok(None) => {}
            Err(_) => return Err(()),
        }
        // Keep the partial reply, make room after it, read more.
        conn.rbuf.copy_within(at..conn.have, 0);
        conn.have -= at;
        at = 0;
        if conn.have == conn.rbuf.len() {
            if conn.rbuf.len() > rginx::MAX_VALUE {
                return Err(());
            }
            conn.rbuf.resize(conn.rbuf.len() * 2, 0);
        }
        match conn.s.read(&mut conn.rbuf[conn.have..]).await {
            Ok(n) if n > 0 => conn.have += n,
            _ => return Err(()),
        }
    }
    conn.rbuf.copy_within(at..conn.have, 0);
    conn.have -= at;
    lease.give_back();
    Ok(())
}

/// One kvring reply as an HTTP response. `b` holds exactly the reply.
fn answer(srv: &Server, out: &mut Vec<u8>, b: &[u8], r: Reply, q: &KvReq) {
    match r {
        Reply::Bulk(v) => {
            let value = b.get(v).unwrap_or(&[]);
            value_head(out, srv.date().now(), value.len(), q.keep);
            srv.c.answered(200);
            if !q.head_only {
                out.extend_from_slice(value);
            }
        }
        Reply::Nil => srv.text(out, 404, "Not Found", q.keep),
        Reply::Error(e) => {
            let msg = String::from_utf8_lossy(b.get(e).unwrap_or(&[]));
            srv.text(out, 502, &format!("upstream: {msg}\n"), q.keep);
        }
        Reply::Simple(_) | Reply::Int(_) => {
            srv.text(out, 502, "upstream: unexpected reply\n", q.keep)
        }
    }
}

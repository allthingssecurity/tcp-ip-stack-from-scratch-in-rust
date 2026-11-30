//! rginx without any I/O: its configuration, the static site it loads
//! into memory, the RESP replies it reads from kvring, the response
//! heads it writes and its counters. main.rs runs it on rnet's executor.
//!
//! The request parser is rhttpd's (chapter 13), so the two servers
//! refuse the same requests with the same status codes.

#![deny(unsafe_code)]

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::SocketAddrV4;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

// ---- configuration ---------------------------------------------------

/// One upstream: where kvring listens and how many connections to it
/// this rginx keeps (nginx: `upstream` with `server` and `keepalive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamConf {
    pub name: String,
    pub addr: SocketAddrV4,
    pub pool: usize,
}

/// The configuration: nginx's directive names where nginx has the same
/// thing, one directive per line, `#` starts a comment, a trailing `;`
/// is allowed out of habit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conf {
    pub listen: u16,
    /// The directory loaded into memory at start (`None`: no files).
    pub root: Option<PathBuf>,
    pub index: String,
    pub keepalive_timeout: u64,
    pub keepalive_requests: u64,
    /// Open client connections; one more is answered 503 and closed.
    pub worker_connections: usize,
    pub upstreams: Vec<UpstreamConf>,
    /// Path prefix and the index of the upstream it goes to.
    pub locations: Vec<(String, usize)>,
    /// Where the counters are served (nginx's stub_status), if anywhere.
    pub status: Option<String>,
}

impl Default for Conf {
    fn default() -> Conf {
        Conf {
            listen: 80,
            root: None,
            index: "index.html".into(),
            // nginx's defaults: keepalive_timeout 75s, keepalive_requests
            // 1000 (since 1.19.10), worker_connections 512.
            keepalive_timeout: 75,
            keepalive_requests: 1000,
            worker_connections: 512,
            upstreams: Vec::new(),
            locations: Vec::new(),
            status: None,
        }
    }
}

fn num<T: std::str::FromStr>(k: &str, v: Option<&&str>) -> Result<T, String> {
    let v = v.ok_or(format!("{k}: needs a value"))?;
    v.parse().map_err(|_| format!("{k}: bad value {v:?}"))
}

impl Conf {
    /// Reads a configuration file's text on top of the defaults.
    pub fn parse(text: &str) -> Result<Conf, String> {
        let mut c = Conf::default();
        let mut locs = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            let line = line.trim_end_matches(';').trim();
            let w: Vec<&str> = line.split_whitespace().collect();
            let Some((&k, args)) = w.split_first() else {
                continue;
            };
            let err = |e: String| format!("line {}: {e}", n + 1);
            match k {
                "location" => match args {
                    [prefix, up] if prefix.starts_with('/') => {
                        locs.push((prefix.to_string(), up.to_string()))
                    }
                    _ => return Err(err("location PREFIX UPSTREAM".into())),
                },
                _ => c.set(k, args).map_err(err)?,
            }
        }
        for (prefix, up) in locs {
            c.add_location(&prefix, &up)?;
        }
        Ok(c)
    }

    /// One directive; also how command-line flags override the file.
    pub fn set(&mut self, k: &str, a: &[&str]) -> Result<(), String> {
        let one = a.first();
        match k {
            "listen" => self.listen = num::<u16>(k, one)?.max(1),
            "root" => self.root = Some(PathBuf::from(num::<String>(k, one)?)),
            "index" => self.index = num(k, one)?,
            "keepalive_timeout" => {
                let v: String = num(k, one)?;
                self.keepalive_timeout = v
                    .trim_end_matches('s')
                    .parse()
                    .map_err(|_| format!("{k}: bad value {v:?}"))?;
            }
            "keepalive_requests" => {
                self.keepalive_requests = num::<u64>(k, one)?.max(1)
            }
            "worker_connections" => {
                self.worker_connections = num::<usize>(k, one)?.max(1)
            }
            "status" => self.status = Some(num(k, one)?),
            "upstream" => {
                let [name, addr, rest @ ..] = a else {
                    return Err("upstream NAME ADDR:PORT [POOL]".into());
                };
                let addr = addr
                    .parse()
                    .map_err(|_| format!("upstream: bad address {addr}"))?;
                let pool = match rest.first() {
                    Some(p) => p
                        .parse::<usize>()
                        .ok()
                        .filter(|&p| (1..=1024).contains(&p))
                        .ok_or("upstream: pool must be 1-1024")?,
                    None => 8,
                };
                let u = UpstreamConf {
                    name: name.to_string(),
                    addr,
                    pool,
                };
                match self.upstreams.iter_mut().find(|x| x.name == u.name) {
                    Some(x) => *x = u,
                    None => self.upstreams.push(u),
                }
            }
            _ => return Err(format!("unknown directive {k}")),
        }
        Ok(())
    }

    pub fn add_location(
        &mut self,
        prefix: &str,
        up: &str,
    ) -> Result<(), String> {
        let i = self
            .upstreams
            .iter()
            .position(|u| u.name == up)
            .ok_or(format!("location {prefix}: no upstream {up}"))?;
        self.locations.retain(|(p, _)| p != prefix);
        self.locations.push((prefix.to_string(), i));
        Ok(())
    }
}

// ---- the static site, in memory --------------------------------------

/// The most a site may hold, so that a wrong `root` (a home directory)
/// fails at start instead of eating the VM's memory.
pub const MAX_SITE_BYTES: usize = 512 << 20;
pub const MAX_FILES: usize = 100_000;
const MAX_DEPTH: usize = 16;

/// One file, ready to send: the header lines that never change and the
/// body. Only `Date` and `Connection` are added per response.
#[derive(Debug)]
pub struct File {
    pub fixed: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Site {
    files: HashMap<String, File>,
    index: String,
    pub bytes: usize,
}

pub fn content_type(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map_or("", |(_, e)| e);
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "json" => "application/json",
        "txt" => "text/plain",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

impl Site {
    /// Reads every regular file under `root` into memory. Symbolic links
    /// are skipped: what is served is what is under `root`, nothing else.
    pub fn load(root: &Path, index: &str) -> Result<Site, String> {
        let mut site = Site {
            index: index.into(),
            ..Site::default()
        };
        site.walk(root, "", 0)?;
        Ok(site)
    }

    fn walk(
        &mut self,
        dir: &Path,
        url: &str,
        depth: usize,
    ) -> Result<(), String> {
        let e = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        if depth > MAX_DEPTH {
            return Err(format!("{}: nested too deep", dir.display()));
        }
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .map_err(|x| e(dir, x))?
            .filter_map(Result::ok)
            .collect();
        names.sort_by_key(|d| d.file_name());
        for d in names {
            let p = d.path();
            let Some(name) = d.file_name().to_str().map(String::from) else {
                continue; // a name that is not UTF-8 has no URL here
            };
            let meta = std::fs::symlink_metadata(&p).map_err(|x| e(&p, x))?;
            let path = format!("{url}/{name}");
            if meta.is_dir() {
                self.walk(&p, &path, depth + 1)?;
            } else if meta.is_file() {
                let body = std::fs::read(&p).map_err(|x| e(&p, x))?;
                self.bytes += body.len();
                if self.bytes > MAX_SITE_BYTES || self.files.len() >= MAX_FILES
                {
                    return Err(format!(
                        "more than {MAX_FILES} files or {MAX_SITE_BYTES} \
                         bytes under the root"
                    ));
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());
                let fixed = fixed_headers(&path, body.len(), mtime);
                self.files.insert(path, File { fixed, body });
            }
        }
        Ok(())
    }

    pub fn add(&mut self, path: &str, body: Vec<u8>) {
        self.bytes += body.len();
        let fixed = fixed_headers(path, body.len(), 0);
        self.files.insert(path.into(), File { fixed, body });
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The file for a decoded request path; a path ending in `/` gets
    /// the directory's index file.
    pub fn get(&self, path: &str) -> Option<&File> {
        if path.ends_with('/') {
            let p = format!("{path}{}", self.index);
            return self.files.get(&p);
        }
        self.files.get(path)
    }
}

/// The headers of a file that never change (nginx sends the same set,
/// and its ETag is the same mtime-length pair in hex).
fn fixed_headers(path: &str, len: usize, mtime: u64) -> String {
    format!(
        "Content-Type: {}\r\nContent-Length: {len}\r\n\
         Last-Modified: {}\r\nETag: \"{mtime:x}-{len:x}\"\r\n",
        content_type(path),
        rhttpd::http_date(mtime)
    )
}

/// `%XX` escapes decoded (RFC 3986 2.1); `None` for a broken escape.
pub fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    Some(out)
}

// ---- RESP, the client side -------------------------------------------

/// The largest value rginx takes from an upstream (kvring's own limit
/// is 1 MiB per argument, so a SET can store no more).
pub const MAX_VALUE: usize = 64 << 20;

/// One reply from kvring; ranges point into the buffer it was read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Bulk(Range<usize>),
    Nil,
    Simple(Range<usize>),
    Error(Range<usize>),
    Int(i64),
}

fn crlf_line(b: &[u8], at: usize) -> Option<(Range<usize>, usize)> {
    let rest = b.get(at..)?;
    let i = rest.windows(2).position(|w| w == b"\r\n")?;
    Some((at..at + i, at + i + 2))
}

/// Finds one reply at the start of `b`: `Ok(None)` if it is not all
/// here yet. Like kvring's parser, it believes no length it has not
/// checked against a limit.
pub fn parse_reply(b: &[u8]) -> Result<Option<(Reply, usize)>, &'static str> {
    let Some(&tag) = b.first() else {
        return Ok(None);
    };
    let Some((line, next)) = crlf_line(b, 1) else {
        return if b.len() > 64 && tag != b'+' && tag != b'-' {
            Err("reply line too long")
        } else {
            Ok(None)
        };
    };
    let text =
        std::str::from_utf8(&b[line.clone()]).map_err(|_| "not UTF-8")?;
    match tag {
        b'+' => Ok(Some((Reply::Simple(line), next))),
        b'-' => Ok(Some((Reply::Error(line), next))),
        b':' => {
            let v = text.parse().map_err(|_| "bad integer")?;
            Ok(Some((Reply::Int(v), next)))
        }
        b'$' if text == "-1" => Ok(Some((Reply::Nil, next))),
        b'$' => {
            let len: usize = text.parse().map_err(|_| "bad length")?;
            if len > MAX_VALUE {
                return Err("value too large");
            }
            let end = next + len;
            match b.get(end..end + 2) {
                None => Ok(None),
                Some(b"\r\n") => Ok(Some((Reply::Bulk(next..end), end + 2))),
                Some(_) => Err("expected CRLF"),
            }
        }
        _ => Err("unexpected reply type"),
    }
}

/// Appends `GET key` as a RESP array.
pub fn push_get(out: &mut Vec<u8>, key: &[u8]) {
    let _ = write!(Buf(out), "*2\r\n$3\r\nGET\r\n${}\r\n", key.len());
    out.extend_from_slice(key);
    out.extend_from_slice(b"\r\n");
}

/// `write!` into a byte vector.
struct Buf<'a>(&'a mut Vec<u8>);

impl fmt::Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

// ---- responses -------------------------------------------------------

pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

/// How a response ends its head: whether the connection stays open, and
/// for which HTTP version (1.0 has to be told it was kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keep {
    pub open: bool,
    pub minor: u8,
}

/// Appends a status line, `Server`, `Date`, the `fixed` lines (which
/// carry Content-Type and Content-Length) and `Connection`.
pub fn head(out: &mut Vec<u8>, code: u16, date: &str, fixed: &str, k: Keep) {
    let _ = write!(
        Buf(out),
        "HTTP/1.1 {code} {}\r\nServer: rginx\r\nDate: {date}\r\n{fixed}",
        reason(code)
    );
    if !k.open {
        out.extend_from_slice(b"Connection: close\r\n");
    } else if k.minor == 0 {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

/// A whole response with a short text body (errors, the status page).
pub fn text(out: &mut Vec<u8>, code: u16, date: &str, body: &str, k: Keep) {
    let mut fixed = format!(
        "Content-Type: text/plain\r\nContent-Length: {}\r\n",
        body.len()
    );
    if code == 405 {
        fixed.push_str("Allow: GET, HEAD\r\n");
    }
    head(out, code, date, &fixed, k);
    out.extend_from_slice(body.as_bytes());
}

/// A value from kvring as a response.
pub fn value_head(out: &mut Vec<u8>, date: &str, len: usize, k: Keep) {
    let fixed = format!(
        "Content-Type: application/octet-stream\r\nContent-Length: {len}\r\n"
    );
    head(out, 200, date, &fixed, k);
}

// ---- counters --------------------------------------------------------

/// What one rginx counted. One thread, so plain `Cell`s.
#[derive(Debug, Default)]
pub struct Counters {
    pub accepted: Cell<u64>,
    pub handled: Cell<u64>,
    /// Answered 503 because `worker_connections` were open.
    pub refused: Cell<u64>,
    pub active: Cell<u64>,
    /// Connections waiting for a request, and writing a response.
    pub waiting: Cell<u64>,
    pub writing: Cell<u64>,
    pub requests: Cell<u64>,
    /// Responses by class: 2xx, 3xx, 4xx, 5xx.
    pub status: [Cell<u64>; 4],
    pub bytes_out: Cell<u64>,
    pub kv_requests: Cell<u64>,
    pub up_connects: Cell<u64>,
    pub up_errors: Cell<u64>,
    pub up_timeouts: Cell<u64>,
    /// Exchanges that found every pooled connection busy and waited.
    pub up_waits: Cell<u64>,
    pub up_exchanges: Cell<u64>,
}

pub fn add(c: &Cell<u64>, n: u64) {
    c.set(c.get() + n);
}

impl Counters {
    pub fn answered(&self, code: u16) {
        add(&self.requests, 1);
        if let Some(c) =
            self.status.get(usize::from(code / 100).wrapping_sub(2))
        {
            add(c, 1);
        }
    }

    /// nginx's stub_status page, line for line, so the same script reads
    /// both servers; then rginx's own lines.
    pub fn status_page(&self) -> String {
        let g = |c: &Cell<u64>| c.get();
        let a = g(&self.active);
        let (wa, wr) = (g(&self.waiting), g(&self.writing));
        format!(
            "Active connections: {a}\nserver accepts handled requests\n \
             {} {} {}\nReading: {} Writing: {wr} Waiting: {wa}\n{self}\n",
            g(&self.accepted),
            g(&self.handled),
            g(&self.requests),
            a.saturating_sub(wa + wr),
        )
    }
}

impl fmt::Display for Counters {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let g = |c: &Cell<u64>| c.get();
        let s = &self.status;
        writeln!(
            f,
            "responses: 2xx {} 3xx {} 4xx {} 5xx {}; refused {}; bytes {}",
            g(&s[0]),
            g(&s[1]),
            g(&s[2]),
            g(&s[3]),
            g(&self.refused),
            g(&self.bytes_out)
        )?;
        write!(
            f,
            "upstream: kv requests {} in {} exchanges, connects {}, \
             errors {}, timeouts {}, pool waits {}",
            g(&self.kv_requests),
            g(&self.up_exchanges),
            g(&self.up_connects),
            g(&self.up_errors),
            g(&self.up_timeouts),
            g(&self.up_waits)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file() {
        let c = Conf::parse(
            "# test\nlisten 8080;\nroot /srv/www\nlocation /kv/ kv\n\
             upstream kv 10.0.0.1:6379 4  # kvring-k\nstatus /st\n\
             keepalive_timeout 30s\n",
        )
        .unwrap();
        assert_eq!(c.listen, 8080);
        assert_eq!(c.root, Some(PathBuf::from("/srv/www")));
        assert_eq!(c.upstreams[0].pool, 4);
        assert_eq!(c.locations, vec![("/kv/".to_string(), 0)]);
        assert_eq!((c.keepalive_timeout, c.status), (30, Some("/st".into())));
        assert!(Conf::parse("location /kv/ nosuch").is_err());
        assert!(Conf::parse("listen x").is_err());
        assert!(Conf::parse("upstream kv 10.0.0.1:6379 0").is_err());
        assert!(Conf::parse("frobnicate 1").is_err());
    }

    #[test]
    fn site_from_a_directory() {
        let dir =
            std::env::temp_dir().join(format!("rginx-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("index.html"), "<p>hi</p>\n").unwrap();
        std::fs::write(dir.join("sub/a b.txt"), "x").unwrap();
        let s = Site::load(&dir, "index.html").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((s.len(), s.bytes), (2, 11));
        let f = s.get("/").unwrap();
        assert!(f.fixed.starts_with("Content-Type: text/html\r\n"));
        assert!(f.fixed.contains("Content-Length: 10\r\n"));
        let p = percent_decode("/sub/a%20b.txt").unwrap();
        assert!(s.get(std::str::from_utf8(&p).unwrap()).is_some());
        assert!(s.get("/sub/").is_none());
        assert_eq!(percent_decode("%2"), None);
        assert_eq!(percent_decode("%zz"), None);
    }

    #[test]
    fn replies() {
        let b = b"$5\r\nhello\r\n$-1\r\n-ERR no\r\n:42\r\n+OK\r\n$3\r\nab";
        let mut at = 0;
        let mut got = Vec::new();
        while let Ok(Some((r, n))) = parse_reply(&b[at..]) {
            got.push(r);
            at += n;
        }
        assert_eq!(
            got,
            vec![
                Reply::Bulk(4..9),
                Reply::Nil,
                Reply::Error(1..7),
                Reply::Int(42),
                Reply::Simple(1..3)
            ]
        );
        assert_eq!(&b[at..], b"$3\r\nab");
        assert_eq!(parse_reply(b"$99999999999\r\n"), Err("value too large"));
        assert_eq!(parse_reply(b"$3\r\nabcde"), Err("expected CRLF"));
        assert!(parse_reply(&[b'$'; 100]).is_err());
        let mut out = Vec::new();
        push_get(&mut out, b"k1");
        assert_eq!(out, b"*2\r\n$3\r\nGET\r\n$2\r\nk1\r\n");
    }

    #[test]
    fn heads_and_counters() {
        let mut out = Vec::new();
        let k = Keep {
            open: false,
            minor: 1,
        };
        text(&mut out, 404, "D", "Not Found", k);
        let t = String::from_utf8(out).unwrap();
        assert!(t.starts_with("HTTP/1.1 404 Not Found\r\nServer: rginx\r\n"));
        assert!(t.ends_with("Connection: close\r\n\r\nNot Found"));
        let c = Counters::default();
        c.answered(200);
        c.answered(503);
        c.answered(99);
        assert_eq!(c.requests.get(), 3);
        assert_eq!((c.status[0].get(), c.status[3].get()), (1, 1));
        assert!(
            c.status_page()
                .contains("server accepts handled requests\n 0 0 3\n")
        );
    }
}

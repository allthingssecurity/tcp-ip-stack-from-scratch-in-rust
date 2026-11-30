//! rhttpd's HTTP/1.1, without any I/O: finding a whole request in the
//! bytes a client sent, and writing the response to it. The server on
//! rnet (main.rs) and its twin on the kernel's sockets (bin/rhttpd-k.rs)
//! share it, so when the two differ, the difference is the stack.
//!
//! What it does: GET and HEAD of a few bodies kept in memory, persistent
//! connections (RFC 9112 9.3), pipelined requests answered in order, a
//! request body skipped by its Content-Length. What it refuses: chunked
//! request bodies (501), a request with both Transfer-Encoding and
//! Content-Length (400, RFC 9112 6.1), an HTTP/1.1 request without Host
//! (400, RFC 9112 3.2), headers over 8 KiB (431), a body over 1 MiB
//! (413). Every refusal closes the connection.

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

/// The largest request head (request line and headers) we accept.
pub const MAX_HEAD: usize = 8192;
/// The largest request body we accept (and skip): we serve no uploads.
pub const MAX_BODY: usize = 1 << 20;

/// One request, borrowed from the client's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    /// The minor version: HTTP/1.0 or HTTP/1.1.
    pub minor: u8,
    pub keep_alive: bool,
    /// Bytes of body after the head, to skip.
    pub body_len: usize,
}

/// Why a request cannot be served: the status to answer with, after
/// which the connection closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal(pub u16);

/// What `parse` found at the start of the buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed<'a> {
    /// A request whose head and body take the first `len` bytes.
    Request(Request<'a>, usize),
    /// Not all of it yet.
    Partial,
}

/// The next line of `b` from `at`: its text without CR LF (a bare LF is
/// accepted, RFC 9112 2.2), and where the line after it starts.
fn line(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let rest = b.get(at..)?;
    let nl = rest.iter().position(|&c| c == b'\n')?;
    let text = &rest[..nl];
    let text = text.strip_suffix(b"\r").unwrap_or(text);
    Some((text, at + nl + 1))
}

fn token_list_has(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// Finds one request at the start of `b`.
pub fn parse(b: &[u8]) -> Result<Parsed<'_>, Refusal> {
    let bad = Refusal(400);
    // RFC 9112 2.2: ignore at least one empty line before a request.
    let mut at = 0;
    while b.get(at..at + 2) == Some(b"\r\n") {
        at += 2;
    }
    let head_end = match find_head_end(b, at) {
        Some(e) => e,
        None if b.len() - at > MAX_HEAD => return Err(Refusal(431)),
        None => return Ok(Parsed::Partial),
    };
    if head_end - at > MAX_HEAD {
        return Err(Refusal(431));
    }
    let (first, mut next) = line(b, at).ok_or(bad)?;
    let first = std::str::from_utf8(first).map_err(|_| bad)?;
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad);
    };
    let minor = match version {
        "HTTP/1.1" => 1,
        "HTTP/1.0" => 0,
        v if v.starts_with("HTTP/") => return Err(Refusal(505)),
        _ => return Err(bad),
    };
    if method.is_empty() || !target.starts_with('/') {
        return Err(bad);
    }
    let (mut host, mut close, mut keep) = (false, false, false);
    let (mut length, mut chunked) = (None, false);
    while next < head_end {
        let (l, after) = line(b, next).ok_or(bad)?;
        next = after;
        if l.is_empty() {
            break;
        }
        let l = std::str::from_utf8(l).map_err(|_| bad)?;
        let (name, value) = l.split_once(':').ok_or(bad)?;
        // RFC 9112 5.1: no whitespace between the name and the colon.
        if name.is_empty() || name.ends_with([' ', '\t']) {
            return Err(bad);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            close |= token_list_has(value, "close");
            keep |= token_list_has(value, "keep-alive");
        } else if name.eq_ignore_ascii_case("content-length") {
            let n: usize = value.parse().map_err(|_| bad)?;
            // Two different lengths: which one is the request? (6.3)
            if length.is_some_and(|m| m != n) {
                return Err(bad);
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = true;
        }
    }
    if minor == 1 && !host {
        return Err(bad);
    }
    if chunked {
        // 6.1: both headers is how request smuggling starts.
        return Err(if length.is_some() { bad } else { Refusal(501) });
    }
    let body_len = length.unwrap_or(0);
    if body_len > MAX_BODY {
        return Err(Refusal(413));
    }
    let keep_alive = if minor == 1 { !close } else { keep && !close };
    let req = Request {
        method,
        target,
        minor,
        keep_alive,
        body_len,
    };
    Ok(Parsed::Request(req, head_end + body_len))
}

/// Where the head ends: just after the empty line.
fn find_head_end(b: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while let Some((l, next)) = line(b, at) {
        if l.is_empty() {
            return Some(next);
        }
        at = next;
    }
    None
}

/// A body kept in memory.
#[derive(Debug, Clone)]
pub struct Page {
    pub path: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

/// The pages rhttpd serves: a short greeting (the benchmark's), and
/// generated bodies of 1 KiB, 16 KiB and 1 MiB.
pub fn site() -> Vec<Page> {
    let fill = |n: usize| -> Vec<u8> {
        let mut v: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
        if let Some(last) = v.last_mut() {
            *last = b'\n';
        }
        v
    };
    let text = "text/plain";
    vec![
        Page {
            path: "/",
            content_type: text,
            body: b"hello, world\n".to_vec(),
        },
        Page {
            path: "/1k",
            content_type: text,
            body: fill(1024),
        },
        Page {
            path: "/16k",
            content_type: text,
            body: fill(16 * 1024),
        },
        Page {
            path: "/1m",
            content_type: text,
            body: fill(1024 * 1024),
        },
    ]
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

/// The Date header's value (RFC 9110 5.6.7, IMF-fixdate), formatted at
/// most once a second.
#[derive(Debug, Default)]
pub struct DateCache {
    secs: u64,
    text: String,
}

impl DateCache {
    pub fn now(&mut self) -> &str {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if secs != self.secs || self.text.is_empty() {
            self.secs = secs;
            self.text = http_date(secs);
        }
        &self.text
    }
}

/// Unix seconds as "Sun, 06 Nov 1994 08:49:37 GMT".
pub fn http_date(secs: u64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    // 1970-01-01 was a Thursday.
    let wday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let (y, m, d) = civil(days as i64);
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
        "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        wday[(days % 7) as usize],
        d,
        month[(m - 1) as usize],
        y,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to (year, month, day): Howard Hinnant's
/// civil_from_days.
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Appends the response to `req` to `out`. Returns whether the
/// connection stays open.
pub fn respond(
    req: &Request,
    site: &[Page],
    date: &str,
    out: &mut Vec<u8>,
) -> bool {
    let head = req.method == "HEAD";
    let (code, page) = if req.method != "GET" && !head {
        (405, None)
    } else {
        // The query string does not choose the page.
        let path = req.target.split('?').next().unwrap_or("/");
        match site.iter().find(|p| p.path == path) {
            Some(p) => (200, Some(p)),
            None => (404, None),
        }
    };
    let body: &[u8] = match page {
        Some(p) => &p.body,
        None => reason(code).as_bytes(),
    };
    let ctype = page.map_or("text/plain", |p| p.content_type);
    write_head(out, code, date, ctype, body.len(), req);
    if !head {
        out.extend_from_slice(body);
    }
    req.keep_alive
}

fn write_head(
    out: &mut Vec<u8>,
    code: u16,
    date: &str,
    ctype: &str,
    len: usize,
    req: &Request,
) {
    let mut h = String::with_capacity(160);
    let _ = write!(
        h,
        "HTTP/1.1 {code} {}\r\nServer: rhttpd\r\nDate: {date}\r\n\
         Content-Type: {ctype}\r\nContent-Length: {len}\r\n",
        reason(code)
    );
    if code == 405 {
        h.push_str("Allow: GET, HEAD\r\n");
    }
    // HTTP/1.1 is persistent unless we say otherwise; an HTTP/1.0 client
    // that asked for keep-alive is told it got it.
    if !req.keep_alive {
        h.push_str("Connection: close\r\n");
    } else if req.minor == 0 {
        h.push_str("Connection: keep-alive\r\n");
    }
    h.push_str("\r\n");
    out.extend_from_slice(h.as_bytes());
}

/// The answer to a request we refuse; the connection closes after it.
pub fn refuse(r: Refusal, date: &str, out: &mut Vec<u8>) {
    let req = Request {
        method: "GET",
        target: "/",
        minor: 1,
        keep_alive: false,
        body_len: 0,
    };
    let body = reason(r.0).as_bytes();
    write_head(out, r.0, date, "text/plain", body.len(), &req);
    out.extend_from_slice(body);
}

/// What `serve_buffer` did with a connection's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    /// Bytes of the buffer used up (whole requests).
    pub used: usize,
    /// Responses appended.
    pub answered: usize,
    /// Whether the connection stays open afterwards.
    pub open: bool,
}

/// What a connection does with the bytes it has: answers every whole
/// request in `buf` (pipelining), appending the responses to `out`.
pub fn serve_buffer(
    buf: &[u8],
    site: &[Page],
    date: &str,
    out: &mut Vec<u8>,
) -> Served {
    let mut s = Served {
        used: 0,
        answered: 0,
        open: true,
    };
    loop {
        match parse(&buf[s.used..]) {
            Ok(Parsed::Request(req, len)) => {
                if buf.len() - s.used < len {
                    // The head is here, the body is not: wait for it.
                    return s;
                }
                s.used += len;
                s.answered += 1;
                if !respond(&req, site, date, out) {
                    s.open = false;
                    return s;
                }
            }
            Ok(Parsed::Partial) => return s,
            Err(r) => {
                refuse(r, date, out);
                s.answered += 1;
                s.used = buf.len();
                s.open = false;
                return s;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(b: &[u8]) -> Request<'_> {
        match parse(b) {
            Ok(Parsed::Request(r, n)) => {
                assert_eq!(n, b.len());
                r
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn requests_and_versions() {
        let r = req(b"GET /1k HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!((r.method, r.target, r.minor), ("GET", "/1k", 1));
        assert!(r.keep_alive);
        let r = req(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Close\r\n\r\n");
        assert!(!r.keep_alive);
        let r = req(b"GET / HTTP/1.0\r\n\r\n");
        assert!(!r.keep_alive);
        let r = req(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
        assert!(r.keep_alive);
        let r = req(b"POST / HTTP/1.1\nHost: x\nContent-Length: 3\n\nabc");
        assert_eq!(r.body_len, 3);
    }

    #[test]
    fn partial_and_refused() {
        let full = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse(&full[..cut]), Ok(Parsed::Partial), "{cut}");
        }
        let no_host = b"GET / HTTP/1.1\r\n\r\n";
        assert_eq!(parse(no_host), Err(Refusal(400)));
        let chunked =
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(parse(chunked), Err(Refusal(501)));
        let both = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: \
                     chunked\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(parse(both), Err(Refusal(400)));
        assert_eq!(parse(b"GET / HTTP/2.0\r\n\r\n"), Err(Refusal(505)));
        assert_eq!(parse(b"GET / HTTP/1.1 x\r\n\r\n"), Err(Refusal(400)));
        let mut big = b"GET / HTTP/1.1\r\nHost: x\r\nX: ".to_vec();
        big.resize(MAX_HEAD + 10, b'a');
        assert_eq!(parse(&big), Err(Refusal(431)));
        let space = b"GET / HTTP/1.1\r\nHost : x\r\n\r\n";
        assert_eq!(parse(space), Err(Refusal(400)));
        let length = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n";
        assert_eq!(parse(length), Err(Refusal(400)));
        let huge = b"PUT / HTTP/1.1\r\nHost: x\r\n\
                     Content-Length: 9999999\r\n\r\n";
        assert_eq!(parse(huge), Err(Refusal(413)));
    }

    #[test]
    fn pipelined_requests_answered_in_order() {
        let site = site();
        let mut out = Vec::new();
        let two = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nHEAD /1k HTTP/1.1\r\n\
                    Host: x\r\n\r\nGET /nope HTTP/1.1\r\nHost: x\r\n\r\nGET";
        let s = serve_buffer(two, &site, "D", &mut out);
        assert_eq!((s.used, s.answered, s.open), (two.len() - 3, 3, true));
        let text = String::from_utf8(out).unwrap();
        let codes: Vec<_> = text
            .match_indices("HTTP/1.1 ")
            .map(|(i, _)| &text[i + 9..i + 12])
            .collect();
        assert_eq!(codes, ["200", "200", "404"]);
        assert!(text.contains("Content-Length: 1024\r\n\r\nHTTP/1.1 404"));
        assert!(text.contains("Content-Length: 13\r\n\r\nhello, world\n"));
    }

    #[test]
    fn close_stops_the_pipeline() {
        let site = site();
        let mut out = Vec::new();
        let b = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n\
                  GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        assert!(!serve_buffer(b, &site, "D", &mut out).open);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("HTTP/1.1 200").count(), 1);
        assert!(text.contains("Connection: close\r\n"));
    }

    #[test]
    fn dates() {
        assert_eq!(http_date(784111777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(951782400), "Tue, 29 Feb 2000 00:00:00 GMT");
    }
}

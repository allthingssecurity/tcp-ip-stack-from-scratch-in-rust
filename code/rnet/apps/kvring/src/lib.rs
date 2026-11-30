//! kvring's core, from the io_uring book (its kvcore crate): RESP parsing
//! and a store that runs commands, with no I/O. kvring on rnet (main.rs)
//! and kvring-k on the kernel's sockets (bin/kvring-k.rs) share it.
//!
//! Two changes from kvcore. The store has no mutex: on rnet one thread
//! owns it, and kvring-k puts it behind one. And the parser checks the
//! sizes a client sends before it believes them: kvcore reserved room for
//! as many arguments as the client claimed, so `*99999999999999\r\n`
//! made it ask for terabytes and abort the whole process.

use std::collections::HashMap;

/// One parsed command: its arguments, e.g. [b"SET", b"k", b"v"].
pub type Command = Vec<Vec<u8>>;

/// The most arguments in one command, and the largest argument. A
/// client that sends more than this to kvring is broken or hostile.
pub const MAX_ARGS: usize = 1024 * 1024;
pub const MAX_BULK: usize = 1024 * 1024;
/// Arguments we reserve room for before they arrive.
const RESERVE: usize = 16;

/// Finds one complete command at the start of `buf`.
/// Ok(Some((cmd, n))): a command that used the first n bytes.
/// Ok(None): not enough bytes yet; read more and call again.
/// Err: the client sent something that is not RESP.
pub fn parse(buf: &[u8]) -> Result<Option<(Command, usize)>, &'static str> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    if first != b'*' {
        return parse_inline(buf); // "PING\r\n", as typed in telnet
    }
    let Some((count, mut pos)) = number(buf, 1)? else {
        return Ok(None);
    };
    if count > MAX_ARGS {
        return Err("too many arguments");
    }
    let mut args = Vec::with_capacity(count.min(RESERVE));
    for _ in 0..count {
        let Some(&tag) = buf.get(pos) else {
            return Ok(None);
        };
        if tag != b'$' {
            return Err("expected '$'");
        }
        let Some((len, start)) = number(buf, pos + 1)? else {
            return Ok(None);
        };
        if len > MAX_BULK {
            return Err("argument too long");
        }
        // Both sums are small: start <= buf.len(), len <= MAX_BULK.
        let Some(arg) = buf.get(start..start + len) else {
            return Ok(None);
        };
        match buf.get(start + len..start + len + 2) {
            None => return Ok(None),
            Some(b"\r\n") => {}
            Some(_) => return Err("expected CRLF"),
        }
        args.push(arg.to_vec());
        pos = start + len + 2;
    }
    Ok(Some((args, pos)))
}

/// Reads a decimal number that ends in \r\n, starting at `at`.
fn number(
    buf: &[u8],
    at: usize,
) -> Result<Option<(usize, usize)>, &'static str> {
    let Some(end) = find_crlf(buf, at) else {
        // Twenty digits is more than any usize: stop waiting for a CRLF.
        return if buf.len().saturating_sub(at) > 20 {
            Err("bad number")
        } else {
            Ok(None)
        };
    };
    let text = std::str::from_utf8(&buf[at..end]).map_err(|_| "bad number")?;
    let n = text.parse().map_err(|_| "bad number")?;
    Ok(Some((n, end + 2)))
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    let rest = buf.get(from..)?;
    rest.windows(2).position(|w| w == b"\r\n").map(|i| from + i)
}

fn parse_inline(buf: &[u8]) -> Result<Option<(Command, usize)>, &'static str> {
    let Some(end) = find_crlf(buf, 0) else {
        return if buf.len() > MAX_BULK {
            Err("inline command too long")
        } else {
            Ok(None)
        };
    };
    let args = buf[..end]
        .split(|&b| b == b' ')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_vec())
        .collect();
    Ok(Some((args, end + 2)))
}

/// The data, owned by whoever runs the commands.
#[derive(Debug, Default)]
pub struct Store {
    map: HashMap<Vec<u8>, Vec<u8>>,
    /// A client sent SHUTDOWN: the server should stop (the benchmark
    /// scripts end a run with `redis-cli shutdown`).
    pub shutdown: bool,
}

impl Store {
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Runs one command and appends its RESP reply to `out`. Returns true
    /// when the command changed data.
    pub fn execute(&mut self, cmd: &Command, out: &mut Vec<u8>) -> bool {
        let Some(name) = cmd.first() else {
            out.extend_from_slice(b"-ERR empty command\r\n");
            return false;
        };
        let map = &mut self.map;
        match (name.to_ascii_uppercase().as_slice(), cmd.len()) {
            (b"PING", 1) => out.extend_from_slice(b"+PONG\r\n"),
            (b"PING", 2) => bulk(out, Some(&cmd[1])),
            (b"GET", 2) => bulk(out, map.get(&cmd[1]).map(|v| v.as_slice())),
            (b"SET", n) if n >= 3 => {
                map.insert(cmd[1].clone(), cmd[2].clone());
                out.extend_from_slice(b"+OK\r\n");
                return true;
            }
            (b"DEL", n) if n >= 2 => {
                let gone = cmd[1..].iter().filter(|k| map.remove(*k).is_some());
                int(out, gone.count() as i64);
                return true;
            }
            (b"INCR", 2) => {
                let old = map.get(&cmd[1]).map_or(Some(0), |v| {
                    std::str::from_utf8(v).ok()?.parse::<i64>().ok()
                });
                match old.and_then(|n| n.checked_add(1)) {
                    Some(n) => {
                        map.insert(cmd[1].clone(), n.to_string().into());
                        int(out, n);
                        return true;
                    }
                    None => out.extend_from_slice(
                        b"-ERR value is not an integer or out of range\r\n",
                    ),
                }
            }
            (b"MGET", n) if n >= 2 => {
                out.extend_from_slice(format!("*{}\r\n", n - 1).as_bytes());
                for k in &cmd[1..] {
                    bulk(out, map.get(k).map(|v| v.as_slice()));
                }
            }
            (b"EXISTS", 2) => int(out, map.contains_key(&cmd[1]) as i64),
            (b"DBSIZE", 1) => int(out, map.len() as i64),
            (b"FLUSHALL", _) => {
                map.clear();
                out.extend_from_slice(b"+OK\r\n");
                return true;
            }
            // redis-benchmark asks for CONFIG GET save and appendonly at
            // start: answer with the name and an empty value.
            (b"CONFIG", 3) => {
                out.extend_from_slice(b"*2\r\n");
                bulk(out, Some(&cmd[2]));
                bulk(out, Some(b""));
            }
            // redis-cli asks for COMMAND DOCS: an empty array will do.
            (b"COMMAND", _) => out.extend_from_slice(b"*0\r\n"),
            // Like Redis, no reply: the server goes away.
            (b"SHUTDOWN", _) => self.shutdown = true,
            _ => out.extend_from_slice(b"-ERR unknown command\r\n"),
        }
        false
    }
}

fn bulk(out: &mut Vec<u8>, v: Option<&[u8]>) {
    match v {
        Some(v) => {
            out.extend_from_slice(format!("${}\r\n", v.len()).as_bytes());
            out.extend_from_slice(v);
            out.extend_from_slice(b"\r\n");
        }
        None => out.extend_from_slice(b"$-1\r\n"),
    }
}

fn int(out: &mut Vec<u8>, n: i64) {
    out.extend_from_slice(format!(":{n}\r\n").as_bytes());
}

/// Runs every whole command at the start of `buf` (a client may pipeline
/// many in one read), appending the replies to `out`. Returns the bytes
/// used and the number of commands run; on bad input, the error to send
/// before closing.
pub fn execute_all(
    buf: &[u8],
    store: &mut Store,
    out: &mut Vec<u8>,
) -> Result<(usize, usize), &'static str> {
    let (mut used, mut count) = (0, 0);
    while let Some((cmd, len)) = parse(&buf[used..])? {
        store.execute(&cmd, out);
        used += len;
        count += 1;
    }
    Ok((used, count))
}

/// The most bytes a connection buffers before a command is complete.
pub const MAX_PENDING: usize = MAX_BULK * 2 + 4096;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resp_and_partial_input() {
        let msg = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$2\r\nv1\r\n";
        let (cmd, n) = parse(msg).unwrap().unwrap();
        assert_eq!(cmd, vec![b"SET".to_vec(), b"k".to_vec(), b"v1".to_vec()]);
        assert_eq!(n, msg.len());
        for cut in 0..msg.len() {
            assert!(parse(&msg[..cut]).unwrap().is_none(), "cut at {cut}");
        }
    }

    #[test]
    fn hostile_sizes_are_refused_not_believed() {
        // kvcore aborted on the first: it reserved room for 10^14 args.
        assert!(parse(b"*99999999999999\r\n").is_err());
        assert!(parse(b"*18446744073709551615\r\n").is_err());
        assert!(parse(b"*1\r\n$18446744073709551615\r\n").is_err());
        assert!(parse(b"*1\r\n$2000000\r\n").is_err());
        assert!(parse(b"*111111111111111111111111").is_err(), "no CRLF");
        assert!(parse(b"*1\r\n$1\r\nab\r\n").is_err(), "length lies");
        // A big but allowed count waits for its arguments.
        assert_eq!(parse(b"*1000000\r\n$3\r\nGET\r\n"), Ok(None));
    }

    #[test]
    fn executes_commands() {
        let mut s = Store::default();
        let mut out = Vec::new();
        let cmd =
            |a: &[&str]| a.iter().map(|x| x.as_bytes().to_vec()).collect();
        s.execute(&cmd(&["SET", "a", "1"]), &mut out);
        s.execute(&cmd(&["INCR", "a"]), &mut out);
        s.execute(&cmd(&["GET", "a"]), &mut out);
        s.execute(&cmd(&["GET", "nope"]), &mut out);
        s.execute(&cmd(&["DEL", "a", "nope"]), &mut out);
        s.execute(&cmd(&["SET", "m", "9223372036854775807"]), &mut out);
        s.execute(&cmd(&["INCR", "m"]), &mut out);
        assert_eq!(
            out,
            b"+OK\r\n:2\r\n$1\r\n2\r\n$-1\r\n:1\r\n+OK\r\n\
              -ERR value is not an integer or out of range\r\n"
        );
    }

    #[test]
    fn pipelined_commands() {
        let mut s = Store::default();
        let mut out = Vec::new();
        let b = b"PING\r\n*2\r\n$3\r\nGET\r\n$1\r\nx\r\n*1\r\n$4\r\nPI";
        let (used, n) = execute_all(b, &mut s, &mut out).unwrap();
        assert_eq!((used, n), (b.len() - 10, 2));
        assert_eq!(out, b"+PONG\r\n$-1\r\n");
    }
}

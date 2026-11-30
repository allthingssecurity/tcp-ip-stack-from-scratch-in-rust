//! rhttpd-k: rhttpd's HTTP (lib.rs) on the kernel's TCP, through std's
//! blocking sockets, one thread per connection. The comparison point for
//! rhttpd on rnet: same parser, same responses, the kernel's stack.
//! Usage: rhttpd-k [ADDR:PORT]   (default 0.0.0.0:8080)

use rhttpd::{DateCache, Page, serve_buffer, site};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(75);
const LINGER: Duration = Duration::from_secs(2);

fn serve(mut s: TcpStream, site: Arc<Vec<Page>>) -> std::io::Result<()> {
    // nginx turns Nagle off on keep-alive connections; rnet has it off.
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(IDLE))?;
    let mut date = DateCache::default();
    let mut buf = vec![0u8; 16384];
    let mut have = 0;
    let mut out = Vec::with_capacity(16384);
    loop {
        if have == buf.len() {
            buf.resize(buf.len() * 2, 0);
        }
        let n = s.read(&mut buf[have..])?;
        if n == 0 {
            return Ok(());
        }
        have += n;
        let done = serve_buffer(&buf[..have], &site, date.now(), &mut out);
        buf.copy_within(done.used..have, 0);
        have -= done.used;
        s.write_all(&out)?;
        out.clear();
        if !done.open {
            s.shutdown(Shutdown::Write)?;
            s.set_read_timeout(Some(LINGER))?;
            while s.read(&mut buf)? > 0 {}
            return Ok(());
        }
    }
}

fn main() -> std::io::Result<()> {
    let addr = std::env::args().nth(1).unwrap_or("0.0.0.0:8080".into());
    let listener = TcpListener::bind(&addr)?;
    eprintln!("rhttpd-k: listening on {addr}");
    let site = Arc::new(site());
    for s in listener.incoming() {
        let (s, site) = (s?, site.clone());
        std::thread::spawn(move || serve(s, site));
    }
    Ok(())
}

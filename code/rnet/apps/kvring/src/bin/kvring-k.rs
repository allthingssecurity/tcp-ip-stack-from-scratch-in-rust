//! kvring-k: kvring (lib.rs) on the kernel's TCP through std's blocking
//! sockets, one thread per client, like the io_uring book's
//! kvring-threads. The comparison point for kvring on rnet.
//! Usage: kvring-k [ADDR:PORT]   (default 0.0.0.0:6379); SHUTDOWN stops it.

use kvring::{MAX_PENDING, Store, execute_all};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

fn serve(mut s: TcpStream, store: Arc<Mutex<Store>>) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    let mut buf = vec![0u8; 16384];
    let mut have = 0;
    let mut out = Vec::with_capacity(16384);
    loop {
        if have == buf.len() {
            if buf.len() >= MAX_PENDING {
                return s.write_all(b"-ERR request too large\r\n");
            }
            buf.resize(buf.len() * 2, 0);
        }
        let n = s.read(&mut buf[have..])?;
        if n == 0 {
            return Ok(());
        }
        have += n;
        let r = {
            let mut st = store.lock().unwrap_or_else(|e| e.into_inner());
            execute_all(&buf[..have], &mut st, &mut out)
        };
        match r {
            Ok((used, _)) => {
                buf.copy_within(used..have, 0);
                have -= used;
                if store.lock().is_ok_and(|s| s.shutdown) {
                    std::process::exit(0);
                }
            }
            Err(e) => {
                out.extend_from_slice(format!("-ERR {e}\r\n").as_bytes());
                return s.write_all(&out);
            }
        }
        if !out.is_empty() {
            s.write_all(&out)?;
            out.clear();
        }
    }
}

fn main() -> std::io::Result<()> {
    let addr = std::env::args().nth(1).unwrap_or("0.0.0.0:6379".into());
    let listener = TcpListener::bind(&addr)?;
    eprintln!("kvring-k: listening on {addr}");
    let store = Arc::new(Mutex::new(Store::default()));
    for s in listener.incoming() {
        let (s, store) = (s?, store.clone());
        std::thread::spawn(move || serve(s, store));
    }
    Ok(())
}

//! Rules checked on every frame of a simulated run (chapter 18). Each
//! one holds for a correct TCP whatever the network does to its
//! segments, so a long run with seeded loss, duplication, reordering and
//! corruption can check them all the time without knowing which
//! segments the right answer would have had. The checker looks at
//! frames as they left a stack, before the wire mangled them.

use super::{Captured, Side};
use crate::eth::{self, ETHERTYPE_IPV4};
use crate::ipv4::{Ipv4Header, PROTO_TCP};
use crate::tcp::Seq;
use crate::tcp::segment::{ACK, FIN, Header, RST, SYN};
use crate::trace::{self, Detail};
use std::net::SocketAddrV4;

/// One direction of one connection, as seen from the frames its sender
/// put on the wire.
#[derive(Debug)]
struct Flow {
    src: SocketAddrV4,
    dst: SocketAddrV4,
    /// The window scale this side offered in its SYN; `None` before the
    /// SYN, `Some(None)` for a SYN without the option.
    wscale: Option<Option<u8>>,
    isn: Option<Seq>,
    /// The highest sequence number sent (SEQ + SEG.LEN).
    high: Option<Seq>,
    fin: Option<Seq>,
    /// The furthest right window edge advertised (ACK + window).
    edge: Option<Seq>,
    /// Every byte sent, from ISN + 1: a retransmission must repeat them.
    bytes: Vec<u8>,
}

impl Flow {
    fn new(src: SocketAddrV4, dst: SocketAddrV4) -> Flow {
        Flow {
            src,
            dst,
            wscale: None,
            isn: None,
            high: None,
            fin: None,
            edge: None,
            bytes: Vec::new(),
        }
    }
}

/// Feed it each new captured frame (`check`); it returns the first rule
/// a frame breaks.
#[derive(Debug, Default)]
pub struct Checker {
    flows: Vec<Flow>,
    /// Frames and TCP segments checked so far.
    pub frames: u64,
    pub segments: u64,
}

fn later(a: Option<Seq>, b: Seq) -> Seq {
    a.map_or(b, |a| a.max(b))
}

impl Checker {
    pub fn new() -> Checker {
        Checker::default()
    }

    fn flow(&mut self, src: SocketAddrV4, dst: SocketAddrV4) -> usize {
        if let Some(i) =
            self.flows.iter().position(|f| f.src == src && f.dst == dst)
        {
            return i;
        }
        self.flows.push(Flow::new(src, dst));
        self.flows.len() - 1
    }

    /// Checks one frame as it left its stack.
    pub fn check(&mut self, c: &Captured) -> Result<(), String> {
        self.frames += 1;
        let at = |rule: &str| {
            let dir = if c.from == Side::A { "A>B" } else { "B>A" };
            let text = trace::describe(&c.frame, Detail::default());
            format!("{} {dir} {text}\n  breaks: {rule}", c.at)
        };
        let Ok(f) = eth::Frame::parse(&c.frame) else {
            return Err(at("an Ethernet frame we cannot parse"));
        };
        if f.ethertype != ETHERTYPE_IPV4 {
            return Ok(());
        }
        let Ok((ip, payload)) = Ipv4Header::parse(f.payload) else {
            return Err(at("a valid IPv4 header (RFC 791, RFC 1071)"));
        };
        if ip.proto != PROTO_TCP {
            return Ok(());
        }
        let Ok((h, data)) = Header::parse_checked(payload, ip.src, ip.dst)
        else {
            return Err(at("a valid TCP checksum (RFC 9293 3.1)"));
        };
        self.segments += 1;
        let src = SocketAddrV4::new(ip.src, h.src_port);
        let dst = SocketAddrV4::new(ip.dst, h.dst_port);
        // A RST carries whatever sequence number the rules of 3.10.7
        // give it; it moves nothing.
        if h.has(RST) {
            return Ok(());
        }
        let fi = self.flow(src, dst);
        let ri = self.flow(dst, src);
        if h.has(SYN) {
            if !h.has(ACK) {
                // A new connection on these addresses: forget the old.
                self.flows[ri] = Flow::new(dst, src);
            }
            let f = &mut self.flows[fi];
            if f.isn != Some(h.seq) {
                *f = Flow::new(src, dst);
            }
            f.isn = Some(h.seq);
            f.wscale = Some(h.options.window_scale.map(|s| s.min(14)));
        }
        let end = h.seq + h.seg_len(data.len());
        let (f, r) = if fi < ri {
            let (x, y) = self.flows.split_at_mut(ri);
            (&mut x[fi], &mut y[0])
        } else {
            let (x, y) = self.flows.split_at_mut(fi);
            (&mut y[0], &mut x[ri])
        };

        // RFC 9293 3.10.7.4: an ACK of something not yet sent is not
        // acceptable; a correct receiver never makes one.
        if h.has(ACK) {
            match r.high {
                Some(high) if h.ack.gt(high) => {
                    return Err(at(&format!(
                        "ACK {} is beyond everything the peer sent ({})",
                        h.ack.0, high.0
                    )));
                }
                None => return Err(at("an ACK before the peer sent anything")),
                _ => {}
            }
        }

        // Windows: both SYNs seen, so the scale is known (RFC 7323 2.2:
        // scaling is on only if both SYNs carried the option; SYN windows
        // are never scaled).
        if h.has(ACK)
            && !h.has(SYN)
            && let (Some(mine), Some(theirs)) = (f.wscale, r.wscale)
        {
            let shift = match (mine, theirs) {
                (Some(s), Some(_)) => u32::from(s),
                _ => 0,
            };
            let edge = h.ack + (u32::from(h.window) << shift);
            // RFC 9293 3.8.6, SHLD-14: the right edge should not move
            // left. Rounding a scaled window down may cost less than one
            // unit of 2^shift bytes (RFC 7323 2.4).
            if let Some(old) = f.edge
                && edge.lt(old)
                && old - edge >= 1 << shift
            {
                return Err(at(&format!(
                    "window edge moved left by {} bytes (scale unit {})",
                    old - edge,
                    1u32 << shift
                )));
            }
            f.edge = Some(later(f.edge, edge));
        }

        // RFC 9293 3.8.6.1: never send beyond the peer's window, except
        // one byte (or a FIN) to probe a zero window.
        if !h.has(SYN)
            && end != h.seq
            && let Some(edge) = r.edge
            && end.gt(edge + 1)
        {
            return Err(at(&format!(
                "segment ends at {}, beyond the peer's window edge {}",
                end.0, edge.0
            )));
        }

        // Nothing after a FIN, and a FIN does not move (RFC 9293 3.6).
        if let Some(fin) = f.fin {
            if end.gt(fin + 1) {
                return Err(at("sequence space used after our FIN"));
            }
            if h.has(FIN) && h.seq + data.len() as u32 != fin {
                return Err(at("a second FIN at a different place"));
            }
        }
        if h.has(FIN) {
            f.fin = Some(h.seq + data.len() as u32);
        }

        // A retransmission carries the same bytes as the first copy.
        if !data.is_empty()
            && let Some(isn) = f.isn
        {
            let start = h.seq + u32::from(h.has(SYN));
            let off = (start - (isn + 1)) as usize;
            // A sender never skips sequence space: new data starts at or
            // below the highest byte sent so far.
            if off > f.bytes.len() {
                return Err(at("data that skips sequence space"));
            }
            let have = (f.bytes.len() - off).min(data.len());
            if f.bytes[off..off + have] != data[..have] {
                return Err(at("a retransmission with different bytes"));
            }
            f.bytes.extend_from_slice(&data[have..]);
        }
        f.high = Some(later(f.high, end));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::Sim;
    use crate::tcp::Inject;
    use crate::time::Duration;
    use std::net::Ipv4Addr;

    fn run_checked(sim: &mut Sim) -> Result<(), String> {
        let mut ck = Checker::new();
        for c in &sim.capture {
            ck.check(c)?;
        }
        Ok(())
    }

    #[test]
    fn a_clean_transfer_breaks_nothing() {
        let mut sim = Sim::pair();
        let l = sim.b.tcp_listen(7, 8).unwrap();
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 7);
        let c = sim.a.tcp_connect(40000, b).unwrap();
        let data = vec![7u8; 200_000];
        let (mut sent, mut got, mut s) = (0, 0, None);
        let mut buf = vec![0u8; 65536];
        sim.run_until(Duration::from_secs(10), |sim| {
            if let Ok(n) = sim.a.tcp_send(c, &data[sent..]) {
                sent += n;
            }
            if s.is_none() {
                s = sim.b.tcp_accept(l).ok();
            }
            if let Some(s) = s {
                while let Ok(n) = sim.b.tcp_recv(s, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
            }
            got == data.len()
        });
        assert_eq!(got, data.len());
        run_checked(&mut sim).unwrap();
    }

    #[test]
    fn an_ack_of_unsent_data_is_caught() {
        let mut sim = Sim::pair();
        let l = sim.b.tcp_listen(7, 8).unwrap();
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 7);
        let c = sim.a.tcp_connect(40000, b).unwrap();
        sim.run_for(Duration::from_millis(10));
        let s = sim.b.tcp_accept(l).unwrap();
        let i = sim.b.tcp_info(s).unwrap();
        // B claims to have received 1000 bytes A never sent.
        let seg = Inject {
            seq: i.snd_nxt,
            ack: i.rcv_nxt + 1000,
            flags: ACK,
            window: 1000,
            data: Vec::new(),
        };
        sim.b.tcp_inject(s, seg).unwrap();
        sim.run_for(Duration::from_millis(10));
        let e = run_checked(&mut sim).unwrap_err();
        assert!(e.contains("beyond everything the peer sent"), "{e}");
        let _ = c;
    }
}

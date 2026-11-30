//! The reassembler alone, against a model. Each record is one fragment:
//! control byte bit 0 = More Fragments, bits 1-3 = which of 8 datagram
//! IDs (rnet keeps 4 at once), bits 4-6 = how far the clock moves first;
//! the first two bytes are the offset in 8-byte units, the rest the data.
//! The model remembers the bytes of every fragment the reassembler kept,
//! so a completed datagram can be checked byte for byte.

use crate::record::records;
use rnet::config::Config;
use rnet::ipv4::frag::{FragResult, Reassembler};
use rnet::ipv4::{Ipv4Header, PROTO_UDP};
use rnet::time::{Duration, Instant};
use std::net::Ipv4Addr;

const STEPS_MS: [u64; 8] = [0, 1, 100, 1000, 5000, 29_999, 30_000, 61_000];

#[derive(Default, Clone)]
struct Model {
    bytes: Vec<Option<u8>>,
    total: Option<usize>,
    started: Option<Instant>,
}

pub fn run(data: &[u8]) {
    let cfg = Config::default().ipv4;
    let mut r = Reassembler::new(&cfg);
    let mut model: [Model; 8] = Default::default();
    let mut now = Instant::ZERO;
    for rec in records(data) {
        let step = STEPS_MS[usize::from(rec.ctl >> 4) & 7];
        now += Duration::from_millis(step);
        r.expire(now);
        for m in model.iter_mut() {
            if m.started.is_some_and(|t| t + cfg.reassembly_timeout <= now) {
                *m = Model::default();
            }
        }
        let (off, payload) = match rec.bytes {
            [hi, lo, rest @ ..] => (u16::from(*hi) << 8 | u16::from(*lo), rest),
            _ => continue,
        };
        let id = usize::from(rec.ctl >> 1) & 7;
        let mut h = Ipv4Header::new(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            PROTO_UDP,
            64,
            payload.len(),
        );
        h.id = id as u16;
        h.more_fragments = rec.ctl & 1 != 0;
        h.frag_offset = usize::from(off & 0x1fff) * 8;
        let mut packet = vec![0u8; 20 + payload.len()];
        h.write(&mut packet);
        packet[20..].copy_from_slice(payload);
        let m = &mut model[id];
        let start = h.frag_offset;
        match r.insert(now, &h, &packet, payload) {
            FragResult::Incomplete => {
                keep(m, now, start, payload, h.more_fragments);
            }
            FragResult::Duplicate => {}
            FragResult::Complete(d) => {
                keep(m, now, start, payload, h.more_fragments);
                let want: Option<Vec<u8>> = m.bytes.iter().copied().collect();
                assert!(m.total == Some(d.len()), "complete at the wrong end");
                assert!(want.as_ref() == Some(&d), "reassembled bytes differ");
                assert!(d.len() <= cfg.max_reassembled, "over the limit");
                *m = Model::default();
            }
            FragResult::Dropped(rnet::ipv4::frag::FragDrop::TooMany) => {}
            FragResult::Dropped(_) => *m = Model::default(),
        }
        let busy = model.iter().filter(|m| m.started.is_some()).count();
        assert!(r.in_progress() == busy, "reassembler and model disagree");
        assert!(r.in_progress() <= cfg.max_reassemblies, "too many");
    }
}

fn keep(m: &mut Model, now: Instant, start: usize, data: &[u8], more: bool) {
    m.started.get_or_insert(now);
    let end = start + data.len();
    if m.bytes.len() < end {
        m.bytes.resize(end, None);
    }
    for (i, &b) in data.iter().enumerate() {
        m.bytes[start + i] = Some(b);
    }
    if !more {
        m.total = Some(end);
    }
}

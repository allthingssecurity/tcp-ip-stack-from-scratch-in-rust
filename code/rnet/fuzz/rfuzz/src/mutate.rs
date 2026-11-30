//! Mutations: AFL's "havoc" stage in miniature, plus the comparison
//! table. Each child is its parent with 1 to 16 random edits stacked.

use crate::sancov;

/// xorshift64*: the fuzzer's own random numbers.
pub struct Rand(u64);

impl Rand {
    pub fn new(seed: u64) -> Rand {
        Rand(seed.max(1))
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n` (0 if `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const BYTES: [u8; 9] = [0, 1, 0x7f, 0x80, 0xff, 0x45, 0x50, 0x08, 0x40];
const WORDS: [u16; 10] =
    [0, 1, 0x7fff, 0x8000, 0xffff, 0x0800, 0x0806, 1500, 576, 20];

/// Edits `v` in place; `other` is another corpus entry for crossover.
pub fn mutate(r: &mut Rand, v: &mut Vec<u8>, other: &[u8], max_len: usize) {
    let n = 1 << r.below(5);
    for _ in 0..n {
        one(r, v, other);
    }
    v.truncate(max_len);
}

fn one(r: &mut Rand, v: &mut Vec<u8>, other: &[u8]) {
    let len = v.len();
    match r.below(13) {
        0 if len > 0 => {
            let i = r.below(len);
            v[i] ^= 1 << r.below(8);
        }
        1 if len > 0 => {
            let i = r.below(len);
            v[i] = r.next() as u8;
        }
        2 if len > 0 => {
            let i = r.below(len);
            v[i] = BYTES[r.below(BYTES.len())];
        }
        3 if len > 1 => {
            let i = r.below(len - 1);
            let w = WORDS[r.below(WORDS.len())].to_be_bytes();
            v[i..i + 2].copy_from_slice(&w);
        }
        4 if len > 0 => {
            // Add or subtract a little: lengths and offsets.
            let i = r.below(len);
            let d = r.below(35) as u8 + 1;
            v[i] = if r.below(2) == 0 {
                v[i].wrapping_add(d)
            } else {
                v[i].wrapping_sub(d)
            };
        }
        5 if len > 3 => {
            let i = r.below(len - 3);
            let mut w =
                u32::from_be_bytes([v[i], v[i + 1], v[i + 2], v[i + 3]]);
            let d = r.below(70_000) as u32;
            w = if r.below(2) == 0 {
                w.wrapping_add(d)
            } else {
                w.wrapping_sub(d)
            };
            v[i..i + 4].copy_from_slice(&w.to_be_bytes());
        }
        6 if len > 1 => {
            // Delete a block.
            let a = r.below(len);
            let n = 1 + r.below((len - a).min(64));
            v.drain(a..a + n);
        }
        7 => {
            // Insert random bytes or a copy of a block.
            let at = r.below(len + 1);
            let n = 1 + r.below(32);
            let block: Vec<u8> = if len > 0 && r.below(2) == 0 {
                let a = r.below(len);
                v[a..(a + n).min(len)].to_vec()
            } else {
                (0..n).map(|_| r.next() as u8).collect()
            };
            v.splice(at..at, block);
        }
        8 if len > 1 => {
            // Overwrite with a block from elsewhere in the input.
            let (a, b) = (r.below(len), r.below(len));
            let n = 1 + r.below((len - a.max(b)).min(32));
            let block = v[a..a + n].to_vec();
            v[b..b + n].copy_from_slice(&block);
        }
        9 if !other.is_empty() => {
            // Crossover: our head, the other's tail.
            let cut = r.below(len + 1);
            let from = r.below(other.len());
            v.truncate(cut);
            v.extend_from_slice(&other[from..]);
        }
        10..=12 => torc(r, v),
        _ => {}
    }
}

/// Writes the other operand of a recent comparison where one operand
/// appears in the input (or anywhere, if none does).
fn torc(r: &mut Rand, v: &mut [u8]) {
    let Some((a, b, w)) = sancov::torc(r.below(sancov::TORC_LEN)) else {
        return;
    };
    let w = usize::from(w.min(8));
    if v.len() < w || w == 0 {
        return;
    }
    let (a, b) = if r.below(2) == 0 { (a, b) } else { (b, a) };
    let be = r.below(2) == 0;
    let bytes = |x: u64| -> Vec<u8> {
        let all = if be { x.to_be_bytes() } else { x.to_le_bytes() };
        if be {
            all[8 - w..].to_vec()
        } else {
            all[..w].to_vec()
        }
    };
    let (from, to) = (bytes(a), bytes(b));
    let start = r.below(v.len());
    let hit = (0..=v.len() - w)
        .map(|i| (start + i) % (v.len() - w + 1))
        .find(|&i| v[i..i + w] == from[..]);
    let at = hit.unwrap_or_else(|| r.below(v.len() - w + 1));
    v[at..at + w].copy_from_slice(&to);
}

//! The Internet checksum (RFC 1071): the one's complement of the one's
//! complement sum of the data taken as 16-bit big-endian words. IPv4,
//! ICMP, UDP and TCP all use it.

use std::net::Ipv4Addr;

/// Adds `data` to a running sum. Carries are kept in the upper bits and
/// folded once at the end (RFC 1071 1(2), "deferred carries"); a u64
/// cannot overflow for any packet IPv4 can carry.
pub fn add(mut sum: u64, data: &[u8]) -> u64 {
    let mut words = data.chunks_exact(2);
    for w in &mut words {
        sum += u64::from(u16::from_be_bytes([w[0], w[1]]));
    }
    // An odd final byte is padded with a zero byte on the right.
    if let [last] = words.remainder() {
        sum += u64::from(*last) << 8;
    }
    sum
}

/// Folds the carries back in and complements: the value that goes into
/// the header's checksum field.
pub fn finish(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The checksum of `data` alone (the IPv4 header, ICMP).
pub fn checksum(data: &[u8]) -> u16 {
    finish(add(0, data))
}

/// The sum of the pseudo-header that UDP and TCP checksums cover: source,
/// destination, a zero byte, the protocol and the length of the segment
/// (RFC 768; RFC 9293 3.1).
pub fn pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> u64 {
    let mut s = add(0, &src.octets());
    s = add(s, &dst.octets());
    s + u64::from(proto) + u64::from(len)
}

/// Updates checksum `hc` after one 16-bit word of the covered data
/// changed from `old` to `new`, without summing the data again.
/// RFC 1624 3, Eqn. 3: HC' = ~(~HC + ~m + m').
pub fn update(hc: u16, old: u16, new: u16) -> u16 {
    let sum = u64::from(!hc) + u64::from(!old) + u64::from(new);
    finish(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 3: the words 0001 f203 f4f5 f6f7 sum to ddf2 (with
        // the carries folded in), so the checksum is !ddf2 = 220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(finish(add(0, &data)), !0xddf2);
    }

    #[test]
    fn a_correct_packet_sums_to_zero() {
        // An IPv4 header like the kernel's ping sends (checksum ba79).
        let hdr = [
            0x45, 0x00, 0x00, 0x54, 0x6c, 0x2d, 0x40, 0x00, 0x40, 0x01, 0xba,
            0x79, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02,
        ];
        assert_eq!(checksum(&hdr), 0);
        let mut zeroed = hdr;
        zeroed[10..12].fill(0);
        assert_eq!(checksum(&zeroed), 0xba79);
    }

    #[test]
    fn odd_length_pads_right() {
        assert_eq!(checksum(&[0x01]), !0x0100);
    }

    #[test]
    fn incremental_matches_full_recompute() {
        // Turn every possible first word into every other value of the
        // type/code word an echo reply uses, and compare.
        let mut pkt = [0x08, 0x00, 0, 0, 0x12, 0x34, 0x00, 0x01, 0xff, 0xff];
        let hc = checksum(&pkt);
        for new in [0x0000u16, 0xffff, 0x0b00, 0x0303] {
            pkt[0..2].copy_from_slice(&new.to_be_bytes());
            assert_eq!(update(hc, 0x0800, new), checksum(&pkt), "{new:#x}");
            pkt[0..2].copy_from_slice(&[0x08, 0x00]);
        }
    }

    #[test]
    fn rfc1624_minus_zero_case() {
        // RFC 1624 4: the other header words sum to 0xcd7a, and the word
        // 0x5555 becomes 0x3285. HC is 0xdd2f; Eqn. 3 gives 0x0000, as a
        // full recompute does; RFC 1141's Eqn. 2 gave 0xffff.
        assert_eq!(update(0xdd2f, 0x5555, 0x3285), 0x0000);
        assert_eq!(finish(0xcd7a + 0x3285), 0x0000);
    }
}

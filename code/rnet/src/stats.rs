//! Counters, one per reason a frame was taken or dropped, in the spirit
//! of the kernel's `nstat`: when something goes missing, the counter that
//! moved says where.

use std::fmt;

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        pub struct Stats {
            $(pub $name: u64,)*
        }

        impl Stats {
            /// (name, value) for every counter.
            pub fn all(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name),)*]
            }
        }
    };
}

counters! {
    eth_rx, eth_bad, eth_not_for_us, eth_unknown_type,
    arp_rx, arp_bad, arp_requests_answered, arp_replies_rx,
    arp_requests_tx, arp_unresolved_drops,
    ip_rx, ip_bad_header, ip_not_for_us, ip_bad_source, ip_unknown_proto,
    ip_tx, ip_no_route, ip_too_big,
    frag_rx, frag_reassembled, frag_dropped, frag_timeouts, frag_tx,
    icmp_rx, icmp_bad, icmp_echo_requests_rx, icmp_echo_replies_tx,
    icmp_errors_rx, icmp_errors_tx,
    udp_rx, udp_bad, udp_no_port, udp_queue_full,
    udp_tx, tx_no_room,
    tcp_rx, tcp_bad, tcp_no_socket, tcp_tx, tcp_rst_rx, tcp_rst_tx,
    tcp_active_opens, tcp_passive_opens, tcp_listen_drops,
    tcp_out_of_window, tcp_oow_acks_suppressed,
    tcp_challenge_acks, tcp_challenge_acks_suppressed,
    tcp_dup_acks_rx, tcp_retransmits, tcp_fast_retransmits, tcp_timeouts,
    tcp_icmp_errors,
    tcp_delayed_acks, tcp_window_probes,
    tcp_abort_on_close, tcp_abort_on_data, tcp_tw_reused, tcp_tw_overflow,
    tcp_sack_recoveries, tcp_rescue_retransmits, tcp_paws_rejected,
    tcp_tx_queue_full,
    tcp_syncookies_sent, tcp_syncookies_recv, tcp_syncookies_failed,
    tcp_listen_overflows,
}

impl fmt::Display for Stats {
    /// The counters that are not zero, one per line.
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (name, v) in self.all() {
            if v != 0 {
                writeln!(f, "{name:<24}{v:>8}")?;
            }
        }
        Ok(())
    }
}

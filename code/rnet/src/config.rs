//! Everything a stack instance is told from outside: its addresses, its
//! limits, its random seed and the switches for behaviour that later
//! chapters add. The defaults match the lab's TAP device (chapter 2) and
//! what a modern Linux peer expects. Build one with struct update syntax,
//! `Config { trace: 1, ..Config::default() }`, so that new fields in later
//! chapters do not break older callers.

use crate::eth::MacAddr;
use crate::time::Duration;
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct Config {
    pub mac: MacAddr,
    pub ip: Ipv4Addr,
    /// Length of the on-link prefix: 24 gives the route 10.0.0.0/24.
    pub prefix_len: u8,
    /// Where everything off-link goes. `None`: no default route.
    pub gateway: Option<Ipv4Addr>,
    /// Largest IP packet the link carries (TAP: 1500; Google Cloud: 1460).
    pub mtu: usize,
    /// Seeds the stack's random numbers (ports, IP IDs; chapter 7's ISNs).
    pub seed: u64,
    /// 0: no trace; 1: one line per frame, like `tcpdump -n`; 2: with the
    /// IP header fields, like `tcpdump -n -v`.
    pub trace: u8,
    pub arp: ArpConfig,
    pub ipv4: Ipv4Config,
    pub icmp: IcmpConfig,
    pub udp: UdpConfig,
    pub tcp: TcpConfig,
}

#[derive(Clone, Debug)]
pub struct ArpConfig {
    /// How long a learned address is trusted.
    pub entry_lifetime: Duration,
    /// Time between requests for the same address (RFC 1122 2.3.2.1: at
    /// most one per second).
    pub retry_interval: Duration,
    /// Requests sent before giving up on an address.
    pub max_requests: u32,
    /// Packets kept per unresolved address (RFC 1122 2.3.2.2: at least
    /// the latest one); the oldest is dropped when it is full. 16 holds
    /// the fragments of the largest datagram we reassemble.
    pub queue_len: usize,
    pub max_entries: usize,
    /// Neighbours whose MAC we are told rather than ask for (Linux: `ip
    /// neigh add ... nud permanent`). They never expire, are never asked
    /// for and are not changed by what arrives. On Google Cloud nobody
    /// answers ARP but the gateway, so rnet gets the gateway's MAC here
    /// and sends every packet to it (chapter 14).
    pub static_entries: Vec<(Ipv4Addr, MacAddr)>,
}

#[derive(Clone, Debug)]
pub struct Ipv4Config {
    /// TTL of the packets we send (Linux: net.ipv4.ip_default_ttl = 64).
    pub ttl: u8,
    /// Set Don't Fragment on every packet that fits the MTU, as Linux does
    /// for its TCP and UDP sockets (path MTU discovery, RFC 1191).
    pub dont_fragment: bool,
    /// Split packets larger than the MTU into fragments. Off: drop them.
    pub fragment: bool,
    /// Reassemble incoming fragments. Off: drop every fragment.
    pub reassemble: bool,
    /// Datagrams being reassembled at once; more fragments are refused.
    pub max_reassemblies: usize,
    /// Largest datagram we reassemble (payload bytes).
    pub max_reassembled: usize,
    /// Time a partial datagram is kept (RFC 1122 3.3.2 asks for 60-120 s;
    /// Linux uses net.ipv4.ipfrag_time = 30 s).
    pub reassembly_timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct IcmpConfig {
    /// Answer echo requests (RFC 1122 3.2.2.6: every host MUST).
    pub echo_reply: bool,
    /// Send port unreachable for UDP datagrams to closed ports.
    pub port_unreachable: bool,
    /// Echo sockets open at once (rping uses one).
    pub max_sockets: usize,
    /// Events queued per echo socket before new ones are dropped.
    pub rx_queue: usize,
}

#[derive(Clone, Debug)]
pub struct UdpConfig {
    pub max_sockets: usize,
    /// Datagrams queued per socket in each direction.
    pub rx_queue: usize,
    pub tx_queue: usize,
    /// Local ports picked for `udp_bind(0)` (IANA's dynamic range,
    /// RFC 6335 6; Linux uses 32768-60999).
    pub ephemeral: (u16, u16),
}

impl Default for Config {
    fn default() -> Config {
        Config {
            mac: MacAddr([0x02, 0, 0, 0, 0, 0x02]),
            ip: Ipv4Addr::new(10, 0, 0, 2),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
            mtu: 1500,
            seed: 0,
            trace: 0,
            arp: ArpConfig {
                entry_lifetime: Duration::from_secs(60),
                retry_interval: Duration::from_secs(1),
                max_requests: 3,
                queue_len: 16,
                max_entries: 64,
                static_entries: Vec::new(),
            },
            ipv4: Ipv4Config {
                ttl: 64,
                dont_fragment: true,
                fragment: true,
                reassemble: true,
                max_reassemblies: 4,
                max_reassembled: 16 * 1024,
                reassembly_timeout: Duration::from_secs(30),
            },
            icmp: IcmpConfig {
                echo_reply: true,
                port_unreachable: true,
                max_sockets: 8,
                rx_queue: 64,
            },
            udp: UdpConfig {
                max_sockets: 64,
                rx_queue: 64,
                tx_queue: 64,
                ephemeral: (49152, 65535),
            },
            tcp: TcpConfig::default(),
        }
    }
}

/// TCP's switches. Chapters 6 to 8 implement what is above the line;
/// each later chapter implements its own switch and sets its default to
/// what a modern Linux peer expects. `apply` sets them from the command
/// line (`--tcp key=value,key=value`).
#[derive(Clone, Debug)]
pub struct TcpConfig {
    pub max_sockets: usize,
    /// Local ports picked for `tcp_connect` with port 0.
    pub ephemeral: (u16, u16),
    /// MSS to advertise; `None`: what the MTU allows (MTU - 40).
    pub mss: Option<u16>,
    /// Bytes queued for sending, and the receive buffer (whose free space
    /// is the window we offer: at most 65535 without window scaling).
    pub send_buf: usize,
    pub recv_buf: usize,
    /// One ISN for every connection instead of RFC 9293 3.4.1's formula
    /// (chapter 7 forces a wraparound with it).
    pub isn: Option<u32>,
    /// Give up on a connect after this many SYN retransmissions, on a
    /// half-open connection after this many SYN-ACKs, on an established
    /// one after this many timeouts in a row (Linux: tcp_syn_retries 6,
    /// tcp_synack_retries 5, tcp_retries2 15).
    pub syn_retries: u32,
    pub synack_retries: u32,
    pub retries: u32,
    /// RFC 6298: initial RTO 1 s (2.1), floor 1 s (2.4), ceiling of at
    /// least 60 s (2.5). Linux: 1 s, 200 ms, 120 s.
    pub rto_initial: Duration,
    pub rto_min: Duration,
    pub rto_max: Duration,
    /// Fast retransmit on the third duplicate ACK (RFC 5681 3.2).
    pub fast_retransmit: bool,
    pub dup_ack_threshold: u32,
    /// RFC 5961's defences (challenge ACKs for RSTs and SYNs in the
    /// window, the ACK range check). Off: RFC 793's rules.
    pub rfc5961: bool,
    /// RFC 5961 7: at most this many challenge ACKs per interval.
    pub challenge_ack_limit: u32,
    pub challenge_ack_interval: Duration,
    /// At most one ACK per interval for out-of-window segments that
    /// carry nothing (Linux: tcp_invalid_ratelimit, 500 ms).
    pub oow_ack_interval: Duration,
    /// TIME-WAIT (RFC 9293: 2 x MSL = 4 minutes; Linux: 60 s), and how
    /// long a closed socket waits in FIN-WAIT-2 (Linux: tcp_fin_timeout).
    /// Chapter 10 explains both.
    pub time_wait: Duration,
    pub fin_timeout: Duration,
    /// At most this many connections in TIME-WAIT; past it a connection
    /// closes without (Linux: net.ipv4.tcp_max_tw_buckets, 32768 on the
    /// lab VMs; chapter 16).
    pub max_time_wait: usize,
    /// Closing (chapter 10). `close_rst`: a close with unread data, or
    /// data arriving after close, resets the connection (RFC 1122
    /// 4.2.2.13, RFC 2525 2.17; Linux does it). `tw_reuse`: a new SYN may
    /// take over a connection in TIME-WAIT if its sequence number is
    /// beyond the old one (RFC 9293 MAY-2, RFC 6191). `rfc1337`: ignore
    /// RSTs in TIME-WAIT (RFC 1337; Linux: tcp_rfc1337, off).
    pub close_rst: bool,
    pub tw_reuse: bool,
    pub rfc1337: bool,
    /// Congestion control (chapter 11): none, reno, newreno or cubic
    /// (Linux's default), and the initial window in segments (RFC 6928,
    /// Linux's TCP_INIT_CWND: 10).
    pub cc: crate::tcp::CcAlgo,
    pub init_cwnd: u32,
    /// Flow control (chapter 9). The window scale shift to offer (RFC
    /// 7323 2; `None`: no option, windows up to 65535). Linux picks 7 to
    /// 10 from its largest buffer; rnet offers 7 by default, enough for
    /// buffers up to 8 MiB.
    pub window_scale: Option<u8>,
    /// Hold an ACK that may wait for up to this long (RFC 9293 3.8.6.3;
    /// Linux: 40 ms at least). `None`: until the end of the batch, as in
    /// chapters 6 to 8. `ack_push`: do not hold the ACK of a segment
    /// with PSH set; it goes at the end of the batch, with any answer.
    pub delayed_ack: Option<Duration>,
    pub ack_push: bool,
    /// Nagle's algorithm (RFC 9293 3.7.4, Minshall's variant as Linux
    /// has it); each socket can turn it off (`tcp_set_nodelay`).
    pub nagle: bool,
    /// Silly window syndrome avoidance, sender and receiver (RFC 9293
    /// 3.8.6.2).
    pub sws: bool,
    /// SACK (chapter 12, RFC 2018, RFC 6675) and timestamps (RFC 7323:
    /// RTT samples and PAWS). Linux offers both.
    pub sack: bool,
    pub timestamps: bool,
    /// SYN cookies (chapter 17, RFC 4987 3.6): off, when a listener's
    /// queue is full (Linux's tcp_syncookies = 1, the default), or for
    /// every SYN (2).
    pub syn_cookies: crate::tcp::SynCookies,
    /// Chapter 15: with one stack per NIC queue, pick only local ports
    /// whose replies the NIC's RSS hash puts on this stack's queue
    /// (`tcp_connect` with port 0). `None`: any free port.
    pub rss_ports: Option<crate::dev::RssPorts>,
}

impl Default for TcpConfig {
    fn default() -> TcpConfig {
        TcpConfig {
            max_sockets: 1024,
            ephemeral: (49152, 65535),
            mss: None,
            send_buf: 256 * 1024,
            recv_buf: 256 * 1024,
            isn: None,
            syn_retries: 6,
            synack_retries: 5,
            retries: 15,
            rto_initial: Duration::from_secs(1),
            rto_min: Duration::from_secs(1),
            rto_max: Duration::from_secs(60),
            fast_retransmit: true,
            dup_ack_threshold: 3,
            rfc5961: true,
            challenge_ack_limit: 10,
            challenge_ack_interval: Duration::from_secs(5),
            oow_ack_interval: Duration::from_millis(500),
            time_wait: Duration::from_secs(60),
            fin_timeout: Duration::from_secs(60),
            max_time_wait: 32768,
            close_rst: true,
            tw_reuse: true,
            rfc1337: false,
            cc: crate::tcp::CcAlgo::Cubic,
            init_cwnd: 10,
            window_scale: Some(7),
            delayed_ack: Some(Duration::from_millis(40)),
            ack_push: true,
            nagle: true,
            sws: true,
            sack: true,
            timestamps: true,
            syn_cookies: crate::tcp::SynCookies::Overflow,
            rss_ports: None,
        }
    }
}

/// "200ms", "1s", "1.5s", "500us" or a plain number of milliseconds.
fn duration(v: &str) -> Option<Duration> {
    let (num, unit) = match v.find(|c: char| c.is_ascii_alphabetic()) {
        Some(i) => v.split_at(i),
        None => (v, "ms"),
    };
    let n: f64 = num.parse().ok()?;
    let scale = match unit {
        "us" => 1e-6,
        "ms" => 1e-3,
        "s" => 1.0,
        _ => return None,
    };
    (n >= 0.0).then(|| Duration::from_secs_f64(n * scale))
}

fn on_off(v: &str) -> Option<bool> {
    match v {
        "on" | "1" | "yes" => Some(true),
        "off" | "0" | "no" => Some(false),
        _ => None,
    }
}

impl TcpConfig {
    /// Applies `key=value[,key=value...]`, for example
    /// `isn=4294967000,rto_min=200ms,fast_retransmit=off`.
    pub fn apply(&mut self, spec: &str) -> Result<(), String> {
        for kv in spec.split(',').filter(|s| !s.is_empty()) {
            let (k, v) = kv.split_once('=').ok_or(format!("{kv}: no ="))?;
            let bad = || format!("--tcp {k}: bad value {v:?}");
            let num = || v.parse::<u64>().map_err(|_| bad());
            let dur = || duration(v).ok_or_else(bad);
            let flag = || on_off(v).ok_or_else(bad);
            let small = |n: u64| u32::try_from(n).map_err(|_| bad());
            match k {
                "mss" => self.mss = Some(num()?.clamp(64, 65535) as u16),
                "send_buf" => self.send_buf = num()? as usize,
                "recv_buf" => self.recv_buf = num()? as usize,
                "isn" => self.isn = Some(small(num()?)?),
                "syn_retries" => self.syn_retries = small(num()?)?,
                "synack_retries" => self.synack_retries = small(num()?)?,
                "retries" => self.retries = small(num()?)?,
                "rto_initial" => self.rto_initial = dur()?,
                "rto_min" => self.rto_min = dur()?,
                "rto_max" => self.rto_max = dur()?,
                "fast_retransmit" => self.fast_retransmit = flag()?,
                "dup_ack_threshold" => {
                    self.dup_ack_threshold = small(num()?)?.max(1)
                }
                "rfc5961" => self.rfc5961 = flag()?,
                "challenge_ack_limit" => {
                    self.challenge_ack_limit = small(num()?)?
                }
                "oow_ack_interval" => self.oow_ack_interval = dur()?,
                "time_wait" => self.time_wait = dur()?,
                "fin_timeout" => self.fin_timeout = dur()?,
                "max_time_wait" => self.max_time_wait = num()? as usize,
                "close_rst" => self.close_rst = flag()?,
                "tw_reuse" => self.tw_reuse = flag()?,
                "rfc1337" => self.rfc1337 = flag()?,
                // RFC 7323 2.3: a shift above 14 is not allowed.
                "window_scale" if v == "off" => self.window_scale = None,
                "window_scale" => {
                    self.window_scale = Some(
                        u8::try_from(num()?)
                            .ok()
                            .filter(|&s| s <= 14)
                            .ok_or_else(bad)?,
                    )
                }
                "delayed_ack" if v == "off" => self.delayed_ack = None,
                "delayed_ack" => self.delayed_ack = Some(dur()?),
                "ack_push" => self.ack_push = flag()?,
                "nagle" => self.nagle = flag()?,
                "sws" => self.sws = flag()?,
                "cc" => self.cc = v.parse().map_err(|_| bad())?,
                "init_cwnd" => self.init_cwnd = small(num()?)?.max(1),
                "sack" => self.sack = flag()?,
                "timestamps" => self.timestamps = flag()?,
                "syn_cookies" => {
                    self.syn_cookies = v.parse().map_err(|_| bad())?
                }
                _ => return Err(format!("--tcp: unknown key {k}")),
            }
        }
        if self.rto_min > self.rto_max {
            return Err("--tcp: rto_min above rto_max".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_switches_from_text() {
        let mut t = TcpConfig::default();
        t.apply("isn=4294967000,rto_min=200ms,fast_retransmit=off")
            .unwrap();
        assert_eq!(t.isn, Some(4294967000));
        assert_eq!(t.rto_min, Duration::from_millis(200));
        assert!(!t.fast_retransmit);
        t.apply("time_wait=1.5s,rto_initial=3s").unwrap();
        assert_eq!(t.time_wait, Duration::from_millis(1500));
        assert!(t.apply("nosuch=1").is_err());
        assert!(t.apply("isn=4294967296").is_err());
        assert!(t.apply("rto_min=2m").is_err());
        assert!(t.apply("rto_min=100s").is_err(), "above rto_max");
    }
}

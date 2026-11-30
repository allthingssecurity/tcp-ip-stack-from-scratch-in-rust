//! Congestion control: how much the sender may have in flight, beyond
//! what the receiver's window allows. The connection calls these hooks at
//! the points RFC 5681 names; an algorithm only keeps its own numbers.
//!
//! The split follows Linux (`struct tcp_congestion_ops`): an algorithm
//! decides how fast the window grows and how far it falls; the loss
//! recovery in tcb.rs decides which segments to send again and counts
//! what is in flight (RFC 6675's pipe), the same for every algorithm.
//!
//! - `None`: TCP as RFC 793 defined it, no congestion window at all
//!   (chapters 6 to 8 show what that costs).
//! - `Reno`: RFC 5681. Fast recovery ends at the first ACK of new data.
//! - `NewReno`: RFC 6582. The same window, but a partial ACK keeps fast
//!   recovery going and sends the next hole again.
//! - `Cubic`: RFC 9438, Linux's default since 2.6.19.

use crate::time::{Duration, Instant};
use std::fmt;

/// The algorithms `TcpConfig::cc` can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CcAlgo {
    /// No congestion window (RFC 793; chapters 6 to 8).
    None,
    Reno,
    NewReno,
    Cubic,
}

impl std::str::FromStr for CcAlgo {
    type Err = ();
    fn from_str(s: &str) -> Result<CcAlgo, ()> {
        match s {
            "none" => Ok(CcAlgo::None),
            "reno" => Ok(CcAlgo::Reno),
            "newreno" => Ok(CcAlgo::NewReno),
            "cubic" => Ok(CcAlgo::Cubic),
            _ => Err(()),
        }
    }
}

/// What an ACK of new data tells the algorithm.
#[derive(Debug, Clone, Copy)]
pub struct Ack {
    pub now: Instant,
    /// Bytes newly acknowledged.
    pub acked: u32,
    /// The window was what limited the sender (RFC 7661): an algorithm
    /// must not grow a window the sender is not using.
    pub cwnd_limited: bool,
    /// The smoothed RTT (RFC 6298), once there is one.
    pub srtt: Option<Duration>,
}

pub trait CongestionControl: fmt::Debug {
    fn name(&self) -> &'static str;

    /// The congestion window in bytes; `u32::MAX` means no limit.
    fn cwnd(&self) -> u32;

    /// The slow-start threshold (`u32::MAX`: none yet).
    fn ssthresh(&self) -> u32 {
        u32::MAX
    }

    /// The connection is established and `mss` is the send MSS: the
    /// initial window is sized from it.
    fn init(&mut self, _mss: u32) {}

    /// An ACK acknowledged new data outside loss recovery: slow start
    /// or congestion avoidance (RFC 5681 3.1).
    fn on_ack(&mut self, _ack: &Ack) {}

    /// Loss detected from ACKs, `flight` bytes outstanding: fast
    /// recovery begins (RFC 5681 3.2 step 2, RFC 6675 5 step 4.2).
    fn on_fast_retransmit(&mut self, _now: Instant, _flight: u32) {}

    /// Fast recovery ended: everything outstanding when it began has
    /// been acknowledged.
    fn on_recovery_end(&mut self, _now: Instant) {}

    /// The retransmission timer expired. `again` when this congestion
    /// was answered already: the timer had fired for the segment before
    /// (RFC 5681 3.1 then holds ssthresh), or fast recovery was under
    /// way (Linux keeps its ssthresh too, in tcp_enter_loss).
    fn on_timeout(&mut self, _now: Instant, _flight: u32, _again: bool) {}

    /// Whether a partial ACK keeps fast recovery going (RFC 6582) or
    /// ends it (RFC 5681). Only matters without SACK: with SACK the
    /// scoreboard knows the holes (RFC 6675).
    fn partial_ack_continues(&self) -> bool {
        true
    }
}

/// A fresh instance of `algo` for one connection; `iw` is the initial
/// window in segments.
pub fn new(algo: CcAlgo, iw: u32) -> Box<dyn CongestionControl> {
    match algo {
        CcAlgo::None => Box::new(NoCc),
        CcAlgo::Reno => Box::new(Reno::new(iw, false)),
        CcAlgo::NewReno => Box::new(Reno::new(iw, true)),
        CcAlgo::Cubic => Box::new(Cubic::new(iw)),
    }
}

/// No congestion control at all.
#[derive(Debug, Default)]
pub struct NoCc;

impl CongestionControl for NoCc {
    fn name(&self) -> &'static str {
        "none"
    }

    fn cwnd(&self) -> u32 {
        u32::MAX
    }
}

/// Slow start (CUBIC does the same in segments; RFC 9438 4.10 allows it):
/// the window grows by what was acknowledged, up to ssthresh; returns
/// the new window and the bytes left over for congestion avoidance.
/// RFC 5681 grows by at most one SMSS per ACK, RFC 3465 by two; Linux
/// (tcp_slow_start) counts every segment, because a receiver that
/// coalesces (GRO, or the kernel on tap0) ACKs eight segments at a time
/// and would otherwise slow the sender down eightfold.
fn slow_start(cwnd: u32, ssthresh: u32, acked: u32) -> (u32, u32) {
    let n = acked.min(ssthresh.saturating_sub(cwnd));
    (cwnd + n, acked - n)
}

/// Reno and NewReno: additive increase, multiplicative decrease.
#[derive(Debug)]
pub struct Reno {
    iw: u32,
    newreno: bool,
    mss: u32,
    cwnd: u32,
    ssthresh: u32,
    /// Bytes acknowledged in congestion avoidance since the window last
    /// grew (RFC 5681 3.1's counting form of equation 3).
    acked: u32,
}

impl Reno {
    pub fn new(iw: u32, newreno: bool) -> Reno {
        Reno {
            iw,
            newreno,
            mss: 536,
            cwnd: u32::MAX,
            ssthresh: u32::MAX,
            acked: 0,
        }
    }

    /// RFC 5681 equation 4.
    fn half(&self, flight: u32) -> u32 {
        (flight / 2).max(2 * self.mss)
    }
}

impl CongestionControl for Reno {
    fn name(&self) -> &'static str {
        if self.newreno { "newreno" } else { "reno" }
    }

    fn cwnd(&self) -> u32 {
        self.cwnd
    }

    fn ssthresh(&self) -> u32 {
        self.ssthresh
    }

    fn init(&mut self, mss: u32) {
        self.mss = mss;
        // RFC 6928's ten segments, Linux's TCP_INIT_CWND.
        self.cwnd = self.iw.max(1) * mss;
    }

    fn on_ack(&mut self, a: &Ack) {
        if !a.cwnd_limited {
            return;
        }
        let mut acked = a.acked;
        if self.cwnd < self.ssthresh {
            (self.cwnd, acked) = slow_start(self.cwnd, self.ssthresh, acked);
        }
        // One segment per window's worth of acknowledged bytes: one
        // segment per round trip, however the receiver spaces its ACKs.
        self.acked += acked;
        if self.acked >= self.cwnd {
            self.acked -= self.cwnd;
            self.cwnd += self.mss;
        }
    }

    fn on_fast_retransmit(&mut self, _now: Instant, flight: u32) {
        // RFC 5681 inflates cwnd to ssthresh + 3 SMSS and by one SMSS per
        // further duplicate ACK; rnet keeps cwnd at ssthresh and counts
        // those segments out of the pipe instead (tcb.rs), which is the
        // same arithmetic and RFC 6675's step 4.2.
        self.ssthresh = self.half(flight);
        self.cwnd = self.ssthresh;
        self.acked = 0;
    }

    fn on_recovery_end(&mut self, _now: Instant) {
        self.cwnd = self.ssthresh; // "deflating" the window (step 6)
    }

    fn on_timeout(&mut self, _now: Instant, flight: u32, again: bool) {
        if !again {
            self.ssthresh = self.half(flight);
        }
        self.cwnd = self.mss; // the loss window, LW
        self.acked = 0;
    }

    fn partial_ack_continues(&self) -> bool {
        self.newreno
    }
}

/// RFC 9438 5.1: "C SHOULD be set to 0.4".
const CUBIC_C: f64 = 0.4;
/// RFC 9438 4.6: "β_cubic SHOULD be set to 0.7".
const CUBIC_BETA: f64 = 0.7;

/// CUBIC. Windows are kept in segments as `f64`, the unit RFC 9438
/// writes its equations in.
#[derive(Debug)]
pub struct Cubic {
    iw: u32,
    mss: u32,
    cwnd: f64,
    ssthresh: f64,
    /// The window just before the last reduction, maybe lowered by fast
    /// convergence (4.7).
    w_max: f64,
    /// The window when ssthresh was last set (`cwnd_prior`).
    prior: f64,
    /// Start of the current congestion avoidance stage, its window, the
    /// time K to get back to `w_max`, and the Reno estimate (4.3).
    epoch: Option<Instant>,
    cwnd_epoch: f64,
    k: f64,
    w_est: f64,
}

impl Cubic {
    pub fn new(iw: u32) -> Cubic {
        Cubic {
            iw,
            mss: 536,
            cwnd: f64::from(u32::MAX),
            ssthresh: f64::INFINITY,
            w_max: 0.0,
            prior: 0.0,
            epoch: None,
            cwnd_epoch: 0.0,
            k: 0.0,
            w_est: 0.0,
        }
    }

    /// Figure 1: W_cubic(t) = C * (t - K)^3 + W_max.
    fn w_cubic(&self, t: f64) -> f64 {
        CUBIC_C * (t - self.k).powi(3) + self.w_max
    }

    /// 4.6 and 4.7: a congestion event.
    fn reduce(&mut self, flight: u32) {
        self.epoch = None;
        // Fast convergence (4.7): a flow that lost before reaching its
        // last maximum gives up more, to make room for a newcomer.
        self.w_max = if self.cwnd < self.w_max {
            self.cwnd * (1.0 + CUBIC_BETA) / 2.0
        } else {
            self.cwnd
        };
        self.prior = self.cwnd;
        let flight = f64::from(flight) / f64::from(self.mss);
        self.ssthresh = (flight * CUBIC_BETA).max(2.0);
    }
}

impl CongestionControl for Cubic {
    fn name(&self) -> &'static str {
        "cubic"
    }

    fn cwnd(&self) -> u32 {
        (self.cwnd * f64::from(self.mss)).min(f64::from(u32::MAX)) as u32
    }

    fn ssthresh(&self) -> u32 {
        (self.ssthresh * f64::from(self.mss)).min(f64::from(u32::MAX)) as u32
    }

    fn init(&mut self, mss: u32) {
        self.mss = mss;
        self.cwnd = f64::from(self.iw.max(1));
    }

    fn on_ack(&mut self, a: &Ack) {
        if !a.cwnd_limited {
            return;
        }
        let mut segs = f64::from(a.acked) / f64::from(self.mss);
        if self.cwnd < self.ssthresh {
            // Slow start as Reno's, up to ssthresh; the rest of the ACK
            // counts in congestion avoidance.
            let room = self.ssthresh - self.cwnd;
            if segs <= room {
                self.cwnd += segs;
                return;
            }
            self.cwnd = self.ssthresh;
            segs -= room;
        }
        let epoch = match self.epoch {
            Some(e) => e,
            None => {
                // A new congestion avoidance stage (4.2). After a timeout,
                // or past the old maximum, K is 0 and W_max is today's
                // window (4.8).
                self.epoch = Some(a.now);
                self.cwnd_epoch = self.cwnd;
                self.w_est = self.cwnd;
                if self.w_max <= self.cwnd {
                    self.w_max = self.cwnd;
                    self.k = 0.0;
                } else {
                    self.k = ((self.w_max - self.cwnd) / CUBIC_C).cbrt();
                }
                a.now
            }
        };
        let t = a.now.since(epoch).as_secs_f64();
        let rtt = a.srtt.map_or(0.0, |d| d.as_secs_f64());
        // 4.3: the window Reno would have, growing by alpha per RTT, and
        // by 1 once it passes the window of the last congestion event.
        let alpha = if self.w_est >= self.prior {
            1.0
        } else {
            3.0 * (1.0 - CUBIC_BETA) / (1.0 + CUBIC_BETA)
        };
        self.w_est += alpha * segs / self.cwnd;
        if self.w_cubic(t) < self.w_est {
            self.cwnd = self.w_est; // the Reno-friendly region
            return;
        }
        // 4.4, 4.5: towards W_cubic one RTT from now, at least no change
        // and at most 1.5 times the window. RFC 9438 counts per ACK;
        // like Linux, rnet counts per segment acknowledged, so delayed
        // ACKs do not slow the growth down.
        let target = self.w_cubic(t + rtt).clamp(self.cwnd, 1.5 * self.cwnd);
        self.cwnd += (target - self.cwnd) / self.cwnd * segs;
    }

    fn on_fast_retransmit(&mut self, _now: Instant, flight: u32) {
        self.reduce(flight);
        self.cwnd = self.ssthresh; // max(ssthresh, 2), as ssthresh >= 2
    }

    fn on_recovery_end(&mut self, _now: Instant) {
        self.cwnd = self.ssthresh;
    }

    fn on_timeout(&mut self, _now: Instant, flight: u32, again: bool) {
        if !again {
            self.reduce(flight);
            // 4.8: the first congestion avoidance stage after a timeout
            // starts with K = 0 and W_max = the window at its start.
            self.w_max = 0.0;
        }
        self.epoch = None;
        self.cwnd = 1.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u32 = 1000;

    fn ack(now_ms: u64, acked: u32) -> Ack {
        Ack {
            now: Instant::from_micros(now_ms * 1000),
            acked,
            cwnd_limited: true,
            srtt: Some(Duration::from_millis(100)),
        }
    }

    #[test]
    fn reno_slow_start_then_one_segment_per_window() {
        let mut r = Reno::new(10, false);
        r.init(MSS);
        assert_eq!(r.cwnd(), 10 * MSS);
        // Slow start: a window of ACKs (one per two segments, as from a
        // receiver that delays its ACKs) doubles the window.
        for _ in 0..5 {
            r.on_ack(&ack(0, 2 * MSS));
        }
        assert_eq!(r.cwnd(), 20 * MSS);
        // A loss with 20 segments in flight: ssthresh = cwnd = 10.
        r.on_fast_retransmit(Instant::ZERO, 20 * MSS);
        assert_eq!((r.cwnd(), r.ssthresh()), (10 * MSS, 10 * MSS));
        // Congestion avoidance: 10 segments acknowledged, one more.
        for _ in 0..9 {
            r.on_ack(&ack(0, MSS));
        }
        assert_eq!(r.cwnd(), 10 * MSS);
        r.on_ack(&ack(0, MSS));
        assert_eq!(r.cwnd(), 11 * MSS);
        // Not using the window: no growth.
        let mut a = ack(0, 11 * MSS);
        a.cwnd_limited = false;
        r.on_ack(&a);
        assert_eq!(r.cwnd(), 11 * MSS);
        // A timeout: one segment, ssthresh half the flight; a second
        // timeout for the same segment keeps ssthresh (RFC 5681 3.1).
        r.on_timeout(Instant::ZERO, 11 * MSS, false);
        assert_eq!((r.cwnd(), r.ssthresh()), (MSS, 5500));
        r.on_timeout(Instant::ZERO, MSS, true);
        assert_eq!((r.cwnd(), r.ssthresh()), (MSS, 5500));
        assert!(!r.partial_ack_continues());
        assert!(Reno::new(10, true).partial_ack_continues());
    }

    #[test]
    fn cubic_follows_its_curve_back_to_w_max() {
        let mut c = Cubic::new(10);
        c.init(MSS);
        // Grow to 100 segments, then lose: W_max 100, cwnd 70.
        while c.cwnd() < 100 * MSS {
            c.on_ack(&ack(0, 2 * MSS));
        }
        c.on_fast_retransmit(Instant::ZERO, 100 * MSS);
        assert_eq!((c.cwnd(), c.ssthresh()), (70 * MSS, 70 * MSS));
        // K = cbrt(30 / 0.4) = 4.217 s. Feed one window of ACKs per
        // 100 ms round trip for 8 seconds and watch the window.
        let mut at = Vec::new();
        for rtt in 0..80u64 {
            let w = c.cwnd() / MSS;
            for _ in 0..w {
                c.on_ack(&ack(rtt * 100, MSS));
            }
            at.push(c.cwnd() / MSS);
        }
        // Concave: fast at first, flat near W_max around t = K, then
        // convex beyond it.
        assert!(at[9] > 80 && at[9] < 95, "{}", at[9]);
        assert!((98..=101).contains(&at[41]), "{}", at[41]);
        assert!(at[79] > 120, "{}", at[79]);
        // The growth one RTT from now is never more than 1.5 times.
        assert!(at.windows(2).all(|w| w[1] * 2 <= w[0] * 3));
        // A timeout: one segment, ssthresh 0.7 of the flight.
        c.on_timeout(Instant::ZERO, 100 * MSS, false);
        assert_eq!((c.cwnd(), c.ssthresh()), (MSS, 70 * MSS));
    }

    #[test]
    fn cubic_is_reno_friendly_on_a_short_path() {
        // With a 1 ms RTT the cubic curve barely moves in a few hundred
        // round trips; W_est (Reno's window) takes over.
        let mut c = Cubic::new(10);
        c.init(MSS);
        while c.cwnd() < 20 * MSS {
            c.on_ack(&ack(0, 2 * MSS));
        }
        c.on_fast_retransmit(Instant::ZERO, 20 * MSS);
        let start = c.cwnd() / MSS;
        assert_eq!(start, 14);
        let mut at = Vec::new();
        for rtt in 0..100u64 {
            let w = c.cwnd() / MSS;
            for _ in 0..w {
                let mut a = ack(rtt, MSS);
                a.srtt = Some(Duration::from_millis(1));
                c.on_ack(&a);
            }
            at.push(c.cwnd() / MSS);
        }
        // alpha = 3 * 0.3 / 1.7 = 0.53 segments per RTT until W_est
        // reaches the window before the loss (20), then 1, like Reno.
        assert!((18..=20).contains(&at[9]), "{}", at[9]);
        assert!((90..=100).contains(&(at[99] - start)), "{}", at[99]);
    }

    #[test]
    fn names_parse() {
        for a in ["none", "reno", "newreno", "cubic"] {
            let algo: CcAlgo = a.parse().unwrap();
            assert_eq!(new(algo, 10).name(), a);
        }
        assert!("bbr".parse::<CcAlgo>().is_err());
    }
}

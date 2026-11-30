//! The retransmission timeout, RFC 6298: a smoothed round-trip time and
//! its mean deviation, updated from each valid sample, and an RTO that
//! doubles every time the timer expires without progress.

use crate::time::Duration;

/// RFC 6298 2's G: the clock granularity. rnet's clock counts
/// microseconds, but the driver sleeps in poll(2), which counts
/// milliseconds.
pub const GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Debug, Clone)]
pub struct RttEstimator {
    /// SRTT and RTTVAR in microseconds; `None` before the first sample.
    srtt: Option<u64>,
    rttvar: u64,
    /// The RTO the estimate gives, before backoff.
    base: Duration,
    /// Times the timer has been backed off since the last valid sample.
    backoff: u32,
    min: Duration,
    max: Duration,
}

fn us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

impl RttEstimator {
    /// RFC 6298 2.1: before any sample, RTO = `initial` (1 s).
    pub fn new(initial: Duration, min: Duration, max: Duration) -> Self {
        RttEstimator {
            srtt: None,
            rttvar: 0,
            base: initial.clamp(min, max),
            backoff: 0,
            min,
            max,
        }
    }

    /// Takes one RTT measurement `r`. Karn's rule is the caller's job:
    /// never pass the time of a segment that was retransmitted.
    pub fn sample(&mut self, r: Duration) {
        let r = us(r);
        let (srtt, rttvar) = match self.srtt {
            // 2.2: the first sample.
            None => (r, r / 2),
            // 2.3: RTTVAR first, from the old SRTT; beta 1/4, alpha 1/8.
            Some(srtt) => {
                let rttvar = (3 * self.rttvar + srtt.abs_diff(r)) / 4;
                (srtt - srtt / 8 + r / 8, rttvar)
            }
        };
        self.srtt = Some(srtt);
        self.rttvar = rttvar;
        // RTO = SRTT + max(G, K * RTTVAR) with K = 4, then 2.4's floor
        // and 2.5's ceiling.
        let rto = srtt + us(GRANULARITY).max(4 * rttvar);
        self.base = Duration::from_micros(rto).clamp(self.min, self.max);
        // A valid sample ends the backoff (Karn's algorithm keeps the
        // backed-off RTO until one arrives).
        self.backoff = 0;
    }

    /// 5.5: the timer expired; double the RTO for the next try.
    pub fn back_off(&mut self) {
        self.backoff = self.backoff.saturating_add(1);
    }

    /// The RTO to arm the timer with: the estimate, doubled once per
    /// backoff, at most `max`.
    pub fn rto(&self) -> Duration {
        let shift = self.backoff.min(31);
        self.base
            .checked_mul(1u32 << shift)
            .unwrap_or(self.max)
            .min(self.max)
    }

    /// 5.7: after a SYN timed out, data starts with a 3-second RTO unless
    /// a sample says otherwise.
    pub fn reset(&mut self, rto: Duration) {
        self.srtt = None;
        self.rttvar = 0;
        self.base = rto.clamp(self.min, self.max);
        self.backoff = 0;
    }

    pub fn srtt(&self) -> Option<Duration> {
        self.srtt.map(Duration::from_micros)
    }

    pub fn rttvar(&self) -> Duration {
        Duration::from_micros(self.rttvar)
    }

    pub fn backoff(&self) -> u32 {
        self.backoff
    }

    /// The ceiling (2.5); the persist timer backs off up to it too.
    pub fn max(&self) -> Duration {
        self.max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn rfc() -> RttEstimator {
        RttEstimator::new(1000 * MS, 1000 * MS, 60_000 * MS)
    }

    #[test]
    fn first_and_later_samples() {
        // No floor, to see the formula itself.
        let mut e = RttEstimator::new(1000 * MS, MS, 60_000 * MS);
        assert_eq!(e.rto(), 1000 * MS, "2.1: 1 s before any sample");
        e.sample(100 * MS);
        // 2.2: SRTT 100, RTTVAR 50, RTO = 100 + 4 * 50.
        assert_eq!(e.srtt(), Some(100 * MS));
        assert_eq!(e.rttvar(), 50 * MS);
        assert_eq!(e.rto(), 300 * MS);
        e.sample(200 * MS);
        // 2.3: RTTVAR = 3/4 * 50 + 1/4 * |100 - 200| = 62.5,
        // SRTT = 7/8 * 100 + 1/8 * 200 = 112.5, RTO = 112.5 + 250.
        assert_eq!(e.rttvar(), Duration::from_micros(62_500));
        assert_eq!(e.srtt(), Some(Duration::from_micros(112_500)));
        assert_eq!(e.rto(), Duration::from_micros(362_500));
    }

    #[test]
    fn floor_backoff_and_ceiling() {
        let mut e = rfc();
        e.sample(Duration::from_micros(50)); // a TAP round trip
        assert_eq!(e.rto(), 1000 * MS, "2.4: rounded up to 1 s");
        for want in [2, 4, 8, 16, 32, 60, 60] {
            e.back_off();
            assert_eq!(e.rto(), want * 1000 * MS);
        }
        assert_eq!(e.backoff(), 7);
        e.sample(Duration::from_micros(50));
        assert_eq!((e.rto(), e.backoff()), (1000 * MS, 0));
        e.reset(3000 * MS);
        assert_eq!((e.rto(), e.srtt()), (3000 * MS, None));
    }
}

//! Timers: deadlines in an ordered map, and the `Sleep` future.
//!
//! A `BTreeMap` keyed by (deadline, number) gives the earliest deadline
//! for the executor's poll(2) timeout, and removes a cancelled timer at
//! once. A binary heap would leave cancelled entries behind until their
//! time came: a server that puts a 60-second idle timeout on every read
//! and cancels it a moment later would pile up millions of them.

use super::Net;
use crate::time::Instant;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub(crate) type TimerKey = (Instant, u64);

#[derive(Debug, Default)]
pub(crate) struct Timers {
    map: BTreeMap<TimerKey, Waker>,
    next: u64,
}

impl Timers {
    pub fn add(&mut self, at: Instant, w: &Waker) -> TimerKey {
        self.next += 1;
        let key = (at, self.next);
        self.map.insert(key, w.clone());
        key
    }

    /// The task may have been polled with a different waker since.
    pub fn update(&mut self, key: TimerKey, w: &Waker) {
        if let Some(old) = self.map.get_mut(&key)
            && !old.will_wake(w)
        {
            *old = w.clone();
        }
    }

    pub fn cancel(&mut self, key: TimerKey) {
        self.map.remove(&key);
    }

    /// Wakes every timer due at `now`; returns how many.
    pub fn fire(&mut self, now: Instant) -> u64 {
        let mut n = 0;
        while let Some(e) = self.map.first_entry() {
            if e.key().0 > now {
                break;
            }
            e.remove().wake();
            n += 1;
        }
        n
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.map.keys().next().map(|k| k.0)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// Completes at `at`, by the executor's clock. Made by `Net::sleep`.
pub struct Sleep {
    net: Net,
    at: Instant,
    key: Option<TimerKey>,
}

impl Sleep {
    pub(crate) fn new(net: Net, at: Instant) -> Sleep {
        Sleep { net, at, key: None }
    }

    pub fn deadline(&self) -> Instant {
        self.at
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let me = self.get_mut();
        let now = me.net.now();
        let mut r = me.net.reactor();
        if now >= me.at {
            if let Some(k) = me.key.take() {
                r.timers.cancel(k);
            }
            return Poll::Ready(());
        }
        // Registered only once the sleep has to wait: a timeout around a
        // read that succeeds at once never touches the map.
        match me.key {
            Some(k) => r.timers.update(k, cx.waker()),
            None => me.key = Some(r.timers.add(me.at, cx.waker())),
        }
        Poll::Pending
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(k) = self.key
            && let Ok(mut r) = self.net.0.reactor.try_borrow_mut()
        {
            r.timers.cancel(k);
        }
    }
}

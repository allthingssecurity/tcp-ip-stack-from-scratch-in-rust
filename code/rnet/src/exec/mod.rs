//! A single-threaded executor for async applications on rnet (chapter
//! 13). It owns one `Stack` and one `Driver` (a device and a clock, or a
//! simulated wire), runs tasks, and sleeps in poll(2) until a frame
//! arrives or the next deadline, the earlier of the stack's `poll_at` and
//! the first timer. Nothing in it is shared between threads, so chapter
//! 15 runs one executor per core, each with its own stack.
//!
//! - `task`: the task table, the run queue, the wakers;
//! - `timer`: deadlines and `Sleep`;
//! - `tcp`: `TcpListener` and `TcpStream`, whose calls are futures;
//! - `driver`: the `Driver` trait and `DevDriver`;
//! - `sim`: `SimDriver`, the executor in virtual time (tests, chapter 18).
//!
//! One turn of the loop: receive a batch of frames, wake the tasks whose
//! sockets had events and whose timers are due, poll every woken task
//! once, let the stack send, wake again, then sleep if nobody is ready.

mod driver;
mod sim;
mod task;
mod tcp;
mod timer;

pub use driver::{DevDriver, Driver};
pub use sim::SimDriver;
pub use tcp::{TcpListener, TcpStream};
pub use timer::Sleep;

use crate::socket::TcpHandle;
use crate::stack::Stack;
use crate::time::{Duration, Instant, earliest};
use std::cell::{Cell, RefCell, RefMut};
use std::collections::HashMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};
use task::{BoxFuture, MAIN, TaskWaker, Tasks};
use timer::Timers;

/// What the futures share with the executor: the stack and who waits on
/// which of its sockets, the timers, and tasks spawned from inside tasks.
/// Every borrow of `reactor` is short and never held across an `.await`,
/// and the executor never holds one while it polls a task, so the
/// `RefCell` cannot fail.
struct Shared {
    reactor: RefCell<Reactor>,
    spawned: RefCell<Vec<BoxFuture>>,
    /// The executor's clock at the start of this turn. Outside the
    /// reactor, so `now()` works inside `with_stack` too.
    now: Cell<Instant>,
}

pub(crate) struct Reactor {
    stack: Stack,
    waiters: HashMap<TcpHandle, Vec<Waker>>,
    timers: Timers,
}

impl Reactor {
    fn wait_for(&mut self, h: TcpHandle, w: &Waker) {
        let list = self.waiters.entry(h).or_default();
        if !list.iter().any(|x| x.will_wake(w)) {
            list.push(w.clone());
        }
    }

    /// Wakes every task that waits on a socket the stack reported.
    fn wake_events(&mut self) -> u64 {
        let mut n = 0;
        let Reactor { stack, waiters, .. } = self;
        for h in stack.tcp_events() {
            if let Some(list) = waiters.get_mut(&h) {
                for w in list.drain(..) {
                    w.wake();
                    n += 1;
                }
            }
        }
        n
    }
}

/// A handle on the executor's stack, clock and task list, for code that
/// runs inside it. Cheap to clone; not `Send` (one executor, one thread).
#[derive(Clone)]
pub struct Net(Rc<Shared>);

impl fmt::Debug for Net {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Net")
    }
}

impl Net {
    fn reactor(&self) -> RefMut<'_, Reactor> {
        self.0.reactor.borrow_mut()
    }

    /// The executor's clock: the time this turn of the loop started.
    pub fn now(&self) -> Instant {
        self.0.now.get()
    }

    /// Runs `f` with the stack, for the calls that do not wait (state,
    /// counters, options). Do not call it from inside `f`.
    pub fn with_stack<T>(&self, f: impl FnOnce(&mut Stack) -> T) -> T {
        f(&mut self.reactor().stack)
    }

    /// Starts a task; it first runs in the next turn.
    pub fn spawn(&self, f: impl Future<Output = ()> + 'static) {
        self.0.spawned.borrow_mut().push(Box::pin(f));
    }

    pub fn sleep(&self, d: Duration) -> Sleep {
        let at = self.now() + d;
        Sleep::new(self.clone(), at)
    }

    pub fn sleep_until(&self, at: Instant) -> Sleep {
        Sleep::new(self.clone(), at)
    }

    /// Runs `f` for at most `d`: `None` if the time ran out first (and
    /// `f` is dropped, which cancels what it was waiting for).
    pub async fn timeout<F: Future>(
        &self,
        d: Duration,
        f: F,
    ) -> Option<F::Output> {
        let mut f = pin!(f);
        let mut sleep = self.sleep(d);
        poll_fn(|cx| {
            if let Poll::Ready(v) = f.as_mut().poll(cx) {
                return Poll::Ready(Some(v));
            }
            Pin::new(&mut sleep).poll(cx).map(|()| None)
        })
        .await
    }

    /// Lets the other ready tasks run before this one goes on.
    pub async fn yield_now(&self) {
        let mut yielded = false;
        poll_fn(|cx| {
            if yielded {
                return Poll::Ready(());
            }
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }

    /// One try of a socket call; on `WouldBlock`, waits for the next event
    /// on socket `h`.
    fn poll_io<T>(
        &self,
        h: TcpHandle,
        cx: &mut Context<'_>,
        op: impl FnOnce(&mut Stack) -> Result<T, crate::Error>,
    ) -> Poll<Result<T, crate::Error>> {
        let mut r = self.reactor();
        match op(&mut r.stack) {
            Err(crate::Error::WouldBlock) => {
                r.wait_for(h, cx.waker());
                Poll::Pending
            }
            res => Poll::Ready(res),
        }
    }

    /// Closes a socket whose owner was dropped. `try_borrow_mut`, because
    /// a drop can happen anywhere, even while the executor itself is torn
    /// down; the stack goes away then too.
    fn release(&self, h: TcpHandle) {
        if let Ok(mut r) = self.0.reactor.try_borrow_mut() {
            r.waiters.remove(&h);
            let _ = r.stack.tcp_close(h);
        }
    }
}

/// What the executor did, for `--stats` and the tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExecStats {
    /// Turns of the loop.
    pub turns: u64,
    /// Turns that ended in `Driver::wait` (poll(2) on a device).
    pub waits: u64,
    /// Polls of a task.
    pub polls: u64,
    /// Wakers called because of a socket event, and because of a timer.
    pub io_wakes: u64,
    pub timer_wakes: u64,
    pub spawned: u64,
}

impl fmt::Display for ExecStats {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "turns {} waits {} polls {} io_wakes {} timer_wakes {} \
             spawned {}",
            self.turns,
            self.waits,
            self.polls,
            self.io_wakes,
            self.timer_wakes,
            self.spawned
        )
    }
}

pub struct Executor<D: Driver> {
    driver: D,
    net: Net,
    tasks: Tasks,
    batch: Vec<usize>,
    stats: ExecStats,
}

impl<D: Driver> Executor<D> {
    pub fn new(mut driver: D, mut stack: Stack) -> Executor<D> {
        stack.watch_tcp_events();
        let now = driver.now();
        let shared = Shared {
            reactor: RefCell::new(Reactor {
                stack,
                waiters: HashMap::new(),
                timers: Timers::default(),
            }),
            spawned: RefCell::new(Vec::new()),
            now: Cell::new(now),
        };
        Executor {
            driver,
            net: Net(Rc::new(shared)),
            tasks: Tasks::new(),
            batch: Vec::new(),
            stats: ExecStats::default(),
        }
    }

    pub fn net(&self) -> Net {
        self.net.clone()
    }

    pub fn stats(&self) -> ExecStats {
        self.stats
    }

    pub fn driver(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Tasks spawned and not finished.
    pub fn tasks(&self) -> usize {
        self.tasks.live() + self.net.0.spawned.borrow().len()
    }

    pub fn spawn(&mut self, f: impl Future<Output = ()> + 'static) {
        self.net.spawn(f);
    }

    /// Runs the executor until `f` completes, and returns its output.
    /// Spawned tasks run alongside; those still alive when `f` is done
    /// stay in the executor (a later `block_on` goes on with them).
    pub fn block_on<F: Future>(&mut self, f: F) -> io::Result<F::Output> {
        let mut f = pin!(f);
        let main = TaskWaker::new(MAIN, self.tasks.queue().clone());
        let main_waker = Waker::from(main.clone());
        main_waker.wake_by_ref();
        let mut out = None;
        loop {
            self.stats.turns += 1;
            let now = self.driver.now();
            self.net.0.now.set(now);
            {
                let mut r = self.net.reactor();
                self.driver.receive(&mut r.stack, now)?;
                self.stats.io_wakes += r.wake_events();
                self.stats.timer_wakes += r.timers.fire(now);
            }
            self.adopt_spawned();
            self.tasks.queue().take(&mut self.batch);
            for i in 0..self.batch.len() {
                let id = self.batch[i];
                self.stats.polls += 1;
                if id != MAIN {
                    self.tasks.poll(id);
                } else if out.is_none() {
                    main.polling();
                    let mut cx = Context::from_waker(&main_waker);
                    if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                        out = Some(v);
                    }
                }
                self.adopt_spawned();
            }
            self.batch.clear();
            let deadline = {
                let mut r = self.net.reactor();
                self.driver.transmit(&mut r.stack, now)?;
                self.stats.io_wakes += r.wake_events();
                earliest(r.stack.poll_at(), r.timers.next_deadline())
            };
            if let Some(v) = out {
                return Ok(v);
            }
            if !self.tasks.queue().is_empty()
                || deadline.is_some_and(|d| d <= now)
            {
                continue;
            }
            self.stats.waits += 1;
            self.driver.wait(deadline)?;
        }
    }

    /// Moves the tasks spawned through `Net::spawn` into the table.
    fn adopt_spawned(&mut self) {
        let new = std::mem::take(&mut *self.net.0.spawned.borrow_mut());
        for f in new {
            self.stats.spawned += 1;
            self.tasks.insert(f);
        }
    }

    /// Timers waiting, for the tests.
    pub fn timers(&self) -> usize {
        self.net.reactor().timers.len()
    }
}

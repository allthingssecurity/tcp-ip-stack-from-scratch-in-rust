//! Tasks: boxed futures in a table, and the wakers that put a task back
//! on the run queue.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Wake, Waker};

pub(crate) type BoxFuture = Pin<Box<dyn Future<Output = ()>>>;

/// The task number of the future `block_on` was given, which lives on
/// `block_on`'s stack rather than in the table.
pub(crate) const MAIN: usize = usize::MAX;

/// Numbers of the tasks woken since the executor last looked. A `Waker`
/// must be `Send` and `Sync` (the type promises that any thread may call
/// it), so the queue sits behind a mutex although only one thread ever
/// touches it. Uncontended, the lock is an atomic operation each way.
#[derive(Debug, Default)]
pub(crate) struct RunQueue(Mutex<Vec<usize>>);

impl RunQueue {
    fn lock(&self) -> MutexGuard<'_, Vec<usize>> {
        // Nothing panics while holding it, but a poisoned queue is still
        // a valid queue.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Moves every queued number into `into` (which the caller emptied).
    pub fn take(&self, into: &mut Vec<usize>) {
        std::mem::swap(&mut *self.lock(), into);
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// What a task's `Waker` points to.
#[derive(Debug)]
pub(crate) struct TaskWaker {
    id: usize,
    /// Already on the run queue: another wake adds nothing.
    queued: AtomicBool,
    queue: Arc<RunQueue>,
}

impl TaskWaker {
    pub fn new(id: usize, queue: Arc<RunQueue>) -> Arc<TaskWaker> {
        Arc::new(TaskWaker {
            id,
            queued: AtomicBool::new(false),
            queue,
        })
    }

    /// Called just before the task is polled: a wake from now on must
    /// queue it again.
    pub fn polling(&self) {
        self.queued.store(false, Ordering::Release);
    }
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            self.queue.lock().push(self.id);
        }
    }
}

struct Task {
    fut: BoxFuture,
    flag: Arc<TaskWaker>,
    waker: Waker,
}

/// The table of spawned tasks. A finished task's slot is reused; a waker
/// that outlived its task can at worst poll the slot's next task once
/// for nothing, which the `Future` contract allows.
pub(crate) struct Tasks {
    slots: Vec<Option<Task>>,
    free: Vec<usize>,
    queue: Arc<RunQueue>,
    live: usize,
}

impl Tasks {
    pub fn new() -> Tasks {
        Tasks {
            slots: Vec::new(),
            free: Vec::new(),
            queue: Arc::new(RunQueue::default()),
            live: 0,
        }
    }

    pub fn queue(&self) -> &Arc<RunQueue> {
        &self.queue
    }

    pub fn live(&self) -> usize {
        self.live
    }

    /// Adds a task and queues it for its first poll.
    pub fn insert(&mut self, fut: BoxFuture) {
        let id = self.free.pop().unwrap_or(self.slots.len());
        let flag = TaskWaker::new(id, self.queue.clone());
        let waker = Waker::from(flag.clone());
        waker.wake_by_ref();
        let task = Some(Task { fut, flag, waker });
        match self.slots.get_mut(id) {
            Some(slot) => *slot = task,
            None => self.slots.push(task),
        }
        self.live += 1;
    }

    /// Polls task `id` once, and frees its slot if it finished.
    pub fn poll(&mut self, id: usize) {
        let Some(t) = self.slots.get_mut(id).and_then(Option::as_mut) else {
            return;
        };
        t.flag.polling();
        let mut cx = Context::from_waker(&t.waker);
        if t.fut.as_mut().poll(&mut cx).is_ready() {
            // Dropping the future here closes the sockets it owned.
            self.slots[id] = None;
            self.free.push(id);
            self.live -= 1;
        }
    }
}

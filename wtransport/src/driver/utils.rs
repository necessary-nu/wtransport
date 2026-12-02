use crate::datagram::Datagram;
use crate::SessionId;
use crate::StreamId;
use crate::VarInt;
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::PoisonError;
use tokio::sync::mpsc;
use tokio::sync::watch;
use tokio::sync::Mutex;
use tokio::sync::Notify;
use tracing::trace;

#[inline(always)]
pub fn varint_q2w(varint: quinn::VarInt) -> VarInt {
    // SAFETY: varint conversion
    unsafe {
        debug_assert!(varint.into_inner() <= VarInt::MAX.into_inner());
        VarInt::from_u64_unchecked(varint.into_inner())
    }
}

#[inline(always)]
pub fn varint_w2q(varint: VarInt) -> quinn::VarInt {
    // SAFETY: varint conversion
    unsafe {
        debug_assert!(varint.into_inner() <= quinn::VarInt::MAX.into_inner());
        quinn::VarInt::from_u64_unchecked(varint.into_inner())
    }
}

#[inline(always)]
pub fn streamid_q2w(stream_id: quinn::StreamId) -> StreamId {
    let value = quinn::VarInt::from(stream_id).into_inner();

    let varint = unsafe {
        debug_assert!(value <= VarInt::MAX.into_inner());
        VarInt::from_u64_unchecked(value)
    };

    StreamId::new(varint)
}

pub fn shared_result<T>() -> (SharedResultSet<T>, SharedResultGet<T>)
where
    T: Clone,
{
    let set = SharedResultSet::new();
    let get = set.subscribe();
    (set, get)
}

#[derive(Debug, Clone)]
pub struct SharedResultSet<T>(Arc<watch::Sender<Option<T>>>);

impl<T> SharedResultSet<T>
where
    T: Clone,
{
    #[inline(always)]
    pub fn new() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }

    /// Sets the shared result in thread safe manner.
    ///
    /// The first call will be able to actually set the inner value,
    /// successive calls end up into being no-op.
    ///
    /// Returns `true` if the inner result is actually set.
    pub fn set(&self, result: T) -> bool {
        self.0.send_if_modified(|state| {
            if state.is_none() {
                *state = Some(result);
                true
            } else {
                false
            }
        })
    }

    /// Awaits all subscribers are dead.
    #[inline(always)]
    pub async fn closed(&self) {
        self.0.closed().await;
    }

    /// Generates a new subscriber.
    ///
    /// A subscriber is able to be notified when the shared result
    /// will be set.
    #[inline(always)]
    pub fn subscribe(&self) -> SharedResultGet<T> {
        SharedResultGet(self.0.subscribe())
    }
}

#[derive(Debug)]
pub struct SharedResultGet<T>(watch::Receiver<Option<T>>);

impl<T> SharedResultGet<T>
where
    T: Clone,
{
    /// Awaits the shared result is set by any setter.
    ///
    /// Once the shared result is set, this method will always
    /// return that value (i.e., `Some(T)`).
    ///
    /// If all setters are dead before setting any result, this will
    /// return `None`. And all successive calls will return `None`.
    pub async fn result(&self) -> Option<T> {
        let mut receiver = self.0.clone();

        loop {
            if let Some(result) = receiver.borrow().clone() {
                return Some(result);
            }

            if receiver.changed().await.is_err() {
                return None;
            }
        }
    }

    /// The shared result if it is set, without waiting.
    pub fn peek(&self) -> Option<T> {
        self.0.borrow().clone()
    }
}

pub struct SendError;

pub enum TrySendError<T> {
    Full(T),
    Closed(T),
}

#[derive(Debug)]
pub struct BiChannelEndpoint<T> {
    sender: mpsc::Sender<T>,
    receiver: Mutex<mpsc::Receiver<T>>,
}

impl<T> BiChannelEndpoint<T> {
    #[inline(always)]
    pub async fn send(&self, value: T) -> Result<(), SendError> {
        self.sender.send(value).await.map_err(|_| SendError)
    }

    pub fn try_send(&self, value: T) -> Result<(), TrySendError<T>> {
        self.sender.try_send(value).map_err(|error| match error {
            mpsc::error::TrySendError::Full(value) => TrySendError::Full(value),
            mpsc::error::TrySendError::Closed(value) => TrySendError::Closed(value),
        })
    }

    #[inline(always)]
    pub async fn recv(&self) -> Option<T> {
        self.receiver.lock().await.recv().await
    }
}

/// Datagrams of the connection's session, waiting for the application.
///
/// The worker moves every datagram out of quinn as it arrives, because a datagram left in
/// quinn's receive buffer is charged only its own length but keeps the whole received UDP
/// datagram allocated. Here each holds a right-sized copy of its payload, and the queue is
/// bounded in bytes with [`DATAGRAM_ENTRY_OVERHEAD`] counted for each, so that a peer
/// sending small datagrams cannot hold more than about the bound.
pub struct DatagramQueue {
    state: std::sync::Mutex<DatagramQueueState>,
    ready: Notify,
}

struct DatagramQueueState {
    session_id: Option<SessionId>,
    datagrams: VecDeque<Datagram>,
    size: usize,
    capacity: usize,
    closed: bool,
}

/// What a queued datagram costs beyond its payload: its slot in the queue, which may keep up
/// to twice as many slots as entries, and the allocator's rounding of the payload's buffer.
pub const DATAGRAM_ENTRY_OVERHEAD: usize = 2 * size_of::<Datagram>() + 16;

impl DatagramQueue {
    /// Creates a queue that holds up to `capacity` bytes, overhead included, and drops every
    /// datagram until [`set_session`](Self::set_session) is called.
    pub fn new(capacity: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(DatagramQueueState {
                session_id: None,
                datagrams: VecDeque::new(),
                size: 0,
                capacity,
                closed: false,
            }),
            ready: Notify::new(),
        }
    }

    /// Sets the session whose datagrams are queued. The connection carries one session, so
    /// only the first call has an effect.
    pub fn set_session(&self, session_id: SessionId) {
        let mut state = self.lock();
        if state.session_id.is_none() {
            state.session_id = Some(session_id);
        }
    }

    /// Queues `datagram`, dropping the oldest datagrams to make room for it. A datagram of
    /// another session, or one that arrives before the session is set or after the queue is
    /// closed, is dropped.
    pub fn push(&self, datagram: Datagram) {
        let cost = Self::cost(&datagram);
        let mut state = self.lock();

        if state.closed || state.session_id != Some(datagram.session_id()) || cost > state.capacity
        {
            trace!(
                "Incoming datagram dropped (session_id: {})",
                datagram.session_id()
            );
            return;
        }

        while state.size + cost > state.capacity {
            let Some(oldest) = state.datagrams.pop_front() else {
                break;
            };
            state.size -= Self::cost(&oldest);
            trace!("Queue full: oldest datagram dropped");
        }

        state.size += cost;
        state.datagrams.push_back(datagram);
        drop(state);

        self.ready.notify_one();
    }

    /// Takes the oldest datagram, waiting for one if the queue is empty. Returns [`None`] once
    /// the queue is closed and empty.
    pub async fn pop(&self) -> Option<Datagram> {
        loop {
            let notified = self.ready.notified();
            let mut notified = std::pin::pin!(notified);
            // Registered before the state is checked, so a push or close in between wakes it.
            notified.as_mut().enable();

            {
                let mut state = self.lock();
                if let Some(datagram) = state.datagrams.pop_front() {
                    state.size -= Self::cost(&datagram);
                    return Some(datagram);
                }
                if state.closed {
                    return None;
                }
            }

            notified.await;
        }
    }

    /// Closes the queue: no more datagrams are queued, and [`pop`](Self::pop) returns [`None`]
    /// once those already queued are taken.
    pub fn close(&self) {
        self.lock().closed = true;
        self.ready.notify_waiters();
    }

    fn cost(datagram: &Datagram) -> usize {
        datagram.len() + DATAGRAM_ENTRY_OVERHEAD
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DatagramQueueState> {
        // Nothing panics while the lock is held, so a poisoned state is still consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sizes only: the payloads are application data, and up to the whole capacity of it.
impl fmt::Debug for DatagramQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("DatagramQueue")
            .field("session_id", &state.session_id)
            .field("datagrams", &state.datagrams.len())
            .field("size", &state.size)
            .field("capacity", &state.capacity)
            .field("closed", &state.closed)
            .finish()
    }
}

pub fn bichannel<T>(capacity: usize) -> (BiChannelEndpoint<T>, BiChannelEndpoint<T>) {
    let c1 = mpsc::channel(capacity);
    let c2 = mpsc::channel(capacity);

    (
        BiChannelEndpoint {
            sender: c1.0,
            receiver: Mutex::new(c2.1),
        },
        BiChannelEndpoint {
            sender: c2.0,
            receiver: Mutex::new(c1.1),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use utils::poll_once;

    #[tokio::test]
    async fn shared_result_double_set() {
        let set = SharedResultSet::new();
        assert!(set.set(1));
        assert!(!set.set(2));

        let get = set.subscribe();
        assert!(matches!(get.result().await, Some(1)));
    }

    #[tokio::test]
    async fn shared_result_get_drop() {
        let set = SharedResultSet::<()>::new();
        let get = set.subscribe();
        drop(set);
        assert!(get.result().await.is_none());
        assert!(get.result().await.is_none());
    }

    #[tokio::test]
    async fn shared_result_get() {
        let set = SharedResultSet::new();
        let get = set.subscribe();

        assert!(poll_once(get.result()).await.is_none());

        set.set(1);
        drop(set);

        assert!(matches!(poll_once(get.result()).await.unwrap(), Some(1)));
        assert!(matches!(poll_once(get.result()).await.unwrap(), Some(1)));
    }

    #[tokio::test]
    async fn shared_result_peek() {
        let set = SharedResultSet::new();
        let get = set.subscribe();
        assert_eq!(get.peek(), None);

        // While another caller waits for the result.
        let waiting = get.result();
        let mut waiting = std::pin::pin!(waiting);
        assert!(poll_once(waiting.as_mut()).await.is_none());

        set.set(1);
        assert_eq!(get.peek(), Some(1));
        assert_eq!(waiting.await, Some(1));
    }

    fn session_id(session_stream_id: u32) -> SessionId {
        SessionId::try_from_session_stream(StreamId::new(VarInt::from_u32(session_stream_id)))
            .unwrap()
    }

    fn datagram(session_stream_id: u32, payload: &[u8]) -> Datagram {
        Datagram::read(Datagram::encode(session_id(session_stream_id), payload)).unwrap()
    }

    /// Closes `queue` and takes all it holds.
    async fn payloads(queue: &DatagramQueue) -> Vec<Vec<u8>> {
        queue.close();
        let mut payloads = Vec::new();
        while let Some(datagram) = poll_once(queue.pop()).await.unwrap() {
            payloads.push(datagram.to_vec());
        }
        payloads
    }

    #[tokio::test]
    async fn datagram_queue_keeps_only_the_session_s_datagrams() {
        let queue = DatagramQueue::new(1 << 20);
        queue.push(datagram(0, b"before the session"));
        queue.set_session(session_id(0));
        queue.set_session(session_id(4));
        queue.push(datagram(4, b"another session"));
        queue.push(datagram(0, b"first"));
        queue.push(datagram(0, b"second"));

        assert!(!format!("{queue:?}").contains("first"));
        assert_eq!(
            payloads(&queue).await,
            [b"first".to_vec(), b"second".to_vec()]
        );
    }

    #[tokio::test]
    async fn datagram_queue_drops_the_oldest_beyond_its_capacity() {
        let entry = |payload: &[u8]| payload.len() + DATAGRAM_ENTRY_OVERHEAD;
        let queue = DatagramQueue::new(entry(b"0") * 3 + entry(b"") - 1);
        queue.set_session(session_id(0));
        for payload in [b"0", b"1", b"2", b"3"] {
            queue.push(datagram(0, payload));
        }
        // Only the overhead of an empty datagram, so the oldest has to go.
        queue.push(datagram(0, b""));
        // Larger than the whole queue: dropped, and nothing else with it.
        queue.push(datagram(0, &[0; 1024]));

        assert_eq!(
            payloads(&queue).await,
            [b"2".to_vec(), b"3".to_vec(), b"".to_vec()]
        );
    }

    #[tokio::test]
    async fn datagram_queue_wakes_a_waiting_receiver() {
        let queue = DatagramQueue::new(1 << 20);
        queue.set_session(session_id(0));

        let mut pop = std::pin::pin!(queue.pop());
        assert!(poll_once(pop.as_mut()).await.is_none());
        queue.push(datagram(0, b"datagram"));
        let received = poll_once(pop).await.unwrap().unwrap();
        assert_eq!(&*received, b"datagram");

        let mut pop = std::pin::pin!(queue.pop());
        assert!(poll_once(pop.as_mut()).await.is_none());
        queue.close();
        assert!(poll_once(pop).await.unwrap().is_none());

        queue.push(datagram(0, b"after the close"));
        assert!(queue.pop().await.is_none());
    }

    mod utils {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Context;
        use std::task::Poll;

        pub async fn poll_once<F, T>(future: F) -> Option<T>
        where
            F: Future<Output = T>,
        {
            PollOnce(Box::pin(future)).await
        }

        struct PollOnce<F>(Pin<Box<F>>);

        impl<F, T> Future for PollOnce<F>
        where
            F: Future<Output = T>,
        {
            type Output = Option<T>;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                match Future::poll(self.0.as_mut(), cx) {
                    Poll::Ready(result) => Poll::Ready(Some(result)),
                    Poll::Pending => Poll::Ready(None),
                }
            }
        }
    }
}

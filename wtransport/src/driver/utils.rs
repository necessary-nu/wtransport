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
/// bounded in what it holds: the payloads, plus the array of the entries'
/// [`DATAGRAM_SLOT_SIZE`]-byte slots, before allocator rounding. The array shrinks as entries
/// go, to stay within about four slots for each, so whatever sizes of datagram a peer sends,
/// and in whatever order, the queue holds about as many bytes of payload as its bound allows.
pub struct DatagramQueue {
    state: std::sync::Mutex<DatagramQueueState>,
    ready: Notify,
}

struct DatagramQueueState {
    session_id: Option<SessionId>,
    datagrams: VecDeque<Datagram>,
    /// The sum of the lengths of the payloads queued.
    payload_size: usize,
    capacity: usize,
    closed: bool,
}

/// The size of a slot in the queue's array, which each entry takes, and each spare slot too.
pub const DATAGRAM_SLOT_SIZE: usize = size_of::<Datagram>();

/// The fewest slots the queue's array shrinks to.
const MIN_SLOTS: usize = 64;

impl DatagramQueueState {
    /// What the queue holds: the payloads, and every slot of the array.
    fn size(&self) -> usize {
        self.payload_size + self.datagrams.capacity() * DATAGRAM_SLOT_SIZE
    }

    /// The slots the array has once one more entry is pushed.
    fn slots_with_one_more(&self) -> usize {
        let slots = self.datagrams.capacity();
        if self.datagrams.len() < slots {
            slots
        } else {
            (2 * slots).max(MIN_SLOTS)
        }
    }

    fn push_back(&mut self, datagram: Datagram) {
        // Grown as a VecDeque grows, but exactly, so that the size the array will have is
        // known before the entry is pushed.
        let additional = self.slots_with_one_more() - self.datagrams.len();
        self.datagrams.reserve_exact(additional);

        self.payload_size += datagram.len();
        self.datagrams.push_back(datagram);
    }

    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.datagrams.pop_front()?;
        self.payload_size -= datagram.len();

        // Once only a quarter full, the array is halved, to twice the entries: it stays
        // proportional to them, and the entries can double again before it has to grow, so
        // that a queue whose length goes up and down does not reallocate at every turn.
        let slots = self.datagrams.capacity();
        if slots > MIN_SLOTS && self.datagrams.len() < slots / 4 {
            self.datagrams
                .shrink_to((2 * self.datagrams.len()).max(MIN_SLOTS));
        }

        Some(datagram)
    }
}

impl DatagramQueue {
    /// Creates a queue that holds up to `capacity` bytes, as [`DatagramQueue`] counts them,
    /// and drops every datagram until [`set_session`](Self::set_session) is called.
    pub fn new(capacity: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(DatagramQueueState {
                session_id: None,
                datagrams: VecDeque::new(),
                payload_size: 0,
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
        let mut state = self.lock();

        // An empty queue's array has at most MIN_SLOTS slots, so one that passes this check
        // fits once every older entry is dropped.
        if state.closed
            || state.session_id != Some(datagram.session_id())
            || datagram.len() + MIN_SLOTS * DATAGRAM_SLOT_SIZE > state.capacity
        {
            trace!(
                "Incoming datagram dropped (session_id: {})",
                datagram.session_id()
            );
            return;
        }

        while state.payload_size + datagram.len() + state.slots_with_one_more() * DATAGRAM_SLOT_SIZE
            > state.capacity
        {
            if state.pop_front().is_none() {
                break;
            }
            trace!("Queue full: oldest datagram dropped");
        }

        state.push_back(datagram);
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
                if let Some(datagram) = state.pop_front() {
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
            .field("size", &state.size())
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
    use crate::driver::DATAGRAM_QUEUE_CAPACITY;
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
        // The fewest slots, and three bytes of payload.
        let queue = DatagramQueue::new(MIN_SLOTS * DATAGRAM_SLOT_SIZE + 3);
        queue.set_session(session_id(0));
        for payload in [b"0", b"1", b"2", b"3"] {
            queue.push(datagram(0, payload));
        }
        // Takes a slot, which the array already has, and nothing more.
        queue.push(datagram(0, b""));
        // Larger than the whole queue: dropped, and nothing else with it.
        queue.push(datagram(0, &[0; 1024]));

        assert_eq!(
            payloads(&queue).await,
            [b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"".to_vec()]
        );
    }

    /// What `queue` holds, counted from its entries and its array, not from its own count.
    fn held(queue: &DatagramQueue) -> (usize, usize) {
        let state = queue.lock();
        let payloads = state.datagrams.iter().map(|datagram| datagram.len()).sum();
        let slots = state.datagrams.capacity() * size_of::<Datagram>();
        (payloads, slots)
    }

    #[tokio::test]
    async fn datagram_queue_holds_its_capacity_whatever_the_sizes() {
        let queue = DatagramQueue::new(DATAGRAM_QUEUE_CAPACITY);
        queue.set_session(session_id(0));
        let within_capacity =
            |(payloads, slots): (usize, usize)| payloads + slots <= DATAGRAM_QUEUE_CAPACITY;

        // As many entries as the queue takes, then datagrams as large as a packet carries.
        for _ in 0..40_000 {
            queue.push(datagram(0, b""));
        }
        assert!(within_capacity(held(&queue)), "{:?}", held(&queue));
        for _ in 0..4_000 {
            queue.push(datagram(0, &[0xab; 1413]));
        }
        let (payload_size, slot_size) = held(&queue);
        assert!(
            within_capacity((payload_size, slot_size)),
            "{payload_size} + {slot_size}"
        );
        // The slots the small datagrams needed are given back for payloads.
        assert!(
            payload_size > DATAGRAM_QUEUE_CAPACITY * 8 / 10,
            "{payload_size} + {slot_size}"
        );

        // Drained, the queue keeps only the fewest slots.
        assert!(payloads(&queue)
            .await
            .iter()
            .all(|payload| payload.len() == 1413));
        assert!(held(&queue).1 <= MIN_SLOTS * DATAGRAM_SLOT_SIZE);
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

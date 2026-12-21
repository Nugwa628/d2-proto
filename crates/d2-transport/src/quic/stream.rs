//! A QUIC bidirectional stream behind a blocking `Read`/`Write` bridge.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use quinn::{ReadError, RecvStream, SendStream, StoppedError, VarInt, WriteError};
use tokio::sync::Notify;

use super::{ConnInfo, Either, connection_error, race};
use crate::ConnId;

/// The reader stops pulling from quinn at this many buffered bytes, so QUIC flow control pushes back.
pub const RX_HIGH: usize = 64 * 1024;
/// Locally queued plus in-flight bytes a writer may hold before `write` returns short or blocks.
pub const TX_HIGH: usize = 128 * 1024;
/// Queued bytes that wake the writer task even while corked.
pub const EARLY_WAKE: usize = 64 * 1024;
/// The most bytes one `write_all_chunks` call carries.
pub const BATCH_MAX: usize = 256 * 1024;

const _: () = assert!(TX_HIGH >= EARLY_WAKE);

const NO_CODE: u64 = u64::MAX;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone, Debug)]
enum End {
    Eof,
    Stopped,
    Failed(io::ErrorKind, String),
}

#[derive(Default)]
struct Rx {
    chunks: VecDeque<Bytes>,
    len: usize,
    end: Option<End>,
}

#[derive(Default)]
struct Tx {
    queue: VecDeque<Bytes>,
    queued: usize,
    inflight: usize,
    enqueued_total: u64,
    sent_total: u64,
    flush_target: u64,
    shutdown: bool,
    done: bool,
    failed: Option<(io::ErrorKind, String)>,
}

impl Tx {
    fn held(&self) -> usize {
        self.queued + self.inflight
    }
}

#[derive(Clone, Copy, Default)]
struct Opts {
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    nonblocking: bool,
}

type ReleaseHook = Box<dyn FnOnce() + Send>;

pub(crate) struct StreamShared {
    info: Arc<ConnInfo>,
    stream_id: u64,
    rx: Mutex<Rx>,
    rx_ready: Condvar,
    tx: Mutex<Tx>,
    tx_ready: Condvar,
    reader_wake: Notify,
    writer_wake: Notify,
    cork: AtomicUsize,
    opts: Mutex<Opts>,
    peer_code: AtomicU64,
    /// Set on a primary stream: the connection closes when its send side ends, at the latest this long after.
    primary_close: OnceLock<Duration>,
    teardown_armed: AtomicBool,
    on_release: Mutex<Option<ReleaseHook>>,
    /// Notified on the final drop: the writer resets the stream if its flush outlasts the close timeout.
    abandoned: Notify,
}

impl StreamShared {
    fn set_rx_end(&self, end: End) {
        let mut rx = lock(&self.rx);
        if rx.end.is_none() {
            rx.end = Some(end);
        }
        drop(rx);
        self.rx_ready.notify_all();
    }

    fn fail_tx(&self, kind: io::ErrorKind, message: String) {
        let mut tx = lock(&self.tx);
        if tx.failed.is_none() {
            tx.failed = Some((kind, message));
        }
        drop(tx);
        self.tx_ready.notify_all();
    }

    fn record_code(&self, code: quinn::VarInt) {
        self.peer_code.store(code.into_inner(), Ordering::Relaxed);
    }

    fn shutdown_write(&self) {
        lock(&self.tx).shutdown = true;
        self.tx_ready.notify_all();
        self.writer_wake.notify_one();
        self.arm_primary_teardown();
    }

    /// Bounds a primary stream's graceful flush: a peer withholding credit cannot keep the connection alive.
    fn arm_primary_teardown(&self) {
        let Some(&timeout) = self.primary_close.get() else {
            return;
        };
        if self.teardown_armed.swap(true, Ordering::AcqRel) {
            return;
        }
        let conn = self.info.conn.clone();
        self.info.runtime.spawn(async move {
            if tokio::time::timeout(timeout, conn.closed()).await.is_err() {
                conn.close(0u32.into(), b"primary stream closed");
            }
        });
    }

    fn stop_read(&self) {
        self.set_rx_end(End::Stopped);
        self.reader_wake.notify_one();
    }

    fn uncork(&self) {
        let previous = self.cork.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
        if previous == Ok(1) {
            self.writer_wake.notify_one();
        }
    }
}

/// Marks a pump finished on every exit path, including a runtime shutdown dropping the task.
struct PumpExit<'a> {
    shared: &'a StreamShared,
    writer: bool,
}

impl Drop for PumpExit<'_> {
    fn drop(&mut self) {
        if self.writer {
            lock(&self.shared.tx).done = true;
            self.shared.tx_ready.notify_all();
            if self.shared.primary_close.get().is_some() {
                self.shared.info.conn.close(0u32.into(), b"primary stream ended");
            }
        } else {
            self.shared.set_rx_end(End::Failed(io::ErrorKind::NotConnected, "stream reader stopped".into()));
        }
    }
}

async fn reader(shared: Arc<StreamShared>, mut recv: RecvStream) {
    let _exit = PumpExit { shared: &shared, writer: false };
    loop {
        let room = loop {
            {
                let rx = lock(&shared.rx);
                match rx.end {
                    Some(End::Stopped) => {
                        let _ = recv.stop(0u32.into());
                        return;
                    }
                    Some(_) => return,
                    None if rx.len < RX_HIGH => break RX_HIGH - rx.len,
                    None => {}
                }
            }
            shared.reader_wake.notified().await;
        };
        match race(recv.read_chunk(room, true), shared.reader_wake.notified()).await {
            Either::Left(Ok(Some(chunk))) => {
                let mut rx = lock(&shared.rx);
                rx.len += chunk.bytes.len();
                rx.chunks.push_back(chunk.bytes);
                drop(rx);
                shared.rx_ready.notify_all();
            }
            Either::Left(Ok(None)) => {
                shared.set_rx_end(End::Eof);
                return;
            }
            Either::Left(Err(error)) => {
                let (kind, message) = match error {
                    ReadError::Reset(code) => {
                        shared.record_code(code);
                        (io::ErrorKind::ConnectionReset, format!("stream reset by peer (code {code})"))
                    }
                    ReadError::ConnectionLost(error) => connection_error(&error),
                    other => (io::ErrorKind::NotConnected, other.to_string()),
                };
                shared.set_rx_end(End::Failed(kind, message));
                return;
            }
            Either::Right(()) => {}
        }
    }
}

async fn writer(shared: Arc<StreamShared>, mut send: SendStream) {
    let _exit = PumpExit { shared: &shared, writer: true };
    let mut stopped = pin!(send.stopped());
    let mut abandon_deadline = pin!(async {
        shared.abandoned.notified().await;
        tokio::time::sleep(shared.info.close_timeout).await;
    });
    loop {
        let mut batch = Vec::new();
        let mut taken = 0;
        let finish = loop {
            {
                let mut tx = lock(&shared.tx);
                if tx.failed.is_some() {
                    return;
                }
                let flushing = tx.flush_target > tx.sent_total;
                let corked =
                    shared.cork.load(Ordering::Acquire) > 0 && !flushing && !tx.shutdown && tx.queued < EARLY_WAKE;
                if tx.queued > 0 && !corked {
                    while let Some(chunk) = tx.queue.front() {
                        if taken > 0 && taken + chunk.len() > BATCH_MAX {
                            break;
                        }
                        taken += chunk.len();
                        batch.push(tx.queue.pop_front().expect("front exists"));
                    }
                    tx.queued -= taken;
                    tx.inflight = taken;
                    break false;
                }
                if tx.queued == 0 && tx.shutdown {
                    break true;
                }
            }
            if let Either::Right(outcome) = race(shared.writer_wake.notified(), stopped.as_mut()).await {
                // Returning drops the SendStream, which answers a peer STOP_SENDING with RESET_STREAM.
                let (kind, message) = match outcome {
                    Ok(Some(code)) => {
                        shared.record_code(code);
                        (io::ErrorKind::ConnectionReset, format!("stream stopped by peer (code {code})"))
                    }
                    Ok(None) => (io::ErrorKind::BrokenPipe, "QUIC stream send side ended".to_owned()),
                    Err(StoppedError::ConnectionLost(error)) => connection_error(&error),
                    Err(other) => (io::ErrorKind::NotConnected, other.to_string()),
                };
                shared.fail_tx(kind, message);
                return;
            }
        };
        if finish {
            let _ = send.finish();
            if let Either::Right(()) = race(stopped, abandon_deadline).await {
                let _ = send.reset(0u32.into());
            }
            return;
        }
        let written = match race(send.write_all_chunks(&mut batch), abandon_deadline.as_mut()).await {
            Either::Left(written) => written,
            Either::Right(()) => {
                let _ = send.reset(0u32.into());
                return;
            }
        };
        match written {
            Ok(()) => {
                let mut tx = lock(&shared.tx);
                tx.inflight = 0;
                tx.sent_total += taken as u64;
                drop(tx);
                shared.tx_ready.notify_all();
            }
            Err(error) => {
                let (kind, message) = match error {
                    WriteError::Stopped(code) => {
                        shared.record_code(code);
                        (io::ErrorKind::ConnectionReset, format!("stream stopped by peer (code {code})"))
                    }
                    WriteError::ConnectionLost(error) => connection_error(&error),
                    other => (io::ErrorKind::NotConnected, other.to_string()),
                };
                shared.fail_tx(kind, message);
                return;
            }
        }
    }
}

struct Handle {
    shared: Arc<StreamShared>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        let hook = lock(&self.shared.on_release).take();
        if let Some(hook) = hook {
            hook();
        }
        self.shared.shutdown_write();
        self.shared.stop_read();
        self.shared.abandoned.notify_one();
    }
}

/// One bidirectional stream; clones share the same stream and cork state.
pub struct QuicStream {
    handle: Arc<Handle>,
}

impl QuicStream {
    pub(crate) fn spawn(info: Arc<ConnInfo>, send: SendStream, recv: RecvStream) -> Self {
        let shared = Arc::new(StreamShared {
            stream_id: u64::from(send.id()),
            info,
            rx: Mutex::new(Rx::default()),
            rx_ready: Condvar::new(),
            tx: Mutex::new(Tx::default()),
            tx_ready: Condvar::new(),
            reader_wake: Notify::new(),
            writer_wake: Notify::new(),
            cork: AtomicUsize::new(0),
            opts: Mutex::new(Opts::default()),
            peer_code: AtomicU64::new(NO_CODE),
            primary_close: OnceLock::new(),
            teardown_armed: AtomicBool::new(false),
            on_release: Mutex::new(None),
            abandoned: Notify::new(),
        });
        let runtime = &shared.info.runtime;
        runtime.spawn(reader(Arc::clone(&shared), recv));
        runtime.spawn(writer(Arc::clone(&shared), send));
        Self { handle: Arc::new(Handle { shared }) }
    }

    fn shared(&self) -> &StreamShared {
        &self.handle.shared
    }

    /// Runs `hook` when the last clone of this stream is dropped.
    pub(crate) fn set_release_hook(&self, hook: ReleaseHook) {
        *lock(&self.shared().on_release) = Some(hook);
    }

    /// Closes the whole connection once this stream's send side has ended, or `timeout` after it was shut down.
    pub(crate) fn close_connection_on_end(&self, timeout: Duration) {
        let _ = self.shared().primary_close.set(timeout);
    }

    /// Closes the whole connection once the final handle to this stream is dropped (with a bounded flush timeout).
    /// Unlike [`Self::close_connection_on_end`], half-closing via `finish_and_drain` does not tear down the
    /// connection before the caller finishes draining and drops the stream.
    pub(crate) fn close_connection_on_drop(&self, timeout: Duration) {
        let weak = Arc::downgrade(&self.handle.shared);
        self.set_release_hook(Box::new(move || {
            let Some(shared) = weak.upgrade() else { return };
            let _ = shared.primary_close.set(timeout);
            if lock(&shared.tx).done {
                shared.info.conn.close(0u32.into(), b"primary stream closed");
            } else {
                shared.arm_primary_teardown();
            }
        }));
    }

    pub fn try_clone(&self) -> io::Result<QuicStream> {
        Ok(Self { handle: Arc::clone(&self.handle) })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared().info.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.shared().info.conn.remote_address())
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(lock(&self.shared().opts).read_timeout)
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        Ok(lock(&self.shared().opts).write_timeout)
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        lock(&self.shared().opts).read_timeout = timeout;
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        check_timeout(timeout)?;
        lock(&self.shared().opts).write_timeout = timeout;
        Ok(())
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        lock(&self.shared().opts).nonblocking = nonblocking;
        Ok(())
    }

    /// Accepted for parity with TCP; QUIC has no Nagle delay to switch.
    pub fn set_nodelay(&self, _nodelay: bool) -> io::Result<()> {
        Ok(())
    }

    /// `Write` finishes the send side, `Read` stops receiving, `Both` does both.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if matches!(how, Shutdown::Write | Shutdown::Both) {
            self.shared().shutdown_write();
        }
        if matches!(how, Shutdown::Read | Shutdown::Both) {
            self.shared().stop_read();
        }
        Ok(())
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    /// See [`crate::PeerSocket::finish_and_drain`]; waits for the peer to acknowledge or stop the send side.
    pub fn finish_and_drain(&mut self, deadline: Duration) -> io::Result<()> {
        let end = Instant::now() + deadline;
        self.shutdown_write()?;
        self.set_nonblocking(false)?;
        let previous = self.read_timeout()?;
        let shared = self.shared();
        let tx = lock(&shared.tx);
        drop(wait_until(&shared.tx_ready, tx, Some(end), |tx| !tx.done));
        let drained = self.drain_until(end);
        let restored = self.set_read_timeout(previous);
        drained.and(restored)
    }

    fn drain_until(&mut self, end: Instant) -> io::Result<()> {
        let mut sink = [0; 4096];
        loop {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            self.set_read_timeout(Some(remaining))?;
            match self.read(&mut sink) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }

    pub fn cork(&self) {
        self.shared().cork.fetch_add(1, Ordering::AcqRel);
    }

    pub fn uncork(&self) {
        self.shared().uncork();
    }

    pub fn is_corked(&self) -> bool {
        self.shared().cork.load(Ordering::Acquire) > 0
    }

    pub fn conn_id(&self) -> ConnId {
        self.shared().info.conn_id
    }

    pub fn stream_id(&self) -> u64 {
        self.shared().stream_id
    }

    pub fn channel_binding(&self) -> Option<[u8; 32]> {
        self.shared().info.channel_binding
    }

    pub fn peer_fingerprint(&self) -> Option<[u8; 32]> {
        self.shared().info.peer_fingerprint
    }

    /// The application code of the peer's last reset or stop of this stream.
    pub fn peer_error_code(&self) -> Option<u64> {
        Some(self.shared().peer_code.load(Ordering::Relaxed)).filter(|&code| code != NO_CODE)
    }

    /// Bytes written but not yet handed to quinn.
    pub fn pending_write_bytes(&self) -> usize {
        lock(&self.shared().tx).held()
    }

    fn deadline(timeout: Option<Duration>) -> Option<Instant> {
        timeout.map(|timeout| Instant::now() + timeout)
    }

    fn remaining(deadline: Instant) -> io::Result<Duration> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "QUIC stream timed out"));
        }
        Ok(remaining)
    }
}

/// Waits while `blocked` holds, up to the fixed `deadline`; spurious wakeups re-check the predicate.
fn wait_until<'a, T>(
    ready: &Condvar,
    guard: MutexGuard<'a, T>,
    deadline: Option<Instant>,
    blocked: impl FnMut(&mut T) -> bool,
) -> io::Result<MutexGuard<'a, T>> {
    Ok(match deadline {
        None => ready.wait_while(guard, blocked).unwrap_or_else(|poisoned| poisoned.into_inner()),
        Some(deadline) => {
            let remaining = QuicStream::remaining(deadline)?;
            ready.wait_timeout_while(guard, remaining, blocked).unwrap_or_else(|poisoned| poisoned.into_inner()).0
        }
    })
}

fn check_timeout(timeout: Option<Duration>) -> io::Result<()> {
    if timeout == Some(Duration::ZERO) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot set a 0 duration timeout"));
    }
    Ok(())
}

impl fmt::Debug for QuicStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicStream")
            .field("conn_id", &self.conn_id())
            .field("stream_id", &self.stream_id())
            .finish_non_exhaustive()
    }
}

impl Read for QuicStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let shared = self.shared();
        let opts = *lock(&shared.opts);
        let deadline = Self::deadline(opts.read_timeout);
        let mut rx = lock(&shared.rx);
        loop {
            if rx.len > 0 {
                let was_full = rx.len >= RX_HIGH;
                let mut copied = 0;
                while copied < buf.len() {
                    let Some(front) = rx.chunks.front_mut() else {
                        break;
                    };
                    let take = front.len().min(buf.len() - copied);
                    buf[copied..copied + take].copy_from_slice(&front[..take]);
                    front.advance(take);
                    if front.is_empty() {
                        rx.chunks.pop_front();
                    }
                    copied += take;
                }
                rx.len -= copied;
                drop(rx);
                if was_full {
                    shared.reader_wake.notify_one();
                }
                return Ok(copied);
            }
            match &rx.end {
                Some(End::Eof | End::Stopped) => return Ok(0),
                Some(End::Failed(kind, message)) => {
                    return Err(io::Error::new(*kind, message.clone()));
                }
                None => {}
            }
            if opts.nonblocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            rx = wait_until(&shared.rx_ready, rx, deadline, |rx| rx.len == 0 && rx.end.is_none())?;
        }
    }
}

impl Write for QuicStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let shared = self.shared();
        let opts = *lock(&shared.opts);
        let deadline = Self::deadline(opts.write_timeout);
        let mut tx = lock(&shared.tx);
        loop {
            if let Some((kind, message)) = &tx.failed {
                return Err(io::Error::new(*kind, message.clone()));
            }
            if tx.shutdown {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "QUIC stream send side is shut down"));
            }
            let room = TX_HIGH.saturating_sub(tx.held());
            if room > 0 {
                let count = room.min(buf.len());
                tx.queue.push_back(Bytes::copy_from_slice(&buf[..count]));
                tx.queued += count;
                tx.enqueued_total += count as u64;
                let wake = shared.cork.load(Ordering::Acquire) == 0 || tx.queued >= EARLY_WAKE;
                drop(tx);
                if wake {
                    shared.writer_wake.notify_one();
                }
                return Ok(count);
            }
            if opts.nonblocking {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            shared.writer_wake.notify_one();
            tx = wait_until(&shared.tx_ready, tx, deadline, |tx| {
                tx.held() >= TX_HIGH && tx.failed.is_none() && !tx.shutdown
            })?;
        }
    }

    /// Hands every byte written so far to quinn, corked or not; returning means locally queued.
    fn flush(&mut self) -> io::Result<()> {
        let shared = self.shared();
        let opts = *lock(&shared.opts);
        let deadline = Self::deadline(opts.write_timeout);
        let mut tx = lock(&shared.tx);
        let target = tx.enqueued_total;
        if tx.sent_total >= target {
            return Ok(());
        }
        tx.flush_target = tx.flush_target.max(target);
        drop(tx);
        shared.writer_wake.notify_one();
        if opts.nonblocking {
            return Ok(());
        }
        let mut tx = lock(&shared.tx);
        loop {
            if let Some((kind, message)) = &tx.failed {
                return Err(io::Error::new(*kind, message.clone()));
            }
            if tx.sent_total >= target || tx.done {
                return Ok(());
            }
            tx = wait_until(&shared.tx_ready, tx, deadline, |tx| {
                tx.sent_total < target && tx.failed.is_none() && !tx.done
            })?;
        }
    }
}

/// The largest chunk [`QuicRecvStream::read_to_end`] asks quinn for at once.
const UNI_READ_CHUNK: usize = 64 * 1024;

fn read_error(error: ReadError) -> io::Error {
    match error {
        ReadError::Reset(code) => {
            io::Error::new(io::ErrorKind::ConnectionReset, format!("stream reset by peer (code {code})"))
        }
        ReadError::ConnectionLost(error) => {
            let (kind, message) = connection_error(&error);
            io::Error::new(kind, message)
        }
        other => io::Error::new(io::ErrorKind::NotConnected, other.to_string()),
    }
}

fn write_error(error: WriteError) -> io::Error {
    match error {
        WriteError::Stopped(code) => {
            io::Error::new(io::ErrorKind::ConnectionReset, format!("stream stopped by peer (code {code})"))
        }
        WriteError::ConnectionLost(error) => {
            let (kind, message) = connection_error(&error);
            io::Error::new(kind, message)
        }
        other => io::Error::new(io::ErrorKind::NotConnected, other.to_string()),
    }
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("QUIC uni stream {what} timed out"))
}

/// The receive half of a peer-opened unidirectional stream, read with blocking calls on the endpoint's runtime.
pub struct QuicRecvStream {
    info: Arc<ConnInfo>,
    recv: RecvStream,
    read_timeout: Option<Duration>,
}

impl fmt::Debug for QuicRecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicRecvStream").field("stream_id", &self.stream_id()).finish_non_exhaustive()
    }
}

impl QuicRecvStream {
    pub(crate) fn new(info: Arc<ConnInfo>, recv: RecvStream) -> Self {
        Self { info, recv, read_timeout: None }
    }

    pub fn stream_id(&self) -> u64 {
        u64::from(self.recv.id())
    }

    /// Bounds every [`Read::read`]; `None` waits forever.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// Reads to the end; over `max_bytes` is `InvalidData`, open at `deadline` is `TimedOut`; both stop the stream.
    pub fn read_to_end(&mut self, max_bytes: usize, deadline: Duration) -> io::Result<Vec<u8>> {
        let info = Arc::clone(&self.info);
        let recv = &mut self.recv;
        let outcome = info.runtime.block_on(async {
            tokio::time::timeout(deadline, async {
                let mut out = Vec::new();
                loop {
                    let room = max_bytes.saturating_add(1) - out.len();
                    match recv.read_chunk(room.min(UNI_READ_CHUNK), true).await.map_err(read_error)? {
                        Some(chunk) => out.extend_from_slice(&chunk.bytes),
                        None => return Ok(out),
                    }
                    if out.len() > max_bytes {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("QUIC uni stream longer than {max_bytes} bytes"),
                        ));
                    }
                }
            })
            .await
        });
        let result = outcome.unwrap_or_else(|_| Err(timed_out("read")));
        if matches!(&result, Err(error) if matches!(error.kind(), io::ErrorKind::InvalidData | io::ErrorKind::TimedOut))
        {
            let _ = self.recv.stop(VarInt::from_u32(super::LINK_PROTOCOL_ERROR_CODE));
        }
        result
    }

    /// Tells the sender to stop; later reads fail.
    pub fn stop(&mut self, code: u32) {
        let _ = self.recv.stop(VarInt::from_u32(code));
    }
}

impl Read for QuicRecvStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let info = Arc::clone(&self.info);
        let read = self.recv.read(buf);
        let outcome = info.runtime.block_on(async {
            match self.read_timeout {
                Some(timeout) => tokio::time::timeout(timeout, read).await.map_err(|_| timed_out("read")),
                None => Ok(read.await),
            }
        })?;
        Ok(outcome.map_err(read_error)?.unwrap_or(0))
    }
}

/// The send half of a uni stream this side opened; dropped without `finish_and_drain` it resets the stream.
pub struct QuicSendStream {
    info: Arc<ConnInfo>,
    send: SendStream,
    write_timeout: Option<Duration>,
    ended: bool,
}

impl fmt::Debug for QuicSendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicSendStream").field("stream_id", &self.stream_id()).finish_non_exhaustive()
    }
}

impl QuicSendStream {
    pub(crate) fn new(info: Arc<ConnInfo>, send: SendStream) -> Self {
        Self { info, send, write_timeout: None, ended: false }
    }

    pub fn stream_id(&self) -> u64 {
        u64::from(self.send.id())
    }

    /// Bounds every write; `None` waits forever.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    fn ended_error() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "QUIC uni stream already finished or reset")
    }

    /// Writes all of `data`, waiting for flow control.
    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.ended {
            return Err(Self::ended_error());
        }
        let info = Arc::clone(&self.info);
        let write = self.send.write_all(data);
        info.runtime.block_on(async {
            match self.write_timeout {
                Some(timeout) => tokio::time::timeout(timeout, write).await.map_err(|_| timed_out("write"))?,
                None => write.await,
            }
            .map_err(write_error)
        })
    }

    /// Finishes the stream and waits for the peer's ack within `timeout`; a stopped stream is `ConnectionReset`.
    pub fn finish_and_drain(&mut self, timeout: Duration) -> io::Result<()> {
        if self.ended {
            return Err(Self::ended_error());
        }
        self.ended = true;
        self.send.finish().map_err(|_| Self::ended_error())?;
        let info = Arc::clone(&self.info);
        let stopped = info.runtime.block_on(async { tokio::time::timeout(timeout, self.send.stopped()).await });
        match stopped {
            Err(_) => {
                let _ = self.send.reset(VarInt::from_u32(super::LINK_PROTOCOL_ERROR_CODE));
                Err(timed_out("drain"))
            }
            Ok(Ok(None)) => Ok(()),
            Ok(Ok(Some(code))) => {
                Err(io::Error::new(io::ErrorKind::ConnectionReset, format!("stream stopped by peer (code {code})")))
            }
            Ok(Err(StoppedError::ConnectionLost(error))) => {
                let (kind, message) = connection_error(&error);
                Err(io::Error::new(kind, message))
            }
            Ok(Err(other)) => Err(io::Error::new(io::ErrorKind::NotConnected, other.to_string())),
        }
    }

    /// Abandons the stream; the peer sees a reset with `code`.
    pub fn reset(&mut self, code: u32) {
        self.ended = true;
        let _ = self.send.reset(VarInt::from_u32(code));
    }
}

impl Write for QuicSendStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.ended {
            return Err(Self::ended_error());
        }
        let info = Arc::clone(&self.info);
        let write = self.send.write(buf);
        info.runtime.block_on(async {
            match self.write_timeout {
                Some(timeout) => tokio::time::timeout(timeout, write).await.map_err(|_| timed_out("write"))?,
                None => write.await,
            }
            .map_err(write_error)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for QuicSendStream {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.send.reset(VarInt::from_u32(super::LINK_PROTOCOL_ERROR_CODE));
        }
    }
}

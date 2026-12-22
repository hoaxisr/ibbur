use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct Dir {
    data: Vec<u8>,
    off: usize,
    busy: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

#[derive(Default)]
struct State {
    dirs: [Dir; 2],
    closed: [bool; 2],
}

impl State {
    fn any_closed(&self) -> bool {
        self.closed[0] || self.closed[1]
    }

    fn close(&mut self, side: usize) {
        self.closed[side] = true;
        for d in &mut self.dirs {
            if let Some(w) = d.reader.take() {
                w.wake();
            }
            if let Some(w) = d.writer.take() {
                w.wake();
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Closer(Arc<Mutex<State>>);

impl Closer {
    pub(crate) fn close(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).close(0);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .any_closed()
    }
}

pub(crate) struct End {
    state: Arc<Mutex<State>>,
    side: usize,
}

pub(crate) fn pipe() -> (End, End, Closer) {
    let state = Arc::new(Mutex::new(State::default()));
    (
        End {
            state: Arc::clone(&state),
            side: 0,
        },
        End {
            state: Arc::clone(&state),
            side: 1,
        },
        Closer(state),
    )
}

impl End {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for End {
    fn drop(&mut self) {
        let side = self.side;
        self.lock().close(side);
    }
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let side = self.side;
        let mut st = self.lock();
        if st.closed[side] {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if st.closed[1 - side] || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let d = &mut st.dirs[1 - side];
        if d.busy && d.off < d.data.len() {
            let n = buf.remaining().min(d.data.len() - d.off);
            buf.put_slice(&d.data[d.off..d.off + n]);
            d.off += n;
            if d.off == d.data.len()
                && let Some(w) = d.writer.take()
            {
                w.wake();
            }
            return Poll::Ready(Ok(()));
        }
        d.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let side = self.side;
        let mut st = self.lock();
        let closed = st.any_closed();
        let d = &mut st.dirs[side];
        if d.busy {
            if d.off < d.data.len() && !closed {
                d.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = d.off.min(buf.len());
            d.busy = false;
            d.data.clear();
            d.data.shrink_to(64 * 1024);
            d.off = 0;
            if n > 0 || !closed {
                return Poll::Ready(Ok(n));
            }
        }
        if closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        d.data.extend_from_slice(buf);
        d.off = 0;
        d.busy = true;
        d.writer = Some(cx.waker().clone());
        if let Some(w) = d.reader.take() {
            w.wake();
        }
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let side = self.side;
        self.lock().close(side);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn writes_complete_only_once_read_and_close_ends_both_sides() {
        let (mut a, mut b, closer) = pipe();
        let mut w = Box::pin(a.write_all(b"hello"));
        assert!(futures_poll(&mut w).is_none());
        let mut got = [0u8; 3];
        assert_eq!(b.read(&mut got).await.unwrap(), 3);
        assert!(futures_poll(&mut w).is_none());
        let mut rest = [0u8; 8];
        assert_eq!(b.read(&mut rest).await.unwrap(), 2);
        w.await.unwrap();
        assert_eq!((&got[..], &rest[..2]), (&b"hel"[..], &b"lo"[..]));
        b.shutdown().await.unwrap();
        assert!(closer.is_closed());
        assert_eq!(a.read(&mut rest).await.unwrap(), 0);
        assert!(a.write_all(b"x").await.is_err());
        assert!(b.read(&mut rest).await.is_err());
    }

    #[tokio::test]
    async fn a_local_close_fails_reads_and_a_consumed_write_still_succeeds() {
        let (mut a, mut b, closer) = pipe();
        let mut w = Box::pin(b.write_all(b"hi"));
        assert!(futures_poll(&mut w).is_none());
        let mut got = [0u8; 2];
        assert_eq!(a.read(&mut got).await.unwrap(), 2);
        closer.close();
        w.await.unwrap();
        assert!(a.read(&mut got).await.is_err());
        assert_eq!(b.read(&mut got).await.unwrap(), 0);
    }

    fn futures_poll<F: std::future::Future + Unpin>(f: &mut F) -> Option<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(f).poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }
}

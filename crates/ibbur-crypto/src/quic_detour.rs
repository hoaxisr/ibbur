use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use anyhow::Result;
use ibbur_proto::{PacketStream, TargetAddr};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

const SEND_QUEUE: usize = 64;
const RECV_QUEUE: usize = 256;

pub fn endpoint(stream: Box<dyn PacketStream>, dst: TargetAddr) -> Result<quinn::Endpoint> {
    Ok(quinn::Endpoint::new_with_abstract_socket(
        crate::quic_crypto::new_pure_endpoint_config()?,
        None,
        Arc::new(DetourUdp::new(stream, dst)),
        Arc::new(quinn::TokioRuntime),
    )?)
}

type Room = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct DetourUdp {
    out: mpsc::Sender<Vec<u8>>,
    inbox: Mutex<mpsc::Receiver<Vec<u8>>>,
    room: Mutex<Option<Room>>,
    tasks: [AbortHandle; 2],
}

impl DetourUdp {
    pub const PEER: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 1), 443));

    pub fn new(stream: Box<dyn PacketStream>, dst: TargetAddr) -> Self {
        let stream: Arc<dyn PacketStream> = Arc::from(stream);
        let (out, mut out_rx) = mpsc::channel::<Vec<u8>>(SEND_QUEUE);
        let (in_tx, inbox) = mpsc::channel::<Vec<u8>>(RECV_QUEUE);
        let writer_stream = Arc::clone(&stream);
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            while let Ok((n, _)) = stream.recv_from(&mut buf).await {
                if in_tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        })
        .abort_handle();
        let failed = reader.clone();
        let writer = tokio::spawn(async move {
            while let Some(p) = out_rx.recv().await {
                if writer_stream.send_to(&p, &dst).await.is_err() {
                    failed.abort();
                    break;
                }
            }
        })
        .abort_handle();
        Self {
            out,
            inbox: Mutex::new(inbox),
            room: Mutex::new(None),
            tasks: [reader, writer],
        }
    }

    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        match self.out.try_send(data.to_vec()) {
            Err(mpsc::error::TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            _ => Ok(()),
        }
    }

    pub fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut room = self.room.lock().unwrap_or_else(|e| e.into_inner());
        if self.out.capacity() == 0 {
            let wait = room.get_or_insert_with(|| {
                let out = self.out.clone();
                Box::pin(async move {
                    let _ = out.reserve().await;
                })
            });
            ready!(wait.as_mut().poll(cx));
        }
        *room = None;
        Poll::Ready(Ok(()))
    }

    pub fn poll_packet(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        match ready!(inbox.poll_recv(cx)) {
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Some(p) => {
                let len = p.len().min(buf.len());
                buf[..len].copy_from_slice(&p[..len]);
                Poll::Ready(Ok(len))
            }
        }
    }
}

impl Drop for DetourUdp {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl fmt::Debug for DetourUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DetourUdp")
    }
}

#[derive(Debug)]
struct Writable(Arc<DetourUdp>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for DetourUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.send(transmit.contents)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(m)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let len = ready!(self.poll_packet(cx, buf))?;
        *m = RecvMeta {
            addr: Self::PEER,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ibbur_proto::BoxFuture;
    use std::future::poll_fn;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    struct Gate {
        sends: Arc<Semaphore>,
        sent: mpsc::UnboundedSender<(Vec<u8>, TargetAddr)>,
    }

    impl PacketStream for Gate {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                self.sends
                    .acquire()
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::NetworkUnreachable))?
                    .forget();
                let _ = self.sent.send((data.to_vec(), target.clone()));
                Ok(data.len())
            })
        }

        fn recv_from<'a>(
            &'a self,
            _buf: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
            Box::pin(std::future::pending())
        }
    }

    type Sent = mpsc::UnboundedReceiver<(Vec<u8>, TargetAddr)>;

    fn gated() -> (DetourUdp, Arc<Semaphore>, Sent) {
        let sends = Arc::new(Semaphore::new(0));
        let (sent, seen) = mpsc::unbounded_channel();
        let gate = Gate {
            sends: sends.clone(),
            sent,
        };
        let dst = TargetAddr::Domain("server.test".into(), 443);
        (DetourUdp::new(Box::new(gate), dst), sends, seen)
    }

    async fn soon<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .unwrap()
    }

    async fn fill(sock: &DetourUdp) -> usize {
        let mut n = 0u32;
        for _ in 0..2 {
            while n < 100_000 && sock.send(&n.to_be_bytes()).is_ok() {
                n += 1;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        n as usize
    }

    #[tokio::test]
    async fn a_stalled_detour_pushes_back_and_loses_nothing() {
        let (sock, sends, mut seen) = gated();
        let first = fill(&sock).await;
        assert!((1..1000).contains(&first), "{first}");
        assert_eq!(
            sock.send(b"x").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let waited = tokio::time::timeout(
            Duration::from_millis(20),
            poll_fn(|cx| sock.poll_send_ready(cx)),
        );
        assert!(waited.await.is_err());
        sends.add_permits(2);
        soon(poll_fn(|cx| sock.poll_send_ready(cx))).await.unwrap();
        sock.send(b"last").unwrap();
        sends.add_permits(first);
        let mut got = Vec::new();
        while got.last().map(Vec::as_slice) != Some(b"last") {
            let (p, to) = soon(seen.recv()).await.unwrap();
            assert_eq!(to, TargetAddr::Domain("server.test".into(), 443));
            got.push(p);
        }
        assert_eq!(got.len(), first + 1);
        for (i, p) in got[..first].iter().enumerate() {
            assert_eq!(p[..], (i as u32).to_be_bytes());
        }
    }

    #[tokio::test]
    async fn a_failed_send_ends_the_receive_side_without_a_send_error() {
        let (sock, sends, _seen) = gated();
        sends.close();
        sock.send(b"x").unwrap();
        let mut buf = [0u8; 8];
        let end = soon(poll_fn(|cx| sock.poll_packet(cx, &mut buf))).await;
        assert!(end.is_err());
        for _ in 0..1000 {
            sock.send(b"y").unwrap();
            soon(poll_fn(|cx| sock.poll_send_ready(cx))).await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_the_socket_closes_a_stalled_detour_stream() {
        let (sock, _sends, mut seen) = gated();
        fill(&sock).await;
        drop(sock);
        assert_eq!(soon(seen.recv()).await, None);
    }
}

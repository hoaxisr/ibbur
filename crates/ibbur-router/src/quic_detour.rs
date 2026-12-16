use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::Result;
use ibbur_proto::{OutboundRef, PacketStream, TargetAddr};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub(crate) fn detour_peer(target: &TargetAddr) -> SocketAddr {
    SocketAddr::from(([198, 18, 0, 1], target.port()))
}

pub(crate) async fn detour_endpoint(
    ob: &OutboundRef,
    target: &TargetAddr,
    peer: SocketAddr,
) -> Result<quinn::Endpoint> {
    let stream: Arc<dyn PacketStream> = Arc::from(ob.dial_udp(target).await?);
    let (out, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, inbox) = mpsc::channel::<Vec<u8>>(256);
    let writer = Arc::clone(&stream);
    let dst = target.clone();
    tokio::spawn(async move {
        while let Some(p) = out_rx.recv().await {
            if writer.send_to(&p, &dst).await.is_err() {
                break;
            }
        }
    });
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, _)) = stream.recv_from(&mut buf).await {
            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
    });
    let sock = Arc::new(DetourUdp {
        peer,
        out,
        inbox: Mutex::new(inbox),
        reader,
    });
    Ok(quinn::Endpoint::new_with_abstract_socket(
        ibbur_crypto::quic_crypto::new_pure_endpoint_config()?,
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )?)
}

struct DetourUdp {
    peer: SocketAddr,
    out: mpsc::UnboundedSender<Vec<u8>>,
    inbox: Mutex<mpsc::Receiver<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Drop for DetourUdp {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl fmt::Debug for DetourUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DetourUdp")
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for DetourUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.out
            .send(transmit.contents.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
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
        let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
        match inbox.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Some(p)) => {
                let len = p.len().min(buf.len());
                buf[..len].copy_from_slice(&p[..len]);
                *m = RecvMeta {
                    addr: self.peer,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from(([0, 0, 0, 0], 0)))
    }
}

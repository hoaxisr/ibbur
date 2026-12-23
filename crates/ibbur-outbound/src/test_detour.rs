use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Result, bail};
use ibbur_proto::{BoxFuture, Outbound, OutboundRef, PacketStream, ProxyStream, TargetAddr};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::direct::{DetourTarget, DialOptions};

pub(crate) struct RelayDetour {
    pub(crate) to: SocketAddr,
    pub(crate) seen: Mutex<Vec<TargetAddr>>,
    cut: watch::Sender<u32>,
}

impl RelayDetour {
    pub(crate) fn new(to: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            to,
            seen: Mutex::default(),
            cut: watch::channel(0).0,
        })
    }

    pub(crate) fn opts(self: &Arc<Self>) -> DialOptions {
        let ob: OutboundRef = self.clone();
        let registry = Arc::new(RwLock::new(HashMap::from([("hop".to_string(), ob)])));
        DialOptions {
            detour: Some(DetourTarget {
                tag: "hop".into(),
                registry,
            }),
            ..DialOptions::default()
        }
    }

    pub(crate) fn seen(&self) -> Vec<TargetAddr> {
        self.seen.lock().unwrap().clone()
    }

    pub(crate) fn cut_streams(&self) {
        self.cut.send_modify(|n| *n += 1);
    }
}

struct RelayStream {
    sock: UdpSocket,
    dialed: TargetAddr,
    cut: tokio::sync::Mutex<watch::Receiver<u32>>,
}

impl PacketStream for RelayStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        assert_eq!(*target, self.dialed);
        Box::pin(self.sock.send(data))
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut cut = self.cut.lock().await;
            tokio::select! {
                _ = cut.changed() => Err(io::ErrorKind::BrokenPipe.into()),
                got = self.sock.recv(buf) => Ok((got?, self.dialed.clone())),
            }
        })
    }
}

impl Outbound for RelayDetour {
    fn tag(&self) -> &str {
        "hop"
    }

    fn kind(&self) -> &'static str {
        "relay"
    }

    fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async { bail!("no tcp") })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        self.seen.lock().unwrap().push(target.clone());
        Box::pin(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await?;
            sock.connect(self.to).await?;
            Ok(Box::new(RelayStream {
                sock,
                dialed: target.clone(),
                cut: tokio::sync::Mutex::new(self.cut.subscribe()),
            }) as Box<dyn PacketStream>)
        })
    }
}

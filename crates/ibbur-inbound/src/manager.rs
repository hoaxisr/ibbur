use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use ibbur_proto::config::InboundConfig;

use crate::direct::run_direct_inbound;
use crate::http_proxy::run_http_or_mixed_inbound;
use crate::redirect::run_redirect_inbound;
use crate::relay::{InboundRuntime, parse_listen_addr};
use crate::socks::run_socks_inbound;
use crate::tproxy::run_tproxy_inbound;
use crate::tun::run_tun_inbound;

type ReadyTx = oneshot::Sender<Result<()>>;

#[derive(Clone)]
pub struct Ready(Arc<Mutex<Option<ReadyTx>>>);

impl Ready {
    #[cfg(test)]
    pub(crate) fn idle() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    pub fn take(&self) -> Option<ReadyTx> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    pub fn done(&self) {
        if let Some(tx) = self.take() {
            let _ = tx.send(Ok(()));
        }
    }
}

pub async fn start_inbounds(
    inbounds: &[InboundConfig],
    rt: Arc<InboundRuntime>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(inbounds.len());
    for ib in inbounds {
        let cfg = ib.clone();
        let rt_c = Arc::clone(&rt);
        let name = format!("inbound/{}[{}]", cfg.inbound_type, cfg.tag);
        let (tx, rx) = oneshot::channel();
        let ready = Ready(Arc::new(Mutex::new(Some(tx))));
        let r = ready.clone();
        let task_name = name.clone();
        let h = tokio::spawn(async move {
            let res = match cfg.inbound_type.as_str() {
                "socks" | "socks5" => run_socks_inbound(cfg, rt_c, r).await,
                "http" => run_http_or_mixed_inbound(cfg, rt_c, false, r).await,
                "mixed" => run_http_or_mixed_inbound(cfg, rt_c, true, r).await,
                "redirect" => run_redirect_inbound(cfg, rt_c, r).await,
                "tproxy" => run_tproxy_inbound(cfg, rt_c, r).await,
                "direct" => run_direct_inbound(cfg, rt_c, r).await,
                "tun" => run_tun_inbound(cfg, rt_c, r).await,
                other => Err(anyhow::anyhow!("unsupported inbound type '{other}'")),
            };
            match (res, ready.take()) {
                (Err(e), Some(tx)) => {
                    let _ = tx.send(Err(e));
                }
                (Err(e), None) => log::error!("{task_name} stopped with error: {e:#}"),
                (Ok(()), Some(tx)) => {
                    let _ = tx.send(Ok(()));
                }
                (Ok(()), None) => {}
            }
        });
        handles.push(h);
        let res = rx
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("inbound task ended before starting")));
        if let Err(e) = res {
            handles.iter().for_each(JoinHandle::abort);
            return Err(e.context(format!("start {name}")));
        }
    }
    Ok(handles)
}

pub(crate) fn listen_addr(cfg: &InboundConfig) -> Result<SocketAddr> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    parse_listen_addr(host, cfg.listen_port.unwrap_or(0))
}

pub(crate) fn log_started(cfg: &InboundConfig, network: &str, addr: SocketAddr) {
    let (kind, tag) = (&cfg.inbound_type, &cfg.tag);
    log::info!("inbound/{kind}[{tag}]: {network} server started at {addr}");
}

pub(crate) async fn listen_inbound(cfg: &InboundConfig) -> Result<TcpListener> {
    let addr = listen_addr(cfg)?;
    let l = listen_tcp(addr, cfg.bind_interface.as_deref())
        .await
        .map_err(|e| ibbur_proto::listen_error("tcp", addr, &e))?;
    log_started(cfg, "tcp", l.local_addr()?);
    Ok(l)
}

pub(crate) async fn listen_tcp(
    addr: SocketAddr,
    iface: Option<&str>,
) -> std::io::Result<TcpListener> {
    let s = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    s.set_reuseaddr(true)?;
    bind_device(socket2::SockRef::from(&s), iface)?;
    s.bind(addr)?;
    let l = s.listen(1024)?;
    ibbur_outbound::direct::enable_keepalive(socket2::SockRef::from(&l))?;
    Ok(l)
}

pub(crate) fn bind_device(s: socket2::SockRef<'_>, iface: Option<&str>) -> std::io::Result<()> {
    match iface.filter(|i| !i.is_empty()) {
        Some(i) => s.bind_device(Some(i.as_bytes())),
        None => Ok(()),
    }
}

pub(crate) async fn accept_with_backoff<T, F, Fut>(tag: &str, mut accept: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let mut delay = std::time::Duration::ZERO;
    loop {
        match accept().await {
            Ok(v) => return v,
            Err(e) => {
                delay = if delay.is_zero() {
                    std::time::Duration::from_millis(5)
                } else {
                    (delay * 2).min(std::time::Duration::from_secs(1))
                };
                log::error!("inbound/{tag}: {e}, retrying in {delay:?}");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn tcp_listeners_bind_to_the_inbound_interface() {
        let any = "127.0.0.1:0".parse().unwrap();
        let lo = super::listen_tcp(any, Some("lo")).await.unwrap();
        assert_eq!(
            socket2::SockRef::from(&lo).device().unwrap().as_deref(),
            Some(&b"lo"[..])
        );
        let free = super::listen_tcp(any, None).await.unwrap();
        assert_eq!(socket2::SockRef::from(&free).device().unwrap(), None);
        let err = super::listen_tcp(any, Some("ibbur-nope0"))
            .await
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV));
    }

    #[tokio::test(start_paused = true)]
    async fn accept_errors_back_off_like_the_reference() {
        let mut fails = 10;
        let start = tokio::time::Instant::now();
        let got = super::accept_with_backoff("t", || {
            let r = if fails > 0 {
                fails -= 1;
                Err(std::io::Error::from_raw_os_error(24))
            } else {
                Ok(7)
            };
            async move { r }
        })
        .await;
        assert_eq!(got, 7);
        assert_eq!(start.elapsed().as_millis(), 3275);
    }

    #[tokio::test]
    async fn accepted_tcp_keeps_alive_like_the_reference() {
        let l = super::listen_tcp("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let _c = tokio::net::TcpStream::connect(l.local_addr().unwrap())
            .await
            .unwrap();
        let (s, _) = l.accept().await.unwrap();
        let r = socket2::SockRef::from(&s);
        assert!(r.keepalive().unwrap());
        assert_eq!(
            r.keepalive_time().unwrap(),
            std::time::Duration::from_secs(300)
        );
        assert_eq!(
            r.keepalive_interval().unwrap(),
            std::time::Duration::from_secs(75)
        );
        assert_eq!(r.keepalive_retries().unwrap(), 9);
    }

    use super::*;

    fn rt() -> Arc<InboundRuntime> {
        let ac = ibbur_proto::Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        Arc::new(InboundRuntime {
            router: Arc::new(ibbur_router::Router::from_config(&ac, None).unwrap()),
            outbounds: ibbur_outbound::OutboundRegistry::from_config(&ac).unwrap(),
            dns: None,
            stats: ibbur_proto::StatsRegistry::new(),
        })
    }

    fn inbound(kind: &str, port: u16) -> InboundConfig {
        serde_json::from_str(&format!(
            r#"{{"type":"{kind}","tag":"in","listen":"127.0.0.1","listen_port":{port}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn an_inbound_without_an_address_listens_on_loopback_only() {
        for kind in ["mixed", "socks", "http", "redirect", "tproxy", "direct"] {
            let cfg: InboundConfig =
                serde_json::from_str(&format!(r#"{{"type":"{kind}","listen_port":7}}"#)).unwrap();
            assert_eq!(listen_addr(&cfg).unwrap(), "127.0.0.1:7".parse().unwrap());
        }
    }

    #[tokio::test]
    async fn an_inbound_without_a_port_listens_on_an_ephemeral_one() {
        for kind in ["mixed", "socks", "http", "redirect"] {
            let cfg: InboundConfig = serde_json::from_str(&format!(
                r#"{{"type":"{kind}","tag":"in","listen":"127.0.0.1"}}"#
            ))
            .unwrap();
            let handles = start_inbounds(&[cfg], rt())
                .await
                .map_err(|e| format!("{kind}: {e:#}"))
                .unwrap();
            handles.into_iter().for_each(|h| h.abort());
        }
    }

    #[tokio::test]
    async fn a_failed_bind_fails_the_start() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        for kind in ["mixed", "socks", "http", "redirect"] {
            let err = start_inbounds(&[inbound(kind, port)], rt())
                .await
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default();
            assert!(
                err.starts_with(&format!("start inbound/{kind}[in]: ")),
                "{kind}: {err}"
            );
        }
        drop(busy);
        let handles = start_inbounds(&[inbound("mixed", port)], rt())
            .await
            .unwrap();
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
        );
        handles.into_iter().for_each(|h| h.abort());
    }
}

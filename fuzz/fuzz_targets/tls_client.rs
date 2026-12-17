#![no_main]

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use ibbur_crypto::reality::{Fingerprint, RealityClientConfig, Tls13Stream, fuzz_record_stream};
use ibbur_crypto::utls::{UtlsClientConfig, connect_utls};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

struct Feed<'a> {
    data: &'a [u8],
}

impl AsyncRead for Feed<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = self.data.len().min(buf.remaining()).min(997);
        let (head, rest) = self.data.split_at(n);
        buf.put_slice(head);
        self.data = rest;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Feed<'_> {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    })
}

const FPS: [&str; 6] = ["chrome", "firefox", "safari", "randomized", "ios", "edge"];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let fp = FPS[usize::from(sel >> 2) % FPS.len()];
    rt().block_on(async {
        match sel & 3 {
            0 => {
                let cfg = UtlsClientConfig {
                    fingerprint: ibbur_crypto::utls::UtlsFingerprint::parse(fp),
                    server_name: "example.com".to_string(),
                    disable_sni: false,
                    alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                    verifier: ibbur_crypto::tls::build_server_cert_verifier(true, &[], None)
                        .unwrap(),
                    client_cert: None,
                    ech_config_list: None,
                    pq_enabled: sel & 0x80 != 0,
                    record_fragment: false,
                    quic_parrot: false,
                };
                if let Ok(mut s) = connect_utls(Feed { data: rest }, cfg).await {
                    let mut buf = [0u8; 4096];
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                }
            }
            1 => {
                let cfg = RealityClientConfig {
                    server_name: "example.com".to_string(),
                    public_key: [5; 32],
                    short_id: vec![1, 2, 3, 4],
                    fingerprint: Fingerprint::parse(fp),
                    alpn: vec!["h2".to_string()],
                    support_x25519mlkem768: sel & 0x80 != 0,
                };
                drop(Tls13Stream::connect_reality(Feed { data: rest }, &cfg).await);
            }
            _ => {
                let suite = [0x1301, 0x1302, 0x1303][usize::from(sel >> 2) % 3];
                if let Ok(mut s) = fuzz_record_stream(Feed { data: rest }, suite) {
                    let mut buf = [0u8; 4096];
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                }
            }
        }
    });
});

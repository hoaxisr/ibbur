pub mod anytls;
mod bbr;
pub mod block;
#[cfg(feature = "desync")]
#[cfg(all(feature = "desync", target_os = "linux"))]
pub mod desync2;
#[cfg(all(feature = "desync", target_os = "linux"))]
pub mod desync_v1;
pub mod direct;
pub mod download;
pub mod finalmask;
pub mod frag;
pub mod group;
mod hy2_cc;
mod hy2_realm;
mod hy2_socket;
pub mod hysteria2;
pub mod ip_stack;
pub mod masque;
pub mod mieru;
pub mod mieru_tp;
pub mod multiplex;
pub mod naive;
pub mod portmap;
pub mod registry;
pub mod shadowsocks;
mod sip003;
pub mod socks_out;
#[cfg(test)]
mod test_detour;
pub mod transport;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod uot;
mod v2http;
pub mod vless;
pub mod vmess;
pub mod wireguard;
pub mod xhttp;
mod xhttp_h1;
mod xhttp_req;

pub use registry::{
    DelayHistoryEntry, OutboundRegistry, ProxyDelayResult, ProxySnapshot, build_endpoint_outbound,
    build_leaf_outbound, probe_builtin_targets, probe_outbound_delay, probe_outbound_delay_timed,
    probe6_builtin_targets,
};

#[cfg(fuzzing)]
pub mod fuzz_api {
    pub(crate) fn feed(data: &[u8]) -> ibbur_proto::ProxyStream {
        let (cli, mut srv) = tokio::io::duplex(data.len() + 1);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut rest = data;
        while !rest.is_empty() {
            match tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut srv), &mut cx, rest) {
                std::task::Poll::Ready(Ok(n)) if n > 0 => rest = &rest[n..],
                _ => break,
            }
        }
        Box::new(cli)
    }

    pub async fn streams(sel: u8, d: &[u8]) {
        let mut s = feed(d);
        while ibbur_proto::TargetAddr::decode_socks5_async(&mut s)
            .await
            .is_ok()
        {}
        std::hint::black_box(ibbur_proto::TargetAddr::decode_socks5_slice(d).is_ok());
        if sel & 0xc0 == 0x40 {
            return crate::mieru::fuzz_tcp_reader(d).await;
        }
        if sel & 0xc0 == 0xc0 {
            return crate::vmess::fuzz_stream(sel, d).await;
        }
        if sel & 0x80 != 0 {
            return crate::shadowsocks::fuzz_stream(sel >> 3, d).await;
        }
        match sel % 7 {
            0 => crate::vless::fuzz_stream(d).await,
            1 => crate::trojan::fuzz_stream(d).await,
            2 => crate::uot::fuzz_stream(d).await,
            3 => crate::mieru::fuzz_stream(d).await,
            4 => crate::naive::fuzz_stream(d).await,
            5 => crate::v2http::fuzz_stream(d).await,
            _ => crate::anytls::fuzz_stream(d).await,
        }
    }

    pub fn frames(d: &[u8]) {
        std::hint::black_box(crate::masque::fuzz(d));
        std::hint::black_box(crate::hysteria2::fuzz(d));
        std::hint::black_box(crate::transport::fuzz(d));
        std::hint::black_box(crate::naive::fuzz(d));
        std::hint::black_box(crate::vmess::fuzz(d));
        std::hint::black_box(crate::trusttunnel::fuzz(d));
        std::hint::black_box(crate::xhttp_h1::fuzz(d));
        std::hint::black_box(crate::mieru::fuzz(d));
        std::hint::black_box(crate::tuic::fuzz(d));
        std::hint::black_box(crate::direct::fuzz(d));
    }
}

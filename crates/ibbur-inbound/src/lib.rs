pub mod direct;
mod http1;
pub mod http_proxy;
pub mod l3_nat;
pub mod manager;
mod pipe;
pub mod redirect;
pub mod relay;
mod sniff;
pub mod socks;
pub mod tproxy;
pub mod tun;
#[cfg(target_os = "linux")]
mod tunloop;
mod udp;

pub use manager::start_inbounds;
pub use relay::InboundRuntime;
pub use tun::DEFAULT_TUN_INTERFACE_NAME;

#[cfg(fuzzing)]
pub mod fuzz_api {
    pub fn sniff(data: &[u8]) {
        drop(crate::sniff::stream(data, &[]));
        drop(crate::sniff::stream_client("ssh", data));
        let (a, b) = data.split_at(data.len() / 2);
        drop(crate::sniff::packet_sniff(&[data], &[]));
        drop(crate::sniff::packet_sniff(&[a, b], &[]));
    }

    pub fn packet(pkt: &[u8]) {
        std::hint::black_box(crate::tunloop::fuzz_parse(pkt));
        std::hint::black_box(crate::tun::fuzz_parse(pkt));
        let mut defrag = ibbur_outbound::frag::Defrag::default();
        let now = std::time::Instant::now();
        for chunk in pkt.chunks(97) {
            if ibbur_outbound::frag::is_fragment(chunk) {
                drop(defrag.push(chunk, now));
            }
        }
        if ibbur_outbound::frag::is_fragment(pkt) {
            drop(defrag.push(pkt, now));
        }
        drop(ibbur_outbound::frag::split(pkt.to_vec(), 576));
    }
}

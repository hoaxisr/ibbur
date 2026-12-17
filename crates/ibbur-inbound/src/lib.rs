mod frag;
pub mod http_proxy;
pub mod l3_nat;
pub mod manager;
pub mod redirect;
pub mod relay;
mod sniff;
pub mod socks;
pub mod tproxy;
pub mod tun;
#[cfg(target_os = "linux")]
mod tunloop;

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
}

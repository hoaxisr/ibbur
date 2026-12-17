#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        drop(ibbur_proto::link::parse_proxy_link(s, None));
        drop(ibbur_proto::link::parse_proxy_link(s, Some("chrome")));
    }
});

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ibbur_router::fuzz_api::dns_packet(data));

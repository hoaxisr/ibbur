#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ibbur_inbound::fuzz_api::sniff(data));

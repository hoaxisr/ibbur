#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ibbur_servers::fuzz_api::vless_header(data));

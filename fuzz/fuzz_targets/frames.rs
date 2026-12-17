#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| ibbur_outbound::fuzz_api::frames(data));

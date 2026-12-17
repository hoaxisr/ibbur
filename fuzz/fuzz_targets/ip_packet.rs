#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ibbur_inbound::fuzz_api::packet(data);
    ibbur_outbound::ip_stack::fuzz_inbound_packet(data);
});

#![no_main]

use ibbur_desync::parser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    drop(parser::scan_tls_records(data));
    drop(parser::parse_tls_client_hello(data));
    drop(parser::parse_tls_handshake_client_hello(data));
    drop(parser::parse_tls_client_hello_any(data));
    std::hint::black_box(parser::is_replayable_client_hello(data, 1 << 14));
    drop(parser::parse_http_request(data));
    std::hint::black_box(parser::is_replayable_http_request(data, 1 << 14));
    drop(parser::parse_quic_initial_header(data));
    drop(parser::decrypt_quic_initial(data));
    drop(parser::parse_quic_initial_sni(data));
    if let Ok(s) = std::str::from_utf8(data) {
        drop(parser::parse_split_markers(s));
    }
});

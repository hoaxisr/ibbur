#![no_main]

use ibbur_servers::tg_mtproto::{
    TelegramUserSpec, parse_obfuscated2_frame, validate_fake_tls_client_hello,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = [7u8; 16];
    let users = [TelegramUserSpec {
        id: "u".to_string(),
        secret_key: key,
        allow_mtproto: true,
        allow_web: true,
        max_ips: 0,
    }];
    drop(validate_fake_tls_client_hello(
        data,
        &users,
        0,
        "example.com",
    ));
    if let Some(frame) = data.first_chunk::<64>() {
        drop(parse_obfuscated2_frame(frame, [("u", &key)]));
    }
    drop(ibbur_servers::fp_server::decode_fp_request(data));
    drop(ibbur_servers::tg_web::decode_frame_batch(data, 1 << 16));
});

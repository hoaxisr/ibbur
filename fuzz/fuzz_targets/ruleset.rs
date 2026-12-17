#![no_main]

use ibbur_router::ruleset::RuleSetData;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for format in ["binary", "source"] {
        if let Ok(rs) = RuleSetData::from_bytes("t", format, data) {
            std::hint::black_box(rs.matches(
                Some("a.example.com"),
                Some([10, 0, 0, 1].into()),
                443,
            ));
        }
    }
    drop(RuleSetData::compile_source_json_to_srs(data));
});

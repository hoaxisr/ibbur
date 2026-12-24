pub mod autolist;
pub mod dns;
mod dns_cache;
pub mod fakeip;
mod neighbor;
pub mod router;
pub mod ruleset;

pub use autolist::{
    AUTOLIST_SNAPSHOT_VERSION, AutolistClearResult, AutolistConfig, AutolistEngine,
    AutolistEntryView, AutolistImportReport, AutolistIpEntryView, AutolistMatch, AutolistSnapshot,
    AutolistStats, AutolistStatus, AutolistSuspectView, DpiFailureKind, EntrySource,
    FailureCounters, FailureOutcome, MAX_AUTOLIST_TTL_SECS, SuccessOutcome, is_bogon_ip,
    normalize_and_validate_domain,
};
pub use dns::{DnsServer, LookupOptions, join_ips};
pub use dns_cache::DnsCache;
pub use fakeip::FakeIpPool;
pub use router::{
    MatchContext, ResolveRequest, Resume, RouteAction, RouteDecision, RouteStep, Router, RuleInfo,
    SniffRequest, Sniffer,
};
pub use ruleset::RuleSetData;

#[cfg(fuzzing)]
pub mod fuzz_api {
    pub fn dns_packet(pkt: &[u8]) {
        for qtype in [1, 28, 65] {
            drop(crate::dns::extract_dns_answer_ips(pkt, qtype));
        }
        drop(crate::dns::parse_dns_question(pkt));
        drop(crate::dns::extract_https_rr_ech_configs(pkt));
        drop(crate::dns::truncate_for_udp(pkt, pkt.to_vec()));
        drop(crate::dns::parse_doh3_response(pkt));
        for key in [4, 6] {
            let mut reply = pkt.to_vec();
            crate::dns::drop_address_hint(&mut reply, key);
            let ttl = crate::dns::reply_ttl(&reply);
            crate::dns::set_reply_ttl(&mut reply, ttl);
        }
        for subnet in ["1.2.3.0/24", "2001:db8::/56"] {
            if let Ok(ecs) = crate::dns::parse_edns_client_subnet(subnet) {
                drop(crate::dns::try_inject_edns0_client_subnet(pkt, &ecs));
            }
        }
    }
}

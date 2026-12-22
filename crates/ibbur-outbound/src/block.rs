use ibbur_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: String) -> Self {
        Self { tag }
    }
}

#[derive(Debug)]
pub struct Blocked;

impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("operation not permitted")
    }
}

impl std::error::Error for Blocked {}

impl Outbound for BlockOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Reject"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, anyhow::Result<ProxyStream>> {
        Box::pin(async move { Err(Blocked.into()) })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, anyhow::Result<Box<dyn PacketStream>>> {
        Box::pin(async move { Err(Blocked.into()) })
    }
}

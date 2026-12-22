use anyhow::bail;

use ibbur_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

pub struct BlockOutbound {
    tag: String,
}

impl BlockOutbound {
    pub fn new(tag: String) -> Self {
        Self { tag }
    }
}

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
        Box::pin(async move { bail!("operation not permitted") })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, anyhow::Result<Box<dyn PacketStream>>> {
        Box::pin(async move { bail!("operation not permitted") })
    }
}

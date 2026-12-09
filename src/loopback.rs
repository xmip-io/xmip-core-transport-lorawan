//! Both ends on this machine: the network server on an ephemeral port of
//! loopback with a device's session and its keys, and its far end a device
//! behind a gateway of this crate's own (`forwarder.rs`), which needs no
//! radio, over UDP.

use std::sync::Arc;

use transport::error::{Result, protocol_error};
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport};

use crate::datagram::Eui;
use crate::{BehindGateway, Device, EndDevice, Forwarder, Keys, LorawanTransport};

/// The device a loopback is the network server of.
const LOOPBACK_DEVICE: u32 = 0x2601_1b2c;

/// The session keys of a loopback's device.
pub(crate) const LOOPBACK_KEYS: Keys = Keys {
    nwk_s_key: [0x2b; 16],
    app_s_key: [0x7e; 16],
};

/// The gateway a loopback's far end is behind: the identifier Semtech's
/// packet forwarder ships with, `AA555A0000000000`.
pub(crate) const LOOPBACK_GATEWAY: Eui = [0xaa, 0x55, 0x5a, 0, 0, 0, 0, 0];

impl LorawanTransport {
    /// Both ends on this machine: the network server on an ephemeral port
    /// of loopback with a device's session and its keys, and the loopback
    /// timeout on every wait.
    #[must_use]
    pub fn loopback() -> Self {
        Self::listening_at("127.0.0.1:0", LOOPBACK_DEVICE)
            .keyed(LOOPBACK_KEYS)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Loopback for LorawanTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "a frame names its device by its address alone, which its MIC under the session \
             key vouches for",
        )
    }

    /// The device, behind a gateway pointed at this transport's socket,
    /// which it binds.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        self.gateways.expecting(self.dev_addr);
        let address = self
            .gateways
            .listening()?
            .ok_or_else(|| protocol_error("the gateways' socket is bound nowhere"))?
            .to_string();
        let gateway = Forwarder::pointed_at(&address, LOOPBACK_GATEWAY, self.timeout)?;
        let device = Arc::new(Device::new(self.dev_addr, self.keys()?));
        let device = EndDevice::new(Arc::new(gateway), device).waiting(self.timeout);
        Ok(Box::new(BehindGateway::new(address, device)))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        self.send(address, payload)
    }
}

# xmip-core-transport-lorawan

LoRaWAN transport: the long-range, low-power radio of meters and field sensors, where a node is the network server its gateways point at over Semtech's packet forwarder protocol, version 2, on the User Datagram Protocol (UDP). It carries the medium access control (MAC) frame both ways, confirmed or not. One Stream is what one device sends up or is sent down, a long one in fragments on a port of its own. A Receive Location takes what one device sends up, whole; a Send Location sends a Stream down to it. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## A gateway points at a node

A LoRa gateway forwards what it hears to one network server, and a node is
that server. A Location's address is where the node listens for its
gateways, `lorawan://0.0.0.0:1700`; an address with no port listens on
1700, the port The Things Stack lists for the Semtech packet forwarder and
ChirpStack's gateway bridge listens on, so a gateway set up for either is
pointed at a node by its `server_address` alone. Semtech's packet forwarder
ships `serv_port_up` and `serv_port_down` at 1680, and sx1302_hal's at 1730:
whichever, both name the Location's port.

The protocol is the one Semtech's packet forwarder speaks, version 2:
`PROTOCOL.TXT` in
[Lora-net/packet_forwarder](https://github.com/Lora-net/packet_forwarder/blob/master/PROTOCOL.TXT),
revision 1.4, version 2 since revision 1.3 added `TX_ACK`, and `PROTOCOL.md`
in
[Lora-net/sx1302_hal](https://github.com/Lora-net/sx1302_hal/blob/master/packet_forwarder/PROTOCOL.md),
revision 1.6, the same version. The
packet_forwarder repository says the SX1302 and SX1303 concentrators take
sx1302_hal's forwarder instead.

| Datagram | From | What the node does |
| --- | --- | --- |
| `PUSH_DATA` (0x00) | gateway | answers `PUSH_ACK` (0x01) at once, and keeps each `rxpk` whose cyclic redundancy check (CRC) is good for the device its frame names |
| `PULL_DATA` (0x02) | gateway | answers `PULL_ACK` (0x04); where it came from is the way down to that gateway |
| `PULL_RESP` (0x03) | node | a `txpk` the gateway is to send, which it answers `TX_ACK` (0x05); a send it refused, `TOO_LATE` and the rest, fails naming why |

`datagram.rs` reads and writes the six, and `packet.rs` the `rxpk`, `txpk`
and `txpk_ack` JavaScript Object Notation (JSON) they carry, the physical layer's (PHY) payload in base 64; both ends are
written once there. The Locations of a node naming one address share its one
socket, and a Receive and a Send Location of one device its session, its
counters and its fragments (`gateways.rs`, `server.rs`, through
`transport::sharing`). A gateway that asks for downlinks from a new address,
a packet forwarder started again, is sent again what it had not answered,
the new way.

**A Receive Location** takes what one device sends up, whole; its socket is
bound as the node starts. The origin names the gateway that heard the device
last and the device: `lorawan://aa555a0000000000/26011b2c?port=1&fcnt=0`.
The same frame heard by a second gateway is taken once. **A Send Location**
sends a Stream down at once, through the gateway that heard the device last,
on its `frequency` at its `data_rate` — EU868's second receive window,
869.525 MHz at SF12BW125, unless it says — where a Class C device listens
between its uplinks. A Send Location alone binds the socket as it first
sends, and waits for the gateway's next `PULL_DATA`, within its
`keepalive_interval`, 10 s as Semtech ships it.

A frame a real device sends is opened whole: a frame with no FRMPayload
carries no port, its frame options, MAC commands, are skipped under the
message integrity code (MIC) that covers them, and a payload on port 0 is
under the network session key.

## The far end

A device behind a gateway (`device.rs`): the gateway is this crate's own
packet forwarder (`forwarder.rs`), which forwards each frame its device
sends in a `PUSH_DATA`, asks for downlinks each keepalive and hands each
`PULL_RESP` to the device at once, answered `TX_ACK`, whatever moment its
`tmst` names; the device is written with the frame, the keys and the
fragments the node's side is written with. `LorawanTransport::loopback()`
stands both ends on this machine over UDP, and the estate's service test
points one at a node in a process of its own
(`.src/test/service/far_ends/gateway.rs`).

## Acknowledgement

A confirmed frame up is answered in the device's first receive window: a
frame with the ACK bit, through the gateway that heard it, timed one second
after it ended on that gateway's clock (`RECEIVE_DELAY1`), on its channel and
at its data rate. The window does not wait for the receive cycle to end, so
acceptance of an uplink is at-most-once.

A confirmed Stream down is one whose last frame is confirmed, and its Send
Location waits for the device's acknowledgement in its next frame up; what
that frame carries is kept for a receive. On the device's side, a confirmed
frame down is acknowledged after the whole receive cycle: on Accepted the
device's next frame up carries its ACK bit; on Failed it does not, and the
network server sends the frame again. LoRaWAN has no negative
acknowledgement, the ACK bit is the only answer (LoRaWAN L2 1.0.4, section
4.3.1.2), so nothing tells a network server not to send again: on Refused
the ACK bit rides up too, the frame taken and not sent again, and the
refusal is what the runtime audited. An unconfirmed frame down asks for no
ACK, so acceptance is at-most-once there. The ACK rides on the next frame up
the device sends, as LoRaWAN has it: no frame is sent up only to carry it.

## Security

- **The wire.** LoRaWAN's own, both sides: each frame's FRMPayload encrypted by the Advanced Encryption Standard (AES-128) under the application session key, or the network session key on port 0, and the frame's MIC, a cipher-based message authentication code (CMAC) over AES-128 under the network session key, checked in constant time. AES-128 and its CMAC are RustCrypto's `aes` and `cmac` crates, constant-time, the `aes` the estate's SSH and Kerberos take too. The packet forwarder protocol between a gateway and the node is plain UDP.
- **What it presents.** The device's session keys, activated by personalization: the Location's own `secret`, a `password` secret holding 64 hexadecimal digits, the network session key's 32 and then the application session key's, as a network server shows them, read as each Stream is sent and as each receive opens its first frame. It declares no frame (`Configured::FRAMES` is empty): the keys are the device's session, not an identity Xmip presents to a Party, so a Party named on its Send Port or Send Port Group is passed over (ADR-0019 clause 3). The device's address is the `dev_addr` setting.
- **Not spoken yet.** Joining over the air (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `lorawan`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `dev_addr` | both | required | the device address the network gave the session |
| `confirmed` | send | optional | whether each Stream down waits for the device's acknowledgement |
| `frequency` | send | 869525000 | the downlink's frequency, in hertz |
| `data_rate` | send | `SF12BW125` | the downlink's spreading factor and bandwidth |
| `timeout` | both | 5 s | the wait for an uplink, or for a gateway's answers |

The declaration also holds `DEFAULT_TIMEOUT`, `PORT`, the port an address that names none listens on, and the downlink defaults and data rates, and the code reads them from there. It is the same wherever it is built, a box with no gateway in reach included.

## Not built yet

- A Class A device, which listens only just after its own uplink, is not reached (open problem 219).
- LoRa Basics Station, Semtech's newer forwarder, which speaks another protocol, over WebSocket.
- Answering a MAC command.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

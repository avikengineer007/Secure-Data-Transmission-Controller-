"""Stage 2 tests: Simulator and Noise_XX mutual-auth handshake."""

import pytest

from sdtc.identity import DeviceIdentity, TrustStore
from sdtc.noise_xx import HandshakeError, NoiseXXHandshake
from sdtc.simulator import LinkConfig, SimulatedLink


def _run_handshake(node_id: DeviceIdentity, gw_id: DeviceIdentity, gw_store: TrustStore, link: SimulatedLink):
    init = NoiseXXHandshake(initiator=True, static_priv=node_id.private_key)
    resp = NoiseXXHandshake(initiator=False, static_priv=gw_id.private_key)

    # -> e
    m1 = init.write_message(b"hello")
    link.send("A_to_B", m1)
    p1 = resp.read_message(link.recv("A_to_B"))
    assert p1 == b"hello"

    # <- e, ee, s, es
    m2 = resp.write_message(b"ack")
    link.send("B_to_A", m2)
    p2 = init.read_message(link.recv("B_to_A"))
    assert p2 == b"ack"

    # -> s, se
    m3 = init.write_message(b"auth")
    link.send("A_to_B", m3)
    p3 = resp.read_message(link.recv("A_to_B"))
    assert p3 == b"auth"

    assert init.complete and resp.complete
    assert init.send_key == resp.recv_key
    assert init.recv_key == resp.send_key
    assert init.handshake_hash == resp.handshake_hash
    assert resp.rs == node_id.public_bytes
    assert init.rs == gw_id.public_bytes
    assert gw_store.is_trusted(resp.rs)
    return init, resp


def test_noise_xx_mutual_auth_and_forward_secrecy():
    node = DeviceIdentity.generate("esp32-01")
    gw = DeviceIdentity.generate("gateway-01")
    store = TrustStore()
    store.enroll("esp32-01", node.public_bytes)

    link = SimulatedLink(LinkConfig(mtu=222))
    init1, resp1 = _run_handshake(node, gw, store, link)
    init2, resp2 = _run_handshake(node, gw, store, link)

    # Forward secrecy: fresh ephemeral keys produce different session keys
    assert init1.send_key != init2.send_key
    assert init1.recv_key != init2.recv_key


def test_unenrolled_device_rejected():
    rogue = DeviceIdentity.generate("rogue-99")
    gw = DeviceIdentity.generate("gateway-01")
    store = TrustStore()  # rogue NOT enrolled

    init = NoiseXXHandshake(initiator=True, static_priv=rogue.private_key)
    resp = NoiseXXHandshake(initiator=False, static_priv=gw.private_key)

    resp.read_message(init.write_message())
    init.read_message(resp.write_message())
    resp.read_message(init.write_message())

    assert not store.is_trusted(resp.rs)


def test_mitm_tampering_fails_closed():
    node = DeviceIdentity.generate("esp32-01")
    gw = DeviceIdentity.generate("gateway-01")
    init = NoiseXXHandshake(initiator=True, static_priv=node.private_key)
    resp = NoiseXXHandshake(initiator=False, static_priv=gw.private_key)

    resp.read_message(init.write_message())
    m2 = bytearray(resp.write_message())
    m2[-1] ^= 0x01  # Tamper with encrypted static key / payload

    with pytest.raises(HandshakeError):
        init.read_message(bytes(m2))

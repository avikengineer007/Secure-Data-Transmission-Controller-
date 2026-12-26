"""Stage 6: Attack tests, Hypothesis protocol fuzzing, and no-secrets-in-logs verification."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sdtc.channel import ReplayError, SecureChannel, SecurityError
from sdtc.controller import AdaptiveController, Priority
from sdtc.dashboard import DashboardState
from sdtc.identity import DeviceIdentity, TrustStore
from sdtc.noise_xx import HandshakeError, NoiseXXHandshake


def _setup_pair():
    node = DeviceIdentity.generate("esp32-01")
    gw = DeviceIdentity.generate("gw-01")
    store = TrustStore()
    store.enroll("esp32-01", node.public_bytes)
    init = NoiseXXHandshake(True, node.private_key)
    resp = NoiseXXHandshake(False, gw.private_key)
    resp.read_message(init.write_message())
    init.read_message(resp.write_message())
    resp.read_message(init.write_message())
    ch_a = SecureChannel(init.send_key, init.recv_key, boot_id=1)
    ch_b = SecureChannel(resp.send_key, resp.recv_key, boot_id=1)
    return node, gw, store, ch_a, ch_b


def test_attack_revoked_stolen_device():
    node, _, store, ch_a, ch_b = _setup_pair()
    assert store.is_trusted(node.public_bytes)
    store.revoke(node.public_bytes)
    assert not store.is_trusted(node.public_bytes)
    ch_a.close()
    ch_b.close()
    with pytest.raises(SecurityError):
        ch_a.encrypt(b"stolen-device-data")


def test_attack_flooding_junk_packets():
    _, _, _, _, ch_b = _setup_pair()
    dash = DashboardState()
    for i in range(200):
        try:
            ch_b.decrypt(b"\x01\x00\x00\x00\x01" + bytes([i % 256]) * 32)
        except SecurityError:
            dash.packets_dropped_security += 1
    assert dash.packets_dropped_security == 200


def test_dashboard_no_secrets_in_logs():
    dash = DashboardState()
    dash.log("Handshake ok; private_key=deadbeef1234 send_key=cafebabe")
    assert "deadbeef1234" not in dash.events[0]
    assert "cafebabe" not in dash.events[0]
    assert "[REDACTED]" in dash.events[0]


@given(st.binary(min_size=0, max_size=300))
@settings(max_examples=100)
def test_fuzz_handshake_read_message(data: bytes):
    gw = DeviceIdentity.generate("gw-fuzz")
    resp = NoiseXXHandshake(False, gw.private_key)
    try:
        resp.read_message(data)
    except HandshakeError:
        pass


@given(st.binary(min_size=0, max_size=300))
@settings(max_examples=100)
def test_fuzz_channel_decrypt(data: bytes):
    _, _, _, _, ch_b = _setup_pair()
    try:
        ch_b.decrypt(data)
    except SecurityError:
        pass

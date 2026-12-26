"""Stage 3 tests: SecureChannel AEAD, nonces, replay protection, rekeying, fail-closed."""

import pytest

from sdtc.channel import (
    FLAG_DATA,
    FLAG_REKEY,
    ChannelClosedError,
    ReplayError,
    SecureChannel,
    SecurityError,
)
from sdtc.identity import DeviceIdentity
from sdtc.noise_xx import NoiseXXHandshake


def _make_channels(boot_a: int = 1, boot_b: int = 1):
    node = DeviceIdentity.generate("esp32-01")
    gw = DeviceIdentity.generate("gw-01")
    init = NoiseXXHandshake(True, node.private_key)
    resp = NoiseXXHandshake(False, gw.private_key)
    resp.read_message(init.write_message())
    init.read_message(resp.write_message())
    resp.read_message(init.write_message())
    ch_a = SecureChannel(init.send_key, init.recv_key, boot_id=boot_a, rekey_after_packets=5)
    ch_b = SecureChannel(resp.send_key, resp.recv_key, boot_id=boot_b, rekey_after_packets=5)
    return ch_a, ch_b


def test_encrypt_decrypt_and_tamper_fails_closed():
    ch_a, ch_b = _make_channels()
    pkt = ch_a.encrypt(b"temp=23.5C")
    flags, pt = ch_b.decrypt(pkt)
    assert flags == FLAG_DATA
    assert pt == b"temp=23.5C"

    bad = bytearray(pkt)
    bad[-1] ^= 0x01
    with pytest.raises(SecurityError):
        ch_b.decrypt(bytes(bad))


def test_replay_protection_sliding_window():
    ch_a, ch_b = _make_channels()
    pkts = [ch_a.encrypt(f"msg-{i}".encode()) for i in range(5)]

    # Deliver out of order: 0, 2, 1, 4, 3
    for idx in [0, 2, 1, 4, 3]:
        _, pt = ch_b.decrypt(pkts[idx])
        assert pt == f"msg-{idx}".encode()

    # Replay packet 2 -> must fail
    with pytest.raises(ReplayError):
        ch_b.decrypt(pkts[2])


def test_automatic_rekey_and_reboot_during_rekey():
    ch_a, ch_b = _make_channels(boot_a=1)
    for i in range(5):
        ch_b.decrypt(ch_a.encrypt(f"p{i}".encode()))

    assert ch_a.needs_rekey()
    rekey_pkt = ch_a.rekey_send()
    flags, _ = ch_b.decrypt(rekey_pkt)
    assert flags == FLAG_REKEY

    # Post-rekey traffic works
    _, pt = ch_b.decrypt(ch_a.encrypt(b"after-rekey"))
    assert pt == b"after-rekey"

    # Simulate reboot during rekey: new handshake + incremented boot_id
    ch_a2, ch_b2 = _make_channels(boot_a=2)
    _, pt2 = ch_b2.decrypt(ch_a2.encrypt(b"after-reboot"))
    assert pt2 == b"after-reboot"


def test_fail_closed_on_close_or_revocation():
    ch_a, _ = _make_channels()
    ch_a.close()
    with pytest.raises(ChannelClosedError):
        ch_a.encrypt(b"never-plaintext")

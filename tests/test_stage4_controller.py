"""Stage 4 tests: Priority queues, fragmentation, ARQ retransmission, adaptive MTU/rate."""

from sdtc.channel import SecureChannel
from sdtc.controller import AdaptiveController, Priority
from sdtc.identity import DeviceIdentity
from sdtc.noise_xx import NoiseXXHandshake
from sdtc.simulator import LinkConfig, SimulatedLink


def _make_controllers(mtu: int = 222):
    node = DeviceIdentity.generate("esp32-01")
    gw = DeviceIdentity.generate("gw-01")
    init = NoiseXXHandshake(True, node.private_key)
    resp = NoiseXXHandshake(False, gw.private_key)
    resp.read_message(init.write_message())
    init.read_message(resp.write_message())
    resp.read_message(init.write_message())

    ch_a = SecureChannel(init.send_key, init.recv_key, boot_id=1)
    ch_b = SecureChannel(resp.send_key, resp.recv_key, boot_id=1)
    ctrl_a = AdaptiveController(ch_a, link_mtu=mtu, ack_timeout_s=0.01, max_retries=6)
    ctrl_b = AdaptiveController(ch_b, link_mtu=mtu, ack_timeout_s=0.01, max_retries=6)
    return ctrl_a, ctrl_b


def test_priority_ordering_and_fragmentation():
    ctrl_a, ctrl_b = _make_controllers(mtu=100)
    ctrl_a.enqueue(b"low-prio", Priority.LOW)
    ctrl_a.enqueue(b"HIGH-ALERT", Priority.HIGH)
    # Large payload requiring fragmentation
    large_payload = b"X" * 180
    ctrl_a.enqueue(large_payload, Priority.MEDIUM)

    pkts = ctrl_a.poll_outgoing(now=0.0)
    assert len(pkts) >= 4
    for p in pkts:
        ack = ctrl_b.receive_packet(p)
        if ack:
            ctrl_a.receive_packet(ack)

    # HIGH priority arrived first
    assert ctrl_b.delivered_messages[0] == b"HIGH-ALERT"
    assert large_payload in ctrl_b.delivered_messages
    assert b"low-prio" in ctrl_b.delivered_messages


def test_arq_retransmission_and_adaptive_backoff_under_loss():
    ctrl_a, ctrl_b = _make_controllers(mtu=222)
    link = SimulatedLink(LinkConfig(loss_rate=0.35, mtu=222, seed=42))

    ctrl_a.enqueue(b"reliable-telemetry-payload", Priority.HIGH)
    t = 0.0
    for _ in range(15):
        for pkt in ctrl_a.poll_outgoing(now=t):
            link.send("A_to_B", pkt)
        for pkt in link.drain("A_to_B"):
            ack = ctrl_b.receive_packet(pkt)
            if ack:
                link.send("B_to_A", ack)
        for ack_pkt in link.drain("B_to_A"):
            ctrl_a.receive_packet(ack_pkt)
        t += 0.05
        if b"reliable-telemetry-payload" in ctrl_b.delivered_messages:
            break

    assert b"reliable-telemetry-payload" in ctrl_b.delivered_messages

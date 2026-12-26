"""Benchmark SDTC (Noise_XX + ChaCha20-Poly1305 + Controller) vs Unprotected Baseline."""

import time
import tracemalloc

from sdtc.channel import OVERHEAD_BYTES, SecureChannel
from sdtc.controller import AdaptiveController, Priority
from sdtc.identity import DeviceIdentity
from sdtc.noise_xx import NoiseXXHandshake
from sdtc.simulator import LinkConfig, SimulatedLink


def main() -> None:
    # 1. Handshake time
    node = DeviceIdentity.generate("esp32-bench")
    gw = DeviceIdentity.generate("gw-bench")
    t0 = time.perf_counter()
    for _ in range(20):
        init = NoiseXXHandshake(True, node.private_key)
        resp = NoiseXXHandshake(False, gw.private_key)
        resp.read_message(init.write_message())
        init.read_message(resp.write_message())
        resp.read_message(init.write_message())
    hs_ms = ((time.perf_counter() - t0) / 20.0) * 1000.0

    # 2. Throughput, latency, overhead, memory (SDTC vs Baseline)
    payload = b"T=24.1C;H=55%;V=3.31V;" * 4  # 92 bytes
    n_msgs = 500

    # Baseline (unprotected)
    link_base = SimulatedLink(LinkConfig(loss_rate=0.0, mtu=222))
    tracemalloc.start()
    t_b0 = time.perf_counter()
    for _ in range(n_msgs):
        link_base.send("A_to_B", payload)
        _ = link_base.recv("A_to_B")
    t_b1 = time.perf_counter()
    _, peak_base = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # SDTC Protected
    ch_a = SecureChannel(init.send_key, init.recv_key, boot_id=1)
    ch_b = SecureChannel(resp.send_key, resp.recv_key, boot_id=1)
    ctrl_a = AdaptiveController(ch_a, link_mtu=222)
    ctrl_b = AdaptiveController(ch_b, link_mtu=222)
    link_sec = SimulatedLink(LinkConfig(loss_rate=0.0, mtu=222))

    tracemalloc.start()
    t_s0 = time.perf_counter()
    for _ in range(n_msgs):
        ctrl_a.enqueue(payload, Priority.MEDIUM)
        for pkt in ctrl_a.poll_outgoing():
            link_sec.send("A_to_B", pkt)
        for pkt in link_sec.drain("A_to_B"):
            ack = ctrl_b.receive_packet(pkt)
            if ack:
                link_sec.send("B_to_A", ack)
        for ack_pkt in link_sec.drain("B_to_A"):
            ctrl_a.receive_packet(ack_pkt)
    t_s1 = time.perf_counter()
    _, peak_sec = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    base_s = t_b1 - t_b0
    sec_s = t_s1 - t_s0
    print(f"Handshake Time (Noise_XX): {hs_ms:.3f} ms")
    print(f"Baseline: {n_msgs} msgs in {base_s*1000:.2f} ms | Goodput: {(n_msgs*len(payload))/base_s/1024:.1f} KB/s | Peak Mem: {peak_base/1024:.1f} KB")
    print(f"SDTC:     {n_msgs} msgs in {sec_s*1000:.2f} ms | Goodput: {(n_msgs*len(payload))/sec_s/1024:.1f} KB/s | Peak Mem: {peak_sec/1024:.1f} KB")
    print(f"Packet Overhead: {OVERHEAD_BYTES} B (crypto) + 5 B (controller) = {OVERHEAD_BYTES + 5} B/pkt")


if __name__ == "__main__":
    main()

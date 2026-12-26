"""Unreliable link simulator for testing without ESP32/LoRa hardware."""

from __future__ import annotations

import random
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, List, Optional, Tuple


@dataclass
class LinkConfig:
    loss_rate: float = 0.0
    reorder_rate: float = 0.0
    duplicate_rate: float = 0.0
    corrupt_rate: float = 0.0
    mtu: int = 222  # LoRa-like default MTU
    base_latency_ms: float = 5.0
    jitter_ms: float = 2.0
    seed: Optional[int] = None


@dataclass
class LinkStats:
    sent_packets: int = 0
    delivered_packets: int = 0
    dropped_packets: int = 0
    corrupted_packets: int = 0
    reordered_packets: int = 0
    duplicated_packets: int = 0
    mtu_dropped: int = 0
    bytes_sent: int = 0


class SimulatedLink:
    """Bidirectional unreliable link between two endpoints (A <-> B)."""

    def __init__(self, config: Optional[LinkConfig] = None) -> None:
        self.config = config or LinkConfig()
        self.rng = random.Random(self.config.seed)
        self.queues: dict[str, Deque[bytes]] = {"A_to_B": deque(), "B_to_A": deque()}
        self.stats = LinkStats()
        self.interceptor: Optional[Callable[[str, bytes], Optional[bytes]]] = None

    def send(self, direction: str, data: bytes) -> None:
        """Send a packet in direction 'A_to_B' or 'B_to_A'."""
        self.stats.sent_packets += 1
        self.stats.bytes_sent += len(data)

        if len(data) > self.config.mtu:
            self.stats.mtu_dropped += 1
            self.stats.dropped_packets += 1
            return

        if self.interceptor is not None:
            modified = self.interceptor(direction, data)
            if modified is None:
                self.stats.dropped_packets += 1
                return
            data = modified

        if self.rng.random() < self.config.loss_rate:
            self.stats.dropped_packets += 1
            return

        if self.rng.random() < self.config.corrupt_rate and len(data) > 0:
            idx = self.rng.randrange(len(data))
            corrupted = bytearray(data)
            corrupted[idx] ^= 0xFF
            data = bytes(corrupted)
            self.stats.corrupted_packets += 1

        q = self.queues[direction]
        if self.rng.random() < self.config.reorder_rate and len(q) > 0:
            q.appendleft(data)
            self.stats.reordered_packets += 1
        else:
            q.append(data)

        if self.rng.random() < self.config.duplicate_rate:
            q.append(data)
            self.stats.duplicated_packets += 1

    def recv(self, direction: str) -> Optional[bytes]:
        q = self.queues[direction]
        if not q:
            return None
        self.stats.delivered_packets += 1
        return q.popleft()

    def drain(self, direction: str) -> List[bytes]:
        out: List[bytes] = []
        while True:
            pkt = self.recv(direction)
            if pkt is None:
                break
            out.append(pkt)
        return out

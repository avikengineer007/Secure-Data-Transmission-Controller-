"""Stage 4: Reliability (Priority Queues, ACK/ARQ, Fragmentation) & Adaptive Control."""

from __future__ import annotations

import heapq
import struct
import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, List, Optional, Tuple

from sdtc.channel import FLAG_DATA, OVERHEAD_BYTES, SecureChannel, SecurityError

CTRL_HDR_FMT = "!BHBB"  # 1B type, 2B msg_id, 1B frag_idx, 1B total_frags (5 bytes)
CTRL_HDR_SIZE = struct.calcsize(CTRL_HDR_FMT)
MSG_DATA = 0x01
MSG_ACK = 0x02


class Priority(IntEnum):
    HIGH = 0
    MEDIUM = 1
    LOW = 2


@dataclass(order=True)
class QueuedFragment:
    priority: int
    seq_order: int
    msg_id: int = field(compare=False)
    frag_idx: int = field(compare=False)
    total_frags: int = field(compare=False)
    payload: bytes = field(compare=False)


@dataclass
class InFlightFragment:
    frag: QueuedFragment
    wire_packet: bytes
    sent_at: float
    retries: int = 0


class AdaptiveController:
    """
    Sits above SecureChannel. Provides priority queuing, fragmentation/reassembly,
    ACK/ARQ retransmission, and adaptive MTU/rate control without weakening security.
    """

    def __init__(
        self,
        channel: SecureChannel,
        link_mtu: int = 222,
        min_frag_size: int = 48,
        initial_rate_pps: float = 50.0,
        ack_timeout_s: float = 0.05,
        max_retries: int = 5,
    ) -> None:
        self.channel = channel
        self.link_mtu = link_mtu
        self.max_frag_size = max(min_frag_size, link_mtu - OVERHEAD_BYTES - CTRL_HDR_SIZE)
        self.min_frag_size = min_frag_size
        self.current_frag_size = self.max_frag_size
        self.send_rate_pps = initial_rate_pps
        self.min_rate_pps = 5.0
        self.max_rate_pps = 200.0
        self.ack_timeout_s = ack_timeout_s
        self.max_retries = max_retries

        self._tx_queue: List[QueuedFragment] = []
        self._seq_order = 0
        self._next_msg_id = 1
        self._in_flight: Dict[Tuple[int, int], InFlightFragment] = {}
        self._reassembly: Dict[int, Dict[int, bytes]] = {}
        self._reassembly_totals: Dict[int, int] = {}

        # Metrics
        self.acks_received = 0
        self.retransmissions = 0
        self.dropped_after_retries = 0
        self.delivered_messages: List[bytes] = []

    def enqueue(self, payload: bytes, priority: Priority = Priority.MEDIUM) -> int:
        """Fragment payload according to current_frag_size and push to priority queue."""
        msg_id = self._next_msg_id
        self._next_msg_id = (self._next_msg_id + 1) & 0xFFFF
        frag_size = self.current_frag_size
        chunks = [payload[i : i + frag_size] for i in range(0, max(1, len(payload)), frag_size)]
        total = len(chunks)
        for idx, chunk in enumerate(chunks):
            self._seq_order += 1
            heapq.heappush(
                self._tx_queue,
                QueuedFragment(
                    priority=int(priority),
                    seq_order=self._seq_order,
                    msg_id=msg_id,
                    frag_idx=idx,
                    total_frags=total,
                    payload=chunk,
                ),
            )
        return msg_id

    def _adapt_on_ack(self) -> None:
        """Additive increase on clean delivery."""
        self.send_rate_pps = min(self.max_rate_pps, self.send_rate_pps + 2.0)
        self.current_frag_size = min(self.max_frag_size, self.current_frag_size + 8)

    def _adapt_on_loss(self) -> None:
        """Multiplicative decrease on timeout/loss; never touches crypto parameters."""
        self.send_rate_pps = max(self.min_rate_pps, self.send_rate_pps * 0.7)
        self.current_frag_size = max(self.min_frag_size, int(self.current_frag_size * 0.75))

    def poll_outgoing(self, now: Optional[float] = None) -> List[bytes]:
        """Return encrypted packets ready to transmit (retransmissions + queued)."""
        now = now if now is not None else time.monotonic()
        out: List[bytes] = []

        # 1. Check retransmissions
        expired: List[Tuple[int, int]] = []
        for key, inflight in list(self._in_flight.items()):
            backoff = self.ack_timeout_s * (2 ** inflight.retries)
            if (now - inflight.sent_at) >= backoff:
                if inflight.retries >= self.max_retries:
                    expired.append(key)
                    self.dropped_after_retries += 1
                else:
                    inflight.retries += 1
                    inflight.sent_at = now
                    self.retransmissions += 1
                    self._adapt_on_loss()
                    # Re-encrypt with fresh nonce for replay safety
                    hdr = struct.pack(
                        CTRL_HDR_FMT,
                        MSG_DATA,
                        inflight.frag.msg_id,
                        inflight.frag.frag_idx,
                        inflight.frag.total_frags,
                    )
                    pkt = self.channel.encrypt(hdr + inflight.frag.payload, flags=FLAG_DATA)
                    inflight.wire_packet = pkt
                    out.append(pkt)
        for k in expired:
            del self._in_flight[k]

        # 2. Send new queued fragments
        while self._tx_queue:
            frag = heapq.heappop(self._tx_queue)
            hdr = struct.pack(CTRL_HDR_FMT, MSG_DATA, frag.msg_id, frag.frag_idx, frag.total_frags)
            pkt = self.channel.encrypt(hdr + frag.payload, flags=FLAG_DATA)
            self._in_flight[(frag.msg_id, frag.frag_idx)] = InFlightFragment(
                frag=frag, wire_packet=pkt, sent_at=now
            )
            out.append(pkt)

        return out

    def receive_packet(self, wire_packet: bytes) -> Optional[bytes]:
        """Decrypt packet, process ACK or reassemble DATA, and return ACK wire packet if DATA."""
        flags, inner = self.channel.decrypt(wire_packet)
        if flags != FLAG_DATA or len(inner) < CTRL_HDR_SIZE:
            return None

        msg_type, msg_id, frag_idx, total_frags = struct.unpack(CTRL_HDR_FMT, inner[:CTRL_HDR_SIZE])
        body = inner[CTRL_HDR_SIZE:]

        if msg_type == MSG_ACK:
            if (msg_id, frag_idx) in self._in_flight:
                del self._in_flight[(msg_id, frag_idx)]
                self.acks_received += 1
                self._adapt_on_ack()
            return None

        if msg_type == MSG_DATA:
            buf = self._reassembly.setdefault(msg_id, {})
            buf[frag_idx] = body
            self._reassembly_totals[msg_id] = total_frags
            if len(buf) == total_frags:
                full = b"".join(buf[i] for i in range(total_frags))
                self.delivered_messages.append(full)
                del self._reassembly[msg_id]
                del self._reassembly_totals[msg_id]
            ack_inner = struct.pack(CTRL_HDR_FMT, MSG_ACK, msg_id, frag_idx, total_frags)
            return self.channel.encrypt(ack_inner, flags=FLAG_DATA)

        raise SecurityError(f"Unknown controller msg_type: {msg_type}")

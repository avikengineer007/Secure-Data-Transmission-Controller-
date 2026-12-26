"""Stage 3: Secure Data Channel with AEAD, unique nonces, replay protection, and rekeying."""

from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HEADER_FMT = "!BIQ"  # 1B flags, 4B boot_id, 8B seq_num (13 bytes)
HEADER_SIZE = struct.calcsize(HEADER_FMT)
TAG_SIZE = 16
OVERHEAD_BYTES = HEADER_SIZE + TAG_SIZE  # 29 bytes

FLAG_DATA = 0x01
FLAG_REKEY = 0x02


class SecurityError(Exception):
    """Base exception for fail-closed security violations."""


class ReplayError(SecurityError):
    """Raised when a replayed or out-of-window packet is detected."""


class ChannelClosedError(SecurityError):
    """Raised when operating on a closed or revoked channel."""


def _derive_rekey(key: bytes, epoch: int) -> bytes:
    """Derive next-epoch 32-byte key using HMAC-SHA256."""
    return hmac.new(key, b"sdtc-rekey-" + epoch.to_bytes(4, "big"), hashlib.sha256).digest()


@dataclass
class ReplayWindow:
    """64-packet sliding-window replay filter."""

    window_size: int = 64
    max_seq: int = -1
    bitmap: int = 0

    def check_and_update(self, seq: int) -> bool:
        """Return True if seq is fresh and update window; False if replayed/too old."""
        if seq < 0:
            return False
        if self.max_seq == -1:
            self.max_seq = seq
            self.bitmap = 1
            return True
        if seq > self.max_seq:
            shift = seq - self.max_seq
            if shift >= self.window_size:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.window_size) - 1)
            self.max_seq = seq
            return True
        diff = self.max_seq - seq
        if diff >= self.window_size:
            return False
        mask = 1 << diff
        if self.bitmap & mask:
            return False
        self.bitmap |= mask
        return True


class SecureChannel:
    """Authenticated, encrypted, replay-protected channel with automatic rekeying."""

    def __init__(
        self,
        send_key: bytes,
        recv_key: bytes,
        boot_id: int,
        rekey_after_packets: int = 1000,
        rekey_after_seconds: float = 3600.0,
    ) -> None:
        self._send_key = send_key
        self._recv_key = recv_key
        self.boot_id = boot_id & 0xFFFFFFFF
        self.send_seq = 0
        self.send_epoch = 0
        self.recv_epoch = 0
        self.rekey_after_packets = rekey_after_packets
        self.rekey_after_seconds = rekey_after_seconds
        self.last_rekey_time = time.monotonic()
        self.replay_window = ReplayWindow(window_size=64)
        self.closed = False

    def close(self) -> None:
        """Fail closed: zeroize keys and prevent further operations."""
        self._send_key = b"\x00" * 32
        self._recv_key = b"\x00" * 32
        self.closed = True

    def _build_nonce(self, boot_id: int, seq: int) -> bytes:
        return struct.pack("!IQ", boot_id & 0xFFFFFFFF, seq)

    def needs_rekey(self) -> bool:
        return (
            self.send_seq > 0 and self.send_seq % self.rekey_after_packets == 0
        ) or ((time.monotonic() - self.last_rekey_time) >= self.rekey_after_seconds)

    def rekey_send(self) -> bytes:
        """Advance send key and return a control frame notifying peer."""
        if self.closed:
            raise ChannelClosedError("Channel is closed")
        self.send_epoch += 1
        ctrl = self.encrypt(b"REKEY", flags=FLAG_REKEY)
        self._send_key = _derive_rekey(self._send_key, self.send_epoch)
        self.last_rekey_time = time.monotonic()
        return ctrl

    def encrypt(self, plaintext: bytes, flags: int = FLAG_DATA) -> bytes:
        if self.closed:
            raise ChannelClosedError("Channel is closed")
        seq = self.send_seq
        self.send_seq += 1
        header = struct.pack(HEADER_FMT, flags, self.boot_id, seq)
        nonce = self._build_nonce(self.boot_id, seq)
        ct = ChaCha20Poly1305(self._send_key).encrypt(nonce, plaintext, header)
        return header + ct

    def decrypt(self, packet: bytes) -> Tuple[int, bytes]:
        """Decrypt and authenticate packet. Returns (flags, plaintext). Fails closed."""
        if self.closed:
            raise ChannelClosedError("Channel is closed")
        if len(packet) < OVERHEAD_BYTES:
            raise SecurityError("Packet too short")

        header = packet[:HEADER_SIZE]
        flags, pkt_boot_id, seq = struct.unpack(HEADER_FMT, header)
        ct = packet[HEADER_SIZE:]
        nonce = self._build_nonce(pkt_boot_id, seq)

        try:
            pt = ChaCha20Poly1305(self._recv_key).decrypt(nonce, ct, header)
        except InvalidTag as exc:
            raise SecurityError("AEAD authentication failed") from exc

        if not self.replay_window.check_and_update(seq):
            raise ReplayError(f"Replayed or out-of-window sequence number: {seq}")

        if flags == FLAG_REKEY:
            self.recv_epoch += 1
            self._recv_key = _derive_rekey(self._recv_key, self.recv_epoch)

        return flags, pt

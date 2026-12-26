"""Noise_XX_25519_ChaChaPoly_SHA256 implementation using `cryptography`."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL_NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"


class HandshakeError(Exception):
    """Raised when Noise_XX handshake fails (fail closed)."""


def _hkdf_sha256(chaining_key: bytes, input_key_material: bytes, num_outputs: int = 2) -> Tuple[bytes, ...]:
    """Noise-spec HKDF using HMAC-SHA256."""
    temp_key = hmac.new(chaining_key, input_key_material, hashlib.sha256).digest()
    out1 = hmac.new(temp_key, b"\x01", hashlib.sha256).digest()
    out2 = hmac.new(temp_key, out1 + b"\x02", hashlib.sha256).digest()
    if num_outputs == 2:
        return out1, out2
    out3 = hmac.new(temp_key, out2 + b"\x03", hashlib.sha256).digest()
    return out1, out2, out3


def _nonce_bytes(n: int) -> bytes:
    """Noise-spec 96-bit nonce: 4 zero bytes + 8-byte little-endian counter."""
    return b"\x00\x00\x00\x00" + n.to_bytes(8, "little")


@dataclass
class CipherState:
    key: Optional[bytes] = None
    n: int = 0

    def has_key(self) -> bool:
        return self.key is not None

    def initialize_key(self, key: bytes) -> None:
        self.key = key
        self.n = 0

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.key is None:
            return plaintext
        nonce = _nonce_bytes(self.n)
        ct = ChaCha20Poly1305(self.key).encrypt(nonce, plaintext, ad)
        self.n += 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.key is None:
            return ciphertext
        nonce = _nonce_bytes(self.n)
        pt = ChaCha20Poly1305(self.key).decrypt(nonce, ciphertext, ad)
        self.n += 1
        return pt


class SymmetricState:
    def __init__(self, protocol_name: bytes = PROTOCOL_NAME) -> None:
        if len(protocol_name) <= 32:
            self.h = protocol_name + b"\x00" * (32 - len(protocol_name))
        else:
            self.h = hashlib.sha256(protocol_name).digest()
        self.ck = self.h
        self.cs = CipherState()

    def mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = _hkdf_sha256(self.ck, ikm, 2)
        self.cs.initialize_key(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self.cs.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self.cs.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> Tuple[bytes, bytes]:
        k1, k2 = _hkdf_sha256(self.ck, b"", 2)
        return k1, k2


class NoiseXXHandshake:
    """
    Noise_XX_25519_ChaChaPoly_SHA256:
      -> e
      <- e, ee, s, es
      -> s, se
    """

    def __init__(self, initiator: bool, static_priv: X25519PrivateKey, prologue: bytes = b"") -> None:
        self.initiator = initiator
        self.s = static_priv
        self.e: Optional[X25519PrivateKey] = None
        self.re: Optional[X25519PublicKey] = None
        self.rs: Optional[bytes] = None
        self.ss = SymmetricState(PROTOCOL_NAME)
        self.ss.mix_hash(prologue)
        self.step = 0
        self.complete = False
        self.send_key: Optional[bytes] = None
        self.recv_key: Optional[bytes] = None
        self.handshake_hash: Optional[bytes] = None

    def write_message(self, payload: bytes = b"") -> bytes:
        if self.complete:
            raise HandshakeError("Handshake already complete")

        if self.initiator and self.step == 0:
            # -> e
            self.e = X25519PrivateKey.generate()
            e_pub = self.e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self.ss.mix_hash(e_pub)
            enc_payload = self.ss.encrypt_and_hash(payload)
            self.step = 1
            return e_pub + enc_payload

        if (not self.initiator) and self.step == 1:
            # <- e, ee, s, es
            self.e = X25519PrivateKey.generate()
            e_pub = self.e.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            self.ss.mix_hash(e_pub)
            assert self.re is not None
            self.ss.mix_key(self.e.exchange(self.re))
            s_pub = self.s.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            enc_s = self.ss.encrypt_and_hash(s_pub)
            self.ss.mix_key(self.s.exchange(self.re))
            enc_payload = self.ss.encrypt_and_hash(payload)
            self.step = 2
            return e_pub + enc_s + enc_payload

        if self.initiator and self.step == 2:
            # -> s, se
            s_pub = self.s.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            enc_s = self.ss.encrypt_and_hash(s_pub)
            assert self.re is not None
            self.ss.mix_key(self.s.exchange(self.re))
            enc_payload = self.ss.encrypt_and_hash(payload)
            k1, k2 = self.ss.split()
            self.send_key, self.recv_key = k1, k2
            self.handshake_hash = self.ss.h
            self.complete = True
            self.step = 3
            return enc_s + enc_payload

        raise HandshakeError(f"Invalid write_message state: initiator={self.initiator}, step={self.step}")

    def read_message(self, message: bytes) -> bytes:
        if self.complete:
            raise HandshakeError("Handshake already complete")

        try:
            if (not self.initiator) and self.step == 0:
                # -> e
                if len(message) < 32:
                    raise HandshakeError("Message 1 too short")
                re_bytes, rest = message[:32], message[32:]
                self.re = X25519PublicKey.from_public_bytes(re_bytes)
                self.ss.mix_hash(re_bytes)
                payload = self.ss.decrypt_and_hash(rest)
                self.step = 1
                return payload

            if self.initiator and self.step == 1:
                # <- e, ee, s, es
                if len(message) < 32 + 48:  # 32B e + 32B s + 16B tag
                    raise HandshakeError("Message 2 too short")
                re_bytes = message[:32]
                enc_s = message[32 : 32 + 48]
                rest = message[32 + 48 :]
                self.re = X25519PublicKey.from_public_bytes(re_bytes)
                self.ss.mix_hash(re_bytes)
                assert self.e is not None
                self.ss.mix_key(self.e.exchange(self.re))
                self.rs = self.ss.decrypt_and_hash(enc_s)
                rs_key = X25519PublicKey.from_public_bytes(self.rs)
                self.ss.mix_key(self.e.exchange(rs_key))
                payload = self.ss.decrypt_and_hash(rest)
                self.step = 2
                return payload

            if (not self.initiator) and self.step == 2:
                # -> s, se
                if len(message) < 48:
                    raise HandshakeError("Message 3 too short")
                enc_s, rest = message[:48], message[48:]
                self.rs = self.ss.decrypt_and_hash(enc_s)
                rs_key = X25519PublicKey.from_public_bytes(self.rs)
                assert self.e is not None
                self.ss.mix_key(self.e.exchange(rs_key))
                payload = self.ss.decrypt_and_hash(rest)
                k1, k2 = self.ss.split()
                # Responder receives on k1, sends on k2
                self.recv_key, self.send_key = k1, k2
                self.handshake_hash = self.ss.h
                self.complete = True
                self.step = 3
                return payload
        except (InvalidTag, ValueError) as exc:
            raise HandshakeError(f"Handshake cryptographic failure: {exc}") from exc

        raise HandshakeError(f"Invalid read_message state: initiator={self.initiator}, step={self.step}")

"""Device identity, controlled enrollment, revocation, and reboot-safe NVS state."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Set

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


@dataclass
class DeviceIdentity:
    """Represents a device's long-term X25519 identity and persistent boot counter."""

    device_id: str
    private_key: X25519PrivateKey
    boot_counter: int = 0
    state_path: Optional[Path] = None

    @property
    def public_key(self) -> X25519PublicKey:
        return self.private_key.public_key()

    @property
    def public_bytes(self) -> bytes:
        return self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)

    @classmethod
    def generate(cls, device_id: str, state_path: Optional[Path] = None) -> "DeviceIdentity":
        """Generate a fresh X25519 key pair using OS/hardware CSPRNG."""
        priv = X25519PrivateKey.generate()
        ident = cls(device_id=device_id, private_key=priv, boot_counter=1, state_path=state_path)
        if state_path is not None:
            ident.save()
        return ident

    @classmethod
    def load_or_create(cls, device_id: str, state_path: Path) -> "DeviceIdentity":
        """Load identity from NVS-like JSON file and increment boot_counter, or create new."""
        if state_path.exists():
            data = json.loads(state_path.read_text(encoding="utf-8"))
            priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(data["private_key_hex"]))
            boot_counter = int(data.get("boot_counter", 0)) + 1
            ident = cls(
                device_id=data["device_id"],
                private_key=priv,
                boot_counter=boot_counter,
                state_path=state_path,
            )
            ident.save()
            return ident
        return cls.generate(device_id, state_path=state_path)

    def simulate_reboot(self) -> int:
        """Increment monotonic boot counter (simulating ESP32 NVS reboot persistence)."""
        self.boot_counter += 1
        if self.state_path is not None:
            self.save()
        return self.boot_counter

    def save(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        priv_bytes = self.private_key.private_bytes(
            Encoding.Raw, PrivateFormat.Raw, NoEncryption()
        )
        payload = {
            "device_id": self.device_id,
            "private_key_hex": priv_bytes.hex(),
            "boot_counter": self.boot_counter,
        }
        self.state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


@dataclass
class TrustStore:
    """Gateway allowlist and revocation list for enrolled devices."""

    enrolled: Dict[bytes, str] = field(default_factory=dict)
    revoked: Set[bytes] = field(default_factory=set)

    def enroll(self, device_id: str, public_key_bytes: bytes) -> None:
        """Enroll a device public key. Removes from revoked if re-enrolled explicitly."""
        if len(public_key_bytes) != 32:
            raise ValueError("X25519 public key must be 32 bytes")
        self.enrolled[public_key_bytes] = device_id
        self.revoked.discard(public_key_bytes)

    def revoke(self, public_key_bytes: bytes) -> None:
        """Revoke a device public key (e.g., stolen device)."""
        self.revoked.add(public_key_bytes)

    def is_trusted(self, public_key_bytes: bytes) -> bool:
        """Return True iff the key is enrolled and NOT revoked."""
        return public_key_bytes in self.enrolled and public_key_bytes not in self.revoked

    def get_device_id(self, public_key_bytes: bytes) -> Optional[str]:
        if not self.is_trusted(public_key_bytes):
            return None
        return self.enrolled.get(public_key_bytes)

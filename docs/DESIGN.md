# Secure Data Transmission Controller — System Design (Stage 1)

## 1. System Overview
The **Secure Data Transmission Controller (SDTC)** provides authenticated, encrypted, integrity-protected, and reliable data transport between constrained embedded nodes (**ESP32**) and a **Python Gateway** over untrusted, lossy links (**Wi-Fi/UDP** or **LoRa**), plus a **software simulator** so the entire stack can be tested and fuzzed without hardware.

```
+-------------------+          Untrusted Link          +-------------------+
|   ESP32 Node(s)   | <==============================> |  Python Gateway   |
|-------------------|   (Wi-Fi UDP / LoRa / SimLink)   |-------------------|
| App / Sensor Data |                                  | App / Telemetry   |
| Controller Layer  |  Priority Q, ACK, ARQ, Frag,     | Controller Layer  |
|                   |  Adaptive MTU & Send Rate        |                   |
| Secure Channel    |  Noise_XX + ChaCha20-Poly1305,   | Secure Channel    |
|                   |  64-bit Nonce + Replay Window    |                   |
| Identity / NVS    |  Ed25519/X25519, Boot Counter    | Identity / Store  |
+-------------------+                                  +-------------------+
```

## 2. Identity & Controlled Enrollment
- **Per-Device Key Pair**: Each ESP32 node and the Gateway has a unique long-term **X25519** static key pair (for Noise handshake) and/or **Ed25519** identity key.
- **No Hard-Coded Keys**: Keys are never compiled into firmware or committed to source control.
- **Controlled Enrollment**:
  1. During provisioning (over a trusted local serial/USB link or local setup), the device generates its key pair on-device (using ESP32 hardware TRNG) and outputs its **public key + Device ID**.
  2. An operator explicitly enrolls the device's public key into the Gateway's **Allowlist / Trust Store** (and optionally provisions the Gateway's public key onto the node).
  3. Unenrolled devices are rejected during the handshake (fail closed).

## 3. Handshake & Session Establishment
- **Protocol**: `Noise_XX_25519_ChaChaPoly_SHA256` (see [PROTOCOL_CHOICE.md](PROTOCOL_CHOICE.md)).
- **Properties**:
  - **Mutual Authentication**: Both initiator (Node) and responder (Gateway) prove possession of their static X25519 private keys and verify the peer's static public key against the enrolled trust store.
  - **Forward Secrecy**: Ephemeral X25519 keys (`e`) are generated per session and mixed into the handshake hash (`es`, `se`, `ee`). Compromise of long-term static keys does not compromise past session traffic.
  - **Identity Hiding**: In `Noise_XX`, static keys are encrypted under ephemeral shared secrets before transmission.

## 4. Data Protection, Nonces & Rekeying
- **AEAD Cipher**: **ChaCha20-Poly1305** (RFC 8439) with 256-bit keys and 128-bit authentication tags.
- **Strictly Unique Nonces (Including After Reboot)**:
  - Each session derives separate send/receive keys (`k_send`, `k_recv`).
  - Nonces are 96-bit: `[32-bit epoch/boot_id || 64-bit monotonic_counter]`, or 64-bit little-endian counter padded to 96 bits per Noise spec, combined with **fresh ephemeral keys** on every handshake/reboot.
  - Because every reboot triggers a fresh `Noise_XX` handshake with new ephemeral keys, a new session key is established. Additionally, a **monotonic boot counter** persisted in ESP32 NVS (Non-Volatile Storage) ensures that even if any state were reused, nonces never repeat.
  - If the 64-bit counter approaches exhaustion (or after `REKEY_MAX_MESSAGES` / `REKEY_MAX_SECONDS`), **automatic rekeying** is triggered.
- **Replay Protection**:
  - Receiver maintains a **64-packet sliding-window bitmap** (or 128-packet) keyed by the 64-bit packet sequence number (`nonce`).
  - Packets with `seq <= window_max - WINDOW_SIZE` or already seen in the bitmap are **dropped before decryption** (or rejected after AEAD verification without updating state).
- **Automatic Rekeying**:
  - Triggered by message count threshold (e.g., `2^20` packets or configurable for lab testing, e.g., 100 packets) or time threshold (e.g., 1 hour).
  - Uses Noise `Rekey()` (keyed hash ratcheting) or a fresh `Noise_XX` handshake. If rekey fails or times out, the session **fails closed** and tears down.

## 5. Controller Layer (Reliability & Adaptive Control)
The Controller sits **above** the AEAD encryption layer (or wraps encrypted frames with a minimal authenticated/cleartext routing header) — **adaptation never weakens security**:
- **Priority Queues**: 3 priority levels (`HIGH` = control/alerts, `MEDIUM` = telemetry, `LOW` = bulk/logs). Strict priority scheduling with starvation prevention.
- **Acknowledgements & Retransmission (ARQ)**:
  - Selective/cumulative ACKs for reliable messages.
  - Exponential backoff with jitter and max retry limit (`MAX_RETRIES`).
- **Fragmentation & Reassembly**:
  - Application payloads larger than the current link MTU are split into fragments with `(msg_id, frag_idx, total_frags)` and reassembled at the receiver.
  - **Each fragment is independently encrypted and authenticated** so corrupted/forged fragments are dropped immediately.
- **Adaptive MTU & Send Rate**:
  - Tracks link quality metrics: **RTT**, **packet loss rate (PER)**, and **consecutive timeouts**.
  - On high loss: reduces send rate (AIMD / token bucket) and shrinks fragment size (e.g., from 220B down to 64B on LoRa) to improve delivery probability.
  - On clean link: gradually probes higher rate and larger fragment size up to link MTU.
  - **Security Invariant**: Adaptation only changes *timing* and *plaintext fragment size*; it never disables AEAD, never shrinks tags/nonces, and never skips replay checks.

## 6. Failure Behaviour & Key Revocation
- **Fail Closed**:
  - Any AEAD tag failure, invalid handshake signature/key, unexpected message type, or rekey failure immediately drops the packet/session.
  - **Never fall back to plaintext** under any circumstance.
- **Key Revocation**:
  - Gateway maintains a **Revocation List (CRL)** of revoked `device_id` / static public keys.
  - Revoking a key immediately terminates any active session for that device and blocks future handshakes.

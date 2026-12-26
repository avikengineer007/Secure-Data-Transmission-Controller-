# Threat Model — Secure Data Transmission Controller (Stage 1)

## 1. Assets & Trust Boundaries
- **Assets**:
  - Confidentiality and integrity of sensor/control payloads.
  - Device static private keys (stored in ESP32 NVS / flash, ideally with flash encryption enabled).
  - Session keys (`k_send`, `k_recv`) in RAM.
  - Gateway trust store (enrolled public keys) and revocation list.
- **Trust Boundaries**:
  - **Trusted**: Inside the ESP32 MCU (RAM/NVS) and inside the Python Gateway host.
  - **Untrusted**: The wireless link (Wi-Fi / LoRa / simulated channel), including any intermediate relays or attackers with full packet capture and injection capabilities (Dolev-Yao adversary).

## 2. In-Scope Threats & Mitigations

| Threat | Attack Vector | Mitigation |
| :--- | :--- | :--- |
| **Eavesdropping** | Passive sniffing of Wi-Fi or LoRa frames. | All payloads encrypted with **ChaCha20-Poly1305**; ephemeral X25519 keys provide **forward secrecy**. Static keys are encrypted during `Noise_XX` handshake. |
| **Tampering / Bit-Flipping** | Modifying ciphertext, headers, or fragments in transit. | 128-bit **Poly1305** authentication tag covers ciphertext and associated data (AD). Invalid tags are dropped immediately (fail closed). |
| **Replay Attack** | Re-transmitting previously captured valid encrypted packets (including across reboots). | **64-bit monotonic nonce** + **sliding-window replay filter** per session. Reboot establishes a new session with fresh ephemeral keys. |
| **Man-in-the-Middle (MITM)** | Intercepting handshake and substituting keys. | `Noise_XX` mutual authentication binds both static X25519 keys into the handshake transcript (`h`) and verifies peers against the **enrolled allowlist**. |
| **Device Impersonation** | Rogue node attempting to connect using a spoofed ID. | Enrollment requires operator-approved static public key. Without the corresponding private key, handshake authentication fails. |
| **Stolen Device** | Physical capture of an enrolled ESP32 node. | Operator revokes the device's public key in the Gateway **Revocation List**. Active sessions are terminated and future handshakes are rejected. Past sessions remain protected by forward secrecy (for ephemeral keys not in RAM). |
| **Flooding / DoS** | High-rate junk packets or handshake floods to exhaust CPU/memory. | Rate limiting on handshake initiation, early drop of unauthenticated/out-of-window packets before heavy processing, bounded priority queues, and adaptive rate control. |

## 3. Out-of-Scope Threats
- **Traffic Analysis**: Packet timing, inter-arrival times, and packet sizes (beyond standard padding) are visible to a passive observer.
- **Physical RF Jamming**: Broadband or targeted RF interference on Wi-Fi/LoRa frequencies can deny availability; this is a physical-layer issue.
- **Physical Side-Channel / Fault Injection**: Power analysis (DPA), EM probing, or voltage/clock glitching against an unshielded ESP32.
- **Compromised Gateway Host**: If the Python Gateway OS/host is compromised, all active session keys and the trust store are exposed.

# Protocol Choice & Justification (Stage 1)

## 1. Candidates Evaluated
1. **TLS 1.3 (over TCP)**
2. **DTLS 1.3 (over UDP / datagrams)**
3. **Noise Protocol Framework (`Noise_XX_25519_ChaChaPoly_SHA256`)**

## 2. Comparison Against Hardware, Link & Library Constraints

| Criterion | TLS 1.3 | DTLS 1.3 | Noise (`Noise_XX_25519_ChaChaPoly_SHA256`) |
| :--- | :--- | :--- | :--- |
| **Transport** | Requires TCP (heavyweight, head-of-line blocking). | Datagram-based (UDP). | Transport-agnostic (works over UDP, LoRa, raw frames). |
| **LoRa MTU (~222–255 B)** | Poor fit; large X.509 cert chains & TCP overhead. | Large handshake flight sizes; X.509 certs require heavy fragmentation. | **Excellent fit**: 3-message handshake, raw 32-byte X25519 keys, ~32–96 B per handshake message. |
| **ESP32 Support** | `mbedTLS` (in ESP-IDF) supports TLS 1.3. | `mbedTLS` DTLS 1.3 support is partial/experimental in older ESP-IDF; larger RAM/flash footprint. | Supported via `noise-c` / `libsodium` / `mbedTLS` primitives (X25519, ChaCha20-Poly1305, SHA-256). Minimal RAM (~few KB). |
| **Python Support** | `ssl` stdlib. | Poor stdlib support (requires OpenSSL wrappers or `aiodtls`). | `noiseprotocol` / `cryptography` (X25519, ChaCha20Poly1305, SHA-256). |
| **Mutual Auth & Forward Secrecy** | Yes (with client certs). | Yes (with client certs). | **Yes** (`Noise_XX` provides mutual auth, forward secrecy, and identity hiding). |

## 3. Decision: `Noise_XX_25519_ChaChaPoly_SHA256`
We select the **Noise Protocol Framework** using the **`Noise_XX_25519_ChaChaPoly_SHA256`** pattern:
- **Why `Noise_XX`**:
  - **Mutual authentication** without X.509 certificate parsing overhead (no ASN.1/DER parser attack surface on ESP32).
  - **Forward secrecy** via ephemeral X25519 keys (`e`) on every session.
  - **Compact wire format**: fits cleanly inside LoRa's ~222-byte payload limit without multi-KB certificate chains.
  - **Cleanly separates** the cryptographic handshake/transport from our custom reliability & adaptive controller layer.
- **Why `ChaCha20-Poly1305`**:
  - Constant-time in software on ESP32 (no cache-timing issues), fast on both ESP32 and Python (`cryptography`), and 128-bit Poly1305 authentication tag.

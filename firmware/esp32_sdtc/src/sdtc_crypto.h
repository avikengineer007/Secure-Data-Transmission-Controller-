#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SDTC_KEY_LEN 32
#define SDTC_TAG_LEN 16
#define SDTC_HDR_LEN 13
#define SDTC_OVERHEAD (SDTC_HDR_LEN + SDTC_TAG_LEN)

typedef struct {
    uint8_t static_priv[SDTC_KEY_LEN];
    uint8_t static_pub[SDTC_KEY_LEN];
    uint32_t boot_counter;
} sdtc_identity_t;

typedef struct {
    uint8_t send_key[SDTC_KEY_LEN];
    uint8_t recv_key[SDTC_KEY_LEN];
    uint32_t boot_id;
    uint64_t send_seq;
    int64_t replay_max_seq;
    uint64_t replay_bitmap;
    bool closed;
} sdtc_channel_t;

/** Load or generate X25519 keypair in ESP32 NVS and increment boot_counter. */
bool sdtc_nvs_init_identity(sdtc_identity_t *ident);

/** Initialize channel with session keys derived from Noise_XX handshake. */
void sdtc_channel_init(sdtc_channel_t *ch, const uint8_t send_k[32], const uint8_t recv_k[32], uint32_t boot_id);

/** Encrypt and authenticate plaintext with ChaCha20-Poly1305. Returns total wire length or -1 on error. */
int sdtc_encrypt(sdtc_channel_t *ch, uint8_t flags, const uint8_t *pt, size_t pt_len, uint8_t *out_pkt, size_t max_out);

/** Decrypt, verify Poly1305 tag, and check 64-packet sliding-window replay filter. Returns pt_len or -1 (fail closed). */
int sdtc_decrypt(sdtc_channel_t *ch, const uint8_t *pkt, size_t pkt_len, uint8_t *out_flags, uint8_t *out_pt, size_t max_pt);

/** Zeroize keys and fail closed. */
void sdtc_channel_close(sdtc_channel_t *ch);

#ifdef __cplusplus
}
#endif

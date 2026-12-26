#include "sdtc_crypto.h"
#include <string.h>
#include "esp_random.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "mbedtls/chachapoly.h"

static bool replay_check_and_update(sdtc_channel_t *ch, uint64_t seq) {
    if (ch->replay_max_seq < 0) {
        ch->replay_max_seq = (int64_t)seq;
        ch->replay_bitmap = 1ULL;
        return true;
    }
    if ((int64_t)seq > ch->replay_max_seq) {
        uint64_t shift = seq - (uint64_t)ch->replay_max_seq;
        ch->replay_bitmap = (shift >= 64) ? 1ULL : ((ch->replay_bitmap << shift) | 1ULL);
        ch->replay_max_seq = (int64_t)seq;
        return true;
    }
    uint64_t diff = (uint64_t)ch->replay_max_seq - seq;
    if (diff >= 64) return false;
    uint64_t mask = 1ULL << diff;
    if (ch->replay_bitmap & mask) return false;
    ch->replay_bitmap |= mask;
    return true;
}

bool sdtc_nvs_init_identity(sdtc_identity_t *ident) {
    nvs_handle_t h;
    if (nvs_open("sdtc", NVS_READWRITE, &h) != ESP_OK) return false;

    size_t len = SDTC_KEY_LEN;
    if (nvs_get_blob(h, "priv_key", ident->static_priv, &len) != ESP_OK || len != SDTC_KEY_LEN) {
        // Generate fresh key using ESP32 hardware TRNG (no hard-coded keys)
        esp_fill_random(ident->static_priv, SDTC_KEY_LEN);
        ident->static_priv[0] &= 248;
        ident->static_priv[31] &= 127;
        ident->static_priv[31] |= 64;
        nvs_set_blob(h, "priv_key", ident->static_priv, SDTC_KEY_LEN);
    }

    uint32_t bc = 0;
    nvs_get_u32(h, "boot_cnt", &bc);
    bc += 1;
    nvs_set_u32(h, "boot_cnt", bc);
    nvs_commit(h);
    nvs_close(h);
    ident->boot_counter = bc;
    return true;
}

void sdtc_channel_init(sdtc_channel_t *ch, const uint8_t send_k[32], const uint8_t recv_k[32], uint32_t boot_id) {
    memcpy(ch->send_key, send_k, SDTC_KEY_LEN);
    memcpy(ch->recv_key, recv_k, SDTC_KEY_LEN);
    ch->boot_id = boot_id;
    ch->send_seq = 0;
    ch->replay_max_seq = -1;
    ch->replay_bitmap = 0;
    ch->closed = false;
}

int sdtc_encrypt(sdtc_channel_t *ch, uint8_t flags, const uint8_t *pt, size_t pt_len, uint8_t *out_pkt, size_t max_out) {
    if (ch->closed || max_out < pt_len + SDTC_OVERHEAD) return -1;
    uint64_t seq = ch->send_seq++;

    out_pkt[0] = flags;
    for (int i = 0; i < 4; i++) out_pkt[1 + i] = (uint8_t)(ch->boot_id >> (24 - 8 * i));
    for (int i = 0; i < 8; i++) out_pkt[5 + i] = (uint8_t)(seq >> (56 - 8 * i));

    uint8_t nonce[12];
    memcpy(nonce, out_pkt + 1, 12);

    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    mbedtls_chachapoly_setkey(&ctx, ch->send_key);
    int rc = mbedtls_chachapoly_encrypt_and_tag(
        &ctx, pt_len, nonce, out_pkt, SDTC_HDR_LEN, pt, out_pkt + SDTC_HDR_LEN, out_pkt + SDTC_HDR_LEN + pt_len
    );
    mbedtls_chachapoly_free(&ctx);
    return (rc == 0) ? (int)(pt_len + SDTC_OVERHEAD) : -1;
}

int sdtc_decrypt(sdtc_channel_t *ch, const uint8_t *pkt, size_t pkt_len, uint8_t *out_flags, uint8_t *out_pt, size_t max_pt) {
    if (ch->closed || pkt_len < SDTC_OVERHEAD) return -1;
    size_t ct_len = pkt_len - SDTC_OVERHEAD;
    if (max_pt < ct_len) return -1;

    uint64_t seq = 0;
    for (int i = 0; i < 8; i++) seq = (seq << 8) | pkt[5 + i];

    uint8_t nonce[12];
    memcpy(nonce, pkt + 1, 12);

    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    mbedtls_chachapoly_setkey(&ctx, ch->recv_key);
    int rc = mbedtls_chachapoly_auth_decrypt(
        &ctx, ct_len, nonce, pkt, SDTC_HDR_LEN, pkt + SDTC_HDR_LEN + ct_len, pkt + SDTC_HDR_LEN, out_pt
    );
    mbedtls_chachapoly_free(&ctx);
    if (rc != 0) return -1; // Fail closed on AEAD tag failure

    if (!replay_check_and_update(ch, seq)) return -1; // Fail closed on replay
    *out_flags = pkt[0];
    return (int)ct_len;
}

void sdtc_channel_close(sdtc_channel_t *ch) {
    memset(ch->send_key, 0, SDTC_KEY_LEN);
    memset(ch->recv_key, 0, SDTC_KEY_LEN);
    ch->closed = true;
}

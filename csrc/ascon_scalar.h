/* Ascon permutation, Ascon-AEAD128 and Ascon-Hash256 (NIST SP 800-232 parameters), scalar reference code.
 * Little-endian byte order convention of SP 800-232. Host must be little-endian (x86-64, AArch64, Cortex-M).
 * The permutation, constants, IVs and padding are NOT modified in any way by this project.            */
#ifndef ASCON_SCALAR_H
#define ASCON_SCALAR_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "little-endian host required"
#endif
typedef uint64_t u64;
typedef uint8_t u8;
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define ASCON_IV_AEAD128 0x00001000808c0001ULL
#define ASCON_IV_HASH256 0x0000080100cc0002ULL
static const u8 ASCON_RC[12] = {0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b};

static inline void ascon_round(u64 *x, u64 c) {
    x[2] ^= c;
    x[0] ^= x[4]; x[4] ^= x[3]; x[2] ^= x[1];
    u64 t0 = ~x[0] & x[1], t1 = ~x[1] & x[2], t2 = ~x[2] & x[3], t3 = ~x[3] & x[4], t4 = ~x[4] & x[0];
    x[0] ^= t1; x[1] ^= t2; x[2] ^= t3; x[3] ^= t4; x[4] ^= t0;
    x[1] ^= x[0]; x[0] ^= x[4]; x[3] ^= x[2]; x[2] = ~x[2];
    x[0] ^= ROR64(x[0], 19) ^ ROR64(x[0], 28);
    x[1] ^= ROR64(x[1], 61) ^ ROR64(x[1], 39);
    x[2] ^= ROR64(x[2], 1) ^ ROR64(x[2], 6);
    x[3] ^= ROR64(x[3], 10) ^ ROR64(x[3], 17);
    x[4] ^= ROR64(x[4], 7) ^ ROR64(x[4], 41);
}
/* r = number of rounds (12 = p12, 8 = p8). Reduced r is for the labelled ablation only. */
static inline void ascon_p(u64 *x, int r) { for (int i = 12 - r; i < 12; i++) ascon_round(x, ASCON_RC[i]); }
static inline u64 ld64(const u8 *p) { u64 v; memcpy(&v, p, 8); return v; }
static inline void st64(u8 *p, u64 v) { memcpy(p, &v, 8); }

/* ---- Ascon-AEAD128, scalar. ra = rounds for init/final (12), rb = rounds between blocks (8). ---- */
static inline void ascon_aead128_enc(const u8 key[16], const u8 nonce[16], const u8 *ad, size_t adl,
                                     const u8 *pt, size_t n, u8 *ct, u8 tag[16], int ra, int rb) {
    u64 K0 = ld64(key), K1 = ld64(key + 8);
    u64 x[5] = {ASCON_IV_AEAD128, K0, K1, ld64(nonce), ld64(nonce + 8)};
    ascon_p(x, ra); x[3] ^= K0; x[4] ^= K1;
    if (adl) {
        while (adl >= 16) { x[0] ^= ld64(ad); x[1] ^= ld64(ad + 8); ascon_p(x, rb); ad += 16; adl -= 16; }
        u8 b[16] = {0}; memcpy(b, ad, adl); b[adl] = 1; x[0] ^= ld64(b); x[1] ^= ld64(b + 8); ascon_p(x, rb);
    }
    x[4] ^= 0x8000000000000000ULL;
    while (n >= 16) {
        x[0] ^= ld64(pt); x[1] ^= ld64(pt + 8); st64(ct, x[0]); st64(ct + 8, x[1]); ascon_p(x, rb);
        pt += 16; ct += 16; n -= 16;
    }
    u8 b[16] = {0}; if (n) memcpy(b, pt, n); b[n] = 1;
    x[0] ^= ld64(b); x[1] ^= ld64(b + 8);
    if (n) { u8 o[16]; st64(o, x[0]); st64(o + 8, x[1]); memcpy(ct, o, n); }
    x[2] ^= K0; x[3] ^= K1; ascon_p(x, ra); x[3] ^= K0; x[4] ^= K1;
    st64(tag, x[3]); st64(tag + 8, x[4]);
}
/* returns 1 when the tag verifies. Plaintext is written even if the tag fails; callers must discard it. */
static inline int ascon_aead128_dec(const u8 key[16], const u8 nonce[16], const u8 *ad, size_t adl,
                                    const u8 *ct, size_t n, const u8 tag[16], u8 *pt, int ra, int rb) {
    u64 K0 = ld64(key), K1 = ld64(key + 8);
    u64 x[5] = {ASCON_IV_AEAD128, K0, K1, ld64(nonce), ld64(nonce + 8)};
    ascon_p(x, ra); x[3] ^= K0; x[4] ^= K1;
    if (adl) {
        while (adl >= 16) { x[0] ^= ld64(ad); x[1] ^= ld64(ad + 8); ascon_p(x, rb); ad += 16; adl -= 16; }
        u8 b[16] = {0}; memcpy(b, ad, adl); b[adl] = 1; x[0] ^= ld64(b); x[1] ^= ld64(b + 8); ascon_p(x, rb);
    }
    x[4] ^= 0x8000000000000000ULL;
    while (n >= 16) {
        u64 c0 = ld64(ct), c1 = ld64(ct + 8);
        st64(pt, x[0] ^ c0); st64(pt + 8, x[1] ^ c1); x[0] = c0; x[1] = c1; ascon_p(x, rb);
        pt += 16; ct += 16; n -= 16;
    }
    u8 s[16], b[16] = {0};
    st64(s, x[0]); st64(s + 8, x[1]);
    if (n) { memcpy(b, ct, n); for (size_t i = 0; i < n; i++) pt[i] = s[i] ^ b[i]; for (size_t i = 0; i < n; i++) s[i] = b[i]; }
    s[n] ^= 1; x[0] = ld64(s); x[1] = ld64(s + 8);
    x[2] ^= K0; x[3] ^= K1; ascon_p(x, ra); x[3] ^= K0; x[4] ^= K1;
    u8 t[16]; st64(t, x[3]); st64(t + 8, x[4]);
    u8 diff = 0; for (int i = 0; i < 16; i++) diff |= (u8)(t[i] ^ tag[i]);
    return diff == 0;
}

/* ---- Ascon-Hash256, streaming ---- */
typedef struct { u64 x[5]; u8 buf[8]; size_t blen; } ascon_hash_ctx;
static inline void ascon_hash_init(ascon_hash_ctx *c) {
    c->x[0] = ASCON_IV_HASH256; c->x[1] = c->x[2] = c->x[3] = c->x[4] = 0; ascon_p(c->x, 12); c->blen = 0;
}
static inline void ascon_hash_absorb(ascon_hash_ctx *c, const u8 *m, size_t n) {
    if (c->blen) {
        size_t take = 8 - c->blen; if (take > n) take = n;
        memcpy(c->buf + c->blen, m, take); c->blen += take; m += take; n -= take;
        if (c->blen < 8) return;
        c->x[0] ^= ld64(c->buf); ascon_p(c->x, 12); c->blen = 0;
    }
    while (n >= 8) { c->x[0] ^= ld64(m); ascon_p(c->x, 12); m += 8; n -= 8; }
    if (n) { memcpy(c->buf, m, n); c->blen = n; }
}
static inline void ascon_hash_final(ascon_hash_ctx *c, u8 out[32]) {
    u8 b[8] = {0}; memcpy(b, c->buf, c->blen); b[c->blen] = 1;
    c->x[0] ^= ld64(b); ascon_p(c->x, 12);
    for (int i = 0; i < 4; i++) { st64(out + 8 * i, c->x[0]); if (i < 3) ascon_p(c->x, 12); }
}
#endif

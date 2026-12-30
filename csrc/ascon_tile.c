/* BGPSE-IoT v3 native kernels: Ascon-SIV-Tile.
 *  - 8-lane Ascon-AEAD128 / Ascon-Hash256 over independent tiles (same permutation as the scalar code, lane by lane)
 *  - frame level passes (synthetic IV, tile encryption, tile decryption) with OpenMP over groups of tiles
 *  - exported scalar primitives for conformance tests
 * Compile: see Makefile (gcc -O3 -march=native -fopenmp -fPIC -shared).                                      */
#include "ascon_scalar.h"
#include <stdlib.h>
#ifdef _OPENMP
#include <omp.h>
#endif
#define L 8

static inline void roundL(u64 x[5][L], u64 c) {
    u64 t[5][L];
    for (int l = 0; l < L; l++) { x[2][l] ^= c; x[0][l] ^= x[4][l]; x[4][l] ^= x[3][l]; x[2][l] ^= x[1][l]; }
    for (int l = 0; l < L; l++) {
        t[0][l] = ~x[0][l] & x[1][l]; t[1][l] = ~x[1][l] & x[2][l]; t[2][l] = ~x[2][l] & x[3][l];
        t[3][l] = ~x[3][l] & x[4][l]; t[4][l] = ~x[4][l] & x[0][l];
    }
    for (int l = 0; l < L; l++) {
        x[0][l] ^= t[1][l]; x[1][l] ^= t[2][l]; x[2][l] ^= t[3][l]; x[3][l] ^= t[4][l]; x[4][l] ^= t[0][l];
        x[1][l] ^= x[0][l]; x[0][l] ^= x[4][l]; x[3][l] ^= x[2][l]; x[2][l] = ~x[2][l];
    }
    for (int l = 0; l < L; l++) {
        x[0][l] ^= ROR64(x[0][l], 19) ^ ROR64(x[0][l], 28);
        x[1][l] ^= ROR64(x[1][l], 61) ^ ROR64(x[1][l], 39);
        x[2][l] ^= ROR64(x[2][l], 1) ^ ROR64(x[2][l], 6);
        x[3][l] ^= ROR64(x[3][l], 10) ^ ROR64(x[3][l], 17);
        x[4][l] ^= ROR64(x[4][l], 7) ^ ROR64(x[4][l], 41);
    }
}
static inline void pL(u64 x[5][L], int r) { for (int i = 12 - r; i < 12; i++) roundL(x, ASCON_RC[i]); }

/* Eight Ascon-AEAD128 instances with the same key, equal AD length and equal data length n (n % 16 == 0).
 * dec = 0: out = ct of in; dec = 1: out = plaintext of in (in = ct). The computed tags are returned in tag[]. */
static void aead_x8(const u8 key[16], const u8 nonce[L][16], const u8 *const ad[L], size_t adl,
                    const u8 *const in[L], size_t n, u8 *const out[L], u8 tag[L][16], int dec, int ra, int rb) {
    u64 K0 = ld64(key), K1 = ld64(key + 8), x[5][L];
    for (int l = 0; l < L; l++) { x[0][l] = ASCON_IV_AEAD128; x[1][l] = K0; x[2][l] = K1; x[3][l] = ld64(nonce[l]); x[4][l] = ld64(nonce[l] + 8); }
    pL(x, ra);
    for (int l = 0; l < L; l++) { x[3][l] ^= K0; x[4][l] ^= K1; }
    if (adl) {
        size_t o = 0;
        for (; o + 16 <= adl; o += 16) {
            for (int l = 0; l < L; l++) { x[0][l] ^= ld64(ad[l] + o); x[1][l] ^= ld64(ad[l] + o + 8); }
            pL(x, rb);
        }
        for (int l = 0; l < L; l++) {
            u8 b[16] = {0}; memcpy(b, ad[l] + o, adl - o); b[adl - o] = 1;
            x[0][l] ^= ld64(b); x[1][l] ^= ld64(b + 8);
        }
        pL(x, rb);
    }
    for (int l = 0; l < L; l++) x[4][l] ^= 0x8000000000000000ULL;
    for (size_t o = 0; o < n; o += 16) {
        if (!dec) {
            for (int l = 0; l < L; l++) {
                x[0][l] ^= ld64(in[l] + o); x[1][l] ^= ld64(in[l] + o + 8);
                st64(out[l] + o, x[0][l]); st64(out[l] + o + 8, x[1][l]);
            }
        } else {
            for (int l = 0; l < L; l++) {
                u64 c0 = ld64(in[l] + o), c1 = ld64(in[l] + o + 8);
                st64(out[l] + o, x[0][l] ^ c0); st64(out[l] + o + 8, x[1][l] ^ c1); x[0][l] = c0; x[1][l] = c1;
            }
        }
        pL(x, rb);
    }
    for (int l = 0; l < L; l++) { x[0][l] ^= 1; x[2][l] ^= K0; x[3][l] ^= K1; }
    pL(x, ra);
    for (int l = 0; l < L; l++) { st64(tag[l], x[3][l] ^ K0); st64(tag[l] + 8, x[4][l] ^ K1); }
}

/* Eight Ascon-Hash256 instances. Each lane absorbs prefix[l] (32 bytes) then data[l] (n bytes, n % 8 == 0). */
static void hash_x8(const u8 prefix[L][32], const u8 *const data[L], size_t n, u8 out[L][32]) {
    ascon_hash_ctx c; ascon_hash_init(&c);
    u64 x[5][L];
    for (int w = 0; w < 5; w++) for (int l = 0; l < L; l++) x[w][l] = c.x[w];
    for (int k = 0; k < 4; k++) { for (int l = 0; l < L; l++) x[0][l] ^= ld64(prefix[l] + 8 * k); pL(x, 12); }
    for (size_t o = 0; o < n; o += 8) { for (int l = 0; l < L; l++) x[0][l] ^= ld64(data[l] + o); pL(x, 12); }
    for (int l = 0; l < L; l++) x[0][l] ^= 1;
    pL(x, 12);
    for (int i = 0; i < 4; i++) { for (int l = 0; l < L; l++) st64(out[l] + 8 * i, x[0][l]); if (i < 3) pL(x, 12); }
}

/* ------------------------------------------------------------------------------------------------ */
static inline void le32(u8 *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static inline void le64(u8 *p, u64 v) { st64(p, v); }
static inline size_t tile_len(size_t t, size_t n, size_t B) { size_t s = t * B; return (s + B <= n) ? B : n - s; }
static void make_nonce(u8 nonce[16], const u8 sigma[16], uint32_t t) {
    memcpy(nonce, sigma, 16); nonce[0] ^= t; nonce[1] ^= t >> 8; nonce[2] ^= t >> 16; nonce[3] ^= t >> 24;
}
static void make_ad(u8 ad[44], const u8 hh[32], u64 ctr, uint32_t t) { memcpy(ad, hh, 32); le64(ad + 32, ctr); le32(ad + 40, t); }
static void make_prefix(u8 p[32], const u8 Km[16], u64 ctr, uint32_t t) { memcpy(p, Km, 16); le64(p + 16, ctr); le32(p + 24, t); memset(p + 28, 0, 4); }
static void job_range(size_t n, size_t B, size_t *m, size_t *groups, size_t *jobs) {
    size_t nf = n / B; *m = nf + ((n % B) ? 1 : 0); *groups = nf / 8; *jobs = *groups + (*m - *groups * 8);
}
#define NT_CLAUSE(nt) num_threads((nt) > 0 ? (nt) : omp_get_max_threads())

/* ---------------------------------- exported API ---------------------------------- */
void bgpse_hash256(const u8 *msg, size_t n, u8 out[32]) { ascon_hash_ctx c; ascon_hash_init(&c); ascon_hash_absorb(&c, msg, n); ascon_hash_final(&c, out); }
void bgpse_aead128_enc(const u8 *key, const u8 *nonce, const u8 *ad, size_t adl, const u8 *pt, size_t n, u8 *ct, u8 *tag, int ra, int rb) {
    ascon_aead128_enc(key, nonce, ad, adl, pt, n, ct, tag, ra, rb);
}
int bgpse_aead128_dec(const u8 *key, const u8 *nonce, const u8 *ad, size_t adl, const u8 *ct, size_t n, const u8 *tag, u8 *pt, int ra, int rb) {
    return ascon_aead128_dec(key, nonce, ad, adl, ct, n, tag, pt, ra, rb);
}
int bgpse_max_threads(void) {
#ifdef _OPENMP
    return omp_get_max_threads();
#else
    return 1;
#endif
}
int bgpse_lanes(void) { return L; }

/* Synthetic IV.  profile 0 = S (Ascon-Hash256 tile digests), 1 = N (counter-derived), 2 = Fast-SIV (AEAD tag as tile MAC).
 * hdr: header bytes, hdrlen % 8 == 0.  B % 16 == 0.  sigma: 16 bytes out. */
int bgpse_siv(int profile, const u8 Km[16], u64 ctr, const u8 *hdr, size_t hdrlen, const u8 *frame, size_t n, size_t B, u8 sigma[16], int nthreads) {
    if (B == 0 || B % 16 || hdrlen % 8) return -1;
    u8 full[32]; ascon_hash_ctx c; ascon_hash_init(&c);
    if (profile == 1) {
        static const u8 lab[8] = {'n', 'o', 'n', 'c', 'e', 0, 0, 0}; u8 cb[8]; le64(cb, ctr);
        ascon_hash_absorb(&c, Km, 16); ascon_hash_absorb(&c, lab, 8); ascon_hash_absorb(&c, hdr, hdrlen); ascon_hash_absorb(&c, cb, 8);
        ascon_hash_final(&c, full); memcpy(sigma, full, 16); return 0;
    }
    if (profile != 0 && profile != 2) return -2;
    size_t m, groups, jobs; job_range(n, B, &m, &groups, &jobs);
    u8 *d = (u8 *)calloc(m, 32); if (!d) return -3;
    int ok = 1;
#pragma omp parallel for schedule(static) NT_CLAUSE(nthreads)
    for (long j = 0; j < (long)jobs; j++) {
        if ((size_t)j < groups) {
            size_t t0 = (size_t)j * 8; u8 pre[L][32], out[L][32]; const u8 *dp[L];
            for (int l = 0; l < L; l++) { make_prefix(pre[l], Km, ctr, (uint32_t)(t0 + l)); dp[l] = frame + (t0 + l) * B; }
            if (profile == 0) {
                hash_x8(pre, dp, B, out);
                for (int l = 0; l < L; l++) memcpy(d + (t0 + l) * 32, out[l], 32);
            } else {
                u8 nn[L][16], tg[L][16]; const u8 *adp[L]; u8 *op[L]; const u8 *ip[L];
                static const u8 zero16[16] = {0};
                for (int l = 0; l < L; l++) { memset(nn[l], 0, 16); le64(nn[l], ctr); le32(nn[l] + 8, (uint32_t)(t0 + l)); adp[l] = dp[l]; ip[l] = zero16; op[l] = (u8 *)zero16; }
                aead_x8(Km, nn, adp, B, ip, 0, op, tg, 0, 12, 8);
                for (int l = 0; l < L; l++) memcpy(d + (t0 + l) * 32, tg[l], 16);
            }
        } else {
            size_t t = groups * 8 + ((size_t)j - groups), len = tile_len(t, n, B); const u8 *tp = frame + t * B;
            if (profile == 0) {
                u8 pre[32]; make_prefix(pre, Km, ctr, (uint32_t)t);
                ascon_hash_ctx h; ascon_hash_init(&h); ascon_hash_absorb(&h, pre, 32); ascon_hash_absorb(&h, tp, len); ascon_hash_final(&h, d + t * 32);
            } else {
                u8 nn[16] = {0}, tg[16]; le64(nn, ctr); le32(nn + 8, (uint32_t)t);
                ascon_aead128_enc(Km, nn, tp, len, NULL, 0, NULL, tg, 12, 8); memcpy(d + t * 32, tg, 16);
            }
        }
    }
    (void)ok;
    static const u8 labS[8] = {'f', 'r', 'a', 'm', 'e', 0, 0, 0}, labF[8] = {'f', 'a', 's', 't', 's', 'i', 'v', 0};
    ascon_hash_absorb(&c, Km, 16); ascon_hash_absorb(&c, profile == 0 ? labS : labF, 8); ascon_hash_absorb(&c, hdr, hdrlen);
    ascon_hash_absorb(&c, d, m * 32); ascon_hash_final(&c, full); memcpy(sigma, full, 16); free(d); return 0;
}

/* Encrypt all tiles. ct has n bytes, tags has m*16 bytes. */
int bgpse_enc_tiles(const u8 Kf[16], const u8 sigma[16], u64 ctr, const u8 hh[32], const u8 *frame, size_t n, size_t B, u8 *ct, u8 *tags, int nthreads, int ra, int rb) {
    if (B == 0 || B % 16) return -1;
    size_t m, groups, jobs; job_range(n, B, &m, &groups, &jobs);
#pragma omp parallel for schedule(static) NT_CLAUSE(nthreads)
    for (long j = 0; j < (long)jobs; j++) {
        if ((size_t)j < groups) {
            size_t t0 = (size_t)j * 8; u8 nn[L][16], ad[L][44], tg[L][16]; const u8 *adp[L], *ip[L]; u8 *op[L];
            for (int l = 0; l < L; l++) {
                make_nonce(nn[l], sigma, (uint32_t)(t0 + l)); make_ad(ad[l], hh, ctr, (uint32_t)(t0 + l));
                adp[l] = ad[l]; ip[l] = frame + (t0 + l) * B; op[l] = ct + (t0 + l) * B;
            }
            aead_x8(Kf, nn, adp, 44, ip, B, op, tg, 0, ra, rb);
            for (int l = 0; l < L; l++) memcpy(tags + (t0 + l) * 16, tg[l], 16);
        } else {
            size_t t = groups * 8 + ((size_t)j - groups), len = tile_len(t, n, B); u8 nn[16], ad[44];
            make_nonce(nn, sigma, (uint32_t)t); make_ad(ad, hh, ctr, (uint32_t)t);
            ascon_aead128_enc(Kf, nn, ad, 44, frame + t * B, len, ct + t * B, tags + t * 16, ra, rb);
        }
    }
    return 0;
}

/* Decrypt all tiles; ok[t] = 1 when tile t authenticates. Tiles whose tag fails are zeroed in out. */
int bgpse_dec_tiles(const u8 Kf[16], const u8 sigma[16], u64 ctr, const u8 hh[32], const u8 *ct, const u8 *tags, size_t n, size_t B, u8 *out, u8 *ok, int nthreads, int ra, int rb) {
    if (B == 0 || B % 16) return -1;
    size_t m, groups, jobs; job_range(n, B, &m, &groups, &jobs);
#pragma omp parallel for schedule(static) NT_CLAUSE(nthreads)
    for (long j = 0; j < (long)jobs; j++) {
        if ((size_t)j < groups) {
            size_t t0 = (size_t)j * 8; u8 nn[L][16], ad[L][44], tg[L][16]; const u8 *adp[L], *ip[L]; u8 *op[L];
            for (int l = 0; l < L; l++) {
                make_nonce(nn[l], sigma, (uint32_t)(t0 + l)); make_ad(ad[l], hh, ctr, (uint32_t)(t0 + l));
                adp[l] = ad[l]; ip[l] = ct + (t0 + l) * B; op[l] = out + (t0 + l) * B;
            }
            aead_x8(Kf, nn, adp, 44, ip, B, op, tg, 1, ra, rb);
            for (int l = 0; l < L; l++) {
                u8 diff = 0; for (int i = 0; i < 16; i++) diff |= (u8)(tg[l][i] ^ tags[(t0 + l) * 16 + i]);
                ok[t0 + l] = (diff == 0); if (diff) memset(op[l], 0, B);
            }
        } else {
            size_t t = groups * 8 + ((size_t)j - groups), len = tile_len(t, n, B); u8 nn[16], ad[44];
            make_nonce(nn, sigma, (uint32_t)t); make_ad(ad, hh, ctr, (uint32_t)t);
            int r = ascon_aead128_dec(Kf, nn, ad, 44, ct + t * B, len, tags + t * 16, out + t * B, ra, rb);
            ok[t] = (u8)r; if (!r) memset(out + t * B, 0, len);
        }
    }
    return 0;
}

/* Decrypt one tile (receiver that got only some tiles). Returns 1 when authentic. */
int bgpse_dec_one_tile(const u8 Kf[16], const u8 sigma[16], u64 ctr, const u8 hh[32], uint32_t t, const u8 *ct, size_t len, const u8 tag[16], u8 *out, int ra, int rb) {
    u8 nn[16], ad[44]; make_nonce(nn, sigma, t); make_ad(ad, hh, ctr, t);
    int r = ascon_aead128_dec(Kf, nn, ad, 44, ct, len, tag, out, ra, rb);
    if (!r) memset(out, 0, len);
    return r;
}

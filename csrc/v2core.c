/* v2 custom core, kept ONLY for the ablation experiment (E10): tile-local forward/backward S-box chains
 * with a stride permutation between rounds. Not part of the v3 pipeline. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _OPENMP
#include <omp.h>
#endif
typedef uint8_t u8; typedef uint64_t u64;
static void tile_enc(u8 *x, long B, const u8 *S1, const u8 *S2, const u8 *r, u8 iv1, u8 iv2) {
    u8 v = iv1; for (long i = 0; i < B; i++) { v = S1[(u8)(x[i] ^ r[i] ^ v)]; x[i] = v; }
    u8 w = iv2; for (long i = B - 1; i >= 0; i--) { w = S2[(u8)(x[i] ^ w)]; x[i] = w; }
}
static void tile_dec(u8 *x, long B, const u8 *I1, const u8 *I2, const u8 *r, u8 iv1, u8 iv2) {
    for (long i = 0; i < B; i++) { u8 nxt = (i == B - 1) ? iv2 : x[i + 1]; x[i] = I2[x[i]] ^ nxt; }
    for (long i = B - 1; i >= 0; i--) { u8 prv = (i == 0) ? iv1 : x[i - 1]; x[i] = (u8)(I1[x[i]] ^ prv ^ r[i]); }
}
/* n = m*B exactly. S1,S2,I1,I2: rounds*256 bytes each. R: rounds*n bytes. IV: rounds*m*2 bytes. s coprime to n. */
int v2_encrypt(u8 *x, long n, long B, int rounds, const u8 *S1, const u8 *S2, const u8 *R, const u8 *IV, u64 s, int nt) {
    long m = n / B; u8 *tmp = (u8 *)malloc(n); if (!tmp) return -1;
    for (int rd = 0; rd < rounds; rd++) {
#pragma omp parallel for schedule(static) num_threads(nt > 0 ? nt : 1)
        for (long t = 0; t < m; t++) tile_enc(x + t * B, B, S1 + rd * 256, S2 + rd * 256, R + (long)rd * n + t * B, IV[((long)rd * m + t) * 2], IV[((long)rd * m + t) * 2 + 1]);
        if (rd < rounds - 1) {
#pragma omp parallel for schedule(static) num_threads(nt > 0 ? nt : 1)
            for (long i = 0; i < n; i++) tmp[(u64)(((unsigned __int128)i * s) % (u64)n)] = x[i];
            memcpy(x, tmp, n);
        }
    }
    free(tmp); return 0;
}
int v2_decrypt(u8 *x, long n, long B, int rounds, const u8 *I1, const u8 *I2, const u8 *R, const u8 *IV, u64 s, int nt) {
    long m = n / B; u8 *tmp = (u8 *)malloc(n); if (!tmp) return -1;
    for (int rd = rounds - 1; rd >= 0; rd--) {
#pragma omp parallel for schedule(static) num_threads(nt > 0 ? nt : 1)
        for (long t = 0; t < m; t++) tile_dec(x + t * B, B, I1 + rd * 256, I2 + rd * 256, R + (long)rd * n + t * B, IV[((long)rd * m + t) * 2], IV[((long)rd * m + t) * 2 + 1]);
        if (rd > 0) {
#pragma omp parallel for schedule(static) num_threads(nt > 0 ? nt : 1)
            for (long i = 0; i < n; i++) tmp[i] = x[(u64)(((unsigned __int128)i * s) % (u64)n)];
            memcpy(x, tmp, n);
        }
    }
    free(tmp); return 0;
}

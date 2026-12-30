/* Generic chaos-based permutation-diffusion image cipher (baseline for comparison, NOT part of the proposed scheme).
 * Keystream: 2D Logistic-Sine coupling map (2D-LSCM):
 *     x' = sin(pi*(4*mu*x*(1-x) + (1-mu)*sin(pi*y)))
 *     y' = sin(pi*(4*mu*y*(1-y) + (1-mu)*sin(pi*x')))
 * Permutation: argsort of n chaotic values.  Diffusion: forward pass  c_i = ((p_i + c_{i-1}) mod 256) ^ k_i,
 * second round runs backward with fresh keystream.  This is the standard permutation-diffusion architecture; the exact
 * parameters are ours, so results characterise the architecture class, not one particular paper. */
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct { double v; uint32_t i; } pair_t;
static int cmp_pair(const void *a, const void *b) {
    double x = ((const pair_t *)a)->v, y = ((const pair_t *)b)->v;
    if (x < y) return -1;
    if (x > y) return 1;
    uint32_t i = ((const pair_t *)a)->i, j = ((const pair_t *)b)->i;
    return (i > j) - (i < j);
}

static void lscm_fill(double x, double y, double mu, size_t n, double *ox, double *oy) {
    const double PI = 3.14159265358979323846;
    for (int t = 0; t < 1000; t++) {   /* discard transient */
        x = sin(PI * (4 * mu * x * (1 - x) + (1 - mu) * sin(PI * y)));
        y = sin(PI * (4 * mu * y * (1 - y) + (1 - mu) * sin(PI * x)));
    }
    for (size_t i = 0; i < n; i++) {
        x = sin(PI * (4 * mu * x * (1 - x) + (1 - mu) * sin(PI * y)));
        y = sin(PI * (4 * mu * y * (1 - y) + (1 - mu) * sin(PI * x)));
        ox[i] = x; oy[i] = y;
    }
}

static uint8_t kbyte(double v) { return (uint8_t)((uint64_t)(fabs(v) * 1e14) & 0xFF); }

/* rounds >= 1 ; round r: forward if r even, backward if odd.  enc != 0: encrypt buf in place, else decrypt. */
int chaos_pd(int enc, uint8_t *buf, size_t n, double x0, double y0, double mu, int rounds, uint8_t iv) {
    double *ox = malloc(n * sizeof(double)), *oy = malloc(n * sizeof(double));
    pair_t *pr = malloc(n * sizeof(pair_t)); uint32_t *idx = malloc(n * sizeof(uint32_t)); uint8_t *tmp = malloc(n);
    if (!ox || !oy || !pr || !idx || !tmp) { free(ox); free(oy); free(pr); free(idx); free(tmp); return -1; }
    lscm_fill(x0, y0, mu, n, ox, oy);
    for (size_t i = 0; i < n; i++) { pr[i].v = ox[i]; pr[i].i = (uint32_t)i; }
    qsort(pr, n, sizeof(pair_t), cmp_pair);
    for (size_t i = 0; i < n; i++) idx[i] = pr[i].i;
    /* keystream for the `rounds` diffusion passes is taken from oy (re-used cyclically with a round offset) */
    if (enc) {
        for (size_t i = 0; i < n; i++) tmp[i] = buf[idx[i]];            /* permutation */
        for (int r = 0; r < rounds; r++) {
            uint8_t prev = iv; size_t off = (size_t)r * 7919u;
            if ((r & 1) == 0) for (size_t i = 0; i < n; i++) { uint8_t c = (uint8_t)((tmp[i] + prev) ^ kbyte(oy[(i + off) % n])); tmp[i] = c; prev = c; }
            else for (size_t j = 0; j < n; j++) { size_t i = n - 1 - j; uint8_t c = (uint8_t)((tmp[i] + prev) ^ kbyte(oy[(i + off) % n])); tmp[i] = c; prev = c; }
        }
        memcpy(buf, tmp, n);
    } else {
        memcpy(tmp, buf, n);
        for (int r = rounds - 1; r >= 0; r--) {
            size_t off = (size_t)r * 7919u;
            if ((r & 1) == 0) {
                for (size_t j = 0; j < n; j++) { size_t i = n - 1 - j; uint8_t prev = i ? tmp[i - 1] : iv; tmp[i] = (uint8_t)((tmp[i] ^ kbyte(oy[(i + off) % n])) - prev); }
            } else {
                for (size_t i = 0; i < n; i++) { uint8_t prev = (i + 1 < n) ? tmp[i + 1] : iv; tmp[i] = (uint8_t)((tmp[i] ^ kbyte(oy[(i + off) % n])) - prev); }
            }
        }
        for (size_t i = 0; i < n; i++) buf[idx[i]] = tmp[i];            /* inverse permutation */
    }
    free(ox); free(oy); free(pr); free(idx); free(tmp);
    return 0;
}

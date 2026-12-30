/* Minimal translation unit that instantiates the scalar Ascon-AEAD128 and Hash256 code for a size report. */
#include "ascon_scalar.h"
void probe_enc(const uint8_t *k, const uint8_t *n, const uint8_t *ad, size_t adl, const uint8_t *pt, size_t l, uint8_t *ct, uint8_t *tag) {
    ascon_aead128_enc(k, n, ad, adl, pt, l, ct, tag, 12, 8);
}
int probe_dec(const uint8_t *k, const uint8_t *n, const uint8_t *ad, size_t adl, const uint8_t *ct, size_t l, uint8_t *pt, const uint8_t *tag) {
    return ascon_aead128_dec(k, n, ad, adl, ct, l, tag, pt, 12, 8);
}

/* Ascon-Hash256 (used for the tile digests, the synthetic IV and the header/AD digest of Profile S). */
void probe_hash(const uint8_t *m, size_t l, uint8_t out[32]) {
    ascon_hash_ctx c; ascon_hash_init(&c); ascon_hash_absorb(&c, m, l); ascon_hash_final(&c, out);
}

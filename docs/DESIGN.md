# BGPSE-IoT v3 "Ascon-SIV-Tile" - design summary (what the code implements)

## Primitives (unmodified)
* Ascon-AEAD128 and Ascon-Hash256 as in NIST SP 800-232 (permutation, constants, IVs, padding untouched).
  Verified against the official known-answer files in `kat/` (E4).  Reduced-round parameters exist only for the labelled-insecure ablation (E10).
* P-256 ECDH (once per session), HKDF-SHA-256, ECDSA P-256 (ledger transactions).

## Keys
`K_s` = HKDF(ECDH(eph, static_receiver), session, device, eph_pub, static_pub)  (session key, once per session)
per frame `ctr`: `(K_f, K_m)` = HKDF-Expand(K_s, "frame" || ctr, 32), two 16-byte keys (encryption, SIV).

## Frame encryption (Profile S, default)
1. tile the frame into tiles T_0..T_{m-1} of B bytes (default 16 KiB; 1 KiB for datagram transport);
2. Pass 1 (SIV): d_t = Hash256(K_m || ctr || t || 0^4 || T_t) ;  sigma = first 16 bytes of Hash256(K_m || "frame" || hdr || d_0 || ... || d_{m-1});
3. Pass 2: for every tile, nonce N_t = sigma with its first 4 bytes XOR t (little endian); AD_t = Hash256(hdr) || ctr || t (44 bytes);
   (C_t, tag_t) = Ascon-AEAD128(K_f, N_t, AD_t, T_t).
Wire: hdr (32 B) + sigma (16 B) + for each tile (C_t, 16-byte tag_t).  Every tile authenticates and decrypts on its own.
The receiver decrypts tiles, then recomputes sigma from the decrypted frame and rejects the frame if it differs.

Profiles: **S** as above; **N** sigma = Hash256(K_m || "nonce" || hdr || ctr) (no content dependence, no Pass 1, nonce-respecting use only);
**F** (fast-SIV ablation) d_t = an Ascon-AEAD128 tag over the tile instead of a hash.

## What gives which property
* Frame-wide sensitivity (NPCR/UACI) comes from the synthetic IV: any plaintext change changes sigma, hence every tile's nonce.  It is not diffusion
  inside the cipher, and it holds only between encryptions of different plaintexts under the same key and counter.
* Nonce-misuse behaviour: two different frames under the same (key, counter) get different sigma; the same frame gives the same ciphertext (SIV leak = equality only).
* Tile independence: loss of a tile loses only that tile; splicing a tile from another frame fails (E5).
* Plain Ascon over the whole frame also propagates a change forward through the duplex (E1 'Ascon-fixed-nonce'), but only to later blocks (average about half
  of the frame) and it leaks equal prefixes under nonce reuse (E5 shared-content leak).

## Governance (emulated, not Hyperledger Fabric)
Session record (hash of the ephemeral key, policy, validity) and a signed epoch checkpoint every E frames (Merkle root of tile tags, Ascon-Hash256 leaves) are
submitted as ECDSA-signed transactions to a multi-process PBFT-style cluster (`bgpse/ledger`): pre-prepare / prepare / commit, quorum q = floor(2V/3)+1,
f = floor((V-1)/3), batching, view change on primary timeout, replay protection by per-device counter set.
Simplifications: no checkpoint/garbage collection or state transfer, view-change messages carry prepared batches without separate prepared certificates,
all validators on one host over loopback.  State this in the paper.

## Sustainable frame rate
F_max = min( 1/T_enc , C_net / (8 L_frame) , mu_ledger * E ) with E the checkpoint epoch (frames per ledger transaction).

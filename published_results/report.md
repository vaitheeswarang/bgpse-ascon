# BGPSE-IoT v3 (Ascon-SIV-Tile) - results report

Run directory: `full_20261229_133148`  
Config: `full`  
CPU: AMD Ryzen 9 7900 12-Core Processor (24 threads), governor `performance`, Linux-7.0.0-44-generic-x86_64-with-glibc2.39  
Python 3.12.3, OpenSSL OpenSSL 4.0.3 29 Sep 2026, gcc gcc (GCC) 4.7.2 20120920 (mspgcc dev 20120911)  
Images: prepared datasets

## E4 Conformance
```json
{
 "official_aead128_kat": {
  "cases": 1089,
  "mismatches": 0,
  "tamper_rejected": 1089,
  "tamper_expected": 1089
 },
 "official_hash256_kat": {
  "cases": 1025,
  "mismatches": 0
 },
 "random_vs_pure_python": {
  "cases": 100000,
  "mismatches": 0
 },
 "pyascon": {
  "status": "not available",
  "reason": "No module named 'ascon'"
 },
 "pytest_core": {
  "returncode": 0,
  "tail": "282 passed in 0.36s"
 },
 "conformant": true
}
```

## E1 Plaintext sensitivity (one-byte change, same key and counter)
An ideal random source passes each test in ~95 % of instances; 'consistent_with_ideal' means both pass proportions are above the 3-sigma lower bound for p = 0.95.

| scheme | instances | npcr_mean | uaci_mean | npcr_pass | uaci_pass | both_pass | npcr_pass_lower_bound | consistent_with_ideal |
|---|---|---|---|---|---|---|---|---|
| AES-256-GCM-fixed-nonce | 2778 | 0.0003179 | 8.091e-06 | 0 | 0 | 0 | 0.9376 | False |
| Ascon-fixed-nonce | 2778 | 49.57 | 16.65 | 0.0007199 | 0.00288 | 0.0007199 | 0.9376 | False |
| F | 2778 | 99.61 | 33.46 | 0.9492 | 0.95 | 0.9014 | 0.9376 | True |
| N | 2778 | 2.613 | 0.8777 | 0 | 0 | 0 | 0.9376 | False |
| S | 2778 | 99.61 | 33.46 | 0.9449 | 0.96 | 0.9057 | 0.9376 | True |
| ideal-random | 2778 | 99.61 | 33.46 | 0.9503 | 0.9536 | 0.9068 | 0.9376 | True |
| v2-1r | 2778 | 5.187 | 1.742 | 0 | 0 | 0 | 0.9376 | False |
| v2-2r | 2778 | 99.61 | 33.46 | 0.9057 | 0.9482 | 0.8578 | 0.9376 | False |

## E2 Key-bit and counter sensitivity
| scheme | kind | instances | npcr_mean | uaci_mean | both_pass |
|---|---|---|---|---|---|
| F | counter | 2778 | 99.61 | 33.46 | 0.8913 |
| F | key_bit | 2778 | 99.61 | 33.46 | 0.9122 |
| N | counter | 2778 | 99.61 | 33.46 | 0.8913 |
| N | key_bit | 2778 | 99.61 | 33.46 | 0.8978 |
| S | counter | 2778 | 99.61 | 33.46 | 0.9039 |
| S | key_bit | 2778 | 99.61 | 33.46 | 0.8963 |
| v2-2r | key_bit | 2778 | 99.61 | 33.46 | 0.9017 |

## E3 Ciphertext statistics
| index | mean | min | max |
|---|---|---|---|
| cipher_entropy | 7.999 | 7.999 | 8 |
| local_entropy | 7.902 | 7.897 | 7.908 |
| chi2_p | 0.4903 | 0.001363 | 0.9995 |
| corr_h | -0.0001904 | -0.02119 | 0.01745 |
| corr_v | -0.0001076 | -0.01744 | 0.02029 |
| corr_d | -4.546e-05 | -0.01739 | 0.01904 |
| plain_corr_h | 0.9425 | 0.4634 | 0.9994 |

Local-entropy within acceptance interval: 0.941 of images; chi-square p>0.01: 0.994

## E3 NIST SP 800-22 (subset: 9 of 15 tests implemented here)
The remaining six tests (Universal, Overlapping/Non-overlapping template, Linear complexity, Random excursions, Random excursions variant) are NOT run by this package; run the official NIST STS on the same bit streams if the paper claims the full suite.

| test | sequences | proportion | lo | hi | proportion_ok | uniformity_p | uniformity_ok |
|---|---|---|---|---|---|---|---|
| Frequency | 1000 | 0.984 | 0.9806 | 0.9994 | True | 0.9277 | True |
| BlockFrequency | 1000 | 0.991 | 0.9806 | 0.9994 | True | 0.009603 | True |
| Runs | 1000 | 0.988 | 0.9806 | 0.9994 | True | 0.2557 | True |
| LongestRun | 1000 | 0.993 | 0.9806 | 0.9994 | True | 0.5831 | True |
| Rank | 1000 | 0.991 | 0.9806 | 0.9994 | True | 0.2012 | True |
| DFT | 1000 | 0.997 | 0.9806 | 0.9994 | True | 0.8074 | True |
| Serial | 2000 | 0.9905 | 0.9833 | 0.9967 | True | 0.8906 | True |
| ApproximateEntropy | 1000 | 0.989 | 0.9806 | 0.9994 | True | 0.6101 | True |
| CumulativeSums | 2000 | 0.9835 | 0.9833 | 0.9967 | True | 0.1114 | True |

## E5 Attack-oriented checks
| check | scheme | mean | min | max | count |
|---|---|---|---|---|---|
| replay_under_new_counter_accepted | S | 0 | 0 | 0 | 1 |
| reuse_xor_leak | AES-256-GCM-SIV | 0.003951 | 0.003642 | 0.004328 | 50 |
| reuse_xor_leak | AES-256-GCM-fixed-nonce | 1 | 1 | 1 | 50 |
| reuse_xor_leak | Ascon-fixed-nonce | 0.003984 | 0.003662 | 0.004374 | 50 |
| reuse_xor_leak | F | 0.003892 | 0.00352 | 0.004217 | 50 |
| reuse_xor_leak | N | 0.00489 | 0.004562 | 0.005193 | 50 |
| reuse_xor_leak | S | 0.003894 | 0.003571 | 0.004257 | 50 |
| shared_content_leak | AES-256-GCM-fixed-nonce | 1 | 1 | 1 | 50 |
| shared_content_leak | Ascon-fixed-nonce | 1 | 1 | 1 | 50 |
| shared_content_leak | F | 0.003938 | 0.003418 | 0.004283 | 50 |
| shared_content_leak | N | 1 | 1 | 1 | 50 |
| shared_content_leak | S | 0.003879 | 0.003459 | 0.004384 | 50 |
| splice_accepted_fraction | S | 0 | 0 | 0 | 1 |
| structured_bit_balance | S | 0.5004 | 0.5001 | 0.5006 | 6 |
| structured_cipher_entropy | S | 7.999 | 7.999 | 7.999 | 6 |
| tamper_detected_fraction | S | 1 | 1 | 1 | 1 |

## E6 Frame time (ms), median with quartiles
Rows 'tiled ... T=n' for AES-GCM/ChaCha use a Python thread pool and are dominated by Python overhead; compare against the whole-frame AES-GCM row, not against them.

| size | scheme | threads | median_ms | q1_ms | q3_ms | mb_per_s |
|---|---|---|---|---|---|---|
| 256 | Ascon-AEAD128 (whole frame, 1 stream) | 1 | 0.2445 | 0.2405 | 0.2533 | 804 |
| 256 | AES-256-GCM (whole frame) | 1 | 0.02879 | 0.02625 | 0.03289 | 6828 |
| 256 | AES-128-GCM (whole frame) | 1 | 0.02437 | 0.0223 | 0.02928 | 8067 |
| 256 | AES-256-GCM-SIV (whole frame) | 1 | 0.3385 | 0.3291 | 0.4006 | 580.8 |
| 256 | ChaCha20-Poly1305 (whole frame) | 1 | 0.05551 | 0.04647 | 0.06355 | 3542 |
| 256 | Ascon-SIV-Tile N (nonce) T=1 | 1 | 0.2769 | 0.2683 | 0.3022 | 710.1 |
| 256 | Ascon-SIV-Tile S (two-pass) T=1 | 1 | 1.005 | 0.9541 | 1.102 | 195.7 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=1 | 1 | 0.5349 | 0.5051 | 0.6293 | 367.6 |
| 256 | AES-256-GCM tiled 16KiB T=1 | 1 | 0.04384 | 0.03823 | 0.05137 | 4484 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=1 | 1 | 0.06747 | 0.06376 | 0.07757 | 2914 |
| 256 | Ascon-SIV-Tile N (nonce) T=2 | 2 | 0.2906 | 0.2366 | 2.512 | 676.7 |
| 256 | Ascon-SIV-Tile S (two-pass) T=2 | 2 | 0.8483 | 0.8212 | 0.9939 | 231.8 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=2 | 2 | 0.5068 | 0.4324 | 0.5555 | 387.9 |
| 256 | AES-256-GCM tiled 16KiB T=2 | 2 | 0.1711 | 0.1585 | 0.2103 | 1149 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=2 | 2 | 0.2704 | 0.2379 | 0.3045 | 727.2 |
| 256 | Ascon-SIV-Tile N (nonce) T=4 | 4 | 0.2399 | 0.2218 | 0.3174 | 819.7 |
| 256 | Ascon-SIV-Tile S (two-pass) T=4 | 4 | 0.7694 | 0.7443 | 0.8465 | 255.5 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=4 | 4 | 0.4549 | 0.4147 | 1.2 | 432.2 |
| 256 | AES-256-GCM tiled 16KiB T=4 | 4 | 0.2064 | 0.1729 | 0.252 | 952.5 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=4 | 4 | 0.3233 | 0.2709 | 0.3613 | 608.1 |
| 256 | Ascon-SIV-Tile N (nonce) T=8 | 8 | 0.2957 | 0.2468 | 0.3738 | 664.8 |
| 256 | Ascon-SIV-Tile S (two-pass) T=8 | 8 | 0.8239 | 0.7473 | 0.9109 | 238.6 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=8 | 8 | 0.4484 | 0.3996 | 0.5725 | 438.5 |
| 256 | AES-256-GCM tiled 16KiB T=8 | 8 | 0.2172 | 0.2007 | 0.2889 | 905.4 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=8 | 8 | 0.3157 | 0.289 | 0.3424 | 622.7 |
| 256 | Ascon-SIV-Tile N (nonce) T=12 | 12 | 0.3894 | 0.3013 | 1.096 | 505 |
| 256 | Ascon-SIV-Tile S (two-pass) T=12 | 12 | 0.8704 | 0.7915 | 1.009 | 225.9 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=12 | 12 | 0.5467 | 0.4545 | 0.652 | 359.6 |
| 256 | AES-256-GCM tiled 16KiB T=12 | 12 | 0.2009 | 0.1736 | 0.249 | 978.4 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=12 | 12 | 0.3331 | 0.3025 | 0.36 | 590.3 |
| 256 | Ascon-SIV-Tile N (nonce) T=24 | 24 | 7.359 | 6.025 | 7.859 | 26.72 |
| 256 | Ascon-SIV-Tile S (two-pass) T=24 | 24 | 12.06 | 10.77 | 13.56 | 16.3 |
| 256 | Ascon-SIV-Tile F (fast-SIV) T=24 | 24 | 12.13 | 11.71 | 14.07 | 16.21 |
| 256 | AES-256-GCM tiled 16KiB T=24 | 24 | 0.2625 | 0.2249 | 0.3137 | 748.9 |
| 256 | ChaCha20-Poly1305 tiled 16KiB T=24 | 24 | 0.3187 | 0.2807 | 0.4008 | 616.9 |
| 256 | v2 chain core 2 rounds T=1 | 1 | 1.484 | 1.438 | 1.576 | 132.5 |
| 512 | Ascon-AEAD128 (whole frame, 1 stream) | 1 | 0.9447 | 0.9258 | 0.9611 | 832.4 |
| 512 | AES-256-GCM (whole frame) | 1 | 0.1141 | 0.09492 | 0.1338 | 6892 |
| 512 | AES-128-GCM (whole frame) | 1 | 0.08505 | 0.07665 | 0.1072 | 9247 |
| 512 | AES-256-GCM-SIV (whole frame) | 1 | 1.343 | 1.316 | 1.387 | 585.5 |
| 512 | ChaCha20-Poly1305 (whole frame) | 1 | 0.2118 | 0.1819 | 0.2443 | 3713 |
| 512 | Ascon-SIV-Tile N (nonce) T=1 | 1 | 1.078 | 1.015 | 1.186 | 729.7 |
| 512 | Ascon-SIV-Tile S (two-pass) T=1 | 1 | 3.934 | 3.82 | 4.174 | 199.9 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=1 | 1 | 2.09 | 1.986 | 2.221 | 376.3 |
| 512 | AES-256-GCM tiled 16KiB T=1 | 1 | 0.1539 | 0.1245 | 0.204 | 5112 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=1 | 1 | 0.2451 | 0.2264 | 0.2725 | 3209 |
| 512 | Ascon-SIV-Tile N (nonce) T=2 | 2 | 0.6649 | 0.5624 | 0.9015 | 1183 |
| 512 | Ascon-SIV-Tile S (two-pass) T=2 | 2 | 2.101 | 2.016 | 2.266 | 374.3 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=2 | 2 | 1.125 | 1.094 | 1.311 | 698.7 |
| 512 | AES-256-GCM tiled 16KiB T=2 | 2 | 0.5901 | 0.5049 | 0.7044 | 1333 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=2 | 2 | 0.9033 | 0.7918 | 1.095 | 870.7 |
| 512 | Ascon-SIV-Tile N (nonce) T=4 | 4 | 0.4492 | 0.4264 | 0.5061 | 1751 |
| 512 | Ascon-SIV-Tile S (two-pass) T=4 | 4 | 1.516 | 1.387 | 1.671 | 518.9 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=4 | 4 | 0.8704 | 0.7647 | 1.035 | 903.5 |
| 512 | AES-256-GCM tiled 16KiB T=4 | 4 | 0.5765 | 0.5246 | 0.7064 | 1364 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=4 | 4 | 0.8697 | 0.7465 | 1.095 | 904.3 |
| 512 | Ascon-SIV-Tile N (nonce) T=8 | 8 | 0.3636 | 0.3186 | 0.4254 | 2163 |
| 512 | Ascon-SIV-Tile S (two-pass) T=8 | 8 | 1.022 | 0.8933 | 1.138 | 769.9 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=8 | 8 | 0.5863 | 0.523 | 0.6854 | 1341 |
| 512 | AES-256-GCM tiled 16KiB T=8 | 8 | 0.593 | 0.559 | 0.6599 | 1326 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=8 | 8 | 0.9295 | 0.8673 | 0.997 | 846.1 |
| 512 | Ascon-SIV-Tile N (nonce) T=12 | 12 | 0.4429 | 0.3238 | 0.4845 | 1775 |
| 512 | Ascon-SIV-Tile S (two-pass) T=12 | 12 | 1.057 | 0.9176 | 1.348 | 744.2 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=12 | 12 | 0.6789 | 0.5511 | 0.8532 | 1158 |
| 512 | AES-256-GCM tiled 16KiB T=12 | 12 | 0.6919 | 0.6109 | 0.7671 | 1137 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=12 | 12 | 0.8584 | 0.7755 | 0.9606 | 916.2 |
| 512 | Ascon-SIV-Tile N (nonce) T=24 | 24 | 5.609 | 4.174 | 7.202 | 140.2 |
| 512 | Ascon-SIV-Tile S (two-pass) T=24 | 24 | 12.51 | 10.72 | 13.55 | 62.85 |
| 512 | Ascon-SIV-Tile F (fast-SIV) T=24 | 24 | 12 | 9.834 | 13.31 | 65.51 |
| 512 | AES-256-GCM tiled 16KiB T=24 | 24 | 0.7549 | 0.6329 | 0.9148 | 1042 |
| 512 | ChaCha20-Poly1305 tiled 16KiB T=24 | 24 | 0.9665 | 0.8477 | 1.1 | 813.7 |
| 512 | v2 chain core 2 rounds T=1 | 1 | 5.879 | 5.767 | 6.094 | 133.8 |

### Tile-size sweep
| size | scheme | threads | tile | median_ms | q1_ms | q3_ms | overhead_bytes_per_frame |
|---|---|---|---|---|---|---|---|
| 256 | Ascon-SIV-Tile S | 1 | 1024 | 1.042 | 1.04 | 1.051 | 3088 |
| 256 | Ascon-SIV-Tile N | 1 | 1024 | 0.2833 | 0.2801 | 0.2951 | 3088 |
| 256 | Ascon-SIV-Tile S | 1 | 2048 | 0.9987 | 0.9922 | 1.015 | 1552 |
| 256 | Ascon-SIV-Tile N | 1 | 2048 | 0.2753 | 0.2702 | 0.2895 | 1552 |
| 256 | Ascon-SIV-Tile S | 1 | 4096 | 0.9795 | 0.971 | 0.9906 | 784 |
| 256 | Ascon-SIV-Tile N | 1 | 4096 | 0.2691 | 0.2631 | 0.2799 | 784 |
| 256 | Ascon-SIV-Tile S | 1 | 8192 | 0.964 | 0.9555 | 0.9773 | 400 |
| 256 | Ascon-SIV-Tile N | 1 | 8192 | 0.2716 | 0.2599 | 0.288 | 400 |
| 256 | Ascon-SIV-Tile S | 1 | 16384 | 0.9535 | 0.947 | 0.9767 | 208 |
| 256 | Ascon-SIV-Tile N | 1 | 16384 | 0.2534 | 0.2515 | 0.2691 | 208 |
| 256 | Ascon-SIV-Tile S | 1 | 32768 | 0.9404 | 0.9373 | 0.9436 | 112 |
| 256 | Ascon-SIV-Tile N | 1 | 32768 | 0.2448 | 0.2431 | 0.2477 | 112 |
| 256 | Ascon-SIV-Tile S | 1 | 65536 | 0.9405 | 0.9347 | 0.9445 | 64 |
| 256 | Ascon-SIV-Tile N | 1 | 65536 | 0.2447 | 0.2429 | 0.2463 | 64 |
| 256 | Ascon-SIV-Tile S | 8 | 1024 | 0.2202 | 0.1748 | 0.2784 | 3088 |
| 256 | Ascon-SIV-Tile N | 8 | 1024 | 0.06886 | 0.05558 | 0.07737 | 3088 |
| 256 | Ascon-SIV-Tile S | 8 | 2048 | 0.2317 | 0.1992 | 0.2821 | 1552 |
| 256 | Ascon-SIV-Tile N | 8 | 2048 | 0.07076 | 0.06642 | 0.08267 | 1552 |
| 256 | Ascon-SIV-Tile S | 8 | 4096 | 0.2124 | 0.191 | 0.3017 | 784 |
| 256 | Ascon-SIV-Tile N | 8 | 4096 | 0.08027 | 0.06538 | 0.09498 | 784 |
| 256 | Ascon-SIV-Tile S | 8 | 8192 | 0.3553 | 0.346 | 0.4133 | 400 |
| 256 | Ascon-SIV-Tile N | 8 | 8192 | 0.1136 | 0.1092 | 0.1446 | 400 |
| 256 | Ascon-SIV-Tile S | 8 | 16384 | 0.6447 | 0.6389 | 0.657 | 208 |
| 256 | Ascon-SIV-Tile N | 8 | 16384 | 0.1815 | 0.178 | 0.1977 | 208 |
| 256 | Ascon-SIV-Tile S | 8 | 32768 | 0.2111 | 0.1758 | 0.2329 | 112 |
| 256 | Ascon-SIV-Tile N | 8 | 32768 | 0.06672 | 0.05985 | 0.07611 | 112 |
| 256 | Ascon-SIV-Tile S | 8 | 65536 | 0.3374 | 0.3279 | 0.3993 | 64 |
| 256 | Ascon-SIV-Tile N | 8 | 65536 | 0.09694 | 0.09282 | 0.1132 | 64 |
| 512 | Ascon-SIV-Tile S | 1 | 1024 | 4.213 | 4.169 | 4.352 | 1.23e+04 |
| 512 | Ascon-SIV-Tile N | 1 | 1024 | 1.162 | 1.098 | 1.222 | 1.23e+04 |
| 512 | Ascon-SIV-Tile S | 1 | 2048 | 4.071 | 3.993 | 4.218 | 6160 |
| 512 | Ascon-SIV-Tile N | 1 | 2048 | 1.091 | 1.05 | 1.144 | 6160 |
| 512 | Ascon-SIV-Tile S | 1 | 4096 | 4.007 | 3.925 | 4.163 | 3088 |
| 512 | Ascon-SIV-Tile N | 1 | 4096 | 1.131 | 1.035 | 1.163 | 3088 |
| 512 | Ascon-SIV-Tile S | 1 | 8192 | 3.982 | 3.839 | 4.116 | 1552 |
| 512 | Ascon-SIV-Tile N | 1 | 8192 | 1.088 | 1.021 | 1.135 | 1552 |
| 512 | Ascon-SIV-Tile S | 1 | 16384 | 3.884 | 3.819 | 4.019 | 784 |
| 512 | Ascon-SIV-Tile N | 1 | 16384 | 1.025 | 1.009 | 1.133 | 784 |
| 512 | Ascon-SIV-Tile S | 1 | 32768 | 3.952 | 3.811 | 4.104 | 400 |
| 512 | Ascon-SIV-Tile N | 1 | 32768 | 1.058 | 1.012 | 1.145 | 400 |
| 512 | Ascon-SIV-Tile S | 1 | 65536 | 3.793 | 3.768 | 3.895 | 208 |
| 512 | Ascon-SIV-Tile N | 1 | 65536 | 1.021 | 0.9792 | 1.081 | 208 |
| 512 | Ascon-SIV-Tile S | 8 | 1024 | 1.106 | 0.7228 | 1.13 | 1.23e+04 |
| 512 | Ascon-SIV-Tile N | 8 | 1024 | 0.2862 | 0.1987 | 0.2922 | 1.23e+04 |
| 512 | Ascon-SIV-Tile S | 8 | 2048 | 0.9664 | 0.6838 | 1.034 | 6160 |
| 512 | Ascon-SIV-Tile N | 8 | 2048 | 0.2788 | 0.2672 | 0.2956 | 6160 |
| 512 | Ascon-SIV-Tile S | 8 | 4096 | 0.9638 | 0.6187 | 1.007 | 3088 |
| 512 | Ascon-SIV-Tile N | 8 | 4096 | 0.272 | 0.2183 | 0.2837 | 3088 |
| 512 | Ascon-SIV-Tile S | 8 | 8192 | 1.009 | 0.7994 | 1.173 | 1552 |
| 512 | Ascon-SIV-Tile N | 8 | 8192 | 0.2832 | 0.2554 | 0.3215 | 1552 |
| 512 | Ascon-SIV-Tile S | 8 | 16384 | 1.09 | 0.7847 | 1.293 | 784 |
| 512 | Ascon-SIV-Tile N | 8 | 16384 | 0.3051 | 0.2371 | 0.3542 | 784 |
| 512 | Ascon-SIV-Tile S | 8 | 32768 | 1.624 | 1.41 | 2.24 | 400 |
| 512 | Ascon-SIV-Tile N | 8 | 32768 | 0.4429 | 0.4082 | 0.6085 | 400 |
| 512 | Ascon-SIV-Tile S | 8 | 65536 | 2.667 | 2.621 | 2.771 | 208 |
| 512 | Ascon-SIV-Tile N | 8 | 65536 | 0.7635 | 0.7 | 0.7942 | 208 |

### Governance cost
| scheme | median_ms | q1_ms | q3_ms |
|---|---|---|---|
| per-frame ECDH+HKDF+AEAD+ECDSA (AES-256-GCM) | 0.08912 | 0.08856 | 0.09201 |
| session ECDH once + checkpoint every 16 (AES-256-GCM) | 0.01865 | 0.01778 | 0.01878 |

## E7 Loss tolerance without retransmission
PSNR is capped at 99 dB (identical image). The advantage over whole-frame AEAD comes from TILING: any per-tile AEAD (for example tiled AES-GCM) loses the same tiles. What Profile S adds on top is the content-bound IV and the frame-level binding, at the cost shown in E6.

| scenario | burst | loss | scheme | authenticated_fraction | psnr | ssim |
|---|---|---|---|---|---|---|
| still | False | 0 | Ascon-SIV-Tile S (tiles) | 1 | 99 | 1 |
| still | False | 0 | whole-frame AEAD | 1 | 99 | 1 |
| still | False | 0.01 | Ascon-SIV-Tile S (tiles) | 0.9903 | 55.09 | 0.997 |
| still | False | 0.01 | whole-frame AEAD | 0.1875 | 29.12 | 0.4853 |
| still | False | 0.03 | Ascon-SIV-Tile S (tiles) | 0.9705 | 39.93 | 0.9908 |
| still | False | 0.03 | whole-frame AEAD | 0 | 12.86 | 0.3645 |
| still | False | 0.05 | Ascon-SIV-Tile S (tiles) | 0.9502 | 37.09 | 0.9844 |
| still | False | 0.05 | whole-frame AEAD | 0 | 12.86 | 0.3645 |
| still | False | 0.1 | Ascon-SIV-Tile S (tiles) | 0.8995 | 33.82 | 0.9685 |
| still | False | 0.1 | whole-frame AEAD | 0 | 12.86 | 0.3645 |
| still | True | 0 | Ascon-SIV-Tile S (tiles) | 1 | 99 | 1 |
| still | True | 0 | whole-frame AEAD | 1 | 99 | 1 |
| still | True | 0.01 | Ascon-SIV-Tile S (tiles) | 0.9898 | 68.73 | 0.9964 |
| still | True | 0.01 | whole-frame AEAD | 0.4525 | 51.83 | 0.6521 |
| still | True | 0.03 | Ascon-SIV-Tile S (tiles) | 0.9731 | 45.92 | 0.9906 |
| still | True | 0.03 | whole-frame AEAD | 0.0875 | 20.34 | 0.4208 |
| still | True | 0.05 | Ascon-SIV-Tile S (tiles) | 0.9549 | 39.54 | 0.9843 |
| still | True | 0.05 | whole-frame AEAD | 0.025 | 15.03 | 0.3824 |
| still | True | 0.1 | Ascon-SIV-Tile S (tiles) | 0.9132 | 34.36 | 0.9701 |
| still | True | 0.1 | whole-frame AEAD | 0 | 12.86 | 0.3645 |
| video | False | 0 | Ascon-SIV-Tile S (tiles) | 1 | 99 | 1 |
| video | False | 0 | whole-frame AEAD | 1 | 99 | 1 |
| video | False | 0.01 | Ascon-SIV-Tile S (tiles) | 0.9906 | 88.69 | 0.9999 |
| video | False | 0.01 | whole-frame AEAD | 0.1 | 39.72 | 0.9951 |
| video | False | 0.03 | Ascon-SIV-Tile S (tiles) | 0.9714 | 75.17 | 0.9998 |
| video | False | 0.03 | whole-frame AEAD | 0 | 33.13 | 0.9946 |
| video | False | 0.05 | Ascon-SIV-Tile S (tiles) | 0.9529 | 66.86 | 0.9996 |
| video | False | 0.05 | whole-frame AEAD | 0 | 33.13 | 0.9946 |
| video | False | 0.1 | Ascon-SIV-Tile S (tiles) | 0.9031 | 42.97 | 0.999 |
| video | False | 0.1 | whole-frame AEAD | 0 | 33.13 | 0.9946 |
| video | True | 0 | Ascon-SIV-Tile S (tiles) | 1 | 99 | 1 |
| video | True | 0 | whole-frame AEAD | 1 | 99 | 1 |
| video | True | 0.01 | Ascon-SIV-Tile S (tiles) | 0.9911 | 90.64 | 0.9999 |
| video | True | 0.01 | whole-frame AEAD | 0.5 | 66.07 | 0.9973 |
| video | True | 0.03 | Ascon-SIV-Tile S (tiles) | 0.9685 | 81.92 | 0.9997 |
| video | True | 0.03 | whole-frame AEAD | 0.1 | 39.72 | 0.9951 |
| video | True | 0.05 | Ascon-SIV-Tile S (tiles) | 0.9599 | 71.75 | 0.9996 |
| video | True | 0.05 | whole-frame AEAD | 0 | 33.13 | 0.9946 |
| video | True | 0.1 | Ascon-SIV-Tile S (tiles) | 0.9089 | 53.13 | 0.9991 |
| video | True | 0.1 | whole-frame AEAD | 0 | 33.13 | 0.9946 |

## E8 Wire cost and link model
| size | scheme | datagrams | wire_bytes | plaintext_bytes | overhead_pct | serialise_ms | latency_p50_ms | latency_p95_ms | enc_ms | dec_ms | fps_cpu | fps_link |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 256 | Ascon-SIV-Tile S | 192 | 211200 | 196608 | 7.422 | 84.48 | 108.8 | 112.6 | 1.055 | 1.008 | 947.6 | 11.84 |
| 256 | whole-frame Ascon-AEAD128 | 193 | 202040 | 196608 | 2.763 | 80.82 | 105.6 | 110.1 | 0.2251 |  | 4442 | 12.37 |
| 256 | whole-frame AES-256-GCM | 193 | 202040 | 196608 | 2.763 | 80.82 | 106 | 110.1 | 0.01853 |  | 5.395e+04 | 12.37 |
| 256 | per-frame governance (ECDH+ECDSA bytes added) | 193 | 204481 | 196608 | 4.004 | 81.79 |  |  |  |  |  | 12.23 |
| 512 | Ascon-SIV-Tile S | 768 | 844800 | 786432 | 7.422 | 337.9 | 361.5 | 366.2 | 4.04 | 4.039 | 247.5 | 2.959 |
| 512 | whole-frame Ascon-AEAD128 | 769 | 807992 | 786432 | 2.741 | 323.2 | 347.9 | 351.3 | 0.8935 |  | 1119 | 3.094 |
| 512 | whole-frame AES-256-GCM | 769 | 807992 | 786432 | 2.741 | 323.2 | 347.9 | 351.5 | 0.07462 |  | 1.34e+04 | 3.094 |
| 512 | per-frame governance (ECDH+ECDSA bytes added) | 769 | 817345 | 786432 | 3.931 | 326.9 |  |  |  |  |  | 3.059 |

## E9 Ledger emulation
### Saturation
| V | f | q | batch_max | rep | committed | throughput_tps | lat_p50_ms | lat_p95_ms | lat_p99_ms | views | safe | verifies_per_tx |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 4 | 1 | 3 | 10 | 0 | 2000 | 1716 | 74.2 | 76.85 | 77.46 | 0 | True | 9.472 |
| 4 | 1 | 3 | 10 | 1 | 2000 | 1688 | 75.55 | 77.67 | 78.44 | 0 | True | 9.414 |
| 4 | 1 | 3 | 10 | 2 | 2000 | 1694 | 75.07 | 77.84 | 78.54 | 0 | True | 9.431 |
| 4 | 1 | 3 | 10 | 3 | 2000 | 1695 | 75.23 | 78.12 | 78.67 | 0 | True | 9.432 |
| 4 | 1 | 3 | 10 | 4 | 2000 | 1673 | 75.7 | 77.98 | 78.92 | 0 | True | 9.421 |
| 4 | 1 | 3 | 50 | 0 | 2000 | 6919 | 17.25 | 22.75 | 29.86 | 0 | True | 7.559 |
| 4 | 1 | 3 | 50 | 1 | 2000 | 6477 | 18.2 | 23.82 | 31.91 | 0 | True | 7.583 |
| 4 | 1 | 3 | 50 | 2 | 2000 | 6479 | 18.28 | 25.66 | 31.87 | 0 | True | 7.615 |
| 4 | 1 | 3 | 50 | 3 | 2000 | 6727 | 17.52 | 25.11 | 29.1 | 0 | True | 7.548 |
| 4 | 1 | 3 | 50 | 4 | 2000 | 6520 | 17.83 | 27.95 | 30.93 | 0 | True | 7.565 |
| 4 | 1 | 3 | 200 | 0 | 2000 | 6175 | 19.01 | 32.08 | 33.81 | 0 | True | 7.521 |
| 4 | 1 | 3 | 200 | 1 | 2000 | 6231 | 18.45 | 24.67 | 26.11 | 0 | True | 7.47 |
| 4 | 1 | 3 | 200 | 2 | 2000 | 5508 | 21.77 | 27.7 | 29.61 | 0 | True | 7.505 |
| 4 | 1 | 3 | 200 | 3 | 2000 | 5383 | 22.86 | 27.36 | 31.43 | 0 | True | 7.533 |
| 4 | 1 | 3 | 200 | 4 | 2000 | 6180 | 18.37 | 26.87 | 34.81 | 0 | True | 7.487 |
| 7 | 2 | 5 | 10 | 0 | 2000 | 1749 | 71.88 | 75.17 | 76.8 | 0 | True | 21.66 |
| 7 | 2 | 5 | 10 | 1 | 2000 | 1720 | 72.92 | 76.78 | 78.18 | 0 | True | 21.49 |
| 7 | 2 | 5 | 10 | 2 | 2000 | 1725 | 72.67 | 76.87 | 78.19 | 0 | True | 21.47 |
| 7 | 2 | 5 | 10 | 3 | 2000 | 1752 | 71.99 | 75.38 | 77.02 | 0 | True | 21.53 |
| 7 | 2 | 5 | 10 | 4 | 2000 | 1706 | 73.14 | 78.09 | 78.5 | 0 | True | 21.48 |
| 7 | 2 | 5 | 50 | 0 | 2000 | 5096 | 22.4 | 35.37 | 37.31 | 0 | True | 15.17 |
| 7 | 2 | 5 | 50 | 1 | 2000 | 4998 | 24.15 | 36.64 | 40.25 | 0 | True | 15.11 |
| 7 | 2 | 5 | 50 | 2 | 2000 | 4660 | 25.77 | 38.44 | 46.02 | 0 | True | 15.36 |
| 7 | 2 | 5 | 50 | 3 | 2000 | 5424 | 22.22 | 28.12 | 41.56 | 0 | True | 15.14 |
| 7 | 2 | 5 | 50 | 4 | 2000 | 4790 | 24.63 | 34.91 | 37.47 | 0 | True | 15.16 |
| 7 | 2 | 5 | 200 | 0 | 2000 | 4834 | 24.69 | 32.43 | 33.47 | 0 | True | 14.5 |
| 7 | 2 | 5 | 200 | 1 | 2000 | 4705 | 25.28 | 33.97 | 36.58 | 0 | True | 14.62 |
| 7 | 2 | 5 | 200 | 2 | 2000 | 4387 | 26.7 | 34.75 | 36.42 | 0 | True | 14.75 |
| 7 | 2 | 5 | 200 | 3 | 2000 | 4881 | 23.5 | 37.45 | 40.57 | 0 | True | 14.85 |
| 7 | 2 | 5 | 200 | 4 | 2000 | 4841 | 23.34 | 37.42 | 43.71 | 0 | True | 14.72 |
| 10 | 3 | 7 | 10 | 0 | 2000 | 1690 | 73.71 | 80.95 | 83.33 | 0 | True | 37.35 |
| 10 | 3 | 7 | 10 | 1 | 2000 | 1728 | 72.75 | 76.24 | 76.75 | 0 | True | 37.19 |
| 10 | 3 | 7 | 10 | 2 | 2000 | 1705 | 73.59 | 77.61 | 79.44 | 0 | True | 37.2 |
| 10 | 3 | 7 | 10 | 3 | 2000 | 1758 | 71.67 | 75.73 | 77.24 | 0 | True | 37.23 |
| 10 | 3 | 7 | 10 | 4 | 2000 | 1714 | 72.75 | 78.08 | 80.76 | 0 | True | 37.25 |
| 10 | 3 | 7 | 50 | 0 | 2000 | 3709 | 30.2 | 45.71 | 50.24 | 0 | True | 23.55 |
| 10 | 3 | 7 | 50 | 1 | 2000 | 3654 | 32.08 | 45.34 | 48.24 | 0 | True | 23.65 |
| 10 | 3 | 7 | 50 | 2 | 2000 | 3792 | 31.49 | 42.22 | 49.36 | 0 | True | 23.89 |
| 10 | 3 | 7 | 50 | 3 | 2000 | 3705 | 31.38 | 41.98 | 45.29 | 0 | True | 24.03 |
| 10 | 3 | 7 | 50 | 4 | 2000 | 3842 | 29.73 | 40.72 | 50.13 | 0 | True | 23.75 |
| 10 | 3 | 7 | 200 | 0 | 2000 | 3751 | 30.92 | 40.61 | 42.29 | 0 | True | 23.25 |
| 10 | 3 | 7 | 200 | 1 | 2000 | 3641 | 31.59 | 43.64 | 47.09 | 0 | True | 22.57 |
| 10 | 3 | 7 | 200 | 2 | 2000 | 3715 | 31.88 | 42.05 | 44.51 | 0 | True | 23.29 |
| 10 | 3 | 7 | 200 | 3 | 2000 | 3556 | 33.49 | 42.4 | 44.89 | 0 | True | 22.52 |
| 10 | 3 | 7 | 200 | 4 | 2000 | 3416 | 33.62 | 46.27 | 47.94 | 0 | True | 23.25 |
| 13 | 4 | 9 | 10 | 0 | 2000 | 1357 | 90.77 | 105.5 | 108.7 | 0 | True | 56.79 |
| 13 | 4 | 9 | 10 | 1 | 2000 | 1328 | 94.54 | 108.8 | 113.2 | 0 | True | 56.5 |
| 13 | 4 | 9 | 10 | 2 | 2000 | 1307 | 92.15 | 116.6 | 122 | 0 | True | 56.65 |
| 13 | 4 | 9 | 10 | 3 | 2000 | 1459 | 85.46 | 96.48 | 105.1 | 0 | True | 56.39 |
| 13 | 4 | 9 | 10 | 4 | 2000 | 1493 | 83.83 | 91.87 | 95.64 | 0 | True | 56.41 |
| 13 | 4 | 9 | 50 | 0 | 2000 | 3503 | 32.74 | 45.99 | 53.95 | 0 | True | 33.2 |
| 13 | 4 | 9 | 50 | 1 | 2000 | 3063 | 35.64 | 55.44 | 67.68 | 0 | True | 33.05 |
| 13 | 4 | 9 | 50 | 2 | 2000 | 3315 | 34.61 | 48.9 | 57.57 | 0 | True | 32.98 |
| 13 | 4 | 9 | 50 | 3 | 2000 | 3132 | 35.38 | 55.13 | 59.26 | 0 | True | 32.72 |
| 13 | 4 | 9 | 50 | 4 | 2000 | 3153 | 36.34 | 51.79 | 57.47 | 0 | True | 33.21 |
| 13 | 4 | 9 | 200 | 0 | 2000 | 3193 | 35.62 | 47.16 | 51.97 | 0 | True | 33.47 |
| 13 | 4 | 9 | 200 | 1 | 2000 | 3249 | 34.21 | 51.6 | 65.87 | 0 | True | 32.31 |
| 13 | 4 | 9 | 200 | 2 | 2000 | 3333 | 33.67 | 42.38 | 49.48 | 0 | True | 31.59 |
| 13 | 4 | 9 | 200 | 3 | 2000 | 3272 | 35.14 | 45.74 | 48.27 | 0 | True | 33.33 |
| 13 | 4 | 9 | 200 | 4 | 2000 | 3127 | 36.69 | 50.11 | 53.35 | 0 | True | 30.92 |

### Open loop (batch size = best saturation configuration)
| V | batch_max | offered_tps | throughput_tps | lat_p50_ms | lat_p95_ms | lat_p99_ms | safe |
|---|---|---|---|---|---|---|---|
| 4 | 50 | 1630 | 1623 | 4.307 | 7.128 | 7.817 | True |
| 4 | 50 | 3260 | 3229 | 5.843 | 8.463 | 8.971 | True |
| 4 | 50 | 4890 | 4834 | 7.195 | 10.14 | 11.55 | True |
| 4 | 50 | 5868 | 5627 | 8.623 | 14.05 | 21.95 | True |
| 4 | 50 | 7171 | 6903 | 23.65 | 28.88 | 31.02 | True |

### Faults
| V | scenario | committed | n_tx | timeouts | lat_p50_ms | lat_p95_ms | lat_p99_ms | views | view_changes | safe |
|---|---|---|---|---|---|---|---|---|---|---|
| 4 | none | 1000 | 1000 | 0 | 4.282 | 6.449 | 6.613 | 0 | 0 | True |
| 4 | silent_backup | 1000 | 1000 | 0 | 4.209 | 6.57 | 6.776 | 0 | 0 | True |
| 4 | silent_primary | 1000 | 1000 | 0 | 4.299 | 148.9 | 524.4 | 1 | 1 | True |
| 4 | crash_primary | 1000 | 1000 | 0 | 4.203 | 140.9 | 519.2 | 1 | 1 | True |
| 4 | equivocating_primary | 1000 | 1000 | 0 | 4.451 | 168.5 | 544.7 | 1 | 1 | True |
| 7 | none | 1000 | 1000 | 0 | 4.232 | 7.119 | 7.445 | 0 | 0 | True |
| 7 | silent_backup | 1000 | 1000 | 0 | 4.348 | 7.134 | 7.416 | 0 | 0 | True |
| 7 | silent_primary | 1000 | 1000 | 0 | 4.561 | 175.6 | 552.5 | 1 | 1 | True |
| 7 | crash_primary | 1000 | 1000 | 0 | 4.583 | 155.3 | 531.9 | 1 | 1 | True |
| 7 | equivocating_primary | 1000 | 1000 | 0 | 4.669 | 158.3 | 535.8 | 1 | 1 | True |

### Attacks on the ledger interface (sent / accepted)
| V | attack_forged_signature_sent | attack_forged_signature_accepted | attack_unauthorised_device_sent | attack_unauthorised_device_accepted | attack_tampered_payload_sent | attack_tampered_payload_accepted | attack_replay_sent | attack_replay_accepted |
|---|---|---|---|---|---|---|---|---|
| 4 | 10 | 0 | 10 | 0 | 10 | 0 | 10 | 0 |
| 7 | 10 | 0 | 10 | 0 | 10 | 0 | 10 | 0 |
| 10 | 10 | 0 | 10 | 0 | 10 | 0 | 10 | 0 |
| 13 | 10 | 0 | 10 | 0 | 10 | 0 | 10 | 0 |

## Sustainable frame rate  F_max = min(1/T_enc, C_net/(8 L_frame), mu_ledger * E)
T_enc: best measured Profile S thread count; link from E8 model; mu_ledger = 6520 tx/s (V = smallest, saturation).

| size | epoch_E | fps_cpu | fps_link | fps_ledger | F_max | bottleneck |
|---|---|---|---|---|---|---|
| 256 | 1 | 1300 | 11.84 | 6520 | 11.84 | link |
| 256 | 4 | 1300 | 11.84 | 2.608e+04 | 11.84 | link |
| 256 | 16 | 1300 | 11.84 | 1.043e+05 | 11.84 | link |
| 256 | 64 | 1300 | 11.84 | 4.173e+05 | 11.84 | link |
| 512 | 1 | 978.9 | 2.959 | 6520 | 2.959 | link |
| 512 | 4 | 978.9 | 2.959 | 2.608e+04 | 2.959 | link |
| 512 | 16 | 978.9 | 2.959 | 1.043e+05 | 2.959 | link |
| 512 | 64 | 978.9 | 2.959 | 4.173e+05 | 2.959 | link |

## E10 Ablations
| part | variant | npcr_mean | uaci_mean | npcr_pass | uaci_pass | median_ms | nist_tests_failed | nist_sequences | status |
|---|---|---|---|---|---|---|---|---|---|
| variants | S (two-pass SIV) | 99.61 | 33.43 | 0.95 | 0.9 | 0.9138 |  |  |  |
| variants | N (nonce only, no Pass 1) | 4.538 | 1.521 | 0 | 0 | 0.2439 |  |  |  |
| variants | F (fast-SIV) | 99.61 | 33.49 | 0.9667 | 0.9667 | 0.4849 |  |  |  |
| variants | v2 chain core alone (no tag) | 99.61 | 33.48 | 0.9 | 0.9833 | 1.376 |  |  |  |
| variants | v2 chain core + Ascon-N | 99.61 | 33.49 | 0.95 | 0.9 | 1.633 |  |  |  |
| reduced_rounds_INSECURE | pa=12, pb=8 |  |  |  |  | 1.02 | 0 | 200 |  |
| reduced_rounds_INSECURE | pa=8, pb=6 |  |  |  |  | 0.7992 | 0 | 200 |  |
| reduced_rounds_INSECURE | pa=6, pb=4 |  |  |  |  | 0.576 | 0 | 200 |  |
| reduced_rounds_INSECURE | pa=6, pb=3 |  |  |  |  | 0.4641 | 0 | 200 |  |
| reduced_rounds_INSECURE | pa=4, pb=2 |  |  |  |  | 0.3542 | 0 | 200 |  |
| reduced_rounds_INSECURE | pa=2, pb=1 |  |  |  |  | 0.2408 | 0 | 200 |  |
| mlkem | hybrid ML-KEM session key |  |  |  |  |  |  |  | skipped (liboqs-python not installed) |

## E11 Embedded code-size proxy
```json
{
 "status": "ran",
 "output": "== cortex-m0plus  (object file: AEAD128 enc+dec and Hash256, scalar C, -Os; sections per function via -ffunction-sections)\n.text                 0      0\n.data                 0      0\n.bss                  0      0\n.text.ascon_p       528      0\n.text.ld64           20      0\n.text.probe_enc     640      0\n.text.probe_dec     696      0\n.text.probe_hash    220      0\n.rodata.ASCON_RC     12      0\n   2116\t      0\t      0\t   2116\t    844\tbuild/cortexm/probe_cortex-m0plus.o\n== cortex-m3  (object file: AEAD128 enc+dec and Hash256, scalar C, -Os; sections per function via -ffunction-sections)\n.text                 0      0\n.data                 0      0\n.bss                  0      0\n.text.ascon_p       468      0\n.text.probe_enc     560      0\n.text.probe_dec     616      0\n.text.probe_hash    220      0\n.rodata.ASCON_RC     12      0\n   1876\t      0\t      0\t   1876\t    754\tbuild/cortexm/probe_cortex-m3.o\n== cortex-m4  (object file: AEAD128 enc+dec and Hash256, scalar C, -Os; sections per function via -ffunction-sections)\n.text                 0      0\n.data                 0      0\n.bss                  0      0\n.text.ascon_p       468      0\n.text.probe_enc     560      0\n.text.probe_dec     608      0\n.text.probe_hash    216      0\n.rodata.ASCON_RC     12      0\n   1864\t      0\t      0\t   1864\t    748\tbuild/cortexm/probe_cortex-m4.o\n",
 "stderr": ""
}
```

## Acceptance checks
- PASS  E4 conformance (official KATs, reference, pytest)
- PASS  E1 profile S consistent with ideal NPCR/UACI pass rates
- PASS  E1 profile F consistent with ideal NPCR/UACI pass rates
- PASS  E3 NIST subset: proportions and uniformity acceptable
- PASS  E5 tamper detection = 100 %
- PASS  E5 spliced tiles never accepted
- PASS  E5 replay under a new counter never accepted
- PASS  E5 profile S hides shared content (<= 0.02) while whole-frame Ascon/AES-GCM do not
- PASS  E7 tiles give higher PSNR than whole-frame AEAD at >= 3 % loss
- PASS  E9 no forged / unauthorised / tampered / replayed transaction accepted
- PASS  E9 safety (identical committed prefixes) in every run
- PASS  E9 liveness: all transactions committed under every fault scenario

## Reading guide
- Everything here comes from this run only. Do not quote a number in the paper that is not in a CSV of this folder.
- Speed: Profile S is slower than AES-GCM with AES-NI by a large factor; the claim of the design is assurance and loss tolerance, not raw speed on this CPU.
- Sensitivity of Profile S comes from the synthetic IV (one extra hash pass), not from diffusion in the cipher; describe it that way.

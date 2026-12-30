# Baselines for E12 (definitions, sources, assumptions)

All baselines run on the same images, same machine and same metrics as the proposed scheme. They are **re-implementations** written for this package.

## 1. Chaos-Based Ascon (`C-Ascon`)
Source: Ozturk et al., "Chaos-Based Ascon ...", Applied Sciences 15(19):10641, 2025, https://doi.org/10.3390/app151910641 (Algorithm 1, variant C1).
* Zaslavsky map: x' = (x + v(1 + mu*y) + e*v*mu*cos(2*pi*x)) mod 1, y' = exp(-r)(y + e*cos(2*pi*x)), mu = (1 - exp(-r))/r, e = 2.718281828459045, r = 0.9, v = 0.5;
  default initial condition (x0, y0) = (0.1234, 0.5678); 10 iterations.
* PRN = floor(value * (2^35 - 1)) mod 256. key = PRN1[0:8] || PRN2[0:8]; nonce_c = PRN1[8:10] || PRN2[8:10]; nonce = nonce_c || counter(4) || session_id(8);
  associated data = device_id || session_id || counter || "ImageEncryption"; cipher = unmodified Ascon-AEAD128.
* **Assumption:** the published text that was accessible does not say how the image is passed to Ascon or how NPCR/UACI were measured. Here the whole image is one AEAD message
  and the strict differential test keeps key and nonce fixed. The paper's reported NPCR 99.609375 % for all images was probably measured with a changed nonce/counter; this cannot be confirmed.
* Measured properties: (x0, y0) is the only key material (two doubles), and a 1e-15 perturbation changes the derived key only in part of the cases (E12 `chaos_ascon_key_change_probability`).

## 2. Generic chaos permutation-diffusion cipher (`PD-hash`, `PD-key`)
A representative of the common architecture, not one specific paper.
* 2D-LSCM keystream: x' = sin(pi(4*mu*x(1-x) + (1-mu) sin(pi*y))), y' = sin(pi(4*mu*y(1-y) + (1-mu) sin(pi*x'))).
* Pixel permutation by argsort of a chaotic sequence; two diffusion rounds (forward, backward): c_i = ((p_i + c_{i-1}) mod 256) XOR k_i.
* Seeding: `PD-hash` = SHA-256(K || SHA-256(plaintext)) (plaintext-dependent, as in most published schemes; the hash must be sent or shared); `PD-key` = SHA-256(K) (key-only).
* No authentication: tampering is not detected (E12 `tamper_detected_fraction`).

## 3. Plain Ascon-AEAD128 and AES-256-GCM, whole frame
As in E1/E5: one message per frame, fixed nonce for the strict test.

## 4. What E12 reports
`e12_sensitivity.csv` (strict: same key and nonce; protocol_next_counter: counter incremented, which measures the nonce change and not diffusion; key-bit and x0 perturbations),
`e12_misc.csv` (statistics, key-change probability, tamper detection and damage, PSNR under loss with 1 KiB datagrams, frame time).
Loss rule: AEAD whole-frame schemes lose the frame on any loss (grey image); the PD cipher zero-fills lost bytes; the proposed scheme uses tile concealment.
The loss advantage comes from tiling (tiled AES-GCM behaves the same, E7); the comparison shows what a deployer gets, not a cryptographic ranking.

## 5. Numbers reported by other papers (not measured here; cite as reported)
* Ozturk et al. 2025 (above): NPCR 99.609375 %, UACI about 33.4635 % for the Chaos-Based Ascon C1 variant.
* Sci. Rep. 2025, five-dimensional chaotic image scheme: NPCR 99.6069, UACI 33.4284, entropy 7.99442 (check the exact reference and URL before citing).
Different image sets and test conditions make these numbers indicative only.

## 6. Not reproduced
The tile-based chaotic scheme in PLOS One 2024 (PMC11025941) was not reproduced because its equations were not recoverable from the accessible text.

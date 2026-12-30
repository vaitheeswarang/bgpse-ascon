#!/usr/bin/env bash
# Re-download the official known-answer-test files (ascon-c repository, CC0) into kat/ and print their SHA-256.
set -euo pipefail
cd "$(dirname "$0")/.."; mkdir -p kat
B=https://raw.githubusercontent.com/ascon/ascon-c/main
curl -fsSL "$B/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt" -o kat/LWC_AEAD_KAT_128_128.txt
curl -fsSL "$B/crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt" -o kat/LWC_HASH_KAT_128_256.txt
sha256sum kat/*.txt

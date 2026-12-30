#!/usr/bin/env bash
# Code-size report for the Ascon-AEAD128 scalar core on Cortex-M (needs arm-none-eabi-gcc: sudo apt install gcc-arm-none-eabi).
# This is a CODE-SIZE proxy only; it does not measure speed or energy.  Cycle counts require a board or a simulator.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v arm-none-eabi-gcc >/dev/null || { echo "arm-none-eabi-gcc not found"; exit 2; }
mkdir -p build/cortexm
for cpu in cortex-m0plus cortex-m3 cortex-m4; do
  arm-none-eabi-gcc -Os -mcpu=$cpu -mthumb -ffunction-sections -fdata-sections -c cortexm/probe.c -Icsrc -o build/cortexm/probe_$cpu.o
  echo "== $cpu  (object file: AEAD128 enc+dec and Hash256, scalar C, -Os; sections per function via -ffunction-sections)"
  arm-none-eabi-size -A build/cortexm/probe_$cpu.o | awk '/\.text|\.rodata|\.data|\.bss/'
  arm-none-eabi-size -B build/cortexm/probe_$cpu.o | tail -1
done

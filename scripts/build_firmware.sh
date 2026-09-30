#!/usr/bin/env bash
# scripts/build_firmware.sh — Compiles bare-metal client firmware (boot.bin)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_DIR="$ROOT_DIR/Constraint_Env_Sim"

echo "=== [1/3] Syncing client source files ==="
cp "$ROOT_DIR/client/main.c" "$ENV_DIR/boot/main.c"
cp "$ROOT_DIR/client/user_settings.h" "$ENV_DIR/boot/wolfssl/wolfcrypt/user_settings.h"
cp "$ROOT_DIR/client/mldsa_keys.h" "$ENV_DIR/boot/mldsa_keys.h"
cp "$ROOT_DIR/client/dtls13_record.h" "$ENV_DIR/boot/dtls13_record.h"

echo "=== [2/3] Setting up compiler environment ==="
cd "$ENV_DIR"
source litex-env/bin/activate
export PATH="$PWD/xpack-riscv-none-elf-gcc-14.2.0-2/bin:$PATH"

if [ ! -f "build/sim/software/include/generated/variables.mak" ]; then
    echo "SoC software headers not found. Generating base libraries (first run)..."
    litex_sim --with-ethernet --csr-json csr.json --cpu-type=vexriscv --cpu-variant=full \
      --integrated-main-ram-size=0x06400000 --libc-mode full --no-compile-gateware
fi

echo "=== [3/3] Compiling firmware image (boot.bin) ==="
cd boot
make clean
make
cd ..

echo "Firmware compilation successful: $ENV_DIR/boot/boot.bin"

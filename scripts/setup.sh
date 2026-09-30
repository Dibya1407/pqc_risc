#!/usr/bin/env bash
# scripts/setup.sh — One-shot environment and toolchain setup for PQC-RISC
# Run once from the repository root.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_DIR="$ROOT_DIR/Constraint_Env_Sim"

echo "=== [1/6] Preparing Environment Directory ==="
cd "$ROOT_DIR"
if [ ! -d "$ENV_DIR" ]; then
    echo "Cloning the base simulator repository..."
    git clone https://github.com/QTrino-Labs-Pvt-Ltd/Constraint_Env_Sim.git
else
    echo "Simulator directory exists, skipping clone."
fi

cd "$ENV_DIR"

echo "=== [2/6] Setting Up RISC-V Toolchain ==="
if [ ! -d "xpack-riscv-none-elf-gcc-14.2.0-2" ]; then
    echo "Downloading xPack RISC-V GCC toolchain..."
    wget -qO toolchain.tar.gz https://github.com/xpack-dev-tools/riscv-none-elf-gcc-xpack/releases/download/v14.2.0-2/xpack-riscv-none-elf-gcc-14.2.0-2-linux-x64.tar.gz
    tar -xf toolchain.tar.gz
    rm toolchain.tar.gz
    echo "Toolchain extracted."
else
    echo "Toolchain already present, skipping download."
fi

echo "=== [3/6] Setting Up Python Virtual Environment ==="
if [ ! -d "litex-env" ]; then
    uv venv --seed litex-env --python 3.12
fi
source litex-env/bin/activate

echo "=== [4/6] Installing LiteX Ecosystem ==="
# Remove outdated embedded modules from vendor repo
rm -rf litex liteeth migen pythondata-* litedram liteiclink litepcie litesata litescope litesdcard litespi litei2c litex-boards litedsp litejesd204

wget -qO litex_setup.py https://raw.githubusercontent.com/enjoy-digital/litex/master/litex_setup.py

# Temporarily hide .gitignore so litex_setup.py remains confined to Constraint_Env_Sim
if [ -f ".gitignore" ]; then
    mv .gitignore .gitignore_hidden
fi

python3 litex_setup.py --init --install

if [ -f ".gitignore_hidden" ]; then
    mv .gitignore_hidden .gitignore
fi

echo "=== [5/6] Applying Hardware & Linker Patches ==="
if [ -f "liteeth/liteeth/mac/sram.py" ]; then
    echo "Patching LiteEth sram.py..."
    sed -i 's/cmd_fifo.sink.valid.eq(self._start.wr_stb)/cmd_fifo.sink.valid.eq(self._start.re)/g' liteeth/liteeth/mac/sram.py
fi

if [ -f "boot/Makefile" ]; then
    echo "Patching boot/Makefile build path..."
    sed -i 's|BUILD_DIR?=../build/|BUILD_DIR?=../build/sim|g' boot/Makefile
fi

if [ -f "boot/linker.ld" ]; then
    if ! grep -q "preinit_array" boot/linker.ld; then
        echo "Injecting missing libc sections into boot/linker.ld..."
        cat << 'LD_EOF' > patch.ld
	.preinit_array :
	{
		. = ALIGN(8);
		PROVIDE_HIDDEN (__preinit_array_start = .);
		KEEP(*(SORT(.preinit_array.*)))
		KEEP(*(.preinit_array))
		PROVIDE_HIDDEN (__preinit_array_end = .);
	} > main_ram

	.init_array :
	{
		. = ALIGN(8);
		PROVIDE_HIDDEN (__init_array_start = .);
		KEEP(*(SORT(.init_array.*)))
		KEEP(*(.init_array))
		KEEP(*(SORT(.ctors.*)))
		KEEP(*(.ctors))
		PROVIDE_HIDDEN (__init_array_end = .);
	} > main_ram

	.fini_array :
	{
		. = ALIGN(8);
		PROVIDE_HIDDEN (__fini_array_start = .);
		KEEP(*(SORT(.fini_array.*)))
		KEEP(*(.fini_array))
		KEEP(*(SORT(.dtors.*)))
		KEEP(*(.dtors))
		PROVIDE_HIDDEN (__fini_array_end = .);
	} > main_ram
LD_EOF
        sed -i '/\/\* Initialized data section \*\//e cat patch.ld' boot/linker.ld
        rm patch.ld
    fi
fi

echo "=== [6/7] Injecting Post-Quantum Client Code ==="
cp "$ROOT_DIR/client/main.c" boot/main.c
cp "$ROOT_DIR/client/user_settings.h" boot/wolfssl/wolfcrypt/user_settings.h

echo "=== [7/7] Generating LiteX SoC Software Headers & Libraries ==="
export PATH="$PWD/xpack-riscv-none-elf-gcc-14.2.0-2/bin:$PATH"
litex_sim --with-ethernet --csr-json csr.json --cpu-type=vexriscv --cpu-variant=full \
  --integrated-main-ram-size=0x06400000 --libc-mode full --no-compile-gateware

echo ""
echo "=========================================================="
echo " Setup Complete! You can now use the modular run scripts:"
echo ""
echo " 1. Terminal 1 (Server):  ./scripts/run_server.sh"
echo " 2. Terminal 2 (Client):  ./scripts/run_client.sh"
echo " 3. Optional (Capture):   ./scripts/capture.sh"
echo "=========================================================="

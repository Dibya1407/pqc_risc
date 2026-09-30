#!/usr/bin/env bash
# scripts/run_client.sh — Builds firmware and launches LiteX simulation with Ethernet

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
ENV_DIR="$ROOT_DIR/Constraint_Env_Sim"

# 1. Rebuild firmware
echo "=== Building Client Firmware ==="
"$SCRIPT_DIR/build_firmware.sh"

# 2. Activate LiteX environment
cd "$ENV_DIR"
source litex-env/bin/activate
export PATH="$PWD/xpack-riscv-none-elf-gcc-14.2.0-2/bin:$PATH"

# 3. Check if initial gateware exists
if [ ! -f "build/sim/gateware/sim.v" ] && [ ! -d "build/sim/gateware" ]; then
    echo "=== Initial Gateware Generation (First run only) ==="
    sudo env "PATH=$PATH" litex_sim --with-ethernet --csr-json csr.json --cpu-type=vexriscv --cpu-variant=full --integrated-main-ram-size=0x06400000 --libc-mode full --no-compile-gateware
fi

# Clean up any stale/orphaned simulation processes from previous runs
echo "Cleaning up any stale simulation processes..."
sudo pkill -9 -f "Vsim" 2>/dev/null || true
sudo pkill -9 -f "litex_sim" 2>/dev/null || true
sleep 0.5

cleanup() {
    sudo pkill -9 -f "Vsim" 2>/dev/null || true
    sudo pkill -9 -f "litex_sim" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# 4. Launch simulation
echo ""
echo "=== Launching LiteX RISC-V Simulator ==="
sudo env "PATH=$PATH" litex_sim --with-ethernet --csr-json csr.json --cpu-type=vexriscv --cpu-variant=full --integrated-main-ram-size=0x06400000 --libc-mode full --ram-init=boot/boot.bin



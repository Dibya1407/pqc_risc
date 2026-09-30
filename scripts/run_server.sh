#!/usr/bin/env bash
# scripts/run_server.sh — Compiles and launches the host server

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
SERVER_DIR="$ROOT_DIR/server"

echo "=== Building Host Server ==="
make -C "$SERVER_DIR"

echo ""
echo "=== Starting Post-Quantum Host Server (Port 5005) ==="
echo "Note: Raw socket binding to tap0 requires sudo."
cd "$SERVER_DIR"
sudo ./secure_host_server

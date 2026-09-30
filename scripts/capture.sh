#!/usr/bin/env bash
# scripts/capture.sh — Captures live network traffic on tap0 interface into capture/*.pcap

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(dirname "$SCRIPT_DIR")"
CAPTURE_DIR="$ROOT_DIR/capture"

mkdir -p "$CAPTURE_DIR"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
CAPTURE_FILE="$CAPTURE_DIR/pqc_exchange_${TIMESTAMP}.pcap"
TEMP_FILE="/tmp/pqc_exchange_${TIMESTAMP}.pcap"

cleanup() {
    if [ -f "$TEMP_FILE" ]; then
        sudo mv -f "$TEMP_FILE" "$CAPTURE_FILE" 2>/dev/null || mv -f "$TEMP_FILE" "$CAPTURE_FILE" 2>/dev/null || true
        sudo chown "$(id -u):$(id -g)" "$CAPTURE_FILE" 2>/dev/null || true
        chmod 664 "$CAPTURE_FILE" 2>/dev/null || true
        echo ""
        echo "=== Capture Successfully Saved: $CAPTURE_FILE ==="
    fi
}
trap cleanup EXIT INT TERM

echo "=== Starting Packet Capture on tap0 ==="
echo "Target: $CAPTURE_FILE"
echo "Press Ctrl+C to stop capture when handshake completes."
echo ""

if command -v tshark >/dev/null 2>&1; then
    sudo tshark -i tap0 -d udp.port==5005,dtls -f "udp port 5005" -P -w "$TEMP_FILE" || true
elif command -v tcpdump >/dev/null 2>&1; then
    sudo tcpdump -i tap0 udp port 5005 -w "$TEMP_FILE" -v || true
else
    echo "Using python raw socket fallback..."
    sudo python3 "$CAPTURE_DIR/capture_pcap.py"
fi

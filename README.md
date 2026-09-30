# Post-Quantum Bare-Metal IoT Simulation (PQC-RISC)

> **End-to-End Post-Quantum Key Exchange (ML-KEM-512) and Authenticated Symmetric Messaging (ChaCha20) between a Bare-Metal RISC-V SoC and a Linux Host Server**

---

## 🏛️ System Architecture

```
   ┌────────────────────────────────────────────────────────────────────────┐
   │                          HOST MACHINE (Linux)                          │
   │                                                                        │
   │  ┌───────────────────────────────┐   tap0   ┌───────────────────────┐  │
   │  │          HOST SERVER          │◄────────►│   RISC-V SIMULATOR    │  │
   │  │                               │   UDP    │   (LiteX / VexRiscv)  │  │
   │  │  server/server.c              │          │                       │  │
   │  │  - Native wolfSSL (ML-KEM)    │          │   client/main.c       │  │
   │  │  - Raw Socket on tap0         │          │   - Bare-metal RV32IM │  │
   │  │                               │          │   - LiteEth UDP MAC   │  │
   │  │  IP: 192.168.1.100:5005       │          │   IP: 192.168.1.50    │  │
   │  └───────────────────────────────┘          └───────────────────────┘  │
   │                                                                        │
   │  ┌──────────────────────────────────────────────────────────────────┐  │
   │  │ PACKET CAPTURE: scripts/capture.sh -> capture/*.pcap             │  │
   │  └──────────────────────────────────────────────────────────────────┘  │
   └────────────────────────────────────────────────────────────────────────┘
```

### Protocol Flow
1. **Host Server** generates ML-KEM-512 keypair (`server_pub_key`, `server_priv_key`) and listens on `tap0:5005`.
2. **RISC-V Client** initializes network and sends a `"HELLO"` probe to request the public key.
3. **Host Server** responds with the **800-byte ML-KEM-512 Public Key**.
4. **RISC-V Client** decodes the public key, encapsulates a 32-byte shared secret, and produces a **768-byte Ciphertext**.
5. **RISC-V Client** derives the ChaCha20 symmetric key from the shared secret, encrypts its telemetry message, and transmits `[Ciphertext (768B) + Encrypted Payload]` back to the server.
6. **Host Server** decapsulates the shared secret with its private key and decrypts the payload.

---

## 📂 Repository Layout

```
pqc_risc/
├── client/
│   ├── main.c              # Bare-metal RISC-V firmware (PQC client)
│   └── user_settings.h     # wolfCrypt bare-metal configuration
├── server/
│   ├── Makefile            # Dedicated build configuration for host server
│   └── server.c            # Host server implementation (C / wolfSSL)
├── scripts/
│   ├── setup.sh            # One-shot toolchain & simulator setup
│   ├── build_firmware.sh   # Compiles bare-metal client firmware (boot.bin)
│   ├── run_client.sh       # Launches LiteX simulator with Ethernet
│   ├── run_server.sh       # Compiles and starts the Host Server
│   └── capture.sh          # Auto-captures live tap0 traffic to capture/*.pcap
├── capture/
│   └── capture_pcap.py     # Standalone Python raw socket packet sniffer
├── setup.sh                # Root convenience wrapper calling scripts/setup.sh
└── README.md
```

---

## 🚀 Environment Setup (Run Once)

Execute the setup script from the project root:
```bash
./scripts/setup.sh
```
*(Or `./setup.sh`). This clones the simulator environment, downloads the xPack RISC-V GCC toolchain, configures the Python virtual environment (`litex-env`), and injects all necessary hardware/linker patches.*

---

## 🛠️ Running the System

Running the demonstration requires two terminals (plus an optional third for live packet capture):

### Terminal 1: Host Server
```bash
./scripts/run_server.sh
```
*Builds `server/secure_host_server` and binds a raw socket to `tap0:5005`.*

### Terminal 2: Bare-Metal RISC-V Client
```bash
./scripts/run_client.sh
```
*Compiles the latest client firmware image (`boot.bin`) and boots the cycle-accurate LiteX simulator.*

### Terminal 3 (Optional): Packet Capture
```bash
./scripts/capture.sh
```
*Captures all UDP port 5005 traffic on `tap0` and saves timestamped `.pcap` files into the `capture/` directory.*

---

## 📡 Traffic Inspection & Verification

You can inspect the resulting `.pcap` files using `tshark` or Wireshark:

```bash
# Print summary of captured packets
tshark -r capture/pqc_exchange_*.pcap

# View detailed hex & ASCII breakdown of the PQC key exchange
tshark -r capture/pqc_exchange_*.pcap -Y "udp.port == 5005" -x
```

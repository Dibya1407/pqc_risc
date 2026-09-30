# Post-Quantum Bare-Metal IoT Simulation (PQC-RISC)

> **End-to-End Post-Quantum Key Encapsulation (ML-KEM-512), Mutual Authentication (ML-DSA-44), and Constant-Time Symmetric Messaging (ChaCha20) between a Bare-Metal RISC-V SoC and a Linux Host Server**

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
   │  │  - wolfSSL (ML-KEM + ML-DSA)  │          │   client/main.c       │  │
   │  │  - AF_PACKET Raw Socket       │          │   - Bare-metal RV32IM │  │
   │  │  - ChaCha20 Symmetric Engine  │          │   - LiteEth UDP MAC   │  │
   │  │                               │          │   - wolfCrypt Library │  │
   │  │  IP: 192.168.1.100:5005       │          │   IP: 192.168.1.50    │  │
   │  └───────────────────────────────┘          └───────────────────────┘  │
   │                                                                        │
   │  ┌──────────────────────────────────────────────────────────────────┐  │
   │  │ PACKET CAPTURE: scripts/capture.sh -> capture/*.pcap             │  │
   │  └──────────────────────────────────────────────────────────────────┘  │
   └────────────────────────────────────────────────────────────────────────┘
```

---

## 🔐 Cryptographic Specifications

| Component | Standard / Algorithm | Parameters / Sizes | Rationale |
| :--- | :--- | :--- | :--- |
| **Key Encapsulation (KEM)** | **ML-KEM-512** (NIST FIPS 203) | Public Key: 800 B<br>Ciphertext: 768 B<br>Shared Secret: 32 B | NIST Security Category 1 (equivalent to AES-128). Optimal latency and memory footprint for embedded 32-bit microcontrollers. |
| **Mutual Authentication** | **ML-DSA-44** (NIST FIPS 204) | Public Key: 1,312 B<br>Private Key: 2,560 B<br>Signature: 2,420 B | Lattice-based digital signatures based on Crystals-Dilithium. Provides quantum-resistant entity authentication, preventing active Man-in-the-Middle (MITM) and key tampering attacks. |
| **Symmetric Encryption** | **ChaCha20** (RFC 8439) | Key: 256 bits (32 B)<br>Nonce / IV: 96 bits (12 B) | **Constant-time execution**: Built entirely from ARX (Addition-Rotation-XOR) operations. Completely avoids table lookups, eliminating cache-timing side-channel vulnerabilities on RISC-V cores lacking dedicated AES hardware extensions. |
| **Hardware Profiling** | **RISC-V Performance CSRs** | `mcycle` (64-bit cycle counter)<br>`minstret` (64-bit instruction counter) | Direct bare-metal cycle-accurate instruction and cycle profiling. |

---

## 🔄 Protocol Handshake & Chunking Design

Standard Ethernet MTU is 1500 bytes. Because ML-DSA-44 digital signatures are 2,420 bytes, signatures are packetized into two chunks (1,210 bytes each) with hardware pacing (150 ms delay between flights) to prevent FIFO overruns on LiteEth's 2-slot RX ring buffer.

```
       Client (RISC-V)                                     Host Server
              |                                                 |
              | ---------------- [HELLO] Probe ---------------> |
              |                                                 |
              | <----- [TAG_KEM_PUB (0x01) \| PubKey (800B)] ---- |
              | <--- [TAG_SERVER_SIG_0 (0x11) \| Sig Part 1] ---- |
              | <--- [TAG_SERVER_SIG_1 (0x12) \| Sig Part 2] ---- |
              |                                                 |
 [Verify Server ML-DSA Sig]                                     |
 [Encapsulate ML-KEM Secret]                                    |
 [Sign Ciphertext with Client ML-DSA]                           |
 [Encrypt Telemetry with ChaCha20]                              |
              |                                                 |
              | ----- [TAG_KEM_CIPHER (0x02) \| Ctext + Msg] -> |
              | ----- [TAG_CLIENT_SIG_0 (0x21) \| Sig Part 1] ->|
              | ----- [TAG_CLIENT_SIG_1 (0x22) \| Sig Part 2] ->|
              |                                                 |
              |                                     [Verify Client ML-DSA Sig]
              |                                     [Decapsulate Shared Secret]
              |                                     [Decrypt ChaCha20 Telemetry]
              |                                                 |
              | <----- [TAG_SERVER_ACK (0x03) \| Encrypted ACK] -|
 [Decrypt Server ACK]                                           |
```

---

## 📂 Repository Layout

```
pqc_risc/
├── client/
│   ├── main.c              # Bare-metal RISC-V firmware (PQC client + profiling)
│   ├── mldsa_keys.h        # Client identity keypair & Server trusted public key
│   └── user_settings.h     # wolfCrypt bare-metal configuration (ML-KEM + ML-DSA + ChaCha)
├── server/
│   ├── Makefile            # Dedicated build configuration for host server
│   ├── mldsa_keys.h        # Server identity keypair & Client trusted public key
│   └── server.c            # Host server implementation (AF_PACKET raw socket)
├── scripts/
│   ├── setup.sh            # Toolchain & LiteX simulator setup
│   ├── build_firmware.sh   # Compiles bare-metal client firmware (boot.bin)
│   ├── run_client.sh       # Launches LiteX simulator with Ethernet
│   ├── run_server.sh       # Compiles and starts the Host Server
│   └── capture.sh          # Auto-captures live tap0 traffic to capture/*.pcap
├── capture/
│   └── capture_pcap.py     # Standalone Python packet sniffer fallback
├── setup.sh                # Root convenience wrapper calling scripts/setup.sh
└── README.md               # Technical specification and verification guide
```

---

## 🚀 Quickstart Guide

### 1. Initial Setup (Run Once)
```bash
./scripts/setup.sh
```

### 2. Terminal 1: Start Host Server
```bash
./scripts/run_server.sh
```
*Builds `server/secure_host_server` and binds a raw packet socket directly to `tap0:5005`.*

### 3. Terminal 2: Launch Bare-Metal Client
```bash
./scripts/run_client.sh
```
*Builds `boot/boot.bin` and boots the cycle-accurate LiteX VexRiscv simulation.*

### 4. Terminal 3 (Optional): Packet Capture
```bash
./scripts/capture.sh
```
*Captures all authenticated frames on `tap0` and saves timestamped `.pcap` files into `capture/`.*

---

## 📡 Verification & Traffic Analysis

Inspect the captured `.pcap` traffic using Wireshark or `tshark`:

```bash
# Print summary of captured packets
tshark -r capture/pqc_exchange_*.pcap

# View detailed hex & ASCII breakdown of PQC handshake frames
tshark -r capture/pqc_exchange_*.pcap -Y "udp.port == 5005" -x
```

### Frame Verification Breakdown:
1. **Client Probe**: UDP payload `HELLO` (5 bytes).
2. **Server Public Key Flight**:
   - `0x01`: ML-KEM-512 Public Key (800 bytes).
   - `0x11`: Server ML-DSA-44 Signature Chunk 0 (1,210 bytes).
   - `0x12`: Server ML-DSA-44 Signature Chunk 1 (1,210 bytes).
3. **Client Response Flight**:
   - `0x02`: ML-KEM-512 Ciphertext (768 bytes) + ChaCha20 Encrypted Payload.
   - `0x21`: Client ML-DSA-44 Signature Chunk 0 (1,210 bytes).
   - `0x22`: Client ML-DSA-44 Signature Chunk 1 (1,210 bytes).
4. **Server Confirmation**:
   - `0x03`: Server ACK payload encrypted with ChaCha20.

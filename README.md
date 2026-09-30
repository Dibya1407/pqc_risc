# Post-Quantum Bare-Metal IoT Simulation (PQC-RISC)

> **End-to-End Post-Quantum Key Encapsulation (ML-KEM-512), Mutual Authentication (ML-DSA-44), and Constant-Time Symmetric Messaging (ChaCha20) over RFC 9147 DTLS 1.3 Framing between a Bare-Metal RISC-V SoC and a Linux Host Server**

---

## 🏛️ System Architecture

```
   ┌────────────────────────────────────────────────────────────────────────┐
   │                          HOST MACHINE (Linux)                          │
   │                                                                        │
   │  ┌───────────────────────────────┐   tap0   ┌───────────────────────┐  │
   │  │          HOST SERVER          │◄────────►│   RISC-V SIMULATOR    │  │
   │  │                               │ DTLS 1.3 │   (LiteX / VexRiscv)  │  │
   │  │  server/server.c              │ (UDP:    │                       │  │
   │  │  - wolfSSL (ML-KEM + ML-DSA)  │  5005)   │   client/main.c       │  │
   │  │  - AF_PACKET Raw Socket       │          │   - Bare-metal RV32IM │  │
   │  │  - DTLS 1.3 Record Layer      │          │   - LiteEth UDP MAC   │  │
   │  │  - ChaCha20 Symmetric Engine  │          │   - wolfCrypt Library │  │
   │  │                               │          │   - DTLS 1.3 Framer   │  │
   │  │  IP: 192.168.1.100:5005       │          │   IP: 192.168.1.50    │  │
   │  └───────────────────────────────┘          └───────────────────────┘  │
   │                                                                        │
   │  ┌──────────────────────────────────────────────────────────────────┐  │
   │  │ PACKET CAPTURE: scripts/capture.sh -> capture/*.pcap             │  │
   │  └──────────────────────────────────────────────────────────────────┘  │
   └────────────────────────────────────────────────────────────────────────┘
```

---

## 🔐 Cryptographic & Protocol Specifications

| Component | Standard / Algorithm | Parameters / Sizes | Rationale |
| :--- | :--- | :--- | :--- |
| **Transport Security** | **DTLS 1.3** (RFC 9147) | 13-Byte Record Header<br>12-Byte Handshake Header | Encapsulates all datagrams into RFC 9147 DTLS 1.3 records (`0x16` Handshake, `0x17` ApplicationData). Enables native Wireshark dissection while maintaining bare-metal zero-heap determinism. |
| **Key Encapsulation (KEM)** | **ML-KEM-512** (NIST FIPS 203) | Public Key: 800 B<br>Ciphertext: 768 B<br>Shared Secret: 32 B | NIST Security Category 1 (equivalent to AES-128). Optimal latency and memory footprint for embedded 32-bit microcontrollers. |
| **Mutual Authentication** | **ML-DSA-44** (NIST FIPS 204) | Public Key: 1,312 B<br>Private Key: 2,560 B<br>Signature: 2,420 B | Lattice-based digital signatures based on Crystals-Dilithium. Provides quantum-resistant entity authentication, preventing active Man-in-the-Middle (MITM) and key tampering attacks. |
| **Symmetric Encryption** | **ChaCha20** (RFC 8439) | Key: 256 bits (32 B)<br>Nonce / IV: 96 bits (12 B) | **Constant-time execution**: Built entirely from ARX (Addition-Rotation-XOR) operations. Completely avoids table lookups, eliminating cache-timing side-channel vulnerabilities on RISC-V cores lacking dedicated AES hardware extensions. |
| **Hardware Profiling** | **RISC-V Performance CSRs** | `mcycle` (64-bit cycle counter)<br>`minstret` (64-bit instruction counter) | Direct bare-metal cycle-accurate instruction and cycle profiling. |

---

## 🔄 DTLS 1.3 Handshake & Wire Protocol Flow

Every datagram is encapsulated inside an RFC 9147 DTLS 1.3 record header. To prevent buffer overflows on LiteEth's 2-slot hardware RX FIFO, 2,420-byte ML-DSA-44 signatures are transmitted across two 1,210-byte DTLS handshake fragments (`CertificateVerify`) with 250 ms hardware pacing.

```
       Client (RISC-V)                                         Host Server
              |                                                     |
              | ---------- [DTLS 1.3 ClientHello Probe] ----------> |
              |                                                     |
              | <---- [DTLS 1.3 ServerHello (ML-KEM PubKey 800B)] - |
              | <--- [DTLS 1.3 CertificateVerify Chunk 0 (1210B)] - |
              | <--- [DTLS 1.3 CertificateVerify Chunk 1 (1210B)] - |
              |                                                     |
 [Verify Server ML-DSA Sig]                                         |
 [Encapsulate ML-KEM Secret]                                        |
 [Sign Ciphertext with Client ML-DSA]                               |
 [Encrypt Telemetry with ChaCha20]                                  |
              |                                                     |
              | ----- [DTLS 1.3 Finished (KEM Cipher + Msg)] -----> |
              | ----- [DTLS 1.3 CertificateVerify Chunk 0 (1210B)]> |
              | ----- [DTLS 1.3 CertificateVerify Chunk 1 (1210B)]> |
              |                                                     |
              |                                         [Verify Client ML-DSA Sig]
              |                                         [Decapsulate Shared Secret]
              |                                         [Decrypt ChaCha20 Telemetry]
              |                                                     |
              | <----- [DTLS 1.3 ApplicationData (Encrypted ACK)] --|
 [Decrypt Server ACK]                                               |
```

---

## 📂 Repository Layout

```
pqc_risc/
├── client/
│   ├── dtls13_record.h     # RFC 9147 DTLS 1.3 record & handshake header definitions
│   ├── main.c              # Bare-metal RISC-V firmware (PQC client + DTLS framer)
│   ├── mldsa_keys.h        # Client identity keypair & Server trusted public key
│   └── user_settings.h     # wolfCrypt bare-metal configuration (ML-KEM + ML-DSA + ChaCha)
├── server/
│   ├── dtls13_record.h     # RFC 9147 DTLS 1.3 record & handshake header definitions
│   ├── Makefile            # Dedicated build configuration for host server
│   ├── mldsa_keys.h        # Server identity keypair & Client trusted public key
│   └── server.c            # Host server implementation (AF_PACKET raw socket + DTLS 1.3)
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
*Builds `server/secure_host_server` and listens on `tap0:5005`.*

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

## 📡 Traffic Analysis & Wireshark Dissection

You can inspect the `.pcap` files using Wireshark or `tshark`. Since traffic uses port 5005, use `-d udp.port==5005,dtls` to decode as standard DTLS:

```bash
# Print summary of captured DTLS 1.3 records
tshark -d udp.port==5005,dtls -r capture/pqc_exchange_*.pcap

# View detailed hex & protocol tree dissection
tshark -d udp.port==5005,dtls -r capture/pqc_exchange_*.pcap -V
```

### Decoded Protocol Sequence:
1. **ClientHello** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: ClientHello (1)`): Client probe.
2. **ServerHello** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: ServerHello (2)`): Carries 800-byte ML-KEM-512 public key.
3. **CertificateVerify Fragment 0** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: CertificateVerify (15)`): Carries bytes 0–1209 of Server ML-DSA-44 signature.
4. **CertificateVerify Fragment 1** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: CertificateVerify (15)`): Carries bytes 1210–2419 of Server ML-DSA-44 signature.
5. **Finished** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: Finished (20)`): Carries 768-byte ML-KEM-512 ciphertext + ChaCha20 encrypted payload.
6. **Client CertificateVerify Fragment 0** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: CertificateVerify (15)`): Carries bytes 0–1209 of Client ML-DSA-44 signature.
7. **Client CertificateVerify Fragment 1** (`Content Type: Handshake (22)`, `Epoch: 0`, `Handshake Type: CertificateVerify (15)`): Carries bytes 1210–2419 of Client ML-DSA-44 signature.
8. **ApplicationData** (`Content Type: Application Data (23)`, `Epoch: 3`, `Seq: 1`): Server ACK encrypted with 256-bit ChaCha20 session key.

> **Wireshark GUI Tip**: When opening `.pcap` files in the Wireshark GUI, right-click any packet in the list, choose **Decode As...**, and set **UDP port 5005** to **DTLS**. Wireshark will immediately render all frames as DTLS 1.3.

---

## ⚡ Hardware Benchmark Profiling (RV32IM Core)

Cycle-accurate profiling captured directly from the RISC-V hardware CSRs (`mcycle` and `minstret`) on the bare-metal VexRiscv core:

| Cryptographic Operation | Algorithm / Standard | CPU Cycles (`mcycle`) | Retired Instructions (`minstret`) | IPC |
| :--- | :--- | :--- | :--- | :--- |
| **Server Signature Verification** | ML-DSA-44 (FIPS 204) | ~3,621,474 | ~2,194,588 | ~0.61 |
| **Shared Secret Encapsulation** | ML-KEM-512 (FIPS 203) | ~806,886 | ~508,210 | ~0.63 |
| **Client Signature Generation** | ML-DSA-44 (FIPS 204) | ~4,642,089 | ~2,715,866 | ~0.59 |
| **Symmetric Payload Encryption** | ChaCha20 (RFC 8439) | ~4,874 | ~2,682 | ~0.55 |

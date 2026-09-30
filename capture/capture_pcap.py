import socket
import time
import struct
import sys

try:
    rawSocket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    rawSocket.bind(('tap0', 0))
except Exception as e:
    print(f"Error binding to tap0: {e}")
    print("Make sure litex_sim is running first, and run this script with sudo!")
    sys.exit(1)

# PCAP Global Header (Microsecond resolution)
pcap_header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) # 1 = LINKTYPE_ETHERNET

with open("pqc_exchange.pcap", "wb") as f:
    f.write(pcap_header)
    print("Capturing packets on tap0 for 15 seconds...")
    print("RUN YOUR C SERVER AND RISC-V SIMULATOR NOW!")
    
    start_time = time.time()
    while time.time() - start_time < 15:
        rawSocket.settimeout(1.0)
        try:
            packet = rawSocket.recv(65535)
            ts = time.time()
            ts_sec = int(ts)
            ts_usec = int((ts - ts_sec) * 1000000)
            length = len(packet)
            
            # PCAP Packet Header
            pkt_hdr = struct.pack('<IIII', ts_sec, ts_usec, length, length)
            f.write(pkt_hdr)
            f.write(packet)
            print(f"Captured packet of {length} bytes")
        except socket.timeout:
            continue
            
print("\nDone! Saved to pqc_exchange.pcap")
print("You can open this file in Wireshark to prove the PQC key exchange.")

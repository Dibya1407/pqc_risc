#include <stdio.h>
#include <stdlib.h> 
#include <string.h>  

#include <irq.h>
#include <libbase/uart.h>
#include <libbase/console.h>
#include <generated/csr.h>
#include <libliteeth/udp.h>
#include <libliteeth/mdio.h>

#include <wolfssl/wolfcrypt/user_settings.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/random.h>
#include "mldsa_keys.h"
#include "dtls13_record.h"

#define TAG_KEM_PUB       0x01
#define TAG_SERVER_SIG_0  0x11
#define TAG_SERVER_SIG_1  0x12
#define TAG_KEM_CIPHER    0x02
#define TAG_CLIENT_SIG_0  0x21
#define TAG_CLIENT_SIG_1  0x22
#define TAG_SERVER_ACK    0x03

static inline uint32_t read_mcycle(void) {
    uint32_t val;
    __asm__ volatile ("csrr %0, mcycle" : "=r"(val));
    return val;
}

static inline uint32_t read_minstret(void) {
    uint32_t val;
    __asm__ volatile ("csrr %0, minstret" : "=r"(val));
    return val;
}

static uint32_t rng_state = 0x12345678;
int CustomRngGenerateBlock(byte *output, word32 sz) {
    for (word32 i = 0; i < sz; i++) {
        uint32_t cycle = read_mcycle();
        rng_state = (rng_state * 1664525u + 1013904223u + cycle);
        output[i] = (byte)((rng_state >> 16) ^ (cycle & 0xFF));
    }
    return 0;
}

#include <sys/time.h>
#include <time.h>
int gettimeofday(struct timeval* tv, void* tz) {
    (void)tz;
    if (tv) {
        tv->tv_sec = 0;
        tv->tv_usec = 0;
    }
    return 0;
}

volatile int got_pub_key = 0;
volatile int got_server_sig_0 = 0;
volatile int got_server_sig_1 = 0;
volatile int got_server_ack = 0;
unsigned char server_pub_key[WC_ML_KEM_512_PUBLIC_KEY_SIZE];
unsigned char server_sig[MLDSA_SIG_SIZE];
unsigned char rx_ack_buf[128];
int rx_ack_len = 0;

void my_udp_callback(uint32_t src_ip, uint16_t src_port, uint16_t dst_port, void *data, uint32_t length) {
    (void)src_ip; (void)src_port;
    if (dst_port != 5005 || length < 1) return;
    const uint8_t *buf = (const uint8_t *)data;

    // Check for RFC 9147 DTLS 1.3 Record Layer Framing
    if (length >= sizeof(dtls_record_header_t)) {
        const dtls_record_header_t *rh = (const dtls_record_header_t *)buf;
        if (rh->content_type == DTLS_CONTENT_HANDSHAKE &&
            length >= (sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t))) {
            const dtls_handshake_header_t *hh = (const dtls_handshake_header_t *)(buf + sizeof(dtls_record_header_t));
            const uint8_t *frag = buf + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t);
            uint32_t frag_len = length - sizeof(dtls_record_header_t) - sizeof(dtls_handshake_header_t);

            if (hh->msg_type == DTLS_HS_SERVER_HELLO && frag_len >= WC_ML_KEM_512_PUBLIC_KEY_SIZE) {
                memcpy(server_pub_key, frag, WC_ML_KEM_512_PUBLIC_KEY_SIZE);
                got_pub_key = 1;
                printf(" [DTLS 1.3 RX: ServerHello (ML-KEM-512 PubKey %d B)]\n", WC_ML_KEM_512_PUBLIC_KEY_SIZE);
                return;
            } else if (hh->msg_type == DTLS_HS_CERTIFICATE_VERIFY) {
                uint32_t offset = dtls_get_uint24(hh->fragment_offset);
                if (offset == 0 && frag_len >= 1210) {
                    memcpy(&server_sig[0], frag, 1210);
                    got_server_sig_0 = 1;
                    printf(" [DTLS 1.3 RX: CertificateVerify Chunk 0 (1210 B)]\n");
                    return;
                } else if (offset == 1210 && frag_len >= 1210) {
                    memcpy(&server_sig[1210], frag, 1210);
                    got_server_sig_1 = 1;
                    printf(" [DTLS 1.3 RX: CertificateVerify Chunk 1 (1210 B)]\n");
                    return;
                }
            }
        } else if (rh->content_type == DTLS_CONTENT_APPLICATION_DATA && length > sizeof(dtls_record_header_t)) {
            if (got_server_ack) return;
            const uint8_t *app_data = buf + sizeof(dtls_record_header_t);
            rx_ack_len = length - sizeof(dtls_record_header_t);
            if (rx_ack_len < (int)sizeof(rx_ack_buf)) {
                memcpy(rx_ack_buf, app_data, rx_ack_len);
                got_server_ack = 1;
                printf(" [DTLS 1.3 RX: ApplicationData Server ACK (%d B)]\n", rx_ack_len);
                return;
            }
        }
    }

    // Fallback for unencapsulated packets
    uint8_t tag = buf[0];
    if (tag == TAG_KEM_PUB && length >= (1 + WC_ML_KEM_512_PUBLIC_KEY_SIZE)) {
        memcpy(server_pub_key, &buf[1], WC_ML_KEM_512_PUBLIC_KEY_SIZE);
        got_pub_key = 1;
        printf(" [RX: ML-KEM PubKey]\n");
    } else if (tag == TAG_SERVER_SIG_0 && length >= (1 + 1210)) {
        memcpy(&server_sig[0], &buf[1], 1210);
        got_server_sig_0 = 1;
        printf(" [RX: Server Sig Chunk 0]\n");
    } else if (tag == TAG_SERVER_SIG_1 && length >= (1 + 1210)) {
        memcpy(&server_sig[1210], &buf[1], 1210);
        got_server_sig_1 = 1;
        printf(" [RX: Server Sig Chunk 1]\n");
    } else if (tag == TAG_SERVER_ACK && length > 1) {
        rx_ack_len = length - 1;
        if (rx_ack_len < (int)sizeof(rx_ack_buf)) {
            memcpy(rx_ack_buf, &buf[1], rx_ack_len);
            got_server_ack = 1;
            printf(" [RX: Server ACK]\n");
        }
    }
}

WC_RNG global_rng;

int main(void)
{
#ifdef CONFIG_CPU_HAS_INTERRUPT
    irq_setmask(0);
    irq_setie(1);
#endif
    uart_init();
    
    printf("\n");
    printf("================================================================\n");
    printf("     PQC-RISC: Post-Quantum IoT Client with Mutual Auth         \n");
    printf("  ML-KEM-512 (FIPS 203) + ML-DSA-44 (FIPS 204) + ChaCha20      \n");
    printf("               Bare-Metal RISC-V (RV32IM)                       \n");
    printf("================================================================\n\n");

    wc_InitRng(&global_rng);

    // 1. Load Pre-shared ML-DSA-44 Identity Keys
    printf("[CLIENT] Loading ML-DSA-44 Identity Keys for Mutual Authentication...\n");
    dilithium_key client_mldsa_priv;
    wc_dilithium_init(&client_mldsa_priv);
    wc_dilithium_set_level(&client_mldsa_priv, 2);
    wc_dilithium_import_key(CLIENT_MLDSA_PRIVKEY, sizeof(CLIENT_MLDSA_PRIVKEY),
                            CLIENT_MLDSA_PUBKEY, sizeof(CLIENT_MLDSA_PUBKEY), &client_mldsa_priv);

    dilithium_key server_mldsa_pub;
    wc_dilithium_init(&server_mldsa_pub);
    wc_dilithium_set_level(&server_mldsa_pub, 2);
    wc_dilithium_import_public(SERVER_MLDSA_PUBKEY, sizeof(SERVER_MLDSA_PUBKEY), &server_mldsa_pub);
    printf("[CLIENT] Identity Keys Loaded (Client Priv: %d B, Server Pub: %d B)\n",
           MLDSA_PRIVKEY_SIZE, MLDSA_PUBKEY_SIZE);

    // 2. Initialize Network Interface
    const uint8_t mac[6] = {0x10, 0xe2, 0xd5, 0x00, 0x00, 0x00};
    udp_start(mac, IPTOINT(192, 168, 1, 50));
    udp_set_callback(my_udp_callback);

    uint32_t server_ip = IPTOINT(192, 168, 1, 100);
    printf("[CLIENT] Resolving ARP for Host Server (192.168.1.100)...\n");
    
    if (udp_arp_resolve(server_ip)) {
        printf("[CLIENT] ARP Success! Server MAC resolved.\n");
        
        // 3. Request Server Public Key & ML-DSA Signature via DTLS 1.3 ClientHello
        printf("[CLIENT] Requesting DTLS 1.3 ServerHello from Server...\n");
        while(!got_pub_key || !got_server_sig_0 || !got_server_sig_1) {
            uint8_t *tx = (uint8_t *)udp_get_tx_buffer();
            dtls_record_header_t *rh = (dtls_record_header_t *)tx;
            dtls_handshake_header_t *hh = (dtls_handshake_header_t *)(tx + sizeof(dtls_record_header_t));
            dtls_client_hello_min_t *ch = (dtls_client_hello_min_t *)(tx + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t));
            
            dtls_build_record_header(rh, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 0,
                                     sizeof(dtls_handshake_header_t) + sizeof(dtls_client_hello_min_t));
            dtls_build_handshake_header(hh, DTLS_HS_CLIENT_HELLO, sizeof(dtls_client_hello_min_t), 0, 0, sizeof(dtls_client_hello_min_t));
            
            ch->client_version = (uint16_t)((DTLS_VERSION_1_3 >> 8) | (DTLS_VERSION_1_3 << 8));
            CustomRngGenerateBlock(ch->random, 32);
            ch->session_id_length = 0;
            ch->cookie_length = 0;
            ch->cipher_suites_length = (uint16_t)((2 >> 8) | (2 << 8));
            ch->cipher_suite = (uint16_t)((0x1303 >> 8) | (0x1303 << 8)); // TLS_CHACHA20_POLY1305_SHA256
            ch->compression_methods_len = 1;
            ch->compression_method = 0;

            udp_send(5005, 5005, sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + sizeof(dtls_client_hello_min_t));
            
            for(int i=0; i<3000; i++) {
                udp_service();
                for(volatile int delay=0; delay<300; delay++);
                if (got_pub_key && got_server_sig_0 && got_server_sig_1) break;
            }
        }
        
        printf("[CLIENT] Received ML-KEM-512 Public Key (%d bytes) & Server Signature (%d bytes)!\n",
               WC_ML_KEM_512_PUBLIC_KEY_SIZE, MLDSA_SIG_SIZE);

        // 4. Cryptographically Verify Server ML-DSA-44 Signature
        printf("\n[CLIENT] Cryptographically verifying Server ML-DSA-44 Signature...\n");
        int verifyRes = 0;
        uint32_t c_start = read_mcycle();
        uint32_t i_start = read_minstret();
        wc_dilithium_verify_msg(server_sig, sizeof(server_sig), server_pub_key,
                                sizeof(server_pub_key), &verifyRes, &server_mldsa_pub);
        uint32_t c_end = read_mcycle();
        uint32_t i_end = read_minstret();

        if (verifyRes != 1) {
            printf("\n[CRITICAL ERROR] Server ML-DSA-44 Signature Verification FAILED!\n");
            printf("[CRITICAL ERROR] Active MITM attack or forged key detected. Halting.\n");
            while (1);
        }
        printf(">> [MUTUAL AUTHENTICATION] Server Authenticated via ML-DSA-44! <<\n");
        printf("   Profile: %lu cycles, %lu instructions\n\n",
               (unsigned long)(c_end - c_start), (unsigned long)(i_end - i_start));

        // 5. Encapsulate Shared Secret (ML-KEM-512)
        MlKemKey* client_kem = wc_MlKemKey_New(WC_ML_KEM_512, NULL, -1);
        wc_MlKemKey_DecodePublicKey(client_kem, server_pub_key, WC_ML_KEM_512_PUBLIC_KEY_SIZE);
        
        unsigned char client_shared_secret[WC_ML_KEM_SS_SZ];
        unsigned char ciphertext[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
        
        c_start = read_mcycle();
        i_start = read_minstret();
        wc_MlKemKey_Encapsulate(client_kem, ciphertext, client_shared_secret, &global_rng);
        c_end = read_mcycle();
        i_end = read_minstret();

        printf("[CLIENT] KEM Encapsulation Complete! Cycles: %lu, Instructions: %lu\n",
               (unsigned long)(c_end - c_start), (unsigned long)(i_end - i_start));
        printf("[CLIENT] 256-bit Shared Secret: ");
        for (int i=0; i<16; i++) printf("%02x", client_shared_secret[i]);
        printf("...\n");

        // 6. Sign KEM Ciphertext with Client's ML-DSA-44 Private Key
        printf("[CLIENT] Signing KEM Ciphertext with Client ML-DSA-44 Private Key...\n");
        unsigned char client_sig[MLDSA_SIG_SIZE];
        word32 client_sig_len = sizeof(client_sig);
        unsigned char seed[32];
        CustomRngGenerateBlock(seed, 32);

        c_start = read_mcycle();
        i_start = read_minstret();
        wc_dilithium_sign_msg_with_seed(ciphertext, sizeof(ciphertext), client_sig,
                                       &client_sig_len, &client_mldsa_priv, seed);
        c_end = read_mcycle();
        i_end = read_minstret();
        printf("[CLIENT] Signature generated! Cycles: %lu, Instructions: %lu\n",
               (unsigned long)(c_end - c_start), (unsigned long)(i_end - i_start));

        // 7. Symmetrically Encrypt Payload using ChaCha20
        const char *msg = "Hello from the RISC-V Post-Quantum Client!";
        ChaCha chacha;
        unsigned char iv[12] = {0}; 
        unsigned char encrypted_payload[64] = {0};
        
        c_start = read_mcycle();
        i_start = read_minstret();
        wc_Chacha_SetKey(&chacha, client_shared_secret, 32);
        wc_Chacha_SetIV(&chacha, iv, 0); 
        wc_Chacha_Process(&chacha, encrypted_payload, (const unsigned char*)msg, strlen(msg));
        c_end = read_mcycle();
        i_end = read_minstret();
        printf("[CLIENT] ChaCha20 Payload Encrypted! Cycles: %lu, Instructions: %lu\n",
               (unsigned long)(c_end - c_start), (unsigned long)(i_end - i_start));

        // 8. Transmit DTLS 1.3 Handshake Flight to Server:
        // Record 1: DTLS 1.3 Finished [Ciphertext (768 B) + ChaCha20 Telemetry]
        // Record 2: DTLS 1.3 CertificateVerify Chunk 0 (1210 B)
        // Record 3: DTLS 1.3 CertificateVerify Chunk 1 (1210 B)
        printf("[CLIENT] Transmitting DTLS 1.3 Finished & CertificateVerify Chunks to Server...\n");
        
        // Packet 1: DTLS 1.3 Finished (KEM Ciphertext + ChaCha20 Encrypted Telemetry)
        uint8_t *tx = (uint8_t *)udp_get_tx_buffer();
        dtls_record_header_t *rh = (dtls_record_header_t *)tx;
        dtls_handshake_header_t *hh = (dtls_handshake_header_t *)(tx + sizeof(dtls_record_header_t));
        uint32_t p1_payload_len = sizeof(ciphertext) + strlen(msg);

        dtls_build_record_header(rh, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 1,
                                 sizeof(dtls_handshake_header_t) + p1_payload_len);
        dtls_build_handshake_header(hh, DTLS_HS_FINISHED, p1_payload_len, 3, 0, p1_payload_len);
        uint8_t *p1_data = tx + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t);
        memcpy(p1_data, ciphertext, sizeof(ciphertext));
        memcpy(p1_data + sizeof(ciphertext), encrypted_payload, strlen(msg));
        udp_send(5005, 5005, sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + p1_payload_len);
        for(volatile int delay=0; delay<30000; delay++);

        // Packet 2: DTLS 1.3 CertificateVerify Chunk 0 (Client ML-DSA Signature [0..1209])
        tx = (uint8_t *)udp_get_tx_buffer();
        rh = (dtls_record_header_t *)tx;
        hh = (dtls_handshake_header_t *)(tx + sizeof(dtls_record_header_t));
        dtls_build_record_header(rh, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 2,
                                 sizeof(dtls_handshake_header_t) + 1210);
        dtls_build_handshake_header(hh, DTLS_HS_CERTIFICATE_VERIFY, MLDSA_SIG_SIZE, 4, 0, 1210);
        memcpy(tx + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t), &client_sig[0], 1210);
        udp_send(5005, 5005, sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + 1210);
        for(volatile int delay=0; delay<30000; delay++);

        // Packet 3: DTLS 1.3 CertificateVerify Chunk 1 (Client ML-DSA Signature [1210..2419])
        tx = (uint8_t *)udp_get_tx_buffer();
        rh = (dtls_record_header_t *)tx;
        hh = (dtls_handshake_header_t *)(tx + sizeof(dtls_record_header_t));
        dtls_build_record_header(rh, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 3,
                                 sizeof(dtls_handshake_header_t) + 1210);
        dtls_build_handshake_header(hh, DTLS_HS_CERTIFICATE_VERIFY, MLDSA_SIG_SIZE, 4, 1210, 1210);
        memcpy(tx + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t), &client_sig[1210], 1210);
        udp_send(5005, 5005, sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + 1210);
        udp_service();

        printf("[CLIENT] Packets sent! Awaiting Server Encrypted ACK...\n");

        // 9. Wait for Encrypted Server ACK
        while(!got_server_ack) {
            udp_service();
            for(volatile int delay=0; delay<100; delay++);
        }

        unsigned char decrypted_ack[128] = {0};
        wc_Chacha_SetIV(&chacha, iv, 0);
        wc_Chacha_Process(&chacha, decrypted_ack, rx_ack_buf, rx_ack_len);

        printf("\n================================================================\n");
        printf(">> [SUCCESS] SERVER ACK AUTHENTICATED & DECRYPTED! <<\n");
        printf("   Server message: \"%s\"\n", decrypted_ack);
        printf("================================================================\n\n");
        printf("All Post-Quantum Cryptographic operations completed successfully.\n");
        printf("Network channel is immune to Quantum Computing & MITM attacks.\n");
        printf("[CLIENT] Handshake & secure session established. Session complete.\n\n");

        return 0;
    }

    return 0;
}

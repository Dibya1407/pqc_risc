#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <net/if.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/dilithium.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include "mldsa_keys.h"
#include "dtls13_record.h"

int CustomRngGenerateBlock(unsigned char *out, unsigned int sz) {
    FILE* f = fopen("/dev/urandom", "r");
    if (!f) return -1;
    fread(out, 1, sz, f);
    fclose(f);
    return 0;
}
void* GetCA(void* sign, unsigned char* hash) { (void)sign; (void)hash; return NULL; }
void* GetCAByName(void* sign, unsigned char* hash) { (void)sign; (void)hash; return NULL; }

unsigned short csum(unsigned short *ptr, int nbytes) {
    long sum = 0;
    unsigned short oddbyte = 0;
    while(nbytes > 1) { sum += *ptr++; nbytes -= 2; }
    if(nbytes == 1) { *((unsigned char*)&oddbyte) = *(unsigned char*)ptr; sum += oddbyte; }
    sum = (sum >> 16) + (sum & 0xffff);
    sum = sum + (sum >> 16);
    return (short)~sum;
}

struct pseudo_header {
    uint32_t source_address;
    uint32_t dest_address;
    uint8_t placeholder;
    uint8_t protocol;
    uint16_t udp_length;
};

unsigned short udp_checksum(struct iphdr *iph, struct udphdr *udph, unsigned char *payload, int payload_len) {
    struct pseudo_header psh;
    psh.source_address = iph->saddr;
    psh.dest_address = iph->daddr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_UDP;
    psh.udp_length = udph->len;
    
    int psize = sizeof(struct pseudo_header) + sizeof(struct udphdr) + payload_len;
    unsigned char *pseudogram = malloc(psize);
    memcpy(pseudogram, (char*)&psh, sizeof(struct pseudo_header));
    memcpy(pseudogram + sizeof(struct pseudo_header), udph, sizeof(struct udphdr));
    memcpy(pseudogram + sizeof(struct pseudo_header) + sizeof(struct udphdr), payload, payload_len);
    
    unsigned short check = csum((unsigned short*)pseudogram, psize);
    free(pseudogram);
    return check;
}

static void send_raw_udp(int sockfd, struct sockaddr_ll *sll,
                         const uint8_t *src_mac, const uint8_t *dst_mac,
                         uint32_t src_ip, uint32_t dst_ip,
                         uint16_t src_port, uint16_t dst_port,
                         const uint8_t *payload, size_t payload_len) {
    uint8_t pkt[2048];
    memset(pkt, 0, sizeof(pkt));

    struct ethhdr *eth = (struct ethhdr *)pkt;
    memcpy(eth->h_dest, dst_mac, 6);
    memcpy(eth->h_source, src_mac, 6);
    eth->h_proto = htons(ETH_P_IP);

    struct iphdr *iph = (struct iphdr *)(pkt + sizeof(struct ethhdr));
    iph->ihl = 5;
    iph->version = 4;
    iph->tos = 0;
    iph->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + payload_len);
    iph->id = htons(54321);
    iph->frag_off = 0;
    iph->ttl = 64;
    iph->protocol = IPPROTO_UDP;
    iph->saddr = src_ip;
    iph->daddr = dst_ip;
    iph->check = 0;
    iph->check = csum((unsigned short *)iph, iph->ihl * 4);

    struct udphdr *udph = (struct udphdr *)(pkt + sizeof(struct ethhdr) + sizeof(struct iphdr));
    udph->source = htons(src_port);
    udph->dest = htons(dst_port);
    udph->len = htons(sizeof(struct udphdr) + payload_len);
    udph->check = 0;
    udph->check = udp_checksum(iph, udph, (unsigned char *)payload, payload_len);

    memcpy(pkt + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr), payload, payload_len);

    int total_len = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + payload_len;
    sendto(sockfd, pkt, total_len, 0, (struct sockaddr*)sll, sizeof(*sll));
}

#define PORT 5005
#define MAXLINE 2048

#define TAG_KEM_PUB       0x01
#define TAG_SERVER_SIG_0  0x11
#define TAG_SERVER_SIG_1  0x12
#define TAG_KEM_CIPHER    0x02
#define TAG_CLIENT_SIG_0  0x21
#define TAG_CLIENT_SIG_1  0x22
#define TAG_SERVER_ACK    0x03

static void send_server_flight(int sockfd, struct sockaddr_ll *sll,
                               const uint8_t *src_mac, const uint8_t *dst_mac,
                               uint32_t src_ip, uint32_t dst_ip,
                               const uint8_t *pub_key, size_t pub_key_sz,
                               const uint8_t *sig, size_t sig_sz) {
    (void)sig_sz;
    
    // Packet A: DTLS 1.3 ServerHello carrying ML-KEM-512 Public Key (800 bytes)
    uint8_t pkt_a[sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + pub_key_sz];
    dtls_record_header_t *rh_a = (dtls_record_header_t *)pkt_a;
    dtls_handshake_header_t *hh_a = (dtls_handshake_header_t *)(pkt_a + sizeof(dtls_record_header_t));
    dtls_build_record_header(rh_a, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 1,
                             sizeof(dtls_handshake_header_t) + pub_key_sz);
    dtls_build_handshake_header(hh_a, DTLS_HS_SERVER_HELLO, pub_key_sz, 1, 0, pub_key_sz);
    memcpy(pkt_a + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t), pub_key, pub_key_sz);
    send_raw_udp(sockfd, sll, src_mac, dst_mac, src_ip, dst_ip, PORT, PORT, pkt_a, sizeof(pkt_a));
    usleep(250000); // 250ms LiteEth hardware FIFO pacing

    // Packet B: DTLS 1.3 CertificateVerify Chunk 0 (1210 bytes)
    uint8_t pkt_b[sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + 1210];
    dtls_record_header_t *rh_b = (dtls_record_header_t *)pkt_b;
    dtls_handshake_header_t *hh_b = (dtls_handshake_header_t *)(pkt_b + sizeof(dtls_record_header_t));
    dtls_build_record_header(rh_b, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 2,
                             sizeof(dtls_handshake_header_t) + 1210);
    dtls_build_handshake_header(hh_b, DTLS_HS_CERTIFICATE_VERIFY, MLDSA_SIG_SIZE, 2, 0, 1210);
    memcpy(pkt_b + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t), &sig[0], 1210);
    send_raw_udp(sockfd, sll, src_mac, dst_mac, src_ip, dst_ip, PORT, PORT, pkt_b, sizeof(pkt_b));
    usleep(250000);

    // Packet C: DTLS 1.3 CertificateVerify Chunk 1 (1210 bytes)
    uint8_t pkt_c[sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t) + 1210];
    dtls_record_header_t *rh_c = (dtls_record_header_t *)pkt_c;
    dtls_handshake_header_t *hh_c = (dtls_handshake_header_t *)(pkt_c + sizeof(dtls_record_header_t));
    dtls_build_record_header(rh_c, DTLS_CONTENT_HANDSHAKE, DTLS_EPOCH_HANDSHAKE, 3,
                             sizeof(dtls_handshake_header_t) + 1210);
    dtls_build_handshake_header(hh_c, DTLS_HS_CERTIFICATE_VERIFY, MLDSA_SIG_SIZE, 2, 1210, 1210);
    memcpy(pkt_c + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t), &sig[1210], 1210);
    send_raw_udp(sockfd, sll, src_mac, dst_mac, src_ip, dst_ip, PORT, PORT, pkt_c, sizeof(pkt_c));
}

int main() {
    int sockfd;
    unsigned char buffer[MAXLINE];
    
    printf("=================================================================\n");
    printf("     PQC-RISC: Post-Quantum IoT Server with Mutual Auth          \n");
    printf("  Protocols: ML-KEM-512 (FIPS 203) + ML-DSA-44 (FIPS 204)       \n");
    printf("  Symmetric Cipher: ChaCha20 (Constant-Time ARX Stream Cipher)   \n");
    printf("=================================================================\n\n");

    // 1. Initialize PQC KEM Server Keypair (ML-KEM-512)
    WC_RNG rng;
    wc_InitRng(&rng);
    MlKemKey* server_kem_key = wc_MlKemKey_New(WC_ML_KEM_512, NULL, -1);
    unsigned char pub_key[WC_ML_KEM_512_PUBLIC_KEY_SIZE];
    
    printf("[Server] Generating Ephemeral ML-KEM-512 Keypair...\n");
    wc_MlKemKey_MakeKey(server_kem_key, &rng);
    wc_MlKemKey_EncodePublicKey(server_kem_key, pub_key, sizeof(pub_key));
    printf("[Server] ML-KEM-512 Public Key Generated (%ld bytes)\n", sizeof(pub_key));

    // 2. Load Pre-shared ML-DSA-44 Identity Keys
    dilithium_key server_mldsa_priv;
    wc_dilithium_init(&server_mldsa_priv);
    wc_dilithium_set_level(&server_mldsa_priv, 2);
    wc_dilithium_import_key(SERVER_MLDSA_PRIVKEY, sizeof(SERVER_MLDSA_PRIVKEY),
                            SERVER_MLDSA_PUBKEY, sizeof(SERVER_MLDSA_PUBKEY), &server_mldsa_priv);

    dilithium_key client_mldsa_pub;
    wc_dilithium_init(&client_mldsa_pub);
    wc_dilithium_set_level(&client_mldsa_pub, 2);
    wc_dilithium_import_public(CLIENT_MLDSA_PUBKEY, sizeof(CLIENT_MLDSA_PUBKEY), &client_mldsa_pub);
    printf("[Server] Loaded Pre-Shared ML-DSA-44 Identity Keys (Mutual Authentication Enabled)\n");

    // Sign the Server ML-KEM Public Key with Server's ML-DSA Private Key
    printf("[Server] Cryptographically signing ML-KEM Public Key with ML-DSA-44...\n");
    unsigned char server_sig[MLDSA_SIG_SIZE];
    word32 server_sig_len = sizeof(server_sig);
    unsigned char mldsa_seed[32];
    CustomRngGenerateBlock(mldsa_seed, 32);
    wc_dilithium_sign_msg_with_seed(pub_key, sizeof(pub_key), server_sig, &server_sig_len, &server_mldsa_priv, mldsa_seed);
    printf("[Server] ML-DSA-44 Digital Signature Generated (%d bytes)\n\n", server_sig_len);

    // 3. Setup RAW Socket to capture frames directly on tap0
    if ((sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0) {
        perror("Raw socket creation failed (Requires sudo)");
        exit(EXIT_FAILURE);
    }
    
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = if_nametoindex("tap0");
    sll.sll_protocol = htons(ETH_P_ALL);
    
    if (bind(sockfd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        perror("Raw socket bind failed");
        exit(EXIT_FAILURE);
    }

    printf("[Server] DTLS 1.3 Server listening on tap0 (Port %d). Awaiting ClientHello...\n", PORT);
    
    uint8_t client_mac[6];
    uint8_t server_mac[6];
    uint32_t client_ip = 0;
    uint32_t server_ip = 0;

    // 4. Wait for Client "HELLO" Probe (supports raw HELLO or DTLS 1.3 ClientHello)
    while(1) {
        recvfrom(sockfd, buffer, MAXLINE, 0, NULL, NULL);
        struct ethhdr *eth = (struct ethhdr *)buffer;
        if (ntohs(eth->h_proto) == ETH_P_IP) {
            struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
            if (iph->protocol == IPPROTO_UDP) {
                struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4);
                if (ntohs(udph->dest) == PORT) {
                    uint8_t *payload = (uint8_t *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr));
                    int plen = ntohs(udph->len) - sizeof(struct udphdr);
                    
                    int is_client_hello = 0;
                    if (plen >= 5 && strncmp((char *)payload, "HELLO", 5) == 0) {
                        is_client_hello = 1;
                    } else if (plen >= (int)(sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t))) {
                        dtls_record_header_t *rh = (dtls_record_header_t *)payload;
                        if (rh->content_type == DTLS_CONTENT_HANDSHAKE) {
                            dtls_handshake_header_t *hh = (dtls_handshake_header_t *)(payload + sizeof(dtls_record_header_t));
                            if (hh->msg_type == DTLS_HS_CLIENT_HELLO) {
                                is_client_hello = 1;
                            }
                        }
                    }

                    if (is_client_hello) {
                        printf("\n[Server] >> Received DTLS 1.3 ClientHello probe from RISC-V Client!\n");
                        memcpy(client_mac, eth->h_source, 6);
                        memcpy(server_mac, eth->h_dest, 6);
                        client_ip = iph->saddr;
                        server_ip = iph->daddr;
                        break;
                    }
                }
            }
        }
    }

    // 5. Transmit Authenticated Public Key Flight (DTLS 1.3 ServerHello + CertificateVerify):
    printf("[Server] Transmitting DTLS 1.3 ServerHello (ML-KEM-512) + CertificateVerify (ML-DSA-44)...\n");
    send_server_flight(sockfd, &sll, server_mac, client_mac, server_ip, client_ip,
                       pub_key, sizeof(pub_key), server_sig, sizeof(server_sig));
    printf("[Server] >> DTLS 1.3 KeyShare and Digital Signature Dispatched!\n\n");

    // 6. Receive Client Response (DTLS 1.3 Finished + CertificateVerify Chunks):
    printf("[Server] Awaiting Client DTLS 1.3 Finished & CertificateVerify Chunks...\n");

    uint8_t client_sig[MLDSA_SIG_SIZE];
    memset(client_sig, 0, sizeof(client_sig));
    uint8_t client_sig_chunks = 0;
    uint8_t kem_ciphertext[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
    uint8_t enc_payload[128];
    int enc_payload_len = 0;
    int got_ciphertext = 0;

    while(got_ciphertext == 0 || client_sig_chunks != 0x03) {
        recvfrom(sockfd, buffer, MAXLINE, 0, NULL, NULL);
        struct ethhdr *eth = (struct ethhdr *)buffer;
        if (ntohs(eth->h_proto) == ETH_P_IP) {
            struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
            if (iph->protocol == IPPROTO_UDP) {
                struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4);
                if (ntohs(udph->dest) == PORT) {
                    uint8_t *payload = (uint8_t *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr));
                    int plen = ntohs(udph->len) - sizeof(struct udphdr);
                    
                    int is_reprobe = 0;
                    if (plen >= 5 && strncmp((char *)payload, "HELLO", 5) == 0) {
                        is_reprobe = 1;
                    } else if (plen >= (int)(sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t))) {
                        dtls_record_header_t *rh = (dtls_record_header_t *)payload;
                        if (rh->content_type == DTLS_CONTENT_HANDSHAKE) {
                            dtls_handshake_header_t *hh = (dtls_handshake_header_t *)(payload + sizeof(dtls_record_header_t));
                            if (hh->msg_type == DTLS_HS_CLIENT_HELLO) {
                                is_reprobe = 1;
                            }
                        }
                    }

                    if (is_reprobe) {
                        printf("[Server] >> Client re-probe received. Retransmitting DTLS 1.3 ServerHello + Signatures...\n");
                        send_server_flight(sockfd, &sll, server_mac, client_mac, server_ip, client_ip,
                                           pub_key, sizeof(pub_key), server_sig, sizeof(server_sig));
                    } else if (plen >= (int)(sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t))) {
                        dtls_record_header_t *rh = (dtls_record_header_t *)payload;
                        dtls_handshake_header_t *hh = (dtls_handshake_header_t *)(payload + sizeof(dtls_record_header_t));
                        uint8_t *frag = payload + sizeof(dtls_record_header_t) + sizeof(dtls_handshake_header_t);
                        int frag_len = plen - sizeof(dtls_record_header_t) - sizeof(dtls_handshake_header_t);

                        if (rh->content_type == DTLS_CONTENT_HANDSHAKE && hh->msg_type == DTLS_HS_FINISHED) {
                            if (frag_len >= (int)WC_ML_KEM_512_CIPHER_TEXT_SIZE) {
                                memcpy(kem_ciphertext, frag, WC_ML_KEM_512_CIPHER_TEXT_SIZE);
                                enc_payload_len = frag_len - WC_ML_KEM_512_CIPHER_TEXT_SIZE;
                                if (enc_payload_len > 0) {
                                    memcpy(enc_payload, frag + WC_ML_KEM_512_CIPHER_TEXT_SIZE, enc_payload_len);
                                }
                                got_ciphertext = 1;
                                printf("[Server] << [DTLS 1.3 Finished] Received KEM Ciphertext (%d bytes) + ChaCha20 Payload (%d bytes)\n",
                                       WC_ML_KEM_512_CIPHER_TEXT_SIZE, enc_payload_len);
                            }
                        } else if (rh->content_type == DTLS_CONTENT_HANDSHAKE && hh->msg_type == DTLS_HS_CERTIFICATE_VERIFY) {
                            uint32_t offset = dtls_get_uint24(hh->fragment_offset);
                            if (offset == 0 && frag_len == 1210) {
                                memcpy(&client_sig[0], frag, 1210);
                                client_sig_chunks |= 0x01;
                                printf("[Server] << [DTLS 1.3 CertificateVerify] Received Client ML-DSA Signature Chunk 0 (1210 bytes)\n");
                            } else if (offset == 1210 && frag_len == 1210) {
                                memcpy(&client_sig[1210], frag, 1210);
                                client_sig_chunks |= 0x02;
                                printf("[Server] << [DTLS 1.3 CertificateVerify] Received Client ML-DSA Signature Chunk 1 (1210 bytes)\n");
                            }
                        }
                    } else if (plen > 0 && payload[0] == TAG_KEM_CIPHER && plen >= (1 + WC_ML_KEM_512_CIPHER_TEXT_SIZE)) {
                        // Fallback support for unencapsulated frame
                        memcpy(kem_ciphertext, &payload[1], WC_ML_KEM_512_CIPHER_TEXT_SIZE);
                        enc_payload_len = plen - 1 - WC_ML_KEM_512_CIPHER_TEXT_SIZE;
                        if (enc_payload_len > 0) {
                            memcpy(enc_payload, &payload[1 + WC_ML_KEM_512_CIPHER_TEXT_SIZE], enc_payload_len);
                        }
                        got_ciphertext = 1;
                        printf("[Server] << Received KEM Ciphertext (%d bytes) + ChaCha20 Payload (%d bytes)\n",
                               WC_ML_KEM_512_CIPHER_TEXT_SIZE, enc_payload_len);
                    } else if (plen == (1 + 1210) && payload[0] == TAG_CLIENT_SIG_0) {
                        memcpy(&client_sig[0], &payload[1], 1210);
                        client_sig_chunks |= 0x01;
                        printf("[Server] << Received Client ML-DSA Signature Chunk 0 (1210 bytes)\n");
                    } else if (plen == (1 + 1210) && payload[0] == TAG_CLIENT_SIG_1) {
                        memcpy(&client_sig[1210], &payload[1], 1210);
                        client_sig_chunks |= 0x02;
                        printf("[Server] << Received Client ML-DSA Signature Chunk 1 (1210 bytes)\n");
                    }
                }
            }
        }
    }

    // 7. Cryptographically Verify Client's Signature over the KEM Ciphertext
    printf("\n[Server] Verifying Client's ML-DSA-44 Signature over Ciphertext...\n");
    int verifyRes = 0;
    wc_dilithium_verify_msg(client_sig, sizeof(client_sig), kem_ciphertext,
                           sizeof(kem_ciphertext), &verifyRes, &client_mldsa_pub);
    if (verifyRes != 1) {
        fprintf(stderr, "\n[CRITICAL ERROR] Client ML-DSA-44 Signature Verification FAILED!\n");
        fprintf(stderr, "[CRITICAL ERROR] Untrusted client or active MITM detected. Halting.\n");
        close(sockfd);
        return 1;
    }
    printf(">> [MUTUAL AUTHENTICATION SUCCESS] Client Identity Authenticated via ML-DSA-44! <<\n\n");

    // 8. Decapsulate the KEM Shared Secret
    unsigned char server_shared_secret[WC_ML_KEM_SS_SZ];
    int ret = wc_MlKemKey_Decapsulate(server_kem_key, server_shared_secret, kem_ciphertext, sizeof(kem_ciphertext));
    if (ret != 0) {
        fprintf(stderr, "[Server] Decapsulation Failed: %d\n", ret);
        close(sockfd);
        return 1;
    }
    printf("[Server] Successfully decapsulated 256-bit Shared Secret:\n");
    for(int i=0; i<32; i++) {
        printf("%02x", server_shared_secret[i]);
        if ((i+1)%16 == 0) printf("\n");
        else printf(" ");
    }
    printf("\n");

    // 9. Decrypt Telemetry using ChaCha20
    ChaCha chacha;
    unsigned char iv[12] = {0};
    unsigned char decrypted_msg[128] = {0};
    wc_Chacha_SetKey(&chacha, server_shared_secret, 32);
    wc_Chacha_SetIV(&chacha, iv, 0);
    wc_Chacha_Process(&chacha, decrypted_msg, enc_payload, enc_payload_len);

    printf("=================================================================\n");
    printf("[Server] DECRYPTED CHACHA20 MESSAGE:\n");
    printf("         \"%s\"\n", decrypted_msg);
    printf("=================================================================\n\n");

    // 10. Send Encrypted Confirmation ACK to Client (DTLS 1.3 ApplicationData)
    const char *ack = "SERVER_ACK: Mutual PQC Handshake & ChaCha20 Session Established.";
    unsigned char enc_ack[128] = {0};
    wc_Chacha_SetIV(&chacha, iv, 0);
    wc_Chacha_Process(&chacha, enc_ack, (const unsigned char*)ack, strlen(ack));

    uint8_t ack_pkt[sizeof(dtls_record_header_t) + 128];
    dtls_record_header_t *rh_ack = (dtls_record_header_t *)ack_pkt;
    dtls_build_record_header(rh_ack, DTLS_CONTENT_APPLICATION_DATA, DTLS_EPOCH_APP_DATA, 1, strlen(ack));
    memcpy(ack_pkt + sizeof(dtls_record_header_t), enc_ack, strlen(ack));

    printf("[Server] Pacing and transmitting Encrypted DTLS 1.3 ApplicationData ACK to Client...\n");
    // Pacing delay: Allow simulated RISC-V client to finish UART log output and enter udp_service() loop
    usleep(250000); // 250 ms

    // Transmit ACK 3 times spaced by 150ms to guarantee reception across simulated TAP interface
    for (int ack_i = 0; ack_i < 3; ack_i++) {
        send_raw_udp(sockfd, &sll, server_mac, client_mac, server_ip, client_ip, PORT, PORT, ack_pkt, sizeof(dtls_record_header_t) + strlen(ack));
        usleep(150000); // 150 ms
    }
    printf("[Server] >> Sent Encrypted DTLS 1.3 ApplicationData ACK to Client (transmitted 3x)!\n");
    printf("[Server] Session successfully secured against quantum & MITM attacks.\n");

    sleep(1); // Keep socket open briefly before teardown

    wc_dilithium_free(&server_mldsa_priv);
    wc_dilithium_free(&client_mldsa_pub);
    wc_MlKemKey_Delete(server_kem_key, &server_kem_key);
    wc_FreeRng(&rng);
    close(sockfd);
    return 0;
}

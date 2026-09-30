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
#include <wolfssl/wolfcrypt/mlkem.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/chacha.h>

int CustomRngGenerateBlock(unsigned char *out, unsigned int sz) {
    FILE* f = fopen("/dev/urandom", "r");
    fread(out, 1, sz, f);
    fclose(f);
    return 0;
}
void* GetCA(void* sign, unsigned char* hash) { return NULL; }
void* GetCAByName(void* sign, unsigned char* hash) { return NULL; }

unsigned short csum(unsigned short *ptr, int nbytes);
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

unsigned short csum(unsigned short *ptr, int nbytes) {
    long sum = 0;
    unsigned short oddbyte = 0;
    while(nbytes > 1) { sum += *ptr++; nbytes -= 2; }
    if(nbytes == 1) { *((unsigned char*)&oddbyte) = *(unsigned char*)ptr; sum += oddbyte; }
    sum = (sum >> 16) + (sum & 0xffff);
    sum = sum + (sum >> 16);
    return (short)~sum;
}

#define PORT 5005
#define MAXLINE 2048

int main() {
    int sockfd;
    unsigned char buffer[MAXLINE];
    
    // 1. Initialize PQC KEM Server Key
    WC_RNG rng;
    MlKemKey* server_key = wc_MlKemKey_New(WC_ML_KEM_512, NULL, -1);
    unsigned char pub_key[WC_ML_KEM_512_PUBLIC_KEY_SIZE];
    
    wc_InitRng(&rng);
    printf("[Server] Generating ML-KEM-512 Keys (This might take a second)...\n");
    wc_MlKemKey_MakeKey(server_key, &rng);
    wc_MlKemKey_EncodePublicKey(server_key, pub_key, sizeof(pub_key));
    printf("[Server] Public Key Generated (Size: %ld bytes)\n", sizeof(pub_key));

    // 2. Setup RAW Socket to bypass Linux Kernel filtering
    if ((sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0) {
        perror("Raw socket creation failed (Did you forget sudo?)");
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

    printf("[Server] RAW Socket Bound to tap0. Listening for UDP Port %d...\n", PORT);
    
    // 3. Wait for "HELLO" from RISC-V Client
    while(1) {
        int n = recvfrom(sockfd, buffer, MAXLINE, 0, NULL, NULL);
        
        struct ethhdr *eth = (struct ethhdr *)buffer;
        if (ntohs(eth->h_proto) == ETH_P_IP) {
            struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
            if (iph->protocol == IPPROTO_UDP) {
                struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4);
                
                if (ntohs(udph->dest) == PORT) {
                    char *payload = (char *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr));
                    if (strncmp(payload, "HELLO", 5) == 0) {
                        printf("[Server] Received HELLO from RISC-V Client!\n");
                        printf("[Server] Transmitting 800-byte Public Key...\n");
    printf("[Server] Public Key (first 32 bytes):\n");
    for(int i=0; i<32; i++) {
        printf("%02x", pub_key[i]);
        if ((i+1)%16 == 0) printf("\n");
        else printf(" ");
    }
    printf("\n");
                        
                        // Swap MACs
                        unsigned char temp_mac[6];
                        memcpy(temp_mac, eth->h_dest, 6);
                        memcpy(eth->h_dest, eth->h_source, 6);
                        memcpy(eth->h_source, temp_mac, 6);
                        
                        // Swap IPs and Fix Checksum
                        uint32_t temp_ip = iph->daddr;
                        iph->daddr = iph->saddr;
                        iph->saddr = temp_ip;
                        iph->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + sizeof(pub_key));
                        iph->check = 0;
                        iph->check = csum((unsigned short *)iph, iph->ihl * 4);
                        
                        // Swap Ports
                        uint16_t temp_port = udph->dest;
                        udph->dest = udph->source;
                        udph->source = temp_port;
                        udph->len = htons(sizeof(struct udphdr) + sizeof(pub_key));
                        udph->check = 0;
                        udph->check = udp_checksum(iph, udph, pub_key, sizeof(pub_key));
                        
                        // Copy payload
                        memcpy(buffer + sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr), pub_key, sizeof(pub_key));
                        
                        // Send Raw Frame!
                        int packet_len = sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr) + sizeof(pub_key);
                        sendto(sockfd, buffer, packet_len, 0, (struct sockaddr*)&sll, sizeof(sll));
                        break;
                    }
                }
            }
        }
    }

    // 4. Wait for Encapsulated Ciphertext + Encrypted Payload
    while(1) {
        int n = recvfrom(sockfd, buffer, MAXLINE, 0, NULL, NULL);
        struct ethhdr *eth = (struct ethhdr *)buffer;
        
        if (ntohs(eth->h_proto) == ETH_P_IP) {
            struct iphdr *iph = (struct iphdr *)(buffer + sizeof(struct ethhdr));
            if (iph->protocol == IPPROTO_UDP) {
                struct udphdr *udph = (struct udphdr *)(buffer + sizeof(struct ethhdr) + iph->ihl * 4);
                
                if (ntohs(udph->dest) == PORT) {
                    int payload_len = ntohs(udph->len) - sizeof(struct udphdr);
                    
                    if (payload_len > WC_ML_KEM_512_CIPHER_TEXT_SIZE) {
                        printf("\n[Server] Received KEM Ciphertext + Encrypted Payload (%d bytes)!\n", payload_len);
                        
                        unsigned char* packet_payload = buffer + sizeof(struct ethhdr) + iph->ihl * 4 + sizeof(struct udphdr);
                        unsigned char server_shared_secret[WC_ML_KEM_SS_SZ];
                        
                        int ret = wc_MlKemKey_Decapsulate(server_key, server_shared_secret, packet_payload, WC_ML_KEM_512_CIPHER_TEXT_SIZE);
                        if (ret == 0) {
                            printf("[Server] Successfully decapsulated Shared Secret!\n");
                        } else {
                            printf("[Server] Decapsulation Failed: %d\n", ret);
                            continue;
                        }

                        int enc_len = payload_len - WC_ML_KEM_512_CIPHER_TEXT_SIZE;
                        unsigned char* encrypted_payload = packet_payload + WC_ML_KEM_512_CIPHER_TEXT_SIZE;
                        
                        ChaCha chacha;
                        unsigned char iv[12] = {0}; 
                        unsigned char decrypted_payload[128] = {0};
                        
                        wc_Chacha_SetKey(&chacha, server_shared_secret, 32);
                        wc_Chacha_SetIV(&chacha, iv, 0); 
                        wc_Chacha_Process(&chacha, decrypted_payload, encrypted_payload, enc_len);
                        
                        printf("[Server] ========================================\n");
                        printf("[Server] DECRYPTED MESSAGE: %s\n", decrypted_payload);
                        printf("[Server] ========================================\n");
                        break;
                    }
                }
            }
        }
    }
    
    wc_MlKemKey_Delete(server_key, &server_key);
    wc_FreeRng(&rng);
    close(sockfd);
    return 0;
}

#include <wolfssl/wolfcrypt/chacha.h>
#include <libliteeth/udp.h>
#include <libliteeth/mdio.h>

volatile int received_pub_key = 0;
#include <wolfssl/wolfcrypt/wc_mlkem.h>
unsigned char server_pub_key[WC_ML_KEM_512_PUBLIC_KEY_SIZE];

void my_udp_callback(uint32_t src_ip, uint16_t src_port, uint16_t dst_port, void *data, uint32_t length) {
    if (dst_port == 5005 && length == WC_ML_KEM_512_PUBLIC_KEY_SIZE) {
        memcpy(server_pub_key, data, length);
        received_pub_key = 1;
    }
}
#include <stdio.h>
#include <stdlib.h> 
#include <string.h>  

#include <irq.h>
#include <libbase/uart.h>
#include <libbase/console.h>
#include <generated/csr.h>
#include <wolfssl/wolfcrypt/user_settings.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/ssl.h>

// static FATFS fs;//File system object to use Fatfs

#ifdef min
#undef min
#endif

#ifdef max
#undef max
#endif



//-----------------------------Wolf required stubs--------------------------------------
#include <wolfssl/wolfcrypt/types.h>

/* Replace this with a real HW entropy source (TRNG on FPGA if available) */
int CustomRngGenerateBlock(byte *output, word32 sz) {
    for (word32 i = 0; i < sz; i++) {
        output[i] = (byte)(i * 37 + 123); // placeholder (NOT SECURE!)
    }
    return 0;
}

#include <sys/time.h>
#include <time.h>

/* return 0 time, the time of UNIX epoch */
int gettimeofday(struct timeval* tv, void* tz) {
    if (tv) {
        tv->tv_sec = 0;
        tv->tv_usec = 0;
    }
    return 0;
}
//-----------------------------Wolf required stubs--------------------------------------//

static int my_IO_Send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    printf("wolfSSL SEND called, size=%d\n", sz);
    return sz;  /* Claim all bytes were sent */
}

static int my_IO_Recv(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    printf("wolfSSL RECV called, size=%d\n", sz);
    return WOLFSSL_CBIO_ERR_WANT_READ; /* No data pending */
}

WC_RNG global_rng;
int main(void)
{
#ifdef CONFIG_CPU_HAS_INTERRUPT
	irq_setmask(0);
	irq_setie(1);
#endif
	uart_init();
    printf("\nBasic ML-KEM KEY generation TEST\n");
    
    int ret;
    wc_InitRng(&global_rng); 

    uint8_t buffer[32];
    // Generate random bytes
    ret = wc_RNG_GenerateBlock(&global_rng, buffer, 32);
    if (ret != 0) { 
        printf("Random generation failed, ret = %d\n", ret);
        wc_FreeRng(&global_rng);
        return 1;
    }

    // Print random bytes
    printf("Generated %d random bytes:\n", 32);
    for (int i = 0; i < 32; i++) {
        printf("%02X", buffer[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
        else
            printf(" ");
    }

    printf("--------------------------ML_KEM_512-------------------------\n");
	MlKemKey* Bench_key = wc_MlKemKey_New(WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (wc_MlKemKey_MakeKey(Bench_key, &global_rng) != 0) printf("Error: MlKem key creation failed.\n");

    #define PUB_SIZE  WC_ML_KEM_512_PUBLIC_KEY_SIZE
    #define PRIV_SIZE WC_ML_KEM_512_PRIVATE_KEY_SIZE
 
    unsigned char pubK[PUB_SIZE];
    unsigned char privK[PRIV_SIZE];

    // Encode public key 
    ret = wc_MlKemKey_EncodePublicKey(Bench_key, pubK, PUB_SIZE);
    if (ret != 0) {
        printf("Public key encode failed: %d\n", ret);
    }

    // Encode private key
    ret = wc_MlKemKey_EncodePrivateKey(Bench_key, privK, PRIV_SIZE);
    if (ret != 0) {
        printf("Private key encode failed: %d\n", ret);
    }

    printf("\nPrivate key\n");
    for (int i = 0; i < PRIV_SIZE; i++) {
        printf("%02x", privK[i]);
    }
    printf("\nPublic key\n");
    for (int i = 0; i < PUB_SIZE; i++) {
        printf("%02x", pubK[i]);
    }
    printf("\n\n");

    wc_MlKemKey_Free(Bench_key);

    printf("=== TRUE PQC NETWORK KEY EXCHANGE ===\n");
    
    
    const uint8_t mac[6] = {0x10, 0xe2, 0xd5, 0x00, 0x00, 0x00};
    udp_start(mac, IPTOINT(192, 168, 1, 50));
    
    // Register our callback to listen for packets!
    udp_set_callback(my_udp_callback);

    
    uint32_t server_ip = IPTOINT(192, 168, 1, 100);
    printf("Sending ARP to Host...\n");
    
    if (udp_arp_resolve(server_ip)) {
        printf("ARP Success!\n");
        
        // 1. Ask Server for the Public Key
        printf("Requesting 800-byte Public Key from Server...\n");
        while(!received_pub_key) {
            char *tx_buf = (char *)udp_get_tx_buffer();
            memcpy(tx_buf, "HELLO", 5);
            udp_send(5005, 5005, 5);
            
            // Poll network to process incoming packets
            for(int i=0; i<50; i++) {
                udp_service();
                for(volatile int delay=0; delay<15000; delay++);
                if (received_pub_key) break;
            }
        }
        
        printf("Success! Received ML-KEM Public Key over UDP!\n");
        
        // 2. Encapsulate to create Shared Secret + Ciphertext
        MlKemKey* client_key = wc_MlKemKey_New(WC_ML_KEM_512, NULL, -1);
        wc_MlKemKey_DecodePublicKey(client_key, server_pub_key, WC_ML_KEM_512_PUBLIC_KEY_SIZE);
        
        unsigned char client_shared_secret[WC_ML_KEM_SS_SZ];
        unsigned char ciphertext[WC_ML_KEM_512_CIPHER_TEXT_SIZE];
        
        WC_RNG rng;
        wc_InitRng(&rng);
        wc_MlKemKey_Encapsulate(client_key, ciphertext, client_shared_secret, &rng);
        
        printf("Encapsulation Complete. Encrypting payload...\n");
        
        // 3. Encrypt payload using ChaCha20
        const char *msg = "Hello from the RISC-V Post-Quantum Client!";
        ChaCha chacha;
        unsigned char iv[12] = {0}; 
        unsigned char encrypted_payload[64] = {0};
        
        wc_Chacha_SetKey(&chacha, client_shared_secret, 32);
        wc_Chacha_SetIV(&chacha, iv, 0); 
        wc_Chacha_Process(&chacha, encrypted_payload, (const unsigned char*)msg, strlen(msg));
        
        // 4. Send Ciphertext AND Encrypted Payload back to Server!
        char *tx_buf = (char *)udp_get_tx_buffer();
        memcpy(tx_buf, ciphertext, WC_ML_KEM_512_CIPHER_TEXT_SIZE);
        memcpy(tx_buf + WC_ML_KEM_512_CIPHER_TEXT_SIZE, encrypted_payload, strlen(msg));
        
        udp_send(5005, 5005, WC_ML_KEM_512_CIPHER_TEXT_SIZE + strlen(msg));
        
        printf("Secure Packet Sent! Check the Host Server.\n");
        
        // Idle loop to keep network alive
        while(1) {
            udp_service();
        }
    }
    return 0;
}

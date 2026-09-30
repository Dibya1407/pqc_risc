#ifndef DTLS13_RECORD_H
#define DTLS13_RECORD_H

#include <stdint.h>
#include <string.h>

#define DTLS_CONTENT_HANDSHAKE        0x16
#define DTLS_CONTENT_APPLICATION_DATA 0x17

#define DTLS_VERSION_1_2              0xFEFD
#define DTLS_VERSION_1_3              0xFEFC

#define DTLS_HS_CLIENT_HELLO          0x01
#define DTLS_HS_SERVER_HELLO          0x02
#define DTLS_HS_CERTIFICATE_VERIFY    0x0F
#define DTLS_HS_FINISHED              0x14

#define DTLS_EPOCH_HANDSHAKE          0x0000
#define DTLS_EPOCH_APP_DATA           0x0003

#pragma pack(push, 1)

typedef struct {
    uint8_t  content_type;       // 0x16 (Handshake) or 0x17 (App Data)
    uint16_t legacy_version;     // 0xFEFC (DTLS 1.3 RFC 9147)
    uint16_t epoch;              // 0x0000 (Handshake) or 0x0003 (1-RTT App Data)
    uint8_t  sequence_number[6]; // 48-bit record sequence number
    uint16_t length;             // Record fragment length (big-endian)
} dtls_record_header_t;

typedef struct {
    uint8_t  msg_type;           // 0x01 (ClientHello), 0x02 (ServerHello), 0x0F (CertVerify), 0x14 (Finished)
    uint8_t  length[3];          // 24-bit total message length
    uint16_t message_seq;        // 16-bit handshake message sequence
    uint8_t  fragment_offset[3]; // 24-bit fragment offset
    uint8_t  fragment_length[3]; // 24-bit fragment length
} dtls_handshake_header_t;

typedef struct {
    uint16_t client_version;          // 0xFEFC (DTLS 1.3)
    uint8_t  random[32];             // 32-byte client random
    uint8_t  session_id_length;      // 0
    uint8_t  cookie_length;          // 0
    uint16_t cipher_suites_length;   // 2 (0x0002)
    uint16_t cipher_suite;           // 0x1303 (TLS_CHACHA20_POLY1305_SHA256)
    uint8_t  compression_methods_len;// 1
    uint8_t  compression_method;     // 0
} dtls_client_hello_min_t;

#pragma pack(pop)

static inline void dtls_set_uint24(uint8_t *dest, uint32_t val) {
    dest[0] = (uint8_t)((val >> 16) & 0xFF);
    dest[1] = (uint8_t)((val >> 8) & 0xFF);
    dest[2] = (uint8_t)(val & 0xFF);
}

static inline uint32_t dtls_get_uint24(const uint8_t *src) {
    return ((uint32_t)src[0] << 16) | ((uint32_t)src[1] << 8) | ((uint32_t)src[2]);
}

static inline void dtls_set_uint48(uint8_t *dest, uint64_t val) {
    dest[0] = (uint8_t)((val >> 40) & 0xFF);
    dest[1] = (uint8_t)((val >> 32) & 0xFF);
    dest[2] = (uint8_t)((val >> 24) & 0xFF);
    dest[3] = (uint8_t)((val >> 16) & 0xFF);
    dest[4] = (uint8_t)((val >> 8) & 0xFF);
    dest[5] = (uint8_t)(val & 0xFF);
}

static inline void dtls_build_record_header(dtls_record_header_t *rh, uint8_t content_type,
                                            uint16_t epoch, uint64_t seq, uint16_t len) {
    rh->content_type = content_type;
    rh->legacy_version = (uint16_t)((DTLS_VERSION_1_3 >> 8) | (DTLS_VERSION_1_3 << 8)); // htons(0xFEFC)
    rh->epoch = (uint16_t)((epoch >> 8) | (epoch << 8)); // htons
    dtls_set_uint48(rh->sequence_number, seq);
    rh->length = (uint16_t)((len >> 8) | (len << 8)); // htons
}

static inline void dtls_build_handshake_header(dtls_handshake_header_t *hh, uint8_t msg_type,
                                               uint32_t total_len, uint16_t msg_seq,
                                               uint32_t frag_offset, uint32_t frag_len) {
    hh->msg_type = msg_type;
    dtls_set_uint24(hh->length, total_len);
    hh->message_seq = (uint16_t)((msg_seq >> 8) | (msg_seq << 8)); // htons
    dtls_set_uint24(hh->fragment_offset, frag_offset);
    dtls_set_uint24(hh->fragment_length, frag_len);
}

#endif // DTLS13_RECORD_H

/*
 * checksum.h - CRC-32, MD5, SHA-1 and SHA-256 for HASH, XCRC, XMD5, XSHA1 and XSHA256.
 *
 * Own code, the same with or without OpenSSL (a build without it must have the commands too). Header only: static functions, no new file in the Makefile.
 * Used to check files, never for secrets (MD5 and SHA-1 are broken for security: they are here because the clients ask for them).
 *
 *   ChecksumContext c; checksumInit(&c, CHECKSUM_SHA256); checksumUpdate(&c, data, length); checksumHex(&c, hex);   hex: lowercase, CHECKSUM_HEX_SIZE bytes
 */
#ifndef UFTP_CHECKSUM_H
#define UFTP_CHECKSUM_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CHECKSUM_CRC32  1
#define CHECKSUM_MD5    2
#define CHECKSUM_SHA1   3
#define CHECKSUM_SHA256 4
#define CHECKSUM_HEX_SIZE 65

typedef struct
{
    int algorithm;
    uint64_t length;            /* bytes so far */
    uint32_t state[8];          /* CRC-32: state[0]; MD5: 4 words; SHA-1: 5; SHA-256: 8 */
    unsigned char block[64];
    size_t blockUsed;
} ChecksumContext;

static const char *checksumName(int algorithm)
{
    return algorithm == CHECKSUM_CRC32 ? "CRC32" : algorithm == CHECKSUM_MD5 ? "MD5" : algorithm == CHECKSUM_SHA1 ? "SHA-1" : "SHA-256";
}

static uint32_t checksumRotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
static uint32_t checksumRotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void checksumMd5Block(ChecksumContext *c, const unsigned char *p)
{
    static const uint32_t K[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391};
    static const int R[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t w[16], a = c->state[0], b = c->state[1], cc = c->state[2], d = c->state[3];

    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) | ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
    for (int i = 0; i < 64; i++)
    {
        uint32_t f, t;
        int g;
        if (i < 16)      { f = (b & cc) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & cc); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ cc ^ d; g = (3 * i + 5) % 16; }
        else             { f = cc ^ (b | ~d); g = (7 * i) % 16; }
        t = d; d = cc; cc = b;
        b = b + checksumRotl(a + f + K[i] + w[g], R[i]);
        a = t;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d;
}

static void checksumSha1Block(ChecksumContext *c, const unsigned char *p)
{
    uint32_t w[80], a = c->state[0], b = c->state[1], cc = c->state[2], d = c->state[3], e = c->state[4];

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) | ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 80; i++)
        w[i] = checksumRotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++)
    {
        uint32_t f, k, t;
        if (i < 20)      { f = (b & cc) | (~b & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDCu; }
        else             { f = b ^ cc ^ d; k = 0xCA62C1D6u; }
        t = checksumRotl(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = checksumRotl(b, 30); b = a; a = t;
    }
    c->state[0] += a; c->state[1] += b; c->state[2] += cc; c->state[3] += d; c->state[4] += e;
}

static void checksumSha256Block(ChecksumContext *c, const unsigned char *p)
{
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64], v[8];

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) | ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 64; i++)
    {
        uint32_t s0 = checksumRotr(w[i - 15], 7) ^ checksumRotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = checksumRotr(w[i - 2], 17) ^ checksumRotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    memcpy(v, c->state, sizeof(v));
    for (int i = 0; i < 64; i++)
    {
        uint32_t t1 = v[7] + (checksumRotr(v[4], 6) ^ checksumRotr(v[4], 11) ^ checksumRotr(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[i] + w[i];
        uint32_t t2 = (checksumRotr(v[0], 2) ^ checksumRotr(v[0], 13) ^ checksumRotr(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        c->state[i] += v[i];
}

static void checksumBlock(ChecksumContext *c, const unsigned char *p)
{
    if (c->algorithm == CHECKSUM_MD5)
        checksumMd5Block(c, p);
    else if (c->algorithm == CHECKSUM_SHA1)
        checksumSha1Block(c, p);
    else
        checksumSha256Block(c, p);
}

static void checksumInit(ChecksumContext *c, int algorithm)
{
    static const uint32_t sha256[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    memset(c, 0, sizeof(*c));
    c->algorithm = algorithm;
    if (algorithm == CHECKSUM_CRC32)
        c->state[0] = 0xFFFFFFFFu;
    else if (algorithm == CHECKSUM_MD5)
    {
        c->state[0] = 0x67452301u; c->state[1] = 0xefcdab89u; c->state[2] = 0x98badcfeu; c->state[3] = 0x10325476u;
    }
    else if (algorithm == CHECKSUM_SHA1)
    {
        c->state[0] = 0x67452301u; c->state[1] = 0xEFCDAB89u; c->state[2] = 0x98BADCFEu; c->state[3] = 0x10325476u; c->state[4] = 0xC3D2E1F0u;
    }
    else
        memcpy(c->state, sha256, sizeof(sha256));
}

static void checksumUpdate(ChecksumContext *c, const void *data, size_t length)
{
    const unsigned char *p = (const unsigned char *)data;

    c->length += length;
    if (c->algorithm == CHECKSUM_CRC32)
    {
        uint32_t crc = c->state[0];
        for (size_t i = 0; i < length; i++)
        {
            /* a table of 256 words would be faster; this is 8 steps per byte, enough for files checked once (the result is cached) */
            crc ^= p[i];
            for (int k = 0; k < 8; k++)
                crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
        }
        c->state[0] = crc;
        return;
    }

    while (length > 0)
    {
        size_t take = 64 - c->blockUsed;

        if (c->blockUsed == 0 && length >= 64)
        {
            checksumBlock(c, p);
            p += 64;
            length -= 64;
            continue;
        }
        if (take > length)
            take = length;
        memcpy(c->block + c->blockUsed, p, take);
        c->blockUsed += take;
        p += take;
        length -= take;
        if (c->blockUsed == 64)
        {
            checksumBlock(c, c->block);
            c->blockUsed = 0;
        }
    }
}

/* The result in lowercase hexadecimal (CRC-32: 8 characters, MD5: 32, SHA-1: 40, SHA-256: 64). The context is not usable afterwards. */
static void checksumHex(ChecksumContext *c, char *hex)
{
    static const char digits[] = "0123456789abcdef";
    unsigned char out[32];
    size_t outLength;

    if (c->algorithm == CHECKSUM_CRC32)
    {
        uint32_t crc = ~c->state[0];
        for (int i = 0; i < 4; i++)
            out[i] = (unsigned char)(crc >> (24 - 8 * i));
        outLength = 4;
    }
    else
    {
        uint64_t bits = c->length * 8;
        unsigned char pad[72];
        size_t padLength = (c->blockUsed < 56) ? 56 - c->blockUsed : 120 - c->blockUsed;
        int words = c->algorithm == CHECKSUM_MD5 ? 4 : c->algorithm == CHECKSUM_SHA1 ? 5 : 8;

        memset(pad, 0, sizeof(pad));
        pad[0] = 0x80;
        for (int i = 0; i < 8; i++)
            pad[padLength + i] = (unsigned char)(c->algorithm == CHECKSUM_MD5 ? bits >> (8 * i) : bits >> (56 - 8 * i));
        {
            uint64_t savedLength = c->length;
            checksumUpdate(c, pad, padLength + 8);
            c->length = savedLength;
        }
        for (int i = 0; i < words; i++)
            for (int k = 0; k < 4; k++)
                out[i * 4 + k] = (unsigned char)(c->algorithm == CHECKSUM_MD5 ? c->state[i] >> (8 * k) : c->state[i] >> (24 - 8 * k));
        outLength = (size_t)words * 4;
    }

    for (size_t i = 0; i < outLength; i++)
    {
        hex[i * 2] = digits[out[i] >> 4];
        hex[i * 2 + 1] = digits[out[i] & 15];
    }
    hex[outLength * 2] = '\0';
}

#endif

#include "ckeep/hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
#define CKP_HAVE_ATOMICS 1
#endif

/* ---- unkeyed FNV-1a ---------------------------------------------------- */

#define FNV_OFFSET UINT64_C(14695981039346656037)
#define FNV_PRIME UINT64_C(1099511628211)

size_t ckp_hash_bytes(const void *data, size_t length)
{
    const unsigned char *bytes = (const unsigned char *)data;
    uint64_t hash = FNV_OFFSET;
    size_t i;

    if (bytes == NULL)
        return 0;

    for (i = 0; i < length; i++)
    {
        hash ^= (uint64_t)bytes[i];
        hash *= FNV_PRIME;
    }

    return (size_t)hash;
}

/* ---- process key ------------------------------------------------------- */

static uint64_t seed_key0;
static uint64_t seed_key1;
#ifdef CKP_HAVE_ATOMICS
static atomic_int seed_state; /* 0 = not set, 1 = being set, 2 = ready */
#else
static int seed_state;
#endif

static uint64_t splitmix64(uint64_t *state)
{
    uint64_t z;

    *state += UINT64_C(0x9E3779B97F4A7C15);
    z = *state;
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

/* Fills the key from /dev/urandom. If that is not available (some embedded systems),
 * it falls back to the time and to addresses, which an attacker on the network cannot
 * see: weaker, but still not predictable from outside. */
static void seed_gather(uint64_t *key0, uint64_t *key1)
{
    unsigned char buffer[16];
    FILE *source = fopen("/dev/urandom", "rb");
    size_t got = 0;

    if (source != NULL)
    {
        got = fread(buffer, 1, sizeof(buffer), source);
        fclose(source);
    }

    if (got == sizeof(buffer))
    {
        memcpy(key0, buffer, 8);
        memcpy(key1, buffer + 8, 8);
        return;
    }

    {
        void *heap = malloc(1);
        uint64_t mix = (uint64_t)time(NULL);

        mix ^= (uint64_t)(uintptr_t)&mix << 7;
        mix ^= (uint64_t)(uintptr_t)heap << 3;
        mix ^= (uint64_t)(uintptr_t)&seed_state;
        mix ^= (uint64_t)clock() << 21;
        *key0 = splitmix64(&mix);
        *key1 = splitmix64(&mix);
        free(heap);
    }
}

static void seed_ensure(void)
{
#ifdef CKP_HAVE_ATOMICS
    int expected = 0;

    if (atomic_load_explicit(&seed_state, memory_order_acquire) == 2)
        return;
    if (atomic_compare_exchange_strong(&seed_state, &expected, 1))
    {
        uint64_t key0;
        uint64_t key1;

        seed_gather(&key0, &key1);
        seed_key0 = key0;
        seed_key1 = key1;
        atomic_store_explicit(&seed_state, 2, memory_order_release);
        return;
    }
    while (atomic_load_explicit(&seed_state, memory_order_acquire) != 2)
        ;
#else
    if (seed_state != 2)
    {
        seed_gather(&seed_key0, &seed_key1);
        seed_state = 2;
    }
#endif
}

void ckp_hash_set_seed(uint64_t key0, uint64_t key1)
{
    seed_key0 = key0;
    seed_key1 = key1;
#ifdef CKP_HAVE_ATOMICS
    atomic_store_explicit(&seed_state, 2, memory_order_release);
#else
    seed_state = 2;
#endif
}

/* ---- SipHash-2-4 (public domain algorithm by Aumasson and Bernstein) ---- */

#define ROTL64(value, bits) (((value) << (bits)) | ((value) >> (64 - (bits))))

#define SIPROUND(v0, v1, v2, v3) \
    do { \
        v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32); \
        v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2; \
        v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0; \
        v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32); \
    } while (0)

static uint64_t read_le64(const unsigned char *bytes)
{
    return (uint64_t)bytes[0] | ((uint64_t)bytes[1] << 8) |
           ((uint64_t)bytes[2] << 16) | ((uint64_t)bytes[3] << 24) |
           ((uint64_t)bytes[4] << 32) | ((uint64_t)bytes[5] << 40) |
           ((uint64_t)bytes[6] << 48) | ((uint64_t)bytes[7] << 56);
}

size_t ckp_hash_bytes_keyed(const void *data, size_t length)
{
    const unsigned char *bytes = (const unsigned char *)data;
    const unsigned char *end;
    uint64_t v0, v1, v2, v3, last;
    size_t left;
    size_t i;

    if (bytes == NULL)
        return 0;

    seed_ensure();
    v0 = UINT64_C(0x736f6d6570736575) ^ seed_key0;
    v1 = UINT64_C(0x646f72616e646f6d) ^ seed_key1;
    v2 = UINT64_C(0x6c7967656e657261) ^ seed_key0;
    v3 = UINT64_C(0x7465646279746573) ^ seed_key1;

    end = bytes + (length - (length % 8));
    for (; bytes != end; bytes += 8)
    {
        uint64_t word = read_le64(bytes);

        v3 ^= word;
        SIPROUND(v0, v1, v2, v3);
        SIPROUND(v0, v1, v2, v3);
        v0 ^= word;
    }

    last = (uint64_t)length << 56;
    left = length % 8;
    for (i = 0; i < left; i++)
        last |= (uint64_t)bytes[i] << (8 * i);

    v3 ^= last;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    v0 ^= last;

    v2 ^= 0xff;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);

    return (size_t)(v0 ^ v1 ^ v2 ^ v3);
}

/* ---- callbacks for ckp_map / ckp_set ------------------------------------ */

size_t ckp_hash_string(const void *key, void *ctx)
{
    const char *text = (const char *)key;

    (void)ctx;
    if (text == NULL)
        return 0;
    return ckp_hash_bytes_keyed(text, strlen(text));
}

bool ckp_eq_string(const void *left, const void *right, void *ctx)
{
    const char *a = (const char *)left;
    const char *b = (const char *)right;

    (void)ctx;
    if (a == NULL || b == NULL)
        return a == b;
    return strcmp(a, b) == 0;
}

size_t ckp_hash_pointer(const void *key, void *ctx)
{
    uintptr_t value = (uintptr_t)key;

    (void)ctx;
    value ^= value >> 17;
    value *= (uintptr_t)0x9E3779B97F4A7C15ULL;
    value ^= value >> 29;
    return (size_t)value;
}

bool ckp_eq_pointer(const void *left, const void *right, void *ctx)
{
    (void)ctx;
    return left == right;
}

static size_t hash_mix(uint64_t value)
{
    value ^= value >> 30;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value *= UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31;
    return (size_t)value;
}

size_t ckp_hash_u64(const void *key, void *ctx)
{
    uint64_t value;

    (void)ctx;
    if (key == NULL)
        return 0;
    memcpy(&value, key, sizeof(value));
    return hash_mix(value);
}

bool ckp_eq_u64(const void *left, const void *right, void *ctx)
{
    uint64_t a;
    uint64_t b;

    (void)ctx;
    if (left == NULL || right == NULL)
        return left == right;
    memcpy(&a, left, sizeof(a));
    memcpy(&b, right, sizeof(b));
    return a == b;
}

size_t ckp_hash_int(const void *key, void *ctx)
{
    int value;

    (void)ctx;
    if (key == NULL)
        return 0;
    memcpy(&value, key, sizeof(value));
    return hash_mix((uint64_t)(int64_t)value);
}

bool ckp_eq_int(const void *left, const void *right, void *ctx)
{
    int a;
    int b;

    (void)ctx;
    if (left == NULL || right == NULL)
        return left == right;
    memcpy(&a, left, sizeof(a));
    memcpy(&b, right, sizeof(b));
    return a == b;
}

#ifndef CKEEP_HASH_H
#define CKEEP_HASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hash functions and comparison callbacks for ckp_map / ckp_set.
 *
 * Two kinds of byte hash exist, on purpose:
 *
 *  - ckp_hash_bytes():        FNV-1a, 64 bit, no key. The same input always gives the
 *                             same value, in every process. Fast and simple, but anyone
 *                             can build many inputs with the same hash: do not use it
 *                             for keys that come from a client.
 *  - ckp_hash_bytes_keyed():  SipHash-2-4 with a secret key chosen at random when the
 *                             process first needs it. Inputs cannot be prepared to
 *                             collide, so a map of client-chosen keys stays fast.
 *                             The value changes from one run to the next.
 *
 * ckp_hash_string(), and with it ckp_strmap and ckp_strset, use the keyed hash.
 */

/* Unkeyed FNV-1a of a byte range. A NULL data pointer gives 0. */
size_t ckp_hash_bytes(const void *data, size_t length);

/* Keyed SipHash-2-4 of a byte range. A NULL data pointer gives 0.
 * Safe to call from several threads. */
size_t ckp_hash_bytes_keyed(const void *data, size_t length);

/* Sets the key of the keyed hash. Meant for tests and for reproducing a problem:
 * call it before any map is created and before other threads start. Without a call,
 * the key is read from the operating system (/dev/urandom) on first use. */
void ckp_hash_set_seed(uint64_t key0, uint64_t key1);

/* Callbacks with the ckp_hash_fn / ckp_eq_fn signature. The ctx argument is unused. */

/* Keyed hash of a NUL-terminated string (NULL gives 0). */
size_t ckp_hash_string(const void *key, void *ctx);
/* strcmp() equality; two NULL pointers are equal, a NULL and a string are not. */
bool ckp_eq_string(const void *left, const void *right, void *ctx);
/* Hash of the pointer value, not of what it points to. */
size_t ckp_hash_pointer(const void *key, void *ctx);
/* Pointer equality. */
bool ckp_eq_pointer(const void *left, const void *right, void *ctx);

/* Callbacks for maps whose keys are uint64_t or int values. The key pointers must point
 * to the value, as in `ckp_map_new(NULL, ckp_hash_u64, ckp_eq_u64, NULL)` with a
 * `uint64_t` variable as key. */
size_t ckp_hash_u64(const void *key, void *ctx);
bool ckp_eq_u64(const void *left, const void *right, void *ctx);
size_t ckp_hash_int(const void *key, void *ctx);
bool ckp_eq_int(const void *left, const void *right, void *ctx);

#ifdef __cplusplus
}
#endif

#endif

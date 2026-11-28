#ifndef CKEEP_LRU_H
#define CKEEP_LRU_H

#include <stdbool.h>
#include <stddef.h>

#include "ckeep/alloc.h"
#include "ckeep/map.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Least-recently-used cache: a hash map plus an intrusive list.
 *
 * Keys and values are pointers owned by the caller. When the cache is full, the
 * least-recently-used entry is removed and returned through the optional eviction
 * outputs. ckp_lru_get() and ckp_lru_put() mark an entry as most recently used;
 * ckp_lru_peek() does not. Not thread-safe.
 *
 * An entry can be pinned while someone is using it. Pinned entries are skipped by
 * eviction; if every entry is pinned, a new put fails and leaves the cache unchanged.
 * The optional eviction callback is called for automatic eviction (not for remove,
 * clear or free), so the owner can release a value without keeping every evicted
 * pointer. */

typedef struct ckp_lru ckp_lru;
typedef void (*ckp_lru_visit)(const void *key, void *value, void *ctx);
typedef void (*ckp_lru_evict)(const void *key, void *value, void *ctx);

ckp_lru *ckp_lru_new(size_t capacity, const ckp_allocator *allocator,
                     ckp_hash_fn hash, ckp_eq_fn equal, void *ctx);
void ckp_lru_free(ckp_lru *lru);                         /* NULL is allowed */

/* Inserts or updates. Old value and evicted entry may be NULL. False on allocation
 * failure or when every entry is pinned; the cache is unchanged then. */
bool ckp_lru_put(ckp_lru *lru, const void *key, void *value,
                 void **old_value, const void **evicted_key, void **evicted_value);

/* Returns the value and marks the entry as recently used. */
bool ckp_lru_get(ckp_lru *lru, const void *key, void **value);
/* Like get, without changing the eviction order. */
bool ckp_lru_peek(const ckp_lru *lru, const void *key, void **value);

/* Pins an entry and marks it as recently used. get_pinned does both in one lookup.
 * unpin fails if the entry is missing or not pinned. */
bool ckp_lru_pin(ckp_lru *lru, const void *key);
bool ckp_lru_get_pinned(ckp_lru *lru, const void *key, void **value);
bool ckp_lru_unpin(ckp_lru *lru, const void *key);
/* Zero when the entry is missing. */
size_t ckp_lru_pin_count(const ckp_lru *lru, const void *key);

/* Sets the callback called when put evicts an entry. NULL clears it. The callback is
 * not called by remove, clear or free. The entry is already out of the cache when it is
 * called, so it may free the key and the value: do not use or free the evicted_key and
 * evicted_value outputs then. It must not free the cache. */
void ckp_lru_set_evict_callback(ckp_lru *lru, ckp_lru_evict callback, void *ctx);

/* Removes the entry and returns its stored key and value if requested. A pinned entry
 * is refused. */
bool ckp_lru_remove(ckp_lru *lru, const void *key,
                    const void **stored_key, void **value);

/* Removes every entry, pinned or not; keys and values are not freed and the eviction
 * callback is not called. */
void ckp_lru_clear(ckp_lru *lru);
size_t ckp_lru_size(const ckp_lru *lru);
size_t ckp_lru_capacity(const ckp_lru *lru);

/* Visits from most recently used to least recently used. Do not modify the cache. */
void ckp_lru_foreach(const ckp_lru *lru, ckp_lru_visit visit, void *ctx);

#ifdef __cplusplus
}
#endif

#endif

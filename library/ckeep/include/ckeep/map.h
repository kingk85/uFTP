#ifndef CKEEP_MAP_H
#define CKEEP_MAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ckeep/alloc.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Hash map with open addressing (linear probing, tombstones). The table starts at 16
 * slots, doubles when more than 70% are in use, and is rebuilt when deleted entries
 * pile up. Not thread-safe.
 *
 * ckp_map stores the key and value POINTERS you give it and never copies or frees
 * them: they must stay valid, and a key must not change, while it is in the map.
 * ckp_strmap is the convenient version for string keys: it copies each key and frees
 * the copy when the entry goes away; values are still yours.
 *
 * The order of iteration is not specified and changes from run to run (string hashes
 * are keyed). Changing the map (put, clear, reserve, or removing another key)
 * invalidates open iterators; removing the entry just returned by ckp_map_next with
 * ckp_map_remove_current is allowed. */

/* hash(key, ctx) and equal(a, b, ctx). Equal keys must have equal hashes. */
typedef size_t (*ckp_hash_fn)(const void *key, void *ctx);
typedef bool (*ckp_eq_fn)(const void *left, const void *right, void *ctx);
typedef void (*ckp_map_visit)(const void *key, void *value, void *ctx);

typedef struct ckp_map ckp_map;

/* Position of an iteration; start it with ckp_map_iter_init. */
typedef struct ckp_map_iter {
    const ckp_map *map;
    size_t index;
    size_t current;
    bool has_current;
} ckp_map_iter;

/* Creates an empty map. NULL hash / equal mean "compare the pointers themselves"
 * (ckp_hash_pointer / ckp_eq_pointer). For C strings pass ckp_hash_string and
 * ckp_eq_string (see hash.h), or use ckp_strmap. `ctx` is passed to both callbacks. */
ckp_map *ckp_map_new(const ckp_allocator *allocator, ckp_hash_fn hash, ckp_eq_fn equal, void *ctx);

/* Frees the map. Keys and values are not touched. NULL is allowed. */
void ckp_map_free(ckp_map *map);

size_t ckp_map_size(const ckp_map *map);
bool ckp_map_empty(const ckp_map *map);

/* Makes the table at least `capacity` slots wide (rounded up to a power of two, about
 * 70% of them usable). False if memory runs out; the map is unchanged then. */
bool ckp_map_reserve(ckp_map *map, size_t capacity);

/* Inserts the key, or replaces the value if the key is already there (the key pointer
 * stored first is kept). If old_value is not NULL it receives the previous value, or NULL
 * when the key is new. False only if memory runs out. */
bool ckp_map_put(ckp_map *map, const void *key, void *value, void **old_value);
/* Replaces the value only if the key exists. False leaves the map unchanged. */
bool ckp_map_update(ckp_map *map, const void *key, void *value, void **old_value);
/* Returns one key/value pair from a pseudo-random sample. False if the map is
 * empty or the sample did not find an entry. state is caller-owned and advanced. */
bool ckp_map_sample(const ckp_map *map, uint64_t *state, const void **key,
                    void **value);

/* True if the key is present; the value is stored in *value if it is not NULL. */
bool ckp_map_get(const ckp_map *map, const void *key, void **value);
bool ckp_map_contains(const ckp_map *map, const void *key);

/* Removes the key. The old value is stored in *old_value if it is not NULL.
 * ckp_map_remove_key also gives back the key pointer that was stored, so the caller can
 * free it. False if the key is not there. */
bool ckp_map_remove(ckp_map *map, const void *key, void **old_value);
bool ckp_map_remove_key(ckp_map *map, const void *key, const void **stored_key, void **old_value);

/* Removes every entry and keeps the table size. */
void ckp_map_clear(ckp_map *map);

/* Iteration: init, then call next until it returns false. key and value may be NULL. */
void ckp_map_iter_init(ckp_map_iter *iter, const ckp_map *map);
bool ckp_map_next(ckp_map_iter *iter, const void **key, void **value);
/* Removes the entry just returned by ckp_map_next, without invalidating the iterator.
 * stored_key receives the stored key if it is not NULL. */
bool ckp_map_remove_current(ckp_map_iter *iter, const void **stored_key, void **old_value);
void ckp_map_foreach(const ckp_map *map, ckp_map_visit visit, void *ctx);

/* ---- string-keyed map ---- */

typedef struct ckp_strmap ckp_strmap;

ckp_strmap *ckp_strmap_new(const ckp_allocator *allocator);
/* Frees the map and the key copies; values are not touched. */
void ckp_strmap_free(ckp_strmap *map);
/* Same meaning as the ckp_map functions. put copies the key if it is new; the key
 * pointers you get from iteration are owned by the map and die with their entry.
 * A NULL key is refused. */
bool ckp_strmap_put(ckp_strmap *map, const char *key, void *value, void **old_value);
bool ckp_strmap_get(const ckp_strmap *map, const char *key, void **value);
bool ckp_strmap_contains(const ckp_strmap *map, const char *key);
bool ckp_strmap_remove(ckp_strmap *map, const char *key, void **old_value);
bool ckp_strmap_reserve(ckp_strmap *map, size_t capacity);
void ckp_strmap_clear(ckp_strmap *map);
size_t ckp_strmap_size(const ckp_strmap *map);
void ckp_strmap_iter_init(ckp_map_iter *iter, const ckp_strmap *map);
bool ckp_strmap_next(ckp_map_iter *iter, const char **key, void **value);
/* Removes the current strmap entry and frees its copied key. */
bool ckp_strmap_remove_current(ckp_strmap *map, ckp_map_iter *iter, void **old_value);
void ckp_strmap_foreach(const ckp_strmap *map, ckp_map_visit visit, void *ctx);

#ifdef __cplusplus
}
#endif

#endif

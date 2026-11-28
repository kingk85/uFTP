#include "ckeep/map.h"

#include <stdint.h>
#include <string.h>

#include "ckeep/hash.h"
#include "internal.h"

typedef enum ckp_map_state {
    CKP_MAP_EMPTY = 0,
    CKP_MAP_USED = 1,
    CKP_MAP_TOMB = 2
} ckp_map_state;

typedef struct ckp_map_entry {
    size_t hash;
    const void *key;
    void *value;
    unsigned char state;
} ckp_map_entry;

struct ckp_map {
    ckp_map_entry *entries;
    size_t cap;
    size_t size;
    size_t tombs;
    const ckp_allocator *allocator;
    ckp_hash_fn hash;
    ckp_eq_fn equal;
    void *ctx;
};

struct ckp_strmap {
    ckp_map *map;
    const ckp_allocator *allocator;
};

static const ckp_allocator *map_allocator(const ckp_allocator *allocator)
{
    if (allocator == NULL)
        return ckp_allocator_default();
    if (!ckp_allocator_is_valid(allocator))
        return NULL;
    return allocator;
}

static bool map_find(const ckp_map *map, const void *key, size_t *position)
{
    size_t index;
    size_t hash;
    size_t first_tomb = SIZE_MAX;
    size_t probes;

    if (map == NULL || map->cap == 0)
        return false;

    hash = map->hash(key, map->ctx);
    index = hash & (map->cap - 1);
    for (probes = 0; probes < map->cap; probes++)
    {
        const ckp_map_entry *entry = &map->entries[index];

        if (entry->state == CKP_MAP_EMPTY)
        {
            *position = first_tomb != SIZE_MAX ? first_tomb : index;
            return false;
        }
        if (entry->state == CKP_MAP_TOMB)
        {
            if (first_tomb == SIZE_MAX)
                first_tomb = index;
        }
        else if (entry->hash == hash &&
                 map->equal(entry->key, key, map->ctx))
        {
            *position = index;
            return true;
        }

        index = (index + 1) & (map->cap - 1);
    }

    *position = first_tomb != SIZE_MAX ? first_tomb : 0;
    return false;
}

static bool map_grow(ckp_map *map, size_t minimum)
{
    size_t new_cap;
    ckp_map_entry *new_entries;
    size_t i;

    if (map == NULL)
        return false;

    new_cap = map->cap > 0 ? map->cap : 16;
    while (new_cap < minimum)
    {
        if (new_cap > SIZE_MAX / 2)
            return false;
        new_cap *= 2;
    }
    while (map->size + 1 > (new_cap * 7) / 10)
    {
        if (new_cap > SIZE_MAX / 2)
            return false;
        new_cap *= 2;
    }

    new_entries = (ckp_map_entry *)ckp_calloc(map->allocator, new_cap, sizeof(*new_entries));
    if (new_entries == NULL)
        return false;

    for (i = 0; i < map->cap; i++)
    {
        ckp_map_entry *entry = &map->entries[i];

        if (entry->state == CKP_MAP_USED)
        {
            size_t index = entry->hash & (new_cap - 1);

            while (new_entries[index].state == CKP_MAP_USED)
                index = (index + 1) & (new_cap - 1);

            new_entries[index] = *entry;
        }
    }

    ckp_dealloc(map->allocator, map->entries);
    map->entries = new_entries;
    map->cap = new_cap;
    map->tombs = 0;
    return true;
}

ckp_map *ckp_map_new(const ckp_allocator *allocator, ckp_hash_fn hash, ckp_eq_fn equal, void *ctx)
{
    const ckp_allocator *resolved = map_allocator(allocator);
    ckp_map *map;

    if (resolved == NULL)
        return NULL;

    map = (ckp_map *)ckp_alloc(resolved, sizeof(*map));
    if (map == NULL)
        return NULL;

    map->entries = NULL;
    map->cap = 0;
    map->size = 0;
    map->tombs = 0;
    map->allocator = resolved;
    map->hash = hash != NULL ? hash : ckp_hash_pointer;
    map->equal = equal != NULL ? equal : ckp_eq_pointer;
    map->ctx = ctx;

    if (!map_grow(map, 16))
    {
        ckp_dealloc(resolved, map);
        return NULL;
    }
    return map;
}

void ckp_map_free(ckp_map *map)
{
    if (map == NULL)
        return;
    ckp_dealloc(map->allocator, map->entries);
    ckp_dealloc(map->allocator, map);
}

size_t ckp_map_size(const ckp_map *map)
{
    return map != NULL ? map->size : 0;
}

bool ckp_map_empty(const ckp_map *map)
{
    return ckp_map_size(map) == 0;
}

bool ckp_map_reserve(ckp_map *map, size_t capacity)
{
    if (map == NULL)
        return false;
    if (capacity == 0)
        return true;
    return map_grow(map, capacity);
}

bool ckp_map_update(ckp_map *map, const void *key, void *value, void **old_value)
{
    size_t position;

    if (map == NULL || !map_find(map, key, &position))
        return false;
    if (old_value != NULL)
        *old_value = map->entries[position].value;
    map->entries[position].value = value;
    return true;
}

static uint64_t sample_next(uint64_t *state)
{
    uint64_t value = *state;

    if (value == 0)
        value = UINT64_C(0x9e3779b97f4a7c15);
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *state = value;
    return value;
}

bool ckp_map_sample(const ckp_map *map, uint64_t *state, const void **key,
                    void **value)
{
    size_t attempt;

    if (map == NULL || state == NULL || map->cap == 0 || map->size == 0)
        return false;
    for (attempt = 0; attempt < 64; attempt++)
    {
        size_t index = (size_t)sample_next(state) & (map->cap - 1);
        const ckp_map_entry *entry = &map->entries[index];

        if (entry->state == CKP_MAP_USED)
        {
            if (key != NULL)
                *key = entry->key;
            if (value != NULL)
                *value = entry->value;
            return true;
        }
    }
    return false;
}

bool ckp_map_put(ckp_map *map, const void *key, void *value, void **old_value)
{
    size_t position;
    size_t hash;

    if (map == NULL)
        return false;

    if (map_find(map, key, &position))
    {
        if (old_value != NULL)
            *old_value = map->entries[position].value;
        map->entries[position].value = value;
        return true;
    }

    if (map->size + map->tombs + 1 > (map->cap * 7) / 10)
    {
        if (!map_grow(map, map->cap > 0 ? map->cap : 16))
            return false;
        map_find(map, key, &position);
    }

    hash = map->hash(key, map->ctx);
    if (map->entries[position].state == CKP_MAP_TOMB)
        map->tombs--;
    map->entries[position].hash = hash;
    map->entries[position].key = key;
    map->entries[position].value = value;
    map->entries[position].state = CKP_MAP_USED;
    map->size++;
    if (old_value != NULL)
        *old_value = NULL;
    return true;
}

bool ckp_map_get(const ckp_map *map, const void *key, void **value)
{
    size_t position;

    if (map == NULL || !map_find(map, key, &position))
        return false;
    if (value != NULL)
        *value = map->entries[position].value;
    return true;
}

bool ckp_map_contains(const ckp_map *map, const void *key)
{
    size_t position;

    return map != NULL && map_find(map, key, &position);
}

static bool map_remove_at(ckp_map *map, size_t position,
                          const void **stored_key, void **old_value)
{
    if (map == NULL || position >= map->cap ||
        map->entries[position].state != CKP_MAP_USED)
        return false;

    if (stored_key != NULL)
        *stored_key = map->entries[position].key;
    if (old_value != NULL)
        *old_value = map->entries[position].value;
    map->entries[position].key = NULL;
    map->entries[position].value = NULL;
    map->entries[position].state = CKP_MAP_TOMB;
    map->size--;
    map->tombs++;
    return true;
}

bool ckp_map_remove_key(ckp_map *map, const void *key, const void **stored_key, void **old_value)
{
    size_t position;

    if (map == NULL || !map_find(map, key, &position))
        return false;
    return map_remove_at(map, position, stored_key, old_value);
}

bool ckp_map_remove(ckp_map *map, const void *key, void **old_value)
{
    return ckp_map_remove_key(map, key, NULL, old_value);
}

void ckp_map_clear(ckp_map *map)
{
    if (map == NULL)
        return;
    if (map->entries != NULL)
        memset(map->entries, 0, map->cap * sizeof(*map->entries));
    map->size = 0;
    map->tombs = 0;
}

void ckp_map_iter_init(ckp_map_iter *iter, const ckp_map *map)
{
    if (iter == NULL)
        return;
    iter->map = map;
    iter->index = 0;
    iter->current = 0;
    iter->has_current = false;
}

bool ckp_map_next(ckp_map_iter *iter, const void **key, void **value)
{
    if (iter == NULL || iter->map == NULL)
        return false;

    iter->has_current = false;
    while (iter->index < iter->map->cap)
    {
        size_t position = iter->index++;
        const ckp_map_entry *entry = &iter->map->entries[position];

        if (entry->state == CKP_MAP_USED)
        {
            iter->current = position;
            iter->has_current = true;
            if (key != NULL)
                *key = entry->key;
            if (value != NULL)
                *value = entry->value;
            return true;
        }
    }
    return false;
}

bool ckp_map_remove_current(ckp_map_iter *iter, const void **stored_key, void **old_value)
{
    ckp_map *map;

    if (iter == NULL || iter->map == NULL || !iter->has_current)
        return false;
    map = (ckp_map *)ckp_unconst(iter->map);
    if (!map_remove_at(map, iter->current, stored_key, old_value))
        return false;
    iter->has_current = false;
    return true;
}

void ckp_map_foreach(const ckp_map *map, ckp_map_visit visit, void *ctx)
{
    ckp_map_iter iter;
    const void *key;
    void *value;

    if (map == NULL || visit == NULL)
        return;
    ckp_map_iter_init(&iter, map);
    while (ckp_map_next(&iter, &key, &value))
        visit(key, value, ctx);
}

ckp_strmap *ckp_strmap_new(const ckp_allocator *allocator)
{
    const ckp_allocator *resolved = map_allocator(allocator);
    ckp_strmap *map;

    if (resolved == NULL)
        return NULL;

    map = (ckp_strmap *)ckp_alloc(resolved, sizeof(*map));
    if (map == NULL)
        return NULL;

    map->map = ckp_map_new(resolved, ckp_hash_string, ckp_eq_string, NULL);
    if (map->map == NULL)
    {
        ckp_dealloc(resolved, map);
        return NULL;
    }

    map->allocator = resolved;
    return map;
}

void ckp_strmap_free(ckp_strmap *map)
{
    if (map == NULL)
        return;
    ckp_strmap_clear(map);
    ckp_map_free(map->map);
    ckp_dealloc(map->allocator, map);
}

void ckp_strmap_clear(ckp_strmap *map)
{
    ckp_map_iter iter;
    const void *key;

    if (map == NULL)
        return;

    ckp_map_iter_init(&iter, map->map);
    while (ckp_map_next(&iter, &key, NULL))
        ckp_dealloc(map->allocator, ckp_unconst(key));
    ckp_map_clear(map->map);
}

bool ckp_strmap_put(ckp_strmap *map, const char *key, void *value, void **old_value)
{
    char *copy;

    if (map == NULL || key == NULL)
        return false;

    if (ckp_map_contains(map->map, key))
        return ckp_map_put(map->map, key, value, old_value);

    copy = ckp_strdup(map->allocator, key);
    if (copy == NULL)
        return false;
    if (!ckp_map_put(map->map, copy, value, old_value))
    {
        ckp_dealloc(map->allocator, copy);
        return false;
    }
    return true;
}

bool ckp_strmap_get(const ckp_strmap *map, const char *key, void **value)
{
    return map != NULL && ckp_map_get(map->map, key, value);
}

bool ckp_strmap_contains(const ckp_strmap *map, const char *key)
{
    return map != NULL && ckp_map_contains(map->map, key);
}

bool ckp_strmap_remove(ckp_strmap *map, const char *key, void **old_value)
{
    const void *stored_key = NULL;

    if (map == NULL)
        return false;
    if (!ckp_map_remove_key(map->map, key, &stored_key, old_value))
        return false;
    ckp_dealloc(map->allocator, ckp_unconst(stored_key));
    return true;
}

bool ckp_strmap_reserve(ckp_strmap *map, size_t capacity)
{
    return map != NULL && ckp_map_reserve(map->map, capacity);
}

size_t ckp_strmap_size(const ckp_strmap *map)
{
    return map != NULL ? ckp_map_size(map->map) : 0;
}

void ckp_strmap_iter_init(ckp_map_iter *iter, const ckp_strmap *map)
{
    if (iter == NULL)
        return;
    ckp_map_iter_init(iter, map != NULL ? map->map : NULL);
}

bool ckp_strmap_next(ckp_map_iter *iter, const char **key, void **value)
{
    const void *raw_key = NULL;

    if (!ckp_map_next(iter, &raw_key, value))
        return false;
    if (key != NULL)
        *key = (const char *)raw_key;
    return true;
}

bool ckp_strmap_remove_current(ckp_strmap *map, ckp_map_iter *iter, void **old_value)
{
    const void *stored_key = NULL;

    if (map == NULL || iter == NULL || iter->map != map->map)
        return false;
    if (!ckp_map_remove_current(iter, &stored_key, old_value))
        return false;
    ckp_dealloc(map->allocator, ckp_unconst(stored_key));
    return true;
}

void ckp_strmap_foreach(const ckp_strmap *map, ckp_map_visit visit, void *ctx)
{
    if (map == NULL || visit == NULL)
        return;
    ckp_map_foreach(map->map, visit, ctx);
}

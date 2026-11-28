#include "ckeep/lru.h"

#include <stdint.h>

#include "ckeep/list.h"

typedef struct ckp_lru_entry {
    ckp_list_node node;
    const void *key;
    void *value;
    size_t pins;
} ckp_lru_entry;

struct ckp_lru {
    ckp_map *map;
    ckp_list list;
    size_t capacity;
    const ckp_allocator *allocator;
    ckp_lru_evict evict;
    void *evict_ctx;
};

static void lru_move_front(ckp_lru *lru, ckp_lru_entry *entry)
{
    ckp_list_remove(&lru->list, &entry->node);
    ckp_list_push_front(&lru->list, &entry->node);
}

static ckp_lru_entry *lru_find_victim(ckp_lru *lru)
{
    ckp_list_node *node;

    for (node = ckp_list_last(&lru->list); node != NULL;
         node = ckp_list_previous(&lru->list, node))
    {
        ckp_lru_entry *entry = CKP_LIST_ENTRY(node, ckp_lru_entry, node);

        if (entry->pins == 0)
            return entry;
    }
    return NULL;
}

ckp_lru *ckp_lru_new(size_t capacity, const ckp_allocator *allocator,
                     ckp_hash_fn hash, ckp_eq_fn equal, void *ctx)
{
    const ckp_allocator *resolved = allocator != NULL ? allocator : ckp_allocator_default();
    ckp_lru *lru;

    if (capacity == 0 || !ckp_allocator_is_valid(resolved))
        return NULL;
    lru = (ckp_lru *)ckp_alloc(resolved, sizeof(*lru));
    if (lru == NULL)
        return NULL;
    lru->map = ckp_map_new(resolved, hash, equal, ctx);
    if (lru->map == NULL)
    {
        ckp_dealloc(resolved, lru);
        return NULL;
    }
    ckp_list_init(&lru->list);
    lru->capacity = capacity;
    lru->allocator = resolved;
    lru->evict = NULL;
    lru->evict_ctx = NULL;
    return lru;
}

void ckp_lru_free(ckp_lru *lru)
{
    if (lru == NULL)
        return;
    ckp_lru_clear(lru);
    ckp_map_free(lru->map);
    ckp_dealloc(lru->allocator, lru);
}

bool ckp_lru_put(ckp_lru *lru, const void *key, void *value,
                 void **old_value, const void **evicted_key, void **evicted_value)
{
    void *found = NULL;
    ckp_lru_entry *new_entry = NULL;

    if (lru == NULL)
        return false;
    if (evicted_key != NULL)
        *evicted_key = NULL;
    if (evicted_value != NULL)
        *evicted_value = NULL;

    if (ckp_map_get(lru->map, key, &found))
    {
        ckp_lru_entry *entry = (ckp_lru_entry *)found;

        if (old_value != NULL)
            *old_value = entry->value;
        entry->value = value;
        lru_move_front(lru, entry);
        return true;
    }

    new_entry = (ckp_lru_entry *)ckp_alloc(lru->allocator, sizeof(*new_entry));
    if (new_entry == NULL)
        return false;
    new_entry->key = key;
    new_entry->value = value;
    new_entry->pins = 0;
    new_entry->node.previous = NULL;
    new_entry->node.next = NULL;
    if (!ckp_map_put(lru->map, key, new_entry, NULL))
    {
        ckp_dealloc(lru->allocator, new_entry);
        return false;
    }
    ckp_list_push_front(&lru->list, &new_entry->node);

    if (ckp_map_size(lru->map) > lru->capacity)
    {
        ckp_lru_entry *victim = lru_find_victim(lru);
        const void *victim_key;
        void *victim_value;

        if (victim == NULL || victim == new_entry)
        {
            ckp_map_remove_key(lru->map, new_entry->key, NULL, NULL);
            ckp_list_remove(&lru->list, &new_entry->node);
            ckp_dealloc(lru->allocator, new_entry);
            return false;
        }

        victim_key = victim->key;
        victim_value = victim->value;
        ckp_map_remove_key(lru->map, victim_key, NULL, NULL);
        ckp_list_remove(&lru->list, &victim->node);
        ckp_dealloc(lru->allocator, victim);
        if (evicted_key != NULL)
            *evicted_key = victim_key;
        if (evicted_value != NULL)
            *evicted_value = victim_value;
        /* Last: the callback may free the key, which the map compares while removing. */
        if (lru->evict != NULL)
            lru->evict(victim_key, victim_value, lru->evict_ctx);
    }

    if (old_value != NULL)
        *old_value = NULL;
    return true;
}

bool ckp_lru_get(ckp_lru *lru, const void *key, void **value)
{
    void *found = NULL;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    lru_move_front(lru, (ckp_lru_entry *)found);
    if (value != NULL)
        *value = ((ckp_lru_entry *)found)->value;
    return true;
}

bool ckp_lru_peek(const ckp_lru *lru, const void *key, void **value)
{
    void *found = NULL;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    if (value != NULL)
        *value = ((ckp_lru_entry *)found)->value;
    return true;
}

bool ckp_lru_pin(ckp_lru *lru, const void *key)
{
    void *found = NULL;
    ckp_lru_entry *entry;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    entry = (ckp_lru_entry *)found;
    if (entry->pins == SIZE_MAX)
        return false;
    entry->pins++;
    lru_move_front(lru, entry);
    return true;
}

bool ckp_lru_get_pinned(ckp_lru *lru, const void *key, void **value)
{
    void *found = NULL;
    ckp_lru_entry *entry;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    entry = (ckp_lru_entry *)found;
    if (entry->pins == SIZE_MAX)
        return false;
    entry->pins++;
    lru_move_front(lru, entry);
    if (value != NULL)
        *value = entry->value;
    return true;
}

bool ckp_lru_unpin(ckp_lru *lru, const void *key)
{
    void *found = NULL;
    ckp_lru_entry *entry;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    entry = (ckp_lru_entry *)found;
    if (entry->pins == 0)
        return false;
    entry->pins--;
    return true;
}

size_t ckp_lru_pin_count(const ckp_lru *lru, const void *key)
{
    void *found = NULL;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return 0;
    return ((ckp_lru_entry *)found)->pins;
}

void ckp_lru_set_evict_callback(ckp_lru *lru, ckp_lru_evict callback, void *ctx)
{
    if (lru == NULL)
        return;
    lru->evict = callback;
    lru->evict_ctx = ctx;
}

bool ckp_lru_remove(ckp_lru *lru, const void *key,
                    const void **stored_key, void **value)
{
    void *found = NULL;
    ckp_lru_entry *entry;

    if (lru == NULL || !ckp_map_get(lru->map, key, &found))
        return false;
    entry = (ckp_lru_entry *)found;
    if (entry->pins != 0)
        return false;
    if (!ckp_map_remove_key(lru->map, entry->key, NULL, NULL))
        return false;
    if (stored_key != NULL)
        *stored_key = entry->key;
    if (value != NULL)
        *value = entry->value;
    ckp_list_remove(&lru->list, &entry->node);
    ckp_dealloc(lru->allocator, entry);
    return true;
}

void ckp_lru_clear(ckp_lru *lru)
{
    ckp_list_node *node;

    if (lru == NULL)
        return;
    node = ckp_list_first(&lru->list);
    while (node != NULL)
    {
        ckp_lru_entry *entry = CKP_LIST_ENTRY(node, ckp_lru_entry, node);
        ckp_list_node *next = ckp_list_next(&lru->list, node);

        ckp_dealloc(lru->allocator, entry);
        node = next;
    }
    ckp_list_init(&lru->list);
    ckp_map_clear(lru->map);
}

size_t ckp_lru_size(const ckp_lru *lru)
{
    return lru != NULL ? ckp_map_size(lru->map) : 0;
}

size_t ckp_lru_capacity(const ckp_lru *lru)
{
    return lru != NULL ? lru->capacity : 0;
}

void ckp_lru_foreach(const ckp_lru *lru, ckp_lru_visit visit, void *ctx)
{
    ckp_list_node *node;

    if (lru == NULL || visit == NULL)
        return;
    for (node = ckp_list_first(&lru->list); node != NULL;
         node = ckp_list_next(&lru->list, node))
    {
        ckp_lru_entry *entry = CKP_LIST_ENTRY(node, ckp_lru_entry, node);

        visit(entry->key, entry->value, ctx);
    }
}

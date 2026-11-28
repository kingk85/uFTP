#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "addressTable.h"
#include "ckeep/hash.h"
#include "ckeep/lru.h"

typedef struct
{
    char key[INET6_ADDRSTRLEN];
    int count;
    time_t when;            /* login failures: the last one; connections: the start of the window */
} addressEntry;

/* created at the first use */
static ckp_lru *failingAddresses = NULL;
static ckp_lru *blockedAddresses = NULL;
static ckp_lru *connectingAddresses = NULL;

static addressEntry *findEntry(ckp_lru *table, const char *key)
{
    void *value = NULL;

    return (table != NULL && ckp_lru_get(table, key, &value)) ? (addressEntry *)value : NULL;
}

/* The entry is of the table from now on (freed if there is no memory: the address is not remembered). 1 = it is in. */
static int putEntry(ckp_lru **table, addressEntry *entry)
{
    void *evicted = NULL;

    if (*table == NULL)
        *table = ckp_lru_new(ADDRESS_TABLE_SIZE, NULL, ckp_hash_string, ckp_eq_string, NULL);

    if (*table == NULL || ckp_lru_put(*table, entry->key, entry, NULL, NULL, &evicted) == false)
    {
        free(entry);
        return 0;
    }

    free(evicted);          /* it holds its own key: freed after the table has forgotten it */
    return 1;
}

static addressEntry *newEntry(const char *key, time_t now)
{
    addressEntry *entry = (addressEntry *)calloc(1, sizeof(*entry));

    if (entry != NULL)
    {
        snprintf(entry->key, sizeof(entry->key), "%s", key);
        entry->when = now;
    }
    return entry;
}

static void dropEntry(ckp_lru *table, addressEntry *entry)
{
    if (ckp_lru_remove(table, entry->key, NULL, NULL))
        free(entry);
}

int addressIsBlocked(const char *key, int limit, int seconds, time_t now)
{
    addressEntry *entry;

    if (limit <= 0 || (entry = findEntry(blockedAddresses, key)) == NULL)
        return 0;

    if (now - entry->when < seconds)
        return 1;

    dropEntry(blockedAddresses, entry);
    return 0;
}

void addressLoginFailed(const char *key, int limit, int seconds, time_t now)
{
    addressEntry *entry;

    /* blocked already: a check of a password that was in progress */
    if (limit <= 0 || addressIsBlocked(key, limit, seconds, now))
        return;

    entry = findEntry(failingAddresses, key);

    if (entry != NULL && now - entry->when >= seconds)
        entry->count = 0;

    if (entry == NULL)
    {
        entry = newEntry(key, now);
        if (entry == NULL || putEntry(&failingAddresses, entry) == 0)
            return;
    }

    entry->count++;
    entry->when = now;

    if (entry->count >= limit && ckp_lru_remove(failingAddresses, entry->key, NULL, NULL))
        (void)putEntry(&blockedAddresses, entry);
}

int addressNewConnection(const char *key, int seconds, time_t now)
{
    addressEntry *entry = findEntry(connectingAddresses, key);

    if (entry == NULL)
    {
        entry = newEntry(key, now);
        if (entry == NULL || putEntry(&connectingAddresses, entry) == 0)
            return 1;
    }

    if (now - entry->when >= seconds)
    {
        entry->when = now;
        entry->count = 0;
    }

    return ++entry->count;
}

typedef struct
{
    time_t oldest;
    int recent;
} ageCheck;

static void checkAge(const void *key, void *value, void *ctx)
{
    ageCheck *check = (ageCheck *)ctx;

    (void)key;
    if (((addressEntry *)value)->when > check->oldest)
        check->recent = 1;
}

static void freeEntry(const void *key, void *value, void *ctx)
{
    (void)key;
    /* the keys are in the entries, which the table still looks at: a list to free when it is empty */
    addressEntry ***next = (addressEntry ***)ctx;

    *(*next)++ = (addressEntry *)value;
}

static void cleanTable(ckp_lru *table, int seconds, time_t now)
{
    ageCheck check = {now - seconds, 0};
    size_t size = (table != NULL) ? ckp_lru_size(table) : 0;
    addressEntry **entries, **next;

    if (size == 0)
        return;

    ckp_lru_foreach(table, checkAge, &check);
    if (check.recent)
        return;

    entries = next = (addressEntry **)malloc(size * sizeof(*entries));
    if (entries == NULL)
        return;

    ckp_lru_foreach(table, freeEntry, &next);
    ckp_lru_clear(table);
    for (size_t i = 0; i < size; i++)
        free(entries[i]);
    free(entries);
}

void addressTablesClean(int seconds, time_t now)
{
    cleanTable(failingAddresses, seconds, now);
    cleanTable(blockedAddresses, seconds, now);
    cleanTable(connectingAddresses, seconds, now);
}

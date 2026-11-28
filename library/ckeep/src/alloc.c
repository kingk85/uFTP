#include "ckeep/alloc.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void *default_alloc(void *ctx, size_t size)
{
    (void)ctx;
    return malloc(size);
}

static void *default_realloc(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    return realloc(ptr, size);
}

static void default_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static const ckp_allocator default_allocator = {
    default_alloc,
    default_realloc,
    default_free,
    NULL
};

bool ckp_allocator_is_valid(const ckp_allocator *allocator)
{
    return allocator != NULL &&
           allocator->alloc != NULL &&
           allocator->realloc != NULL &&
           allocator->free != NULL;
}

const ckp_allocator *ckp_allocator_default(void)
{
    return &default_allocator;
}

static const ckp_allocator *resolved_allocator(const ckp_allocator *allocator)
{
    if (allocator == NULL)
        return &default_allocator;
    if (!ckp_allocator_is_valid(allocator))
        return NULL;
    return allocator;
}

void *ckp_alloc(const ckp_allocator *allocator, size_t size)
{
    const ckp_allocator *resolved = resolved_allocator(allocator);

    if (resolved == NULL || size == 0)
        return NULL;
    return resolved->alloc(resolved->ctx, size);
}

void *ckp_calloc(const ckp_allocator *allocator, size_t count, size_t size)
{
    size_t total;
    void *memory;

    if (count == 0 || size == 0)
        return NULL;
    if (count > SIZE_MAX / size)
        return NULL;

    total = count * size;
    memory = ckp_alloc(allocator, total);
    if (memory != NULL)
        memset(memory, 0, total);
    return memory;
}

void *ckp_realloc(const ckp_allocator *allocator, void *ptr, size_t size)
{
    const ckp_allocator *resolved = resolved_allocator(allocator);

    if (resolved == NULL)
        return NULL;
    if (size == 0)
    {
        if (ptr != NULL)
            resolved->free(resolved->ctx, ptr);
        return NULL;
    }
    if (ptr == NULL)
        return resolved->alloc(resolved->ctx, size);
    return resolved->realloc(resolved->ctx, ptr, size);
}

void ckp_dealloc(const ckp_allocator *allocator, void *ptr)
{
    const ckp_allocator *resolved = resolved_allocator(allocator);

    if (resolved != NULL && ptr != NULL)
        resolved->free(resolved->ctx, ptr);
}

void *ckp_alloc_array(const ckp_allocator *allocator, size_t count, size_t size)
{
    if (count == 0 || size == 0)
        return NULL;
    if (count > SIZE_MAX / size)
        return NULL;
    return ckp_alloc(allocator, count * size);
}

void *ckp_realloc_array(const ckp_allocator *allocator, void *ptr, size_t count, size_t size)
{
    if (count == 0 || size == 0)
    {
        ckp_dealloc(allocator, ptr);
        return NULL;
    }
    if (count > SIZE_MAX / size)
        return NULL;
    return ckp_realloc(allocator, ptr, count * size);
}

char *ckp_strdup(const ckp_allocator *allocator, const char *text)
{
    size_t length;
    char *copy;

    if (text == NULL)
        return NULL;
    length = strlen(text);
    if (length == SIZE_MAX)
        return NULL;
    copy = ckp_alloc(allocator, length + 1);
    if (copy == NULL)
        return NULL;
    memcpy(copy, text, length + 1);
    return copy;
}

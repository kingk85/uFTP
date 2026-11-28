#ifndef CKEEP_ALLOC_H
#define CKEEP_ALLOC_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Allocator interface used by every container in ckeep.
 *
 * Every function that creates an object takes a `const ckp_allocator *`. Passing NULL
 * means "use malloc/realloc/free". The allocator must outlive the objects made with it.
 * Functions here never abort: on failure they return NULL or false. */

/* An allocator is three functions plus a context pointer that is passed back to them.
 * All three functions are required (see ckp_allocator_is_valid).
 *  - alloc(ctx, size):        size is never 0; returns NULL on failure.
 *  - realloc(ctx, ptr, size): ptr is never NULL and size is never 0; on failure it
 *                             returns NULL and leaves ptr valid, like realloc().
 *  - free(ctx, ptr):          ptr is never NULL. */
typedef struct ckp_allocator {
    void *(*alloc)(void *ctx, size_t size);
    void *(*realloc)(void *ctx, void *ptr, size_t size);
    void (*free)(void *ctx, void *ptr);
    void *ctx;
} ckp_allocator;

/* The malloc-based allocator. Never NULL; the same pointer every time. */
const ckp_allocator *ckp_allocator_default(void);

/* True if the pointer is non-NULL and all three functions are set. */
bool ckp_allocator_is_valid(const ckp_allocator *allocator);

/* Allocates `size` bytes (not zeroed). A size of 0 returns NULL and is not an error,
 * so NULL does not by itself mean "out of memory". NULL allocator = default. */
void *ckp_alloc(const ckp_allocator *allocator, size_t size);

/* Allocates count * size bytes, zeroed. Returns NULL if either is 0 or if the
 * multiplication would overflow. */
void *ckp_calloc(const ckp_allocator *allocator, size_t count, size_t size);

/* Like realloc(): a NULL ptr allocates; a size of 0 frees ptr and returns NULL;
 * if growing fails it returns NULL and ptr is still valid and unchanged. */
void *ckp_realloc(const ckp_allocator *allocator, void *ptr, size_t size);

/* Frees a block. A NULL ptr is allowed and does nothing. */
void ckp_dealloc(const ckp_allocator *allocator, void *ptr);

/* Like ckp_alloc / ckp_realloc for count * size bytes, with the overflow check.
 * ckp_realloc_array frees ptr and returns NULL if count or size is 0. */
void *ckp_alloc_array(const ckp_allocator *allocator, size_t count, size_t size);
void *ckp_realloc_array(const ckp_allocator *allocator, void *ptr, size_t count, size_t size);

/* Copies a NUL-terminated string into memory from the allocator. NULL text gives
 * NULL. Free the result with ckp_dealloc and the same allocator. */
char *ckp_strdup(const ckp_allocator *allocator, const char *text);

#ifdef __cplusplus
}
#endif

#endif

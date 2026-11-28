#ifndef CKEEP_INTERNAL_H
#define CKEEP_INTERNAL_H

#include <stdint.h>

/* Library-private. Gives back a writable pointer for memory the library itself
 * allocated (the copy of a key in ckp_strmap / ckp_strset) after it was handed out
 * as const void *. The round trip through uintptr_t makes the intent explicit in one
 * place, instead of a const-discarding cast at every call site. Never use it on
 * memory that was const to begin with. */
static inline void *ckp_unconst(const void *pointer)
{
    return (void *)(uintptr_t)pointer;
}

#endif

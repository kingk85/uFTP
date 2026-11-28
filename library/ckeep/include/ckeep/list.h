#ifndef CKEEP_LIST_H
#define CKEEP_LIST_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Intrusive doubly linked list.
 *
 * The links live inside the user object: adding and removing a node never allocates and
 * cannot fail. A node may belong to one list at a time. The list owns no memory; the
 * caller owns the objects that contain the nodes.
 *
 * Initialize a list with ckp_list_init() before use. ckp_list_foreach() must not add or
 * remove nodes during the walk. Not thread-safe. */

typedef struct ckp_list_node {
    struct ckp_list_node *previous;
    struct ckp_list_node *next;
} ckp_list_node;

typedef struct ckp_list {
    ckp_list_node sentinel;
    size_t count;
} ckp_list;

#define CKP_LIST_ENTRY(node_pointer, type, member) \
    ((type *)((char *)(node_pointer) - offsetof(type, member)))

void ckp_list_init(ckp_list *list);
bool ckp_list_empty(const ckp_list *list);
size_t ckp_list_size(const ckp_list *list);

void ckp_list_push_back(ckp_list *list, ckp_list_node *node);
void ckp_list_push_front(ckp_list *list, ckp_list_node *node);
void ckp_list_remove(ckp_list *list, ckp_list_node *node);
ckp_list_node *ckp_list_pop_front(ckp_list *list);
ckp_list_node *ckp_list_pop_back(ckp_list *list);

ckp_list_node *ckp_list_first(const ckp_list *list);
ckp_list_node *ckp_list_last(const ckp_list *list);
ckp_list_node *ckp_list_next(const ckp_list *list, const ckp_list_node *node);
ckp_list_node *ckp_list_previous(const ckp_list *list, const ckp_list_node *node);

void ckp_list_foreach(const ckp_list *list, void (*callback)(ckp_list_node *node, void *ctx), void *ctx);

#ifdef __cplusplus
}
#endif

#endif

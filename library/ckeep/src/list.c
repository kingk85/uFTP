#include "ckeep/list.h"

void ckp_list_init(ckp_list *list)
{
    if (list == NULL)
        return;
    list->sentinel.previous = &list->sentinel;
    list->sentinel.next = &list->sentinel;
    list->count = 0;
}

bool ckp_list_empty(const ckp_list *list)
{
    return list == NULL || list->count == 0;
}

size_t ckp_list_size(const ckp_list *list)
{
    return list != NULL ? list->count : 0;
}

void ckp_list_push_back(ckp_list *list, ckp_list_node *node)
{
    ckp_list_node *last;

    if (list == NULL || node == NULL)
        return;
    last = list->sentinel.previous;
    node->previous = last;
    node->next = &list->sentinel;
    last->next = node;
    list->sentinel.previous = node;
    list->count++;
}

void ckp_list_push_front(ckp_list *list, ckp_list_node *node)
{
    ckp_list_node *first;

    if (list == NULL || node == NULL)
        return;
    first = list->sentinel.next;
    node->previous = &list->sentinel;
    node->next = first;
    first->previous = node;
    list->sentinel.next = node;
    list->count++;
}

void ckp_list_remove(ckp_list *list, ckp_list_node *node)
{
    if (list == NULL || node == NULL || node->previous == NULL || node->next == NULL)
        return;
    node->previous->next = node->next;
    node->next->previous = node->previous;
    node->previous = NULL;
    node->next = NULL;
    list->count--;
}

ckp_list_node *ckp_list_pop_front(ckp_list *list)
{
    ckp_list_node *node;

    if (list == NULL || list->count == 0)
        return NULL;
    node = list->sentinel.next;
    ckp_list_remove(list, node);
    return node;
}

ckp_list_node *ckp_list_pop_back(ckp_list *list)
{
    ckp_list_node *node;

    if (list == NULL || list->count == 0)
        return NULL;
    node = list->sentinel.previous;
    ckp_list_remove(list, node);
    return node;
}

ckp_list_node *ckp_list_first(const ckp_list *list)
{
    if (list == NULL || list->count == 0)
        return NULL;
    return list->sentinel.next;
}

ckp_list_node *ckp_list_last(const ckp_list *list)
{
    if (list == NULL || list->count == 0)
        return NULL;
    return list->sentinel.previous;
}

ckp_list_node *ckp_list_next(const ckp_list *list, const ckp_list_node *node)
{
    if (list == NULL || node == NULL || node->next == &list->sentinel)
        return NULL;
    return node->next;
}

ckp_list_node *ckp_list_previous(const ckp_list *list, const ckp_list_node *node)
{
    if (list == NULL || node == NULL || node->previous == &list->sentinel)
        return NULL;
    return node->previous;
}

void ckp_list_foreach(const ckp_list *list, void (*callback)(ckp_list_node *node, void *ctx), void *ctx)
{
    ckp_list_node *node;

    if (list == NULL || callback == NULL)
        return;
    for (node = list->sentinel.next; node != &list->sentinel; node = node->next)
        callback(node, ctx);
}

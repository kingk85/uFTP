#ifndef NETWORK_LIST_H
#define NETWORK_LIST_H

#include <stddef.h>

/* ALLOW_FROM_n and DENY_FROM_n: addresses and networks, IPv4 and IPv6. An IPv4 address that arrives on an IPv6 socket (::ffff:a.b.c.d) is an
   IPv4 address. */

typedef struct
{
    unsigned char address[16];          /* IPv4 as ::ffff:a.b.c.d */
    int bits;                           /* of the 128 */
} networkType;

#define NETWORK_LIST_MAX 64

/* "10.0.0.0/8, 192.0.2.7, 2001:db8::/32": the number of networks (networks: NETWORK_LIST_MAX of them), or -1 with the reason in error. What follows a
   # is a comment. */
int networkListParse(const char *text, networkType *networks, char *error, size_t errorSize);
/* 1 = the address is in one of them. An address that is not valid is in none. */
int networkListHas(const networkType *networks, int count, const char *address);

#endif

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "networkList.h"

/* 4 or 6, the family of the text; 0 = not an address */
static int parseAddress(const char *text, unsigned char *address)
{
    struct in_addr four;
    struct in6_addr six;

    memset(address, 0, 16);
    if (inet_pton(AF_INET, text, &four) == 1)
    {
        address[10] = address[11] = 0xff;
        memcpy(address + 12, &four, 4);
        return 4;
    }

    if (inet_pton(AF_INET6, text, &six) == 1)
    {
        memcpy(address, &six, 16);
        return 6;
    }

    return 0;
}

static int bitIsSet(const unsigned char *address, int bit)
{
    return (address[bit / 8] >> (7 - bit % 8)) & 1;
}

int networkListParse(const char *text, networkType *networks, char *error, size_t errorSize)
{
    int count = 0;

    while (1)
    {
        char item[80], *slash, *end = NULL;
        size_t length;
        int family, most, bits;

        text += strspn(text, ", \t");
        if (*text == '\0' || *text == '#')
            break;

        length = strcspn(text, ", \t#");
        snprintf(item, sizeof(item), "%.*s", (int)(length < sizeof(item) ? length : sizeof(item) - 1), text);
        text += length;

        if (count >= NETWORK_LIST_MAX)
        {
            snprintf(error, errorSize, "has more than %d networks", NETWORK_LIST_MAX);
            return -1;
        }

        slash = strchr(item, '/');
        if (slash != NULL)
            *slash = '\0';

        family = parseAddress(item, networks[count].address);
        most = (family == 4) ? 32 : 128;
        bits = most;
        if (slash != NULL && family != 0)
        {
            bits = (slash[1] >= '0' && slash[1] <= '9') ? (int)strtol(slash + 1, &end, 10) : -1;
            if (bits < 0 || bits > most || strlen(slash + 1) > 3 || *end != '\0')
                family = 0;
        }

        if (slash != NULL)
            *slash = '/';
        if (family == 0)
        {
            snprintf(error, errorSize, "has \"%.60s\", which is not an address or a network (like 192.0.2.7, 10.0.0.0/8 or 2001:db8::/32)", item);
            return -1;
        }

        if (family == 4)
            bits += 96;

        /* 192.168.1.5/24: the address alone was meant, or the network? It is not for the server to choose who may come in */
        for (int bit = bits; bit < 128; bit++)
        {
            if (bitIsSet(networks[count].address, bit))
            {
                snprintf(error, errorSize, "has \"%.60s\", which is not a network: the bits after the prefix must be 0", item);
                return -1;
            }
        }

        networks[count++].bits = bits;
    }

    if (count == 0)
    {
        snprintf(error, errorSize, "is empty");
        return -1;
    }

    return count;
}

int networkListHas(const networkType *networks, int count, const char *address)
{
    unsigned char wanted[16];

    if (parseAddress(address, wanted) == 0)
        return 0;

    for (int i = 0; i < count; i++)
    {
        int bytes = networks[i].bits / 8, left = networks[i].bits % 8;

        if (memcmp(networks[i].address, wanted, (size_t)bytes) == 0 &&
            (left == 0 || ((networks[i].address[bytes] ^ wanted[bytes]) & (0xff << (8 - left)) & 0xff) == 0))
        {
            return 1;
        }
    }

    return 0;
}

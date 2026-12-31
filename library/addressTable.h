#ifndef ADDRESS_TABLE_H
#define ADDRESS_TABLE_H

#include <time.h>

/* What the server remembers of the addresses that connect: the logins that failed and the new connections of the last minute.
   Each table holds at most ADDRESS_TABLE_SIZE addresses and takes memory only for the ones it holds; when it is full the one not
   seen for the longest time is forgotten. The addresses that are blocked have a table of their own, so that a flood of new
   addresses does not free them. The key is the one of addressKey.h. `now` is monotonicSeconds(): with the
   clock of the system, one that goes back made a block longer. Used by the control thread only. */
#ifndef ADDRESS_TABLE_SIZE
#define ADDRESS_TABLE_SIZE 4096
#endif

/* 1 if the address reached `limit` failed logins (0 = no limit) and the last one is less than `seconds` ago */
int addressIsBlocked(const char *key, int limit, int seconds, time_t now);
/* A login of the address has failed */
void addressLoginFailed(const char *key, int limit, int seconds, time_t now);
/* One more connection of the address: how many in the current window of `seconds`, this one included */
int addressNewConnection(const char *key, int seconds, time_t now);
/* Gives back the memory of the tables where everything is older than `seconds`. To be called now and then. */
void addressTablesClean(int seconds, time_t now);

#endif

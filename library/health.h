#ifndef HEALTH_H
#define HEALTH_H

/* Liveness, readiness and metrics over HTTP (HEALTH_PORT, off by default), from a thread of its own: a slow client of it does not touch the FTP
   ones, and the pages never have names of users, files or addresses. */

typedef enum
{
    HEALTH_CONNECTION_OPENED,
    HEALTH_CONNECTION_REFUSED,
    HEALTH_LOGIN_OK,
    HEALTH_LOGIN_FAILED,
    HEALTH_UPLOAD_OK,
    HEALTH_UPLOAD_FAILED,
    HEALTH_DOWNLOAD_OK,
    HEALTH_DOWNLOAD_FAILED,
    HEALTH_COUNTERS
} healthCounter;

/* From any thread, with the pages off too (it costs a mutex) */
void healthCount(healthCounter counter);
void healthCountTransfer(int upload, int complete, long long int bytes);

/* The control thread says how things are (at most once a second) */
void healthPublish(int connected, int loggedIn, int transfers, int slowJobs);
/* The end of validity of the certificate (seconds since 1970, 0 = none) */
void healthCertificate(long long int end);

/* Opens the port and starts the thread. 0, or -1 with the reason in error. homes: the directories, one of which must be accessible (kept, not copied). */
int healthStart(const char *address, int port, int maximumClients, const char *const *homes, int homesCount, const char *logFolder,
                char *error, int errorSize);
/* 1 if the address is of this host only */
int healthAddressIsLocal(const char *address);
/* 1 if it is a numeric IPv4 or IPv6 address that healthStart() can bind */
int healthAddressIsValid(const char *address);

#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "health.h"
#include "daemon.h"
#include "signals.h"
#include "../ftpServer.h"

#define HEALTH_CONNECTIONS 16
#define HEALTH_REQUEST_SIZE 2048
#define HEALTH_RESPONSE_SIZE 8192
#define HEALTH_DEADLINE_MS 3000             /* for the whole request, and its answer */

static pthread_mutex_t healthMutex = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long counters[HEALTH_COUNTERS];
static unsigned long long uploadBytes, downloadBytes;
static int connectedNow, loggedInNow, transfersNow, slowJobsNow;
static long long int certificateEnd, startedAt;

static int listenSocket = -1;
static int maximumClientsAllowed;
static const char *const *homeFolders;
static int homeFoldersCount;
static const char *folderOfTheLog;

typedef struct
{
    int fd;                                 /* -1 = not used */
    long long int since;
    int length;
    int sent, toSend;                       /* toSend > 0: the answer is being written */
    char request[HEALTH_REQUEST_SIZE];
    char response[HEALTH_RESPONSE_SIZE];
} healthConnection;

static healthConnection connections[HEALTH_CONNECTIONS];

void healthCount(healthCounter counter)
{
    pthread_mutex_lock(&healthMutex);
    counters[counter]++;
    pthread_mutex_unlock(&healthMutex);
}

void healthCountTransfer(int upload, int complete, long long int bytes)
{
    pthread_mutex_lock(&healthMutex);
    if (upload)
        counters[complete ? HEALTH_UPLOAD_OK : HEALTH_UPLOAD_FAILED]++;
    else
        counters[complete ? HEALTH_DOWNLOAD_OK : HEALTH_DOWNLOAD_FAILED]++;
    if (bytes > 0)
        *(upload ? &uploadBytes : &downloadBytes) += (unsigned long long)bytes;
    pthread_mutex_unlock(&healthMutex);
}

void healthPublish(int connected, int loggedIn, int transfers, int slowJobs)
{
    pthread_mutex_lock(&healthMutex);
    connectedNow = connected;
    loggedInNow = loggedIn;
    transfersNow = transfers;
    slowJobsNow = slowJobs;
    pthread_mutex_unlock(&healthMutex);
}

void healthCertificate(long long int end)
{
    pthread_mutex_lock(&healthMutex);
    certificateEnd = end;
    pthread_mutex_unlock(&healthMutex);
}

static long long int nowMs(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int folderIsAccessible(const char *path, int mode)
{
    struct stat info;

    return stat(path, &info) == 0 && S_ISDIR(info.st_mode) && access(path, mode) == 0;
}

/* NULL, or why the server is not ready. No path: whoever can reach the port reads it. */
static const char *notReady(void)
{
    if (uftpShutdownRequested)
        return "stopping\n";

    /* one that is missing is a problem of its user, not of the others: all of them, the disk is not there */
    int accessible = 0;

    for (int i = 0; i < homeFoldersCount && accessible == 0; i++)
        accessible = folderIsAccessible(homeFolders[i], R_OK | X_OK);
    if (homeFoldersCount > 0 && accessible == 0)
        return "no home is accessible\n";

    if (folderOfTheLog != NULL && !folderIsAccessible(folderOfTheLog, W_OK | X_OK))
        return "the log folder is not writable\n";

    return NULL;
}

static void add(char *text, size_t size, const char *format, ...)
{
    size_t used = strlen(text);
    va_list arguments;

    va_start(arguments, format);
    vsnprintf(text + used, size - used, format, arguments);
    va_end(arguments);
}

static void addMetric(char *text, size_t size, const char *name, const char *type, const char *help)
{
    add(text, size, "# HELP uftp_%s %s\n# TYPE uftp_%s %s\n", name, help, name, type);
}

static void metrics(char *text, size_t size)
{
    unsigned long long c[HEALTH_COUNTERS], up, down;
    int connected, loggedIn, transfers, slowJobs;
    long long int end;

    pthread_mutex_lock(&healthMutex);
    memcpy(c, counters, sizeof(c));
    up = uploadBytes;
    down = downloadBytes;
    connected = connectedNow;
    loggedIn = loggedInNow;
    transfers = transfersNow;
    slowJobs = slowJobsNow;
    end = certificateEnd;
    pthread_mutex_unlock(&healthMutex);

    text[0] = '\0';
    addMetric(text, size, "build_info", "gauge", "Version of the server.");
    add(text, size, "uftp_build_info{version=\"%s\"} 1\n", UFTP_SERVER_VERSION);
    addMetric(text, size, "start_time_seconds", "gauge", "Start of the server process.");
    add(text, size, "uftp_start_time_seconds %lld\n", startedAt);
    addMetric(text, size, "control_loop_age_seconds", "gauge", "Seconds since the last turn of the control loop.");
    add(text, size, "uftp_control_loop_age_seconds %d\n", watchDogAge());
    addMetric(text, size, "connections", "gauge", "Control connections open.");
    add(text, size, "uftp_connections %d\n", connected);
    addMetric(text, size, "connections_max", "gauge", "Control connections allowed.");
    add(text, size, "uftp_connections_max %d\n", maximumClientsAllowed);
    addMetric(text, size, "sessions", "gauge", "Clients logged in.");
    add(text, size, "uftp_sessions %d\n", loggedIn);
    addMetric(text, size, "transfers_active", "gauge", "Transfers and listings in progress.");
    add(text, size, "uftp_transfers_active %d\n", transfers);
    addMetric(text, size, "slow_jobs", "gauge", "Slow commands and password checks in progress.");
    add(text, size, "uftp_slow_jobs %d\n", slowJobs);
    addMetric(text, size, "connections_total", "counter", "Control connections, by result.");
    add(text, size, "uftp_connections_total{result=\"accepted\"} %llu\nuftp_connections_total{result=\"refused\"} %llu\n",
        c[HEALTH_CONNECTION_OPENED], c[HEALTH_CONNECTION_REFUSED]);
    addMetric(text, size, "logins_total", "counter", "Logins, by result.");
    add(text, size, "uftp_logins_total{result=\"ok\"} %llu\nuftp_logins_total{result=\"failed\"} %llu\n", c[HEALTH_LOGIN_OK], c[HEALTH_LOGIN_FAILED]);
    addMetric(text, size, "transfers_total", "counter", "Files transferred, by direction and result (interrupted ones are failed).");
    add(text, size, "uftp_transfers_total{direction=\"upload\",result=\"ok\"} %llu\nuftp_transfers_total{direction=\"upload\",result=\"failed\"} %llu\n"
        "uftp_transfers_total{direction=\"download\",result=\"ok\"} %llu\nuftp_transfers_total{direction=\"download\",result=\"failed\"} %llu\n",
        c[HEALTH_UPLOAD_OK], c[HEALTH_UPLOAD_FAILED], c[HEALTH_DOWNLOAD_OK], c[HEALTH_DOWNLOAD_FAILED]);
    addMetric(text, size, "transfer_bytes_total", "counter", "Bytes of those transfers, by direction.");
    add(text, size, "uftp_transfer_bytes_total{direction=\"upload\"} %llu\nuftp_transfer_bytes_total{direction=\"download\"} %llu\n", up, down);
    if (end != 0)
    {
        addMetric(text, size, "tls_certificate_not_after_seconds", "gauge", "End of validity of the TLS certificate.");
        add(text, size, "uftp_tls_certificate_not_after_seconds %lld\n", end);
    }
}

static void answer(healthConnection *connection, int status, const char *reason, const char *body, int head)
{
    int length = snprintf(connection->response, sizeof(connection->response),
                          "HTTP/1.1 %d %s\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: %zu\r\n"
                          "Cache-Control: no-store\r\n%sConnection: close\r\n\r\n%s",
                          status, reason, strlen(body), status == 405 ? "Allow: GET, HEAD\r\n" : "", head ? "" : body);

    connection->toSend = length < (int)sizeof(connection->response) ? length : (int)sizeof(connection->response) - 1;
    connection->sent = 0;
}

/* The whole head of the request is in */
static void answerRequest(healthConnection *connection)
{
    static char text[HEALTH_RESPONSE_SIZE - 512];
    char method[16] = "", target[256] = "", version[16] = "";
    const char *reason;
    int head;

    if (strlen(connection->request) != (size_t)connection->length ||
        sscanf(connection->request, "%15[^ \r\n] %255[^ \r\n] %15[^ \r\n]", method, target, version) != 3 || strncmp(version, "HTTP/1.", 7) != 0)
    {
        answer(connection, 400, "Bad Request", "bad request\n", 0);
        return;
    }

    head = (strcmp(method, "HEAD") == 0);
    if (!head && strcmp(method, "GET") != 0)
    {
        answer(connection, 405, "Method Not Allowed", "only GET and HEAD\n", 0);
        return;
    }

    target[strcspn(target, "?")] = '\0';

    if (strcmp(target, "/livez") == 0)
    {
        if (watchDogAge() > 30)
            answer(connection, 503, "Service Unavailable", "the control loop is blocked\n", head);
        else
            answer(connection, 200, "OK", "ok\n", head);
    }
    else if (strcmp(target, "/readyz") == 0)
    {
        reason = notReady();
        answer(connection, reason != NULL ? 503 : 200, reason != NULL ? "Service Unavailable" : "OK", reason != NULL ? reason : "ok\n", head);
    }
    else if (strcmp(target, "/metrics") == 0)
    {
        metrics(text, sizeof(text));
        answer(connection, 200, "OK", text, head);
    }
    else
        answer(connection, 404, "Not Found", "not found\n", head);
}

static void drop(healthConnection *connection)
{
    close(connection->fd);
    connection->fd = -1;
}

static void accepted(int fd)
{
    healthConnection *chosen = &connections[0];

    /* full: the oldest one goes, so that a few that say nothing do not keep the others out */
    for (int i = 0; i < HEALTH_CONNECTIONS; i++)
    {
        if (connections[i].fd < 0)
        {
            chosen = &connections[i];
            break;
        }
        if (connections[i].since < chosen->since)
            chosen = &connections[i];
    }

    if (chosen->fd >= 0)
        drop(chosen);

    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    chosen->fd = fd;
    chosen->since = nowMs();
    chosen->length = chosen->sent = chosen->toSend = 0;
}

/* What the socket has, or takes. 0 = the connection is over. */
static int advance(healthConnection *connection)
{
    ssize_t moved;

    if (connection->toSend == 0)
    {
        moved = recv(connection->fd, connection->request + connection->length, (size_t)(HEALTH_REQUEST_SIZE - 1 - connection->length), 0);
        if (moved == 0 || (moved < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            return 0;
        if (moved < 0)
            return 1;

        connection->length += (int)moved;
        connection->request[connection->length] = '\0';

        if (strstr(connection->request, "\r\n\r\n") != NULL || strstr(connection->request, "\n\n") != NULL)
            answerRequest(connection);
        else if (connection->length >= HEALTH_REQUEST_SIZE - 1)
            answer(connection, 431, "Request Header Fields Too Large", "too long\n", 0);
        else
            return 1;
    }

    moved = send(connection->fd, connection->response + connection->sent, (size_t)(connection->toSend - connection->sent), MSG_NOSIGNAL);
    if (moved < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;

    connection->sent += (int)moved;
    return connection->sent < connection->toSend;
}

static void *healthThread(void *argument)
{
    signalBlockReloadInThisThread();
    struct pollfd list[HEALTH_CONNECTIONS + 1];
    int owner[HEALTH_CONNECTIONS + 1];

    (void)argument;

    while (1)
    {
        int used = 1, timeout = -1;
        long long int now = nowMs();

        list[0].fd = listenSocket;
        list[0].events = POLLIN;
        list[0].revents = 0;

        for (int i = 0; i < HEALTH_CONNECTIONS; i++)
        {
            if (connections[i].fd >= 0 && now - connections[i].since >= HEALTH_DEADLINE_MS)
                drop(&connections[i]);
            if (connections[i].fd < 0)
                continue;

            list[used].fd = connections[i].fd;
            list[used].events = connections[i].toSend > 0 ? POLLOUT : POLLIN;
            list[used].revents = 0;
            owner[used++] = i;
            timeout = 200;
        }

        if (poll(list, (nfds_t)used, timeout) < 0)
        {
            if (errno != EINTR)
                usleep(100000);
            continue;
        }

        for (int i = 1; i < used; i++)
        {
            if (list[i].revents != 0 && advance(&connections[owner[i]]) == 0)
                drop(&connections[owner[i]]);
        }

        if (list[0].revents != 0)
        {
            int fd = accept(listenSocket, NULL, NULL);

            if (fd >= 0)
                accepted(fd);
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNABORTED)
                usleep(100000);             /* no descriptors: do not spin */
        }
    }

    return NULL;
}

static struct addrinfo *resolve(const char *address, int port)
{
    struct addrinfo hints, *result = NULL;
    char service[16];

    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;
    snprintf(service, sizeof(service), "%d", port);
    return getaddrinfo(address, service, &hints, &result) == 0 ? result : NULL;
}

int healthAddressIsLocal(const char *address)
{
    struct addrinfo *info = resolve(address, 0);
    int local = 0;

    if (info == NULL)
        return 0;

    if (info->ai_family == AF_INET)
        local = ((ntohl(((struct sockaddr_in *)info->ai_addr)->sin_addr.s_addr) >> 24) == 127);
    else if (info->ai_family == AF_INET6)
        local = IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)info->ai_addr)->sin6_addr);

    freeaddrinfo(info);
    return local;
}

int healthAddressIsValid(const char *address)
{
    struct addrinfo *info = resolve(address, 0);

    if (info == NULL)
        return 0;
    freeaddrinfo(info);
    return 1;
}

int healthStart(const char *address, int port, int maximumClients, const char *const *homes, int homesCount, const char *logFolder,
                char *error, int errorSize)
{
    struct addrinfo *info = resolve(address, port);
    int enable = 1, returnCode;
    static const int crashes[] = {SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL};
    sigset_t all, previous;
    pthread_t thread;

    if (info == NULL)
    {
        snprintf(error, (size_t)errorSize, "HEALTH_LISTEN_ADDRESS is not an address: %.100s", address);
        return -1;
    }

    for (int i = 0; i < HEALTH_CONNECTIONS; i++)
        connections[i].fd = -1;

    maximumClientsAllowed = maximumClients;
    homeFolders = homes;
    homeFoldersCount = homesCount;
    folderOfTheLog = logFolder;
    startedAt = (long long int)time(NULL);

    listenSocket = socket(info->ai_family, SOCK_STREAM, 0);
    if (listenSocket >= 0)
    {
        fcntl(listenSocket, F_SETFL, O_NONBLOCK);
        fcntl(listenSocket, F_SETFD, FD_CLOEXEC);
        setsockopt(listenSocket, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    }

    if (listenSocket < 0 || bind(listenSocket, info->ai_addr, info->ai_addrlen) != 0 || listen(listenSocket, 16) != 0)
    {
        snprintf(error, (size_t)errorSize, "can not listen on HEALTH_LISTEN_ADDRESS %.100s, HEALTH_PORT %d: %s", address, port, strerror(errno));
        freeaddrinfo(info);
        return -1;
    }
    freeaddrinfo(info);

    /* the signals are for the main thread (not a crash of this one) */
    sigfillset(&all);
    for (size_t i = 0; i < sizeof(crashes) / sizeof(crashes[0]); i++)
        sigdelset(&all, crashes[i]);
    pthread_sigmask(SIG_SETMASK, &all, &previous);
    returnCode = pthread_create(&thread, NULL, healthThread, NULL);
    pthread_sigmask(SIG_SETMASK, &previous, NULL);

    if (returnCode != 0)
    {
        snprintf(error, (size_t)errorSize, "can not start the thread of HEALTH_PORT: %s", strerror(returnCode));
        return -1;
    }

    pthread_detach(thread);
    return 0;
}

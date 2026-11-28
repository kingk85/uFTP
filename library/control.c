#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "signals.h"
#include "control.h"
#include "log.h"

#define CONTROL_REQUEST_SIZE 256
#define CONTROL_WAIT_SECONDS 10             /* for the control loop */

static int controlSocket = -1;
static char controlPath[sizeof(((struct sockaddr_un *)0)->sun_path)];

static pthread_mutex_t controlMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t controlCondition = PTHREAD_COND_INITIALIZER;
static char request[CONTROL_REQUEST_SIZE];
static int requestWaits;                    /* 1 = the control loop has to run it */
static int answerIsReady;
static char *answerText;

const char *controlRequest(void)
{
    static char taken[CONTROL_REQUEST_SIZE];
    int waits;

    if (controlSocket < 0)
        return NULL;

    pthread_mutex_lock(&controlMutex);
    waits = requestWaits;
    requestWaits = 0;
    if (waits)
        memcpy(taken, request, sizeof(taken));
    pthread_mutex_unlock(&controlMutex);

    return waits ? taken : NULL;
}

void controlAnswer(char *text)
{
    pthread_mutex_lock(&controlMutex);
    free(answerText);                       /* of a request that nobody waits for any more */
    answerText = text;
    answerIsReady = 1;
    pthread_cond_signal(&controlCondition);
    pthread_mutex_unlock(&controlMutex);
}

/* root, or the user of the server */
static int peerIsAllowed(int fd)
{
#if defined(SO_PEERCRED) && defined(__linux__)
    struct ucred peer;
    socklen_t size = sizeof(peer);

    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && (peer.uid == 0 || peer.uid == geteuid());
#elif defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
    uid_t user;
    gid_t group;

    return getpeereid(fd, &user, &group) == 0 && (user == 0 || user == geteuid());
#else
    (void)fd;
    return 1;                               /* the permissions of the socket */
#endif
}

static void sendAll(int fd, const char *text)
{
    size_t left = strlen(text);

    while (left > 0)
    {
        ssize_t sent = send(fd, text, left, MSG_NOSIGNAL);

        if (sent <= 0 && errno != EINTR)
            return;
        if (sent > 0)
        {
            text += sent;
            left -= (size_t)sent;
        }
    }
}

static void serve(int fd)
{
    struct timeval limit = {2, 0};
    struct timespec until;
    char line[CONTROL_REQUEST_SIZE];
    size_t length = 0;
    char *text = NULL;
    int ready;

    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));

    if (peerIsAllowed(fd) == 0)
    {
        LOGF("%sCONTROL_SOCKET: a connection of another user was refused", LOG_SECURITY_PREFIX);
        sendAll(fd, "ERROR not allowed\n");
        return;
    }

    /* one line, in one packet or two: whoever is slower than that is not uftpctl */
    while (length < sizeof(line) - 1 && (length == 0 || line[length - 1] != '\n'))
    {
        ssize_t got = recv(fd, line + length, sizeof(line) - 1 - length, 0);

        if (got <= 0)
            return;
        length += (size_t)got;
    }
    line[length] = '\0';
    if (line[length - 1] != '\n' || strlen(line) != length || strchr(line, '\n') != line + length - 1)
    {
        sendAll(fd, "ERROR bad request\n");
        return;
    }
    line[length - 1] = '\0';

    pthread_mutex_lock(&controlMutex);
    free(answerText);
    answerText = NULL;
    answerIsReady = 0;
    memcpy(request, line, sizeof(request));
    requestWaits = 1;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += CONTROL_WAIT_SECONDS;
    while (answerIsReady == 0 && pthread_cond_timedwait(&controlCondition, &controlMutex, &until) == 0)
        ;
    ready = answerIsReady;
    text = answerText;
    answerText = NULL;
    answerIsReady = 0;
    requestWaits = 0;
    pthread_mutex_unlock(&controlMutex);

    if (text != NULL)
        sendAll(fd, text);
    else
        sendAll(fd, ready ? "ERROR no memory\n" : "ERROR the server does not answer\n");
    free(text);
}

static void *controlThread(void *argument)
{
    signalBlockReloadInThisThread();
    (void)argument;

    while (1)
    {
        int fd = accept(controlSocket, NULL, NULL);

        if (fd >= 0)
        {
            serve(fd);
            close(fd);
        }
        else if (errno != EINTR && errno != ECONNABORTED)
            usleep(100000);
    }

    return NULL;
}

int controlSocketPathIsValid(const char *path)
{
    return path != NULL && path[0] == '/' && strlen(path) < sizeof(((struct sockaddr_un *)0)->sun_path);
}

int controlStart(const char *path, char *error, size_t errorSize)
{
    static const int crashes[] = {SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL};
    struct sockaddr_un address;
    struct stat info;
    sigset_t all, previous;
    pthread_t thread;
    int returnCode;

    memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    if (!controlSocketPathIsValid(path))
    {
        snprintf(error, errorSize, "CONTROL_SOCKET must be an absolute path of at most %d characters", (int)sizeof(address.sun_path) - 1);
        return -1;
    }
    strcpy(address.sun_path, path);

    controlSocket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (controlSocket < 0)
    {
        snprintf(error, errorSize, "CONTROL_SOCKET: %s", strerror(errno));
        return -1;
    }
    fcntl(controlSocket, F_SETFD, FD_CLOEXEC);

    /* the one that a server left when it ended badly; never another file, nor the one of a server that is running */
    if (lstat(path, &info) == 0)
    {
        if (!S_ISSOCK(info.st_mode))
        {
            snprintf(error, errorSize, "CONTROL_SOCKET %.200s is there already and is not a socket", path);
            return -1;
        }
        if (connect(controlSocket, (struct sockaddr *)&address, sizeof(address)) == 0)
        {
            snprintf(error, errorSize, "CONTROL_SOCKET %.200s is the one of a server that is running", path);
            return -1;
        }
        unlink(path);
    }

    /* before bind(): on Linux the file is made with these permissions */
    (void)!fchmod(controlSocket, 0600);
    if (bind(controlSocket, (struct sockaddr *)&address, sizeof(address)) != 0 || chmod(path, 0600) != 0 || listen(controlSocket, 8) != 0)
    {
        snprintf(error, errorSize, "CONTROL_SOCKET %.200s: %s", path, strerror(errno));
        return -1;
    }
    strcpy(controlPath, path);

    /* the signals are for the main thread (not a crash of this one) */
    sigfillset(&all);
    for (size_t i = 0; i < sizeof(crashes) / sizeof(crashes[0]); i++)
        sigdelset(&all, crashes[i]);
    pthread_sigmask(SIG_SETMASK, &all, &previous);
    returnCode = pthread_create(&thread, NULL, controlThread, NULL);
    pthread_sigmask(SIG_SETMASK, &previous, NULL);
    if (returnCode != 0)
    {
        snprintf(error, errorSize, "can not start the thread of CONTROL_SOCKET: %s", strerror(returnCode));
        unlink(path);
        return -1;
    }

    pthread_detach(thread);
    return 0;
}

void controlStop(void)
{
    if (controlPath[0] != '\0')
        unlink(controlPath);
}

/*
 * The MIT License
 *
 * Copyright 2018 Ugo Cirmignani.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include <poll.h>
#include <stdatomic.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>     
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>
#include <netdb.h>

/* FTP LIBS */
#include "library/fileManagement.h"
#include "library/configRead.h"
#include "library/signals.h"
#include "library/health.h"
#include "library/control.h"
#include "library/serverHelpers.h"
#include "library/openSsl.h"
#include "library/connection.h"
#include "library/dynamicMemory.h"
#include "library/errorHandling.h"
#include "library/daemon.h"
#include "library/log.h"

#include "ftpServer.h"
#include "ftpData.h"
#include "ftpCommandsElaborate.h"
#include "debugHelper.h"
#include "controlChannel/controlChannel.h"

ftpDataType ftpData;
pthread_t watchDogThread;

/* One line that says which server is running and how: the first thing to look at
   when something goes wrong */
static void logStartupSummary(ftpParameters_DataType *parameters)
{
    const char *tls = "no";
    const char *ipv6 = "no";
#ifdef OPENSSL_ENABLED
    tls = parameters->forceTLS == 1 ? "required" : "available";
#endif
#ifdef IPV6_ENABLED
    ipv6 = "yes";
#endif

    LOGF_NOW("%suFTP %s listening on port %d: TLS %s, IPv6 %s, daemon %s, respawn %s, "
             "%d users, max %d clients (%d per address), idle timeout %d s, login timeout %d s",
             LOG_INFO_PREFIX, UFTP_SERVER_VERSION, parameters->port, tls, ipv6,
             parameters->daemonModeOn == 1 ? "yes" : "no",
             parameters->respawnProcessOn == 1 ? "yes" : "no",
             parameters->usersVector.Size, parameters->maxClients, parameters->maximumConnectionsPerIp,
             parameters->maximumIdleInactivity, parameters->loginTimeout);
}

/* USER_NAME_OWNER_n / GROUP_NAME_OWNER_n that do not exist on the system: the user
   operates as root in their place (by design). Said once at startup, where a typo in
   uftpd.cfg is easy to spot. */
static void logMissingOwners(ftpParameters_DataType *parameters)
{
    for (int i = 0; i < parameters->usersVector.Size; i++)
    {
        usersParameters_DataType *user = (usersParameters_DataType *)parameters->usersVector.Data[i];

        if (user->ownerShip.ownerNotFound & OWNER_USER_NOT_FOUND)
            LOGF_NOW("%sOwner user \"%s\" of FTP user \"%s\" does not exist: the user operates as root (uid 0)",
                     LOG_ERROR_PREFIX, user->ownerShip.userOwnerString, user->name);

        if (user->ownerShip.ownerNotFound & OWNER_GROUP_NOT_FOUND)
            LOGF_NOW("%sOwner group \"%s\" of FTP user \"%s\" does not exist: the user operates as group root (gid 0)",
                     LOG_ERROR_PREFIX, user->ownerShip.groupOwnerString, user->name);
    }
}

/* 1 if the process belongs to the group (the group of the process or one of the supplementary groups). */
static int processBelongsToGroup(gid_t gid)
{
    int count;
    gid_t *groups;
    int found = 0;

    if (gid == getegid())
    {
        return 1;
    }

    count = getgroups(0, NULL);
    if (count <= 0)
    {
        return 0;
    }

    groups = (gid_t *)malloc((size_t)count * sizeof(gid_t));
    if (groups == NULL)
    {
        return 0;
    }

    count = getgroups(count, groups);
    for (int i = 0; i < count; i++)
    {
        if (groups[i] == gid)
        {
            found = 1;
            break;
        }
    }

    free(groups);
    return found;
}

/* An owner is configured for a user and uFTP does not run as root: chown needs privileges, so the files and the
   directories created for the user keep the owner of the uFTP process (the upload works, and nobody would know why
   the owner is not the configured one). Said once at startup, like the missing owners. Nothing is said as root, nor
   when the owner is the account of the process. */
static void logOwnersWithoutPrivileges(ftpParameters_DataType *parameters)
{
    if (geteuid() == 0)
    {
        return;
    }

    for (int i = 0; i < parameters->usersVector.Size; i++)
    {
        usersParameters_DataType *user = (usersParameters_DataType *)parameters->usersVector.Data[i];

        if (user->ownerShip.ownerShipSet != 1 || user->ownerShip.ownerNotFound != 0)
        {
            continue;
        }

        if ((uid_t)user->ownerShip.uid == geteuid() && processBelongsToGroup((gid_t)user->ownerShip.gid))
        {
            continue;
        }

        LOGF_NOW("%sUser \"%s\" is configured with the owner %s:%s, but uFTP does not run as root: the files and directories "
                 "it creates for this user will not be given to that owner (chown needs privileges)",
                 LOG_ERROR_PREFIX, user->name, user->ownerShip.userOwnerString, user->ownerShip.groupOwnerString);
    }
}

/* HEALTH_PORT: the pages for the tools that watch the server. A port that can not be opened stops it, like the one of the clients. */
static void serverHealthStart(ftpParameters_DataType *parameters)
{
    static const char **homes = NULL;
    int homesCount = 0;
    char error[256];

    if (parameters->healthPort == 0)
        return;

    homes = (const char **)calloc((size_t)parameters->usersVector.Size + 1, sizeof(*homes));
    for (int i = 0; homes != NULL && i < parameters->usersVector.Size; i++)
    {
        const char *home = ((usersParameters_DataType *)parameters->usersVector.Data[i])->homePath;
        int seen = 0;

        for (int j = 0; j < homesCount && seen == 0; j++)
            seen = (strcmp(homes[j], home) == 0);
        if (seen == 0)
            homes[homesCount++] = home;
    }

    if (healthStart(parameters->healthAddress, parameters->healthPort, parameters->maxClients, homes, homesCount,
                    parameters->maximumLogFileCount > 0 ? parameters->logFolder : NULL, error, (int)sizeof(error)) != 0)
    {
        LOGF_NOW("%s%s", LOG_FATAL_PREFIX, error);
        exit(EXIT_FAILURE);
    }

    LOGF_NOW("%sHealth and metrics on %s port %d", LOG_INFO_PREFIX, parameters->healthAddress, parameters->healthPort);
}

void initFtpServer(void)
{
    int returnCode = 0;


    /* Handle signals */
    signalHandlerInstall();

    /*Read the configuration file */
    configurationRead(&ftpData.ftpParameters, &ftpData.generalDynamicMemoryTable);

    /* The log is ready right after the configuration, before anything that can fail
       (daemon mode, TLS certificates, supervisor, listening port): until the writer
       thread starts, lines are written at once. */
    if (logConfigureSinks(ftpData.ftpParameters.syslogEnabled, ftpData.ftpParameters.syslogFacility,
                          ftpData.ftpParameters.logToStderr, ftpData.ftpParameters.xferLogPath) != 0)
    {
        fprintf(stderr, "uFTP: SYSLOG_FACILITY \"%s\" is not known (use daemon, ftp, auth, authpriv, user, or local0 to local7)\n",
                ftpData.ftpParameters.syslogFacility);
        exit(1);
    }

    logConfigure(ftpData.ftpParameters.logFolder, ftpData.ftpParameters.maximumLogFileCount);

    /* With the log off (MAXIMUM_LOG_FILES = 0, no syslog, no stderr) nothing is written in normal operation, not even this banner: for devices that have no
       place to write. Only FATAL lines (the reason of a stop) and crash reports go to stderr. */
    if (logIsEnabled())
        printf("\nHello uFTP server %s starting..\n", UFTP_SERVER_VERSION);

    /* apply the reden configuration */
    applyConfiguration(&ftpData.ftpParameters);

    signalReloadInstall();

    /* from now on SIGTERM and SIGINT stop the server in order (signals.c); before, they stop it at once */
    uftpShutdownGraceSeconds = ftpData.ftpParameters.shutdownGraceSeconds;

    /* initialize the ftp data structure */
    initFtpData(&ftpData);

    my_printf("\nRespawn routine okay\n");

    //Fork the process (a supervisor parent restarts the server if it dies)
    if (ftpData.ftpParameters.respawnProcessOn == 1)
    {
        respawnProcess();
    }

    //The process that serves the clients writes the log from a thread of its own
    logStartWriter();

    /* The supervisor child ignores SIGCHLD (set in respawnProcess); the hook is a child process whose exit status is needed (waitpid). */
    if (ftpData.ftpParameters.authHookPath[0] != '\0' || ftpData.ftpParameters.siteCommandCount > 0)
        signal(SIGCHLD, SIG_DFL);

    //Socket main creator
    ftpData.connectionData.theMainSocket = createSocket(&ftpData);

    if (ftpData.connectionData.theMainSocket < 0)
    {
        /* it used to go on with an invalid socket and stop soon after, saying nothing */
        LOGF_NOW("%sCan not listen on port %d: %s", LOG_FATAL_PREFIX, ftpData.ftpParameters.port, strerror(errno));
        exit(EXIT_FAILURE);
    }

    serverHealthStart(&ftpData.ftpParameters);

    if (ftpData.ftpParameters.controlSocket[0] != '\0')
    {
        char error[512];

        if (controlStart(ftpData.ftpParameters.controlSocket, error, sizeof(error)) != 0)
        {
            LOGF_NOW("%s%s", LOG_FATAL_PREFIX, error);
            exit(EXIT_FAILURE);
        }
    }

    logStartupSummary(&ftpData.ftpParameters);
    logMissingOwners(&ftpData.ftpParameters);
    logOwnersWithoutPrivileges(&ftpData.ftpParameters);
    configurationLogWarnings();

    if (ftpData.ftpParameters.usersFileReadableByOthers == 1)
    {
        LOGF_NOW("%sUSERS_FILE %s is readable by everybody (mode %04o) and holds passwords: use chmod 600 (or 640 with the group of the server)",
                 LOG_ERROR_PREFIX, ftpData.ftpParameters.usersFilePath, (unsigned int)ftpData.ftpParameters.usersFileMode);
    }

    if (logIsEnabled())
        printf("\nuFTP server starting..");

    /* the epoll instance that the control channel waits on */
    fdInit(&ftpData);

    returnCode = pthread_create(&watchDogThread, NULL, watchDog, NULL);

	if(returnCode != 0)
	{
		my_printf("pthread_create WatchDog Error %d", returnCode);
        LOGF_NOW("%sCan not start the watchdog thread: %s, exiting", LOG_FATAL_PREFIX, strerror(returnCode));
        exit(0);
	}
}

/* A client with a transfer going on (a data worker that has its command) is left to finish: the others have nothing to lose. */
static int clientHasATransferInProgress(int clientId)
{
    return ftpData.clients[clientId].jobRunning == 1 || ftpData.clients[clientId].waitingForWorker == 1 ||
           ftpData.clients[clientId].quitRequested == 1 ||          /* its transfer goes on, or its 221 is about to be written */
           (ftpData.clients[clientId].workerData.threadIsAlive == 1 && ftpData.clients[clientId].workerData.commandReceived == 1);
}

/* The orderly stop: once SIGTERM or SIGINT has asked for it, no new connections; the clients that are not transferring are told (421) and
   closed; the process exits when the transfers have ended or SHUTDOWN_GRACE_SECONDS have passed. Called at every turn of the control loop. */
static void serverShutdownStep(void)
{
    static long long startedAtMs = 0;
    struct timespec nowTime;
    long long nowMs;
    int busy = 0, connected = 0;
    int graceSeconds = ftpData.ftpParameters.shutdownGraceSeconds;

    if (!uftpShutdownRequested)
        return;

    clock_gettime(CLOCK_MONOTONIC, &nowTime);
    nowMs = (long long)nowTime.tv_sec * 1000 + nowTime.tv_nsec / 1000000;

    if (startedAtMs == 0)
    {
        startedAtMs = nowMs;
        stopAcceptingConnections(&ftpData);
        LOGF_NOW("%sStopping: no new connections, %d connected, waiting up to %d s for the transfers in progress",
                 LOG_INFO_PREFIX, ftpData.connectedClients, graceSeconds);
    }

    for (int i = 0; i < ftpData.ftpParameters.maxClients; i++)
    {
        if (isClientConnected(&ftpData, i) == 0)
            continue;

        connected++;
        if (clientHasATransferInProgress(i))
        {
            busy++;
            continue;
        }

        if (ftpData.clients[i].closeTheClient == 0)
        {
            /* not in the middle of a TLS handshake, where a clear text reply would only corrupt it */
            if (ftpData.clients[i].tlsIsNegotiating == 0)
                socketPrintf(&ftpData, i, "s", "421 Service not available, the server is stopping.\r\n");
            setCloseReason(&ftpData, i, "the server is stopping");
            ftpData.clients[i].closeTheClient = 1;
        }
    }

    /* a SITE RUN job in progress is waited for like a transfer, up to the grace */
    if (connected == 0 && siteJobsRunning() > 0 && nowMs - startedAtMs < (long long)graceSeconds * 1000)
        return;

    if (connected == 0 || nowMs - startedAtMs >= (long long)graceSeconds * 1000)
    {
        if (siteJobsRunning() > 0)
        {
            siteJobsKillAll();                         /* the jobs are stopped: SIGKILL to their groups, their threads do it within 50 ms */
            usleep(400000);
        }
        LOGF_NOW("%sStopped: %s", LOG_INFO_PREFIX,
                 connected == 0 ? "no client left" : "the time for the transfers in progress is over");
        controlStop();
        logFlush();
        fflush(NULL);
        _exit(ftpData.ftpParameters.respawnProcessOn == 1 ? UFTP_EXIT_STOPPED_ON_REQUEST : 0);
    }
}

/* For /metrics, at most once a second */
static void serverHealthStep(void)
{
    static long long int last = 0;
    long long int now = (long long int)time(NULL);
    int loggedIn = 0, transfers = 0;

    if (ftpData.ftpParameters.healthPort == 0 || now == last)
        return;

    last = now;
    for (int i = 0; i < ftpData.ftpParameters.maxClients; i++)
    {
        if (isClientConnected(&ftpData, i) == 0)
            continue;
        loggedIn += (ftpData.clients[i].login.userLoggedIn == 1);
        transfers += (ftpData.clients[i].workerData.threadIsAlive == 1 && ftpData.clients[i].workerData.commandReceived == 1);
    }
    healthPublish(ftpData.connectedClients, loggedIn, transfers, ftpData.jobsRunning);
}

/* SIGHUP: the certificate and the key are read again, and the users (configuration file and USERS_FILE). If a new certificate is not valid (a
   renewal that is half way) the one in use stays; if the users can not be read the ones in use stay. The connections that are open keep their
   certificate, and the users that are logged in keep the settings they had. */
static void serverReload(char *result, size_t size)
{
    ftpParameters_DataType *parameters = &ftpData.ftpParameters;
    char certificate[640] = "", users[768] = "";
    int failed = 0;

#ifdef OPENSSL_ENABLED
    char error[TLS_ERROR_SIZE], until[64];
    SSL_CTX *context = createServerContext(parameters->certificatePath, parameters->privateCertificatePath, parameters->tlsKeyPasswordFile,
                                           parameters->tlsMinVersion, parameters->tlsCiphers, parameters->tlsCipherSuites, error, sizeof(error));

    if (context == NULL)
    {
        ERR_clear_error();
        LOGF_NOW("%sSIGHUP: the new certificate is not used, the one of before stays: %s", LOG_ERROR_PREFIX, error);
        snprintf(certificate, sizeof(certificate), "the new certificate is not used, the one of before stays: %.400s", error);
        failed = 1;
    }
    else
    {
        SSL_CTX_free(ftpData.serverCtx);
        ftpData.serverCtx = context;
        healthCertificate(tlsCertificateEndTime(context));
        tlsCertificateEnd(context, until, sizeof(until));
        LOGF_NOW("%sSIGHUP: certificate read again (%s, valid until %s)", LOG_INFO_PREFIX, parameters->certificatePath, until);
        snprintf(certificate, sizeof(certificate), "certificate read again, valid until %s", until);
    }
#else
    LOGF_NOW("%sSIGHUP: no certificate, this uFTP has no TLS", LOG_INFO_PREFIX);
#endif

    if (configurationReloadUsers(parameters, users, sizeof(users)) == 1)
    {
        LOGF_NOW("%sSIGHUP: %s", LOG_INFO_PREFIX, users);
        if (parameters->usersFileReadableByOthers == 1)
            LOGF_NOW("%sUSERS_FILE %s is readable by everybody (mode %04o) and holds passwords: use chmod 600 (or 640 with the group of the server)",
                     LOG_ERROR_PREFIX, parameters->usersFilePath, (unsigned int)parameters->usersFileMode);
    }
    else
    {
        failed = 1;
        LOGF_NOW("%sSIGHUP: %s", LOG_ERROR_PREFIX, users);
    }
    configurationLogWarnings();

    snprintf(result, size, "%s%s%s%s\n", failed ? "ERROR " : "", certificate[0] != '\0' ? certificate : "",
             certificate[0] != '\0' ? "; " : "", users);
}

static void serverReloadStep(void)
{
    char result[1024];

    /* read and clear in one operation: a SIGHUP that comes while another reload runs is not lost */
    if (atomic_exchange(&uftpReloadRequested, 0) == 0)
        return;

    serverReload(result, sizeof(result));
}

/* ---- uftpctl (CONTROL_SOCKET) ---- */

/* A name of a user or of a file goes to a terminal: no control characters */
static void addClean(char *text, size_t size, const char *name)
{
    size_t used = strlen(text);

    while (name != NULL && *name != '\0' && used + 1 < size)
    {
        unsigned char c = (unsigned char)*name++;

        text[used++] = (c < 32 || c == 127) ? '?' : (char)c;
    }
    text[used] = '\0';
}

static int clientHasATransfer(int i)
{
    return ftpData.clients[i].workerData.threadIsAlive == 1 && ftpData.clients[i].workerData.commandReceived == 1;
}

static char *controlWho(void)
{
    size_t size = 200 + (size_t)ftpData.connectedClients * 700, used;
    char *text = malloc(size);
    int now = monotonicSeconds();

    if (text == NULL)
        return NULL;

    used = (size_t)snprintf(text, size, "%-8s %-20s %-40s %-4s %8s %6s  %s\n", "ID", "USER", "ADDRESS", "TLS", "SECONDS", "IDLE", "DOING");
    for (int i = 0; i < ftpData.ftpParameters.maxClients && size - used > 700; i++)
    {
        clientDataType *client = &ftpData.clients[i];
        char user[64] = "", doing[400] = "";

        if (isClientConnected(&ftpData, i) == 0)
            continue;

        if (client->login.userLoggedIn == 1)
            addClean(user, sizeof(user), client->logUserName);
        else
            snprintf(user, sizeof(user), "-");

        if (client->closeTheClient == 1)
            snprintf(doing, sizeof(doing), "closing");
        else if (clientHasATransfer(i))
        {
            const char *command = client->transferCommand;
            const dynamicStringDataType *path = (strncasecmp(command, "RETR", 4) == 0) ? &client->fileToRetr :
                (strncasecmp(command, "STOR", 4) == 0 || strncasecmp(command, "APPE", 4) == 0) ? &client->fileToStor : &client->listPath;

            addClean(doing, sizeof(doing), command);
            addClean(doing, sizeof(doing), " ");
            addClean(doing, sizeof(doing), path->textLen > 0 ? path->text : "");
        }
        else if (client->jobRunning == 1)
            snprintf(doing, sizeof(doing), "a slow command");
        else
            snprintf(doing, sizeof(doing), "-");

        used += (size_t)snprintf(text + used, size - used, "%-8lu %-20s %-40s %-4s %8d %6d  %s\n", client->connectionId, user, client->clientIpAddress,
                                 client->tlsIsEnabled == 1 ? "yes" : "no", now - (int)client->connectionTimeStamp, now - client->lastActivityTimeStamp, doing);
    }

    return text;
}

static void controlKick(int i)
{
    struct pollfd writable = {ftpData.clients[i].socketDescriptor, POLLOUT, 0};

    /* Not in the middle of a TLS handshake, and only if it does not have to wait: a client that does not read is one of those that are sent away */
    if (ftpData.clients[i].tlsIsNegotiating == 0 && ftpData.clients[i].jobRunning == 0 && pthread_mutex_trylock(&ftpData.clients[i].writeMutex) == 0)
    {
        if (poll(&writable, 1, 0) == 1 && (writable.revents & POLLOUT) != 0)
            socketPrintf(&ftpData, i, "s", "421 Connection closed by the administrator.\r\n");
        pthread_mutex_unlock(&ftpData.clients[i].writeMutex);
    }
    markClientForClosing(&ftpData, i, "closed with uftpctl");
}

static char *controlStatus(void)
{
    char until[64] = "-", *text = malloc(1024);
    int loggedIn = 0, transfers = 0;

    for (int i = 0; i < ftpData.ftpParameters.maxClients; i++)
    {
        if (isClientConnected(&ftpData, i) == 0)
            continue;
        loggedIn += (ftpData.clients[i].login.userLoggedIn == 1);
        transfers += clientHasATransfer(i);
    }
#ifdef OPENSSL_ENABLED
    tlsCertificateEnd(ftpData.serverCtx, until, sizeof(until));
#endif
    if (text != NULL)
        snprintf(text, 1024, "uFTP %s, pid %d%s\nconnections %d of %d, logged in %d\ntransfers %d, slow commands %d\ncertificate until %s\n",
                 UFTP_SERVER_VERSION, (int)getpid(), uftpShutdownRequested ? ", stopping" : "", ftpData.connectedClients, ftpData.ftpParameters.maxClients,
                 loggedIn, transfers, ftpData.jobsRunning, until);
    return text;
}

/* The request of uftpctl, if there is one */
static void serverControlStep(void)
{
    const char *request = controlRequest();
    char *text = NULL;
    char result[1024] = "";

    if (request == NULL)
        return;

    if (strcmp(request, "status") == 0)
        text = controlStatus();
    else if (strcmp(request, "who") == 0)
        text = controlWho();
    else if (strcmp(request, "reload") == 0)
    {
        serverReload(result, sizeof(result));
        text = strdup(result);
    }
    else if (strncmp(request, "kick ", 5) == 0 || strncmp(request, "kick-user ", 10) == 0)
    {
        const char *user = (request[4] == '-') ? request + 10 : NULL;
        char *end = NULL;
        unsigned long id = (user == NULL && request[5] >= '1' && request[5] <= '9') ? strtoul(request + 5, &end, 10) : 0;
        int closed = 0;

        if (user == NULL && (id == 0 || *end != '\0'))
            snprintf(result, sizeof(result), "ERROR the ID is a number, see who\n");
        else
        {
            for (int i = 0; i < ftpData.ftpParameters.maxClients; i++)
            {
                if (isClientConnected(&ftpData, i) == 0 || ftpData.clients[i].closeTheClient == 1)
                    continue;
                if (user == NULL ? ftpData.clients[i].connectionId != id :
                    (ftpData.clients[i].login.userLoggedIn != 1 || strcmp(ftpData.clients[i].logUserName, user) != 0))
                    continue;
                controlKick(i);
                closed++;
            }
            snprintf(result, sizeof(result), closed > 0 ? "closed %d\n" : "ERROR no such connection\n", closed);
            if (closed > 0)
                LOGF_NOW("%suftpctl: closed %d connections", LOG_INFO_PREFIX, closed);
        }
        text = strdup(result);
    }
    else
        text = strdup("ERROR unknown command\n");

    controlAnswer(text);
}

void runFtpServer(void)
{
    initFtpServer();

    //Endless loop ftp process
    while (1)
    {
        evaluateControlChannel(&ftpData);
        serverShutdownStep();
        serverReloadStep();
        serverHealthStep();
        serverControlStep();
    }

    //Server Close
    shutdown(ftpData.connectionData.theMainSocket, SHUT_RDWR);
    close(ftpData.connectionData.theMainSocket);
    return;
}

void deallocateMemory(void)
{
	int i = 0;
    my_printf("\nDeallocating server memory ..");
    my_printf("\nDYNMEM_freeAll called");
    my_printf("\nMemory Table size: %ld", ftpData.generalDynamicMemoryTable->size);
    my_printf("\nMemory Table: %ld", (long int) ftpData.generalDynamicMemoryTable->address);
    my_printf("\nMemory Table: %ld",(long int) ftpData.generalDynamicMemoryTable->nextElement);
    my_printf("\nMemory Table: %ld",(long int) ftpData.generalDynamicMemoryTable->previousElement);

    for (i = 0; i < ftpData.ftpParameters.maxClients; i++)
    {
        DYNMEM_freeAll(&ftpData.clients[i].memoryTable);
        DYNMEM_freeAll(&ftpData.clients[i].workerData.memoryTable);
    }

    configurationFreeRetiredUsers();
    DYNMEM_freeAll(&ftpData.ftpParameters.usersVector.memoryTable);
    DYNMEM_freeAll(&ftpData.generalDynamicMemoryTable);

    my_printf("\n\nUsed memory at end: %lld", DYNMEM_GetTotalMemory());
    my_printf("\n ftpData.generalDynamicMemoryTable = %p", ftpData.generalDynamicMemoryTable);

    #ifdef OPENSSL_ENABLED
    SSL_CTX_free(ftpData.serverCtx);
    cleanupOpenssl();
    #endif
}

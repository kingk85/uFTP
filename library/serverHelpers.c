


#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <errno.h>

#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <pthread.h>
#include <sys/resource.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <poll.h>
#include <limits.h>

#include "signals.h"
#include "../ftpData.h"
#include "../ftpServer.h"
#include "library/fileManagement.h"
#include "library/configRead.h"
#include "library/openSsl.h"
#include "library/connection.h"
#include "library/dynamicMemory.h"
#include "library/auth.h"
#include "library/serverHelpers.h"
#include "dataChannel/dataChannel.h"
#include "ftpCommandsElaborate.h"

#include "debugHelper.h"
#include "library/log.h"

/* A worker that is closing its connection stops waiting for the peer, one that is working is cancelled (once). */
static void requestWorkerStop(ftpDataType *data, int socketId)
{
    data->clients[socketId].workerData.stopRequested = 1;

    if (data->clients[socketId].workerData.cancelSent == 0 && data->clients[socketId].workerData.threadIsAlive == 1)
    {
        data->clients[socketId].workerData.cancelSent = 1;
        cancelWorker(data, socketId);
    }
}

/* 1 if the client has no data worker, or one that has ended: handleThreadReuse() does not wait then. Otherwise the worker is told to stop, and its
   end is waited for, at most for the time given: it nearly always takes some microseconds, but a worker inside an operation on the disk that hangs
   can not be stopped before that returns, and the control thread serves every client. */
int dataWorkerHasEnded(ftpDataType *data, int socketId, int waitMicroseconds)
{
    if (data->clients[socketId].workerData.threadHasBeenCreated == 0 ||
        __atomic_load_n(&data->clients[socketId].workerData.threadHasFinished, __ATOMIC_ACQUIRE) == 1)
    {
        return 1;
    }

    requestWorkerStop(data, socketId);

    /* short steps first: a worker that can be stopped ends in some tens of microseconds */
    for (int waited = 0, step = 5; waited < waitMicroseconds; waited += step, step = (step < 200) ? step * 2 : step)
    {
        struct timespec pause = {0, step * 1000};

        nanosleep(&pause, NULL);
        if (__atomic_load_n(&data->clients[socketId].workerData.threadHasFinished, __ATOMIC_ACQUIRE) == 1)
        {
            return 1;
        }
    }

    return 0;
}

/* The client is put aside until its worker has ended: see waitingForWorker */
void waitForDataWorker(ftpDataType *data, int socketId)
{
    if (data->clients[socketId].waitingForWorker == 0)
    {
        data->clients[socketId].waitingForWorker = 1;
        data->workersAwaited++;
        fdPause(data, socketId);
    }
}

void dataWorkerIsNotAwaited(ftpDataType *data, int socketId)
{
    if (data->clients[socketId].waitingForWorker == 1)
    {
        data->clients[socketId].waitingForWorker = 0;
        data->workersAwaited--;
    }
}

void handleThreadReuse(ftpDataType *data, int socketId)
{
    void *pReturn;
    int returnCode = 0;

    if (data->clients[socketId].workerData.threadHasBeenCreated == 1)
    {
        /* the control thread comes here when the worker has ended (dataWorkerHasEnded): pthread_join() does not wait */
        requestWorkerStop(data, socketId);

        returnCode = pthread_join(data->clients[socketId].workerData.workerThread, &pReturn);
        my_printf("\njoin thread status %d", returnCode);
        if (returnCode != 0) 
        {
            LOGF("%sJoining thread error: %d", LOG_ERROR_PREFIX, returnCode);
        }

        data->clients[socketId].workerData.threadHasBeenCreated = 0;
        recordInterruptedTransfer(data, socketId);
    }
}

void cancelWorker(ftpDataType *data, int clientId)
{
    LOG_CLIENT(data, clientId, LOG_DEBUG_PREFIX, "Cancelling the data worker: it is still busy with the previous transfer command");

    int returnCode = pthread_cancel(data->clients[clientId].workerData.workerThread);
    if (returnCode != 0) {
        LOGF("%sCancel thread error: %d", LOG_ERROR_PREFIX, returnCode);
    }
}

/* Start the data channel worker of a client (PASV, EPSV, PORT, EPRT).

   threadHasBeenCreated and threadIsAlive are set here, in the control thread,
   BEFORE pthread_create. They used to be set by the worker itself once running:
   when two data channel commands arrived in the same read (e.g. "PASV\r\nPASV\r\n")
   the second one found both flags still at 0, handleThreadReuse() neither cancelled
   nor joined the first worker, and two workers shared the same SSL objects and
   memory table: double free / use-after-free in resetWorkerData().

   Returns 1 on success, -1 if the arguments could not be allocated, 0 if
   pthread_create failed. */
int startDataWorker(ftpDataType *data, int socketId, char *label)
{
    int returnCode;
    cleanUpWorkerArgs *workerArgs = DYNMEM_malloc(sizeof(cleanUpWorkerArgs), &data->clients[socketId].workerData.memoryTable, label);

    if (!workerArgs)
    {
        LOG_ERROR("Failed to allocate memory for workerArgs");
        return -1;
    }

    workerArgs->ftpData = data;
    workerArgs->socketId = socketId;

    data->clients[socketId].workerData.threadHasBeenCreated = 1;
    data->clients[socketId].workerData.threadIsAlive = 1;
    data->clients[socketId].workerData.stopRequested = 0;
    data->clients[socketId].workerData.cancelSent = 0;
    data->clients[socketId].workerData.transferBytes = 0;
    data->clients[socketId].workerData.transferStartedAt = 0;
    data->clients[socketId].workerData.transferRecorded = 0;
    data->clients[socketId].workerData.interruptedCommand[0] = '\0';
    data->clients[socketId].workerData.dataIsTls = -1;
    __atomic_store_n(&data->clients[socketId].workerData.threadHasFinished, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&data->clients[socketId].dataConnectionOpened, 0, __ATOMIC_RELEASE);
    data->clients[socketId].dataReplyPending = 1;
    data->clients[socketId].transferReplyPending = 0;

    returnCode = pthread_create(&data->clients[socketId].workerData.workerThread, NULL, (void *(*)(void *))connectionWorkerHandle, workerArgs);

    if (returnCode != 0)
    {
        data->clients[socketId].workerData.threadHasBeenCreated = 0;
        data->clients[socketId].workerData.threadIsAlive = 0;
        data->clients[socketId].dataReplyPending = 0;
        DYNMEM_free(workerArgs, &data->clients[socketId].workerData.memoryTable);
        my_printfError("\nError in pthread_create %d", returnCode);
        LOGF("%sPthead create error(code=%d): %s restarting the server", LOG_ERROR_PREFIX, returnCode, strerror(returnCode));
        return 0;
    }

    return 1;
}

/* Stop the current data channel worker before a new data channel command
   (PASV, EPSV, PORT, EPRT) or ABOR.

   Every FTP command must get exactly one reply (RFC 959). The reply to PASV
   and EPSV is sent by the worker; when two of these commands arrive
   together, the second one can stop the first worker before it has replied.
   In that case the reply of the stopped command is sent here.

   Returns 0 on success, -1 if the reply could not be written, WORKER_STILL_RUNNING if the
   worker does not end at once: nothing has been answered, and the caller returns
   FTP_COMMAND_DEFERRED (the whole command is run again when the worker has ended, so it
   must not have done anything before this call). */
int replaceDataWorker(ftpDataType *data, int socketId)
{
    if (dataWorkerHasEnded(data, socketId, WORKER_STOP_WAIT_US) == 0)
    {
        waitForDataWorker(data, socketId);
        return WORKER_STILL_RUNNING;
    }

    handleThreadReuse(data, socketId);

    /* after pthread_join, the value written by the worker is visible here */
    if (data->clients[socketId].dataReplyPending == 1)
    {
        data->clients[socketId].dataReplyPending = 0;

        if (socketPrintf(data, socketId, "s", "425 Data connection request superseded by a new command\r\n") <= 0)
        {
            return -1;
        }
    }

    return 0;
}

/* ---- slow commands in a thread of their own --------------------------------------------------------------------------------------- */

/* The control thread serves every client: a command that takes seconds (the checksum of a big file, STAT of a directory with a hundred thousand files,
   the PAM check of a password, which waits on purpose after a wrong one) used to stop all of them. Such a command now runs in a thread of its own:

   - the control thread starts it (startSlowJob), stops reading the input of THAT client (jobRunning) and goes on with the others;
   - the thread runs the handler of the command (it writes its reply, with the same locks as a transfer worker) or, for PAM, only the check of the password;
   - the control thread sees jobFinished at its next turn (completeSlowJob in controlChannel.c), joins the thread, gives the client its input again and
     processes what it had sent meanwhile. The replies of a client stay in the order of its commands.

   The thread only touches the slot of its own client, which the control thread leaves alone while jobRunning is 1. */
typedef struct
{
    ftpDataType *data;
    int socketId;
    int kind;
    int (*handler)(ftpDataType *, int);
    char *user;
    char *password;
    const char *hash;
} slowJobArgument;

int slowJobsAvailable(ftpDataType *data)
{
    return data->jobsRunning < SLOW_JOBS_MAX;
}

/* ---- the authentication hook (AUTH_HOOK): the contract is https://www.uftpserver.com/docs/auth-hook/ ---------------------- */

/* The first line of text of what the hook wrote on its stderr, for the log: cut, control characters out */
static void hookLogLine(const char *raw, char *out, size_t size)
{
    size_t used = 0;

    for (size_t i = 0; raw[i] != '\0' && raw[i] != '\n' && used + 1 < size; i++)
    {
        unsigned char c = (unsigned char)raw[i];
        out[used++] = (c < 32 || c == 127) ? '?' : (char)c;
    }
    out[used] = '\0';
}

/* Every key once: of two allow_from= one would be lost */
static const char *hookKeys[] = {"home", "owner_user", "owner_group", "readonly", "permissions", "max_connections", "max_download_speed", "max_upload_speed",
                                 "allow_from", "deny_from", "umask"};

static int hookKeyIndex(const char *key)
{
    for (size_t i = 0; i < sizeof(hookKeys) / sizeof(hookKeys[0]); i++)
    {
        if (strcmp(key, hookKeys[i]) == 0)
            return (int)i;
    }

    return -1;
}

/* The lines key=value of the stdout of a hook that accepted. 0 = ok; -1 = an attribute that is not valid (reason in reply->message): the login is refused */
static int hookParseAttributes(char *text, authHookReplyType *reply)
{
    char ownerUser[128] = "", ownerGroup[128] = "";
    int readOnly = 0, permissionsGiven = 0, lines = 0;
    unsigned int seen = 0;
    char *saved = NULL;

    reply->permissions = USER_PERMISSION_ALL;
    reply->speedDownloadKb = -1;
    reply->speedUploadKb = -1;
    reply->maximumConnections = -1;
    reply->fileMask = -1;
    reply->allowFromCount = 0;
    reply->denyFromCount = 0;
    reply->home[0] = '\0';

    for (char *line = strtok_r(text, "\n", &saved); line != NULL; line = strtok_r(NULL, "\n", &saved))
    {
        char *value, *end = NULL;
        long long number;

        if (++lines > 32)
        {
            snprintf(reply->message, sizeof(reply->message), "the answer has more than 32 lines");       /* a restriction could be among the others */
            return -1;
        }
        while (*line == ' ' || *line == '\t')
            line++;
        if (*line == '\0' || *line == '#')
            continue;
        value = strchr(line, '=');
        if (value == NULL)
            continue;
        *value++ = '\0';
        value[strcspn(value, "\r")] = '\0';
        line[strcspn(line, " \t")] = '\0';           /* "key = value" is the same */
        value += strspn(value, " \t");

        {
            int key = hookKeyIndex(line);

            if (key >= 0 && (seen & (1u << key)) != 0)
            {
                snprintf(reply->message, sizeof(reply->message), "%.30s= is there twice", line);
                return -1;
            }
            if (key >= 0)
                seen |= 1u << key;
        }

        if (strcmp(line, "home") == 0)
        {
            struct stat info;

            if (value[0] != '/' || strlen(value) + 2 >= sizeof(reply->home) || stat(value, &info) != 0 || !S_ISDIR(info.st_mode))
            {
                snprintf(reply->message, sizeof(reply->message), "home= is not an existing folder with an absolute path");
                return -1;
            }
            snprintf(reply->home, sizeof(reply->home), "%s%s", value, value[strlen(value) - 1] == '/' ? "" : "/");
        }
        else if (strcmp(line, "owner_user") == 0)
            snprintf(ownerUser, sizeof(ownerUser), "%s", value);
        else if (strcmp(line, "owner_group") == 0)
            snprintf(ownerGroup, sizeof(ownerGroup), "%s", value);
        else if (strcmp(line, "readonly") == 0)
        {
            readOnly = (strcmp(value, "1") == 0 || strcmp(value, "true") == 0);

            /* a value that is not known must not give more rights than meant */
            if (readOnly == 0 && strcmp(value, "0") != 0 && strcmp(value, "false") != 0)
            {
                snprintf(reply->message, sizeof(reply->message), "readonly= must be 1, true, 0 or false, not \"%.20s\"", value);
                return -1;
            }
        }
        else if (strcmp(line, "permissions") == 0)
        {
            char bad[32];

            if (parsePermissionList(value, &reply->permissions, bad, sizeof(bad)) != 1)
            {
                snprintf(reply->message, sizeof(reply->message), "permissions= has \"%.20s\", which is not a permission", bad);
                return -1;
            }
            permissionsGiven = 1;
        }
        else if (strcmp(line, "allow_from") == 0 || strcmp(line, "deny_from") == 0)
        {
            int isAllow = (strcmp(line, "allow_from") == 0);
            char reason[160] = "";
            int count = networkListParse(value, isAllow ? reply->allowFrom : reply->denyFrom, reason, sizeof(reason));

            if (count < 0)
            {
                snprintf(reply->message, sizeof(reply->message), "%s= %s", line, reason);
                return -1;
            }
            if (isAllow)
                reply->allowFromCount = count;
            else
                reply->denyFromCount = count;
        }
        else if (strcmp(line, "umask") == 0)
        {
            reply->fileMask = parseMaskValue(value);
            if (reply->fileMask < 0)
            {
                snprintf(reply->message, sizeof(reply->message), "umask= must be an octal number from 000 to 077, not \"%.20s\"", value);
                return -1;
            }
        }
        else if (strcmp(line, "max_connections") == 0 || strcmp(line, "max_download_speed") == 0 || strcmp(line, "max_upload_speed") == 0)
        {
            number = strtoll(value, &end, 10);
            if (*value == '\0' || *end != '\0' || number < 0 || number > 100000000LL)
            {
                snprintf(reply->message, sizeof(reply->message), "%.30s= is not a whole number from 0", line);
                return -1;
            }
            if (strcmp(line, "max_connections") == 0)
                reply->maximumConnections = (int)number;
            else if (strcmp(line, "max_download_speed") == 0)
                reply->speedDownloadKb = number;
            else
                reply->speedUploadKb = number;
        }
        /* any other key: ignored, so that new ones can be added */
    }

    if (reply->home[0] == '\0')
    {
        snprintf(reply->message, sizeof(reply->message), "the answer has no home=");
        return -1;
    }
    if (readOnly)
    {
        if (permissionsGiven)
        {
            snprintf(reply->message, sizeof(reply->message), "readonly=1 and permissions= together");
            return -1;
        }
        reply->permissions = USER_PERMISSION_LIST | USER_PERMISSION_DOWNLOAD;
    }
    if ((ownerUser[0] != '\0') != (ownerGroup[0] != '\0'))
    {
        snprintf(reply->message, sizeof(reply->message), "owner_user= and owner_group= go together");
        return -1;
    }
    if (ownerUser[0] != '\0')
    {
        struct passwd pw, *pwResult = NULL;
        struct group gr, *grResult = NULL;
        char buffer[4096];

        if (getpwnam_r(ownerUser, &pw, buffer, sizeof(buffer), &pwResult) != 0 || pwResult == NULL)
        {
            snprintf(reply->message, sizeof(reply->message), "owner_user=%.40s does not exist", ownerUser);
            return -1;
        }
        reply->uid = (unsigned int)pw.pw_uid;
        if (getgrnam_r(ownerGroup, &gr, buffer, sizeof(buffer), &grResult) != 0 || grResult == NULL)
        {
            snprintf(reply->message, sizeof(reply->message), "owner_group=%.40s does not exist", ownerGroup);
            return -1;
        }
        reply->gid = (unsigned int)gr.gr_gid;
        reply->ownerShipSet = 1;
    }
    return 0;
}

/* Runs the hook: a pipe for its stdin, stdout and stderr, a process group of its own, a time limit. Fills client->hookReply; NULL = no memory (counts as
   "not available"). Runs in the thread of the slow job. */
static void runAuthHook(ftpDataType *data, int socketId, const char *user, const char *password)
{
    clientDataType *client = &data->clients[socketId];
    authHookReplyType *reply = (authHookReplyType *)calloc(1, sizeof(*reply));
    int toHook[2] = {-1, -1}, fromHook[2] = {-1, -1}, errors[2] = {-1, -1};
    char output[8192 + 1], errorText[1024 + 1], address[160], path[MAXIMUM_INODE_NAME];
    size_t outputLength = 0, errorLength = 0;
    long maximumDescriptor = sysconf(_SC_OPEN_MAX);
    pid_t child;
    int status = 0, finished = 0, timedOut = 0, written = 0, tooLong = 0;
    struct timespec now;
    long long deadline;
    char *arguments[3], *environment[5];
    size_t inputLength;
    char *input;

    client->hookReply = reply;
    if (reply == NULL)
        return;
    reply->status = AUTH_HOOK_UNAVAILABLE;
    output[0] = errorText[0] = '\0';

    if (maximumDescriptor < 64 || maximumDescriptor > 1048576)
        maximumDescriptor = 65536;
    snprintf(path, sizeof(path), "%s", data->ftpParameters.authHookPath);
    snprintf(address, sizeof(address), "UFTP_CLIENT_IP=%s", client->clientIpAddress);
    arguments[0] = path; arguments[1] = (char *)"auth"; arguments[2] = NULL;
    environment[0] = (char *)"PATH=/usr/bin:/bin"; environment[1] = (char *)"LANG=C"; environment[2] = (char *)"UFTP_HOOK_VERSION=1";
    environment[3] = address; environment[4] = NULL;

    inputLength = strlen(user) + strlen(password) + 2;
    input = (char *)malloc(inputLength + 1);
    if (input == NULL)
    {
        snprintf(reply->message, sizeof(reply->message), "no memory");
        return;
    }
    snprintf(input, inputLength + 1, "%s\n%s\n", user, password);

    if (pipe(toHook) != 0 || pipe(fromHook) != 0 || pipe(errors) != 0)
    {
        snprintf(reply->message, sizeof(reply->message), "pipe: %s", strerror(errno));
        goto end;
    }

    child = fork();
    if (child < 0)
    {
        snprintf(reply->message, sizeof(reply->message), "fork: %s", strerror(errno));
        goto end;
    }
    if (child == 0)
    {
        /* only async-signal-safe calls from here to execve */
        sigset_t none;

        setsid();
        dup2(toHook[0], 0);
        dup2(fromHook[1], 1);
        dup2(errors[1], 2);
#ifdef SYS_close_range
        if (syscall(SYS_close_range, 3u, ~0u, 0) != 0)
#endif
        {
            for (long fd = 3; fd < maximumDescriptor; fd++)
                close((int)fd);
        }
        for (int sig = 1; sig < 32; sig++)
        {
            if (sig != SIGKILL && sig != SIGSTOP)
                signal(sig, SIG_DFL);
        }
        sigemptyset(&none);
        pthread_sigmask(SIG_SETMASK, &none, NULL);
        execve(path, arguments, environment);
        _exit(127);
    }

    close(toHook[0]); toHook[0] = -1;
    close(fromHook[1]); fromHook[1] = -1;
    close(errors[1]); errors[1] = -1;
    fcntl(toHook[1], F_SETFL, fcntl(toHook[1], F_GETFL, 0) | O_NONBLOCK);
    fcntl(fromHook[0], F_SETFL, fcntl(fromHook[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(errors[0], F_SETFL, fcntl(errors[0], F_GETFL, 0) | O_NONBLOCK);

    clock_gettime(CLOCK_MONOTONIC, &now);
    deadline = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 + (long long)data->ftpParameters.authHookTimeoutSeconds * 1000;

    while (1)
    {
        struct pollfd watched[3];
        int count = 0, ready;
        long long remaining;

        clock_gettime(CLOCK_MONOTONIC, &now);
        remaining = deadline - ((long long)now.tv_sec * 1000 + now.tv_nsec / 1000000);
        if (remaining <= 0)
        {
            timedOut = 1;
            break;
        }

        if (toHook[1] >= 0)
        {
            watched[count].fd = toHook[1]; watched[count].events = POLLOUT; watched[count].revents = 0; count++;
        }
        if (fromHook[0] >= 0)
        {
            watched[count].fd = fromHook[0]; watched[count].events = POLLIN; watched[count].revents = 0; count++;
        }
        if (errors[0] >= 0)
        {
            watched[count].fd = errors[0]; watched[count].events = POLLIN; watched[count].revents = 0; count++;
        }
        if (count == 0)
            break;                                       /* nothing more to read: the process is about to end */

        ready = poll(watched, (nfds_t)count, remaining > 100 ? 100 : (int)remaining);
        if (ready < 0 && errno != EINTR)
            break;

        for (int w = 0; w < count && ready > 0; w++)
        {
            if (watched[w].revents == 0)
                continue;

            if (watched[w].fd == toHook[1])
            {
                ssize_t n = write(toHook[1], input + written, inputLength - (size_t)written);

                if (n > 0)
                    written += (int)n;
                if ((size_t)written >= inputLength || (n < 0 && errno != EAGAIN && errno != EINTR))
                {
                    close(toHook[1]);                    /* the hook sees the end of its input */
                    toHook[1] = -1;
                }
            }
            else
            {
                int isOutput = (watched[w].fd == fromHook[0]);
                char *target = isOutput ? output : errorText;
                size_t *length = isOutput ? &outputLength : &errorLength;
                size_t capacity = isOutput ? 8192 : 1024;
                char scratch[1024];
                ssize_t n = read(watched[w].fd, scratch, sizeof(scratch));

                if (n > 0)
                {
                    size_t room = capacity - *length, take = (size_t)n < room ? (size_t)n : room;

                    memcpy(target + *length, scratch, take);        /* what does not fit is read and thrown away */
                    *length += take;
                    if (isOutput && take < (size_t)n)
                        tooLong = 1;
                }
                else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
                {
                    close(watched[w].fd);
                    if (isOutput)
                        fromHook[0] = -1;
                    else
                        errors[0] = -1;
                }
            }
        }
    }
    output[outputLength] = '\0';
    errorText[errorLength] = '\0';

    /* the process ends by itself, or (time over, or a descendant that keeps the pipes open) the whole group is killed */
    for (int tries = 0; tries < 200 && !finished && !timedOut; tries++)
    {
        pid_t done = waitpid(child, &status, WNOHANG);

        if (done == child)
            finished = 1;
        else if (done < 0 && errno != EINTR)
            break;
        else
        {
            struct timespec pause = {0, 5 * 1000 * 1000};
            nanosleep(&pause, NULL);
            clock_gettime(CLOCK_MONOTONIC, &now);
            if ((long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 >= deadline)
                timedOut = 1;
        }
    }
    if (!finished)
    {
        kill(-child, SIGKILL);
        kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
    }
    else
        kill(-child, SIGKILL);                   /* what the hook left behind in its group */

    hookLogLine(errorText, reply->message, sizeof(reply->message));

    if (timedOut)
    {
        snprintf(reply->message, sizeof(reply->message), "no answer in %d s, killed", data->ftpParameters.authHookTimeoutSeconds);
    }
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
    {
        char saved[sizeof(reply->message)];

        snprintf(saved, sizeof(saved), "%s", reply->message);
        if (tooLong || strlen(output) != outputLength)
        {
            reply->status = AUTH_HOOK_REJECTED;           /* a restriction could be in what was not read */
            snprintf(reply->message, sizeof(reply->message), "%s", tooLong ? "the answer is longer than 8 KB" : "the answer is not text");
        }
        else if (hookParseAttributes(output, reply) == 0)
            reply->status = AUTH_HOOK_ACCEPTED;
        else
            reply->status = AUTH_HOOK_REJECTED;           /* an attribute that is not valid: refused, and said in the log */
        if (reply->status == AUTH_HOOK_ACCEPTED)
            snprintf(reply->message, sizeof(reply->message), "%s", saved);
    }
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
    {
        reply->status = AUTH_HOOK_REJECTED;
    }
    else if (WIFEXITED(status))
    {
        char saved[sizeof(reply->message)];

        snprintf(saved, sizeof(saved), "%s", reply->message);
        snprintf(reply->message, sizeof(reply->message), "exit status %d%s%.150s", WEXITSTATUS(status), saved[0] != '\0' ? ": " : "", saved);
    }
    else if (WIFSIGNALED(status))
    {
        snprintf(reply->message, sizeof(reply->message), "killed by signal %d", WTERMSIG(status));
    }

end:
    for (int i = 0; i < 2; i++)
    {
        if (toHook[i] >= 0) close(toHook[i]);
        if (fromHook[i] >= 0) close(fromHook[i]);
        if (errors[i] >= 0) close(errors[i]);
    }
    memset(input, 0, inputLength);                           /* the password does not stay in memory */
    free(input);
}

static void *slowJobThread(void *argument)
{
    signalBlockReloadInThisThread();
    slowJobArgument *job = (slowJobArgument *)argument;
    clientDataType *client = &job->data->clients[job->socketId];

    if (job->kind == SLOW_JOB_HANDLER)
    {
        client->jobResult = job->handler(job->data, job->socketId);
    }
    else if (job->kind == SLOW_JOB_HOOK)
    {
        runAuthHook(job->data, job->socketId, job->user, job->password);
        client->jobResult = 0;
    }
    else if (job->kind == SLOW_JOB_PASSWORD)
    {
        if (job->hash != NULL)
            client->passwordResult = (passwordMatches(job->hash, job->password) == 1);
        else
        {
            passwordDummyVerify(job->password, job->data->ftpParameters.hashedPasswordsIterations);
            client->passwordResult = 0;
        }
        client->jobResult = 0;
    }
#ifdef PAM_SUPPORT_ENABLED
    else if (job->kind == SLOW_JOB_PAM)
    {
        client->pamResult = authenticateSystem(job->data->ftpParameters.pamServiceName, job->user, job->password);
        client->jobResult = 0;
    }
#endif

    __atomic_store_n(&client->jobFinished, 1, __ATOMIC_RELEASE);
    return NULL;
}

int startSlowJob(ftpDataType *data, int socketId, int kind, int (*handler)(ftpDataType *, int))
{
    clientDataType *client = &data->clients[socketId];
    slowJobArgument *job;

    if (client->jobRunning == 1 || !slowJobsAvailable(data))
        return -1;
    if (kind == SLOW_JOB_HOOK && data->hooksRunning >= data->ftpParameters.authHookMaxParallel)
        return -1;                           /* too many hooks at the same time: not available, the client tries again */

    job = (slowJobArgument *)calloc(1, sizeof(*job));
    if (job == NULL)
        return -1;

    job->data = data;
    job->socketId = socketId;
    job->kind = kind;
    job->handler = handler;

    job->hash = client->passwordHash;

    if (kind == SLOW_JOB_PAM || kind == SLOW_JOB_HOOK || kind == SLOW_JOB_PASSWORD)
    {
        /* the thread gets its own copy: it must not read the buffers of the client */
        const char *pass = getFtpCommandArg("PASS", client->theCommandReceived, 0);

        job->user = (client->login.name.text != NULL) ? strdup(client->login.name.text) : NULL;
        job->password = strdup(pass);
        if (job->user == NULL || job->password == NULL)
        {
            free(job->user);
            free(job->password);
            free(job);
            return -1;
        }
    }

    client->jobFinished = 0;
    client->jobResult = FTP_COMMAND_PROCESSED;
    client->jobKind = kind;
    client->jobArgument = job;
    client->jobRunning = 1;
    data->jobsRunning++;
    if (kind == SLOW_JOB_HOOK)
        data->hooksRunning++;

    if (pthread_create(&client->jobThread, NULL, slowJobThread, job) != 0)
    {
        client->jobRunning = 0;
        client->jobArgument = NULL;
        data->jobsRunning--;
        if (kind == SLOW_JOB_HOOK)
            data->hooksRunning--;
        free(job->user);
        free(job->password);
        free(job);
        return -1;
    }

    return 0;
}

void joinSlowJob(ftpDataType *data, int socketId)
{
    clientDataType *client = &data->clients[socketId];
    slowJobArgument *job = (slowJobArgument *)client->jobArgument;

    if (client->jobRunning == 1)
    {
        pthread_join(client->jobThread, NULL);
        client->jobRunning = 0;
        client->jobFinished = 0;
        data->jobsRunning--;
        if (data->jobsRunning < 0)
            data->jobsRunning = 0;
        if (client->jobKind == SLOW_JOB_HOOK && --data->hooksRunning < 0)
            data->hooksRunning = 0;
    }

    if (job != NULL)
    {
        if (job->password != NULL)
        {
            memset(job->password, 0, strlen(job->password));     /* a password does not stay in memory */
            free(job->password);
        }
        free(job->user);
        free(job);
        client->jobArgument = NULL;
    }
}

/* ---- SITE RUN and SITE STATUS ------------------------------------------------------------------------------------------------------ */

#define SITE_JOBS_KEPT 64
#define SITE_JOB_RUNNING 1
#define SITE_JOB_FINISHED 2
#define SITE_JOB_TIMEOUT 3
#define SITE_JOB_SIGNALED 4
#define SITE_JOB_NOT_STARTED 5

typedef struct
{
    int used, id, state, exitCode, signal;
    char *user;
    char command[40], parameter[130], outName[64], errName[64], message[96];
    time_t started, ended;
    long long outSize, errSize;
} siteJobRecord;

typedef struct
{
    int slot, id, ownerSet, timeoutSeconds, maxOutputMb;
    int outFd, errFd;                   /* made by siteJobStart, before the reply */
    char outPath[MAXIMUM_INODE_NAME + 64], errPath[MAXIMUM_INODE_NAME + 64];
    unsigned int uid, gid;
    char path[MAXIMUM_INODE_NAME], home[MAXIMUM_INODE_NAME], outputDir[MAXIMUM_INODE_NAME];
    char *user;                         /* the whole name, as in the record: two long names are two users */
    char parameter[130], clientIp[160];
} siteJobStartData;

static siteJobRecord siteJobs[SITE_JOBS_KEPT];
static int siteJobNextId = 1;
static int siteJobsStop = 0;                /* __atomic: written by the control thread, read by the ones of the jobs */
static pthread_mutex_t siteJobsMutex = PTHREAD_MUTEX_INITIALIZER;

int siteCommandFind(ftpDataType *data, const char *name)
{
    for (int i = 0; i < data->ftpParameters.siteCommandCount; i++)
    {
        if (strcmp(data->ftpParameters.siteCommandName[i], name) == 0)
            return i;
    }
    return -1;
}

/* One parameter at most, 128 characters of [A-Za-z0-9._@:/+=-], not starting with - or /, without "..": an argument for the script, never for a shell */
int siteParameterIsValid(const char *parameter)
{
    size_t length = strlen(parameter);

    if (length < 1 || length > 128 || parameter[0] == '-' || parameter[0] == '/' || strstr(parameter, "..") != NULL)
        return 0;

    for (size_t i = 0; i < length; i++)
    {
        char c = parameter[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("._@:/+=-", c) != NULL))
            return 0;
    }
    return 1;
}

static long long siteFileSize(const char *path)
{
    struct stat info;

    return (stat(path, &info) == 0) ? (long long)info.st_size : 0;
}

static void *siteJobThread(void *argument)
{
    signalBlockReloadInThisThread();
    siteJobStartData *job = (siteJobStartData *)argument;
    char outPath[MAXIMUM_INODE_NAME + 64], errPath[MAXIMUM_INODE_NAME + 64], address[200];
    char *arguments[3], *environment[8];
    char environmentJob[40], environmentUser[CLIENT_COMMAND_STRING_SIZE + 16], environmentHome[MAXIMUM_INODE_NAME + 16];
    int outFd = -1, errFd = -1, devNull = -1;
    pid_t child = -1;
    int status = 0, finished = 0, timedOut = 0, killedByStop = 0, state = SITE_JOB_FINISHED, exitCode = 0, signalNumber = 0;
    long maximumDescriptor = sysconf(_SC_OPEN_MAX);
    struct timespec now;
    long long deadline;
    char message[96] = "";

    if (maximumDescriptor < 64 || maximumDescriptor > 1048576)
        maximumDescriptor = 65536;

    snprintf(outPath, sizeof(outPath), "%s", job->outPath);
    snprintf(errPath, sizeof(errPath), "%s", job->errPath);
    outFd = job->outFd;
    errFd = job->errFd;
    devNull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devNull < 0)
    {
        state = SITE_JOB_NOT_STARTED;
        snprintf(message, sizeof(message), "can not open /dev/null: %s", strerror(errno));
        goto record;
    }

    /* the files belong to the user (as the files he uploads); without an owner they are readable by others, or he could not download them */
    if (job->ownerSet)
    {
        if (fchown(outFd, job->uid, job->gid) != 0 || fchown(errFd, job->uid, job->gid) != 0)
        {
            fchmod(outFd, 0644);
            fchmod(errFd, 0644);
        }
    }
    else
    {
        fchmod(outFd, 0644);
        fchmod(errFd, 0644);
    }

    snprintf(environmentJob, sizeof(environmentJob), "UFTP_JOB=%d", job->id);
    snprintf(environmentUser, sizeof(environmentUser), "UFTP_USER=%s", job->user);
    snprintf(environmentHome, sizeof(environmentHome), "UFTP_HOME=%s", job->home);
    snprintf(address, sizeof(address), "UFTP_CLIENT_IP=%s", job->clientIp);
    arguments[0] = job->path;
    arguments[1] = job->parameter[0] != '\0' ? job->parameter : NULL;
    arguments[2] = NULL;
    environment[0] = (char *)"PATH=/usr/bin:/bin"; environment[1] = (char *)"LANG=C"; environment[2] = environmentJob; environment[3] = environmentUser;
    environment[4] = environmentHome; environment[5] = address; environment[6] = NULL;

    child = fork();
    if (child < 0)
    {
        state = SITE_JOB_NOT_STARTED;
        snprintf(message, sizeof(message), "fork: %s", strerror(errno));
        goto record;
    }
    if (child == 0)
    {
        /* only async-signal-safe calls from here to execve */
        struct rlimit limit;
        sigset_t none;

        setsid();
        if (chdir(job->home) != 0)
            _exit(126);
        dup2(devNull, 0);
        dup2(outFd, 1);
        dup2(errFd, 2);
#ifdef SYS_close_range
        if (syscall(SYS_close_range, 3u, ~0u, 0) != 0)
#endif
        {
            for (long fd = 3; fd < maximumDescriptor; fd++)
                close((int)fd);
        }
        limit.rlim_cur = limit.rlim_max = (rlim_t)job->maxOutputMb * 1024 * 1024;
        setrlimit(RLIMIT_FSIZE, &limit);
        for (int sig = 1; sig < 32; sig++)
        {
            if (sig != SIGKILL && sig != SIGSTOP)
                signal(sig, SIG_DFL);
        }
        sigemptyset(&none);
        pthread_sigmask(SIG_SETMASK, &none, NULL);
        execve(job->path, arguments, environment);
        _exit(127);
    }

    clock_gettime(CLOCK_MONOTONIC, &now);
    deadline = (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 + (long long)job->timeoutSeconds * 1000;

    while (!finished)
    {
        pid_t done = waitpid(child, &status, WNOHANG);
        struct timespec pause = {0, 50 * 1000 * 1000};

        if (done == child)
        {
            finished = 1;
            break;
        }
        if (done < 0 && errno != EINTR)
            break;

        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((long long)now.tv_sec * 1000 + now.tv_nsec / 1000000 >= deadline)
            timedOut = 1;
        if (__atomic_load_n(&siteJobsStop, __ATOMIC_ACQUIRE))
            killedByStop = 1;
        if (timedOut || killedByStop)
            break;
        nanosleep(&pause, NULL);
    }

    if (!finished)
    {
        kill(-child, SIGKILL);
        kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
    }
    else
        kill(-child, SIGKILL);                       /* what the script left behind in its group */

    if (timedOut)
    {
        state = SITE_JOB_TIMEOUT;
        snprintf(message, sizeof(message), "killed after %d s", job->timeoutSeconds);
    }
    else if (killedByStop)
    {
        state = SITE_JOB_SIGNALED;
        signalNumber = SIGKILL;
        snprintf(message, sizeof(message), "stopped: the server is stopping");
    }
    else if (WIFEXITED(status))
    {
        exitCode = WEXITSTATUS(status);
    }
    else if (WIFSIGNALED(status))
    {
        state = SITE_JOB_SIGNALED;
        signalNumber = WTERMSIG(status);
    }

record:
    if (outFd >= 0) close(outFd);
    if (errFd >= 0) close(errFd);
    if (devNull >= 0) close(devNull);

    pthread_mutex_lock(&siteJobsMutex);
    {
        siteJobRecord *record = &siteJobs[job->slot];

        record->state = state;
        record->exitCode = exitCode;
        record->signal = signalNumber;
        record->ended = time(NULL);
        record->outSize = (state == SITE_JOB_NOT_STARTED) ? 0 : siteFileSize(outPath);
        record->errSize = (state == SITE_JOB_NOT_STARTED) ? 0 : siteFileSize(errPath);
        snprintf(record->message, sizeof(record->message), "%s", message);
        LOGF("%sSITE job %d (%s %s) of %s ended: state %d, exit %d, signal %d, %lld s, output %lld bytes%s%s", LOG_INFO_PREFIX, record->id, record->command, record->parameter,
             record->user, state, exitCode, signalNumber, (long long)(record->ended - record->started), record->outSize, message[0] != '\0' ? ": " : "", message);
    }
    pthread_mutex_unlock(&siteJobsMutex);
    free(job->user);
    free(job);
    return NULL;
}

int siteJobsRunning(void)
{
    int running = 0;

    pthread_mutex_lock(&siteJobsMutex);
    for (int i = 0; i < SITE_JOBS_KEPT; i++)
    {
        if (siteJobs[i].used && siteJobs[i].state == SITE_JOB_RUNNING)
            running++;
    }
    pthread_mutex_unlock(&siteJobsMutex);
    return running;
}

void siteJobsKillAll(void)
{
    __atomic_store_n(&siteJobsStop, 1, __ATOMIC_RELEASE);
}

int siteJobStart(ftpDataType *data, int socketId, int command, const char *parameter, int *jobId, char *error, size_t errorSize)
{
    clientDataType *client = &data->clients[socketId];
    siteJobStartData *job;
    char *recordUser;
    pthread_t thread;
    int slot = -1, running = 0;

    if (client->login.homePath.text == NULL || client->login.name.text == NULL)
    {
        snprintf(error, errorSize, "550 Not logged in properly");
        return -1;
    }

    pthread_mutex_lock(&siteJobsMutex);
    for (int i = 0; i < SITE_JOBS_KEPT; i++)
    {
        if (siteJobs[i].used && siteJobs[i].state == SITE_JOB_RUNNING)
        {
            running++;
            if (strcmp(siteJobs[i].user, client->login.name.text) == 0)
            {
                snprintf(error, errorSize, "550 You already have a job running (%d)", siteJobs[i].id);
                pthread_mutex_unlock(&siteJobsMutex);
                return -1;
            }
        }
    }
    if (running >= data->ftpParameters.siteCommandMaxParallel)
    {
        snprintf(error, errorSize, "450 Too many jobs running, try again later");
        pthread_mutex_unlock(&siteJobsMutex);
        return -1;
    }

    /* a free place, or the oldest job that has ended */
    for (int i = 0; i < SITE_JOBS_KEPT && slot < 0; i++)
    {
        if (!siteJobs[i].used)
            slot = i;
    }
    if (slot < 0)
    {
        for (int i = 0; i < SITE_JOBS_KEPT; i++)
        {
            if (siteJobs[i].state != SITE_JOB_RUNNING && (slot < 0 || siteJobs[i].id < siteJobs[slot].id))
                slot = i;
        }
    }
    if (slot < 0)
    {
        snprintf(error, errorSize, "450 Too many jobs running, try again later");
        pthread_mutex_unlock(&siteJobsMutex);
        return -1;
    }

    job = (siteJobStartData *)calloc(1, sizeof(*job));
    if (job == NULL)
    {
        snprintf(error, errorSize, "451 No memory");
        pthread_mutex_unlock(&siteJobsMutex);
        return -1;
    }

    job->user = strdup(client->login.name.text);
    recordUser = strdup(client->login.name.text);
    if (job->user == NULL || recordUser == NULL)
    {
        free(job->user);
        free(recordUser);
        free(job);
        snprintf(error, errorSize, "451 No memory");
        pthread_mutex_unlock(&siteJobsMutex);
        return -1;
    }

    job->slot = slot;
    job->id = siteJobNextId++;
    job->ownerSet = client->login.ownerShip.ownerShipSet;
    job->uid = (unsigned int)client->login.ownerShip.uid;
    job->gid = (unsigned int)client->login.ownerShip.gid;
    job->timeoutSeconds = data->ftpParameters.siteCommandTimeoutSeconds;
    job->maxOutputMb = data->ftpParameters.siteCommandMaxOutputMb;
    snprintf(job->path, sizeof(job->path), "%s", data->ftpParameters.siteCommandPath[command]);
    snprintf(job->outputDir, sizeof(job->outputDir), "%s", data->ftpParameters.siteCommandOutputDir[command]);
    snprintf(job->home, sizeof(job->home), "%s", client->login.homePath.text);
    if (job->home[0] != '\0' && job->home[strlen(job->home) - 1] != '/' && strlen(job->home) + 1 < sizeof(job->home))
        strcat(job->home, "/");
    snprintf(job->parameter, sizeof(job->parameter), "%s", parameter);
    snprintf(job->clientIp, sizeof(job->clientIp), "%s", client->clientIpAddress);

    free(siteJobs[slot].user);
    memset(&siteJobs[slot], 0, sizeof(siteJobs[slot]));
    siteJobs[slot].user = recordUser;
    siteJobs[slot].used = 1;
    siteJobs[slot].id = job->id;
    siteJobs[slot].state = SITE_JOB_RUNNING;
    siteJobs[slot].started = time(NULL);
    snprintf(siteJobs[slot].command, sizeof(siteJobs[slot].command), "%s", data->ftpParameters.siteCommandName[command]);
    snprintf(siteJobs[slot].parameter, sizeof(siteJobs[slot].parameter), "%s", parameter);
    job->outFd = job->errFd = -1;
    pthread_mutex_unlock(&siteJobsMutex);

    /* The output files, before the reply (this runs in the thread of a slow command: a disk that does not answer keeps only this client waiting).
       The numbers start from 1 at every start of the server: a pair that is there already, from before, is skipped and never overwritten. */
    {
        const char *directory = job->outputDir[0] != '\0' ? job->outputDir : job->home;
        size_t directoryLength = strlen(directory);
        const char *separator = directoryLength > 0 && directory[directoryLength - 1] == '/' ? "" : "/";
        int tries = 0, failure = 0;

        while (job->outFd < 0 && failure == 0)
        {
            snprintf(job->outPath, sizeof(job->outPath), "%s%suftp-job-%d.out", directory, separator, job->id);
            snprintf(job->errPath, sizeof(job->errPath), "%s%suftp-job-%d.err", directory, separator, job->id);
            job->outFd = open(job->outPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (job->outFd >= 0)
            {
                job->errFd = open(job->errPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (job->errFd < 0)
                {
                    int errorOfErr = errno;

                    close(job->outFd);                   /* made just now by this call (O_EXCL): it goes, no half pair stays */
                    unlink(job->outPath);
                    job->outFd = -1;
                    errno = errorOfErr;
                }
            }
            if (job->outFd >= 0)
                break;
            if (errno != EEXIST || ++tries >= 1000)
            {
                failure = errno != EEXIST ? errno : EEXIST;
                break;
            }
            pthread_mutex_lock(&siteJobsMutex);
            job->id = siteJobNextId++;
            siteJobs[slot].id = job->id;
            pthread_mutex_unlock(&siteJobsMutex);
        }

        if (job->outFd < 0)
        {
            pthread_mutex_lock(&siteJobsMutex);
            free(siteJobs[slot].user);
            memset(&siteJobs[slot], 0, sizeof(siteJobs[slot]));
            pthread_mutex_unlock(&siteJobsMutex);
            free(job->user);
            free(job);
            snprintf(error, errorSize, "451 Can not create the output files: %s", strerror(failure));
            return -1;
        }
    }

    pthread_mutex_lock(&siteJobsMutex);
    snprintf(siteJobs[slot].outName, sizeof(siteJobs[slot].outName), "uftp-job-%d.out", job->id);
    snprintf(siteJobs[slot].errName, sizeof(siteJobs[slot].errName), "uftp-job-%d.err", job->id);
    *jobId = job->id;

    {
        pthread_attr_t attributes;

        pthread_attr_init(&attributes);
        pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&thread, &attributes, siteJobThread, job) != 0)
        {
            free(siteJobs[slot].user);
            memset(&siteJobs[slot], 0, sizeof(siteJobs[slot]));
            close(job->outFd);
            close(job->errFd);
            unlink(job->outPath);
            unlink(job->errPath);
            free(job->user);
            free(job);
            snprintf(error, errorSize, "451 Can not start the job");
            pthread_attr_destroy(&attributes);
            pthread_mutex_unlock(&siteJobsMutex);
            return -1;
        }
        pthread_attr_destroy(&attributes);
    }
    LOGF("%sSITE job %d started: %s %s (user %s)", LOG_INFO_PREFIX, siteJobs[slot].id, siteJobs[slot].command, siteJobs[slot].parameter, siteJobs[slot].user);
    pthread_mutex_unlock(&siteJobsMutex);
    return 0;
}

static void siteJobText(const siteJobRecord *job, char *line, size_t size)
{
    long long seconds = (long long)((job->state == SITE_JOB_RUNNING ? time(NULL) : job->ended) - job->started);

    switch (job->state)
    {
        case SITE_JOB_RUNNING:
            snprintf(line, size, "Job %d %s: running for %lld s", job->id, job->command, seconds);
            break;
        case SITE_JOB_FINISHED:
            snprintf(line, size, "Job %d %s: finished, exit %d, %lld s, output %s (%lld bytes), errors %s (%lld bytes)", job->id, job->command, job->exitCode, seconds,
                     job->outName, job->outSize, job->errName, job->errSize);
            break;
        case SITE_JOB_TIMEOUT:
            snprintf(line, size, "Job %d %s: timeout, %s, output %s (%lld bytes)", job->id, job->command, job->message, job->outName, job->outSize);
            break;
        case SITE_JOB_SIGNALED:
            snprintf(line, size, "Job %d %s: ended by signal %d%s%s, %lld s, output %s (%lld bytes)", job->id, job->command, job->signal,
                     job->message[0] != '\0' ? " - " : "", job->message, seconds, job->outName, job->outSize);
            break;
        default:
            snprintf(line, size, "Job %d %s: not started: %s", job->id, job->command, job->message);
            break;
    }
}

int siteJobDescribe(int jobId, const char *user, char *line, size_t size)
{
    int found = 0;

    pthread_mutex_lock(&siteJobsMutex);
    for (int i = 0; i < SITE_JOBS_KEPT && !found; i++)
    {
        if (siteJobs[i].used && siteJobs[i].id == jobId && strcmp(siteJobs[i].user, user) == 0)
        {
            siteJobText(&siteJobs[i], line, size);
            found = 1;
        }
    }
    pthread_mutex_unlock(&siteJobsMutex);
    return found;
}

int siteJobList(const char *user, char *text, size_t size)
{
    int lines = 0, last = 1 << 30;

    text[0] = '\0';
    pthread_mutex_lock(&siteJobsMutex);
    for (int shown = 0; shown < 10; shown++)
    {
        int best = -1;

        for (int i = 0; i < SITE_JOBS_KEPT; i++)
        {
            if (siteJobs[i].used && siteJobs[i].id < last && strcmp(siteJobs[i].user, user) == 0 && (best < 0 || siteJobs[i].id > siteJobs[best].id))
                best = i;
        }
        if (best < 0)
            break;
        {
            char line[400];
            size_t used = strlen(text);

            siteJobText(&siteJobs[best], line, sizeof(line));
            if (used + strlen(line) + 8 < size)
                snprintf(text + used, size - used, " %s\r\n", line);
        }
        last = siteJobs[best].id;
        lines++;
    }
    pthread_mutex_unlock(&siteJobsMutex);
    return lines;
}

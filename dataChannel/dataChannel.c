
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
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>     
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include <netdb.h>
#include <errno.h>
#include <limits.h>

/* FTP LIBS */
#include "../library/health.h"
#include "library/fileManagement.h"
#include "library/configRead.h"
#include "library/signals.h"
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
#include "dataChannel.h"

static int acceptConnection(cleanUpWorkerArgs *args);
static int processStorAppe(cleanUpWorkerArgs *args);

/* One line of the log of the transfers (XFERLOG_FILE): direction 'i' = received, 'o' = sent. complete = 0: the transfer failed
   after `bytes`. The path is the one the user sees. */
static void recordTransfer(ftpDataType *ftpData, int theSocketId, const char *absolutePath, long long int bytes, char direction, int complete)
{
    char ftpPath[PATH_MAX + 2];
    time_t startedAt = ftpData->clients[theSocketId].workerData.transferStartedAt;

    ftpData->clients[theSocketId].workerData.transferRecorded = 1;
    healthCountTransfer(direction == 'i', complete, bytes);

    if (logTransferLogEnabled() == 0)
        return;

    if (absolutePath == NULL || absoluteToFtpPath(absolutePath, &ftpData->clients[theSocketId].login, ftpPath, sizeof(ftpPath)) != 1)
        snprintf(ftpPath, sizeof(ftpPath), "%s", absolutePath != NULL ? absolutePath : "*");

    logTransferRecord(ftpData->clients[theSocketId].clientIpAddress, bytes, ftpPath, direction,
                      ftpData->clients[theSocketId].login.name.text, complete,
                      startedAt != 0 ? (long long int)(monotonicSeconds() - startedAt) : 0);
}
static int processListNlst(cleanUpWorkerArgs *args);
static int processRetr(cleanUpWorkerArgs *args);
static int openActiveConnection(cleanUpWorkerArgs *args);

/* A worker that is stopped while it has a file to transfer leaves a note, and the control thread writes the log when it has joined it: a thread that
   has been cancelled does as little as it can. */
static void noteInterruptedTransfer(workerDataType *worker)
{
    const char *command = worker->theCommandReceived;

    if (worker->commandReceived == 1 && worker->commandProcessed == 0 && worker->transferRecorded == 0 && command != NULL &&
        (strncasecmp(command, "STOR", 4) == 0 || strncasecmp(command, "APPE", 4) == 0 || strncasecmp(command, "RETR", 4) == 0))
    {
        memcpy(worker->interruptedCommand, command, 4);
        worker->interruptedCommand[4] = '\0';
    }
}

void recordInterruptedTransfer(ftpDataType *ftpData, int theSocketId)
{
    workerDataType *worker = &ftpData->clients[theSocketId].workerData;
    int upload;
    const char *path;

    if (worker->interruptedCommand[0] == '\0')
        return;

    /* the path is of the control thread, which does not change it before it has joined the worker */
    upload = (strncasecmp(worker->interruptedCommand, "RETR", 4) != 0);
    path = upload ? ftpData->clients[theSocketId].fileToStor.text : ftpData->clients[theSocketId].fileToRetr.text;
    LOG_ACCESS(ftpData, theSocketId, "%s %s interrupted after %lld bytes", worker->interruptedCommand, path != NULL ? path : "", worker->transferBytes);
    recordTransfer(ftpData, theSocketId, path, worker->transferBytes, upload ? 'i' : 'o', 0);
    worker->interruptedCommand[0] = '\0';
}

void workerCleanup(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
	int theSocketId = args->socketId;
	int returnCode = 0;

	//my_printf("\nWorker %d cleanup", theSocketId);

    /* The cleanup must run to its end. It is also called when the worker ends on its
       own, and there the thread can still be cancelled: a new PASV arriving while it
       was waiting below cut the cleanup in the middle (no reply sent, worker data not
       reset, the next commands answered out of step). */
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);

    noteInterruptedTransfer(&ftpData->clients[theSocketId].workerData);

    /* From here on no command is given to this worker (giveCommandToDataWorker looks at it with the mutex held): the control
       thread must not write the data of the worker while they are being cleaned. */
    pthread_mutex_lock(&ftpData->clients[theSocketId].conditionMutex);
    ftpData->clients[theSocketId].workerData.socketIsReadyForConnection = 0;
    pthread_mutex_unlock(&ftpData->clients[theSocketId].conditionMutex);

	#ifdef OPENSSL_ENABLED
    /* Close the TLS data channel properly before closing the socket.
       SSL_shutdown() is bidirectional: it used to be called once, on a
       non-blocking socket, ignoring WANT_READ/WANT_WRITE, and
       shutdown(SHUT_RDWR) was called before the second SSL_shutdown(). The
       client could so receive a truncated record and abort the transfer
       ("GnuTLS -9 ... The server did not properly shut down TLS connection",
       e.g. FileZilla). */
    if (ftpData->clients[theSocketId].workerData.dataIsTls == 1)
    {
        SSL *dataSsl = NULL;

        if (ftpData->clients[theSocketId].workerData.passiveModeOn == 1 ||
            ftpData->clients[theSocketId].workerData.activeModeOn == 1)
            dataSsl = ftpData->clients[theSocketId].workerData.serverSsl;

        /* Our close_notify is sent, waiting if the send buffer is full: strict clients
           (FileZilla) need it complete before the connection is closed. The close_notify
           of the client is not waited for: the 226 below would wait with it.
           The control thread may be waiting for this worker (pthread_join), and it
           serves every client: when it has asked the worker to stop there is no wait at
           all, and a wait in progress ends as soon as it asks. */
        if (dataSsl != NULL && ftpData->clients[theSocketId].workerData.stopRequested != 0)
            tlsShutdownBounded(dataSsl, ftpData->clients[theSocketId].workerData.socketConnection, 0, 0, NULL);
        else if (dataSsl != NULL)
            tlsShutdownBounded(dataSsl, ftpData->clients[theSocketId].workerData.socketConnection,
                               TLS_SHUTDOWN_TIMEOUT_MS, 0,
                               &ftpData->clients[theSocketId].workerData.stopRequested);
    }
	#endif

    /* Close only what this worker really opened (-1 = not open). In active mode there
       is no listening socket: closing its reset value used to close descriptor 0, which
       can be the control connection of another client. */
    if (ftpData->clients[theSocketId].workerData.socketConnection >= 0)
    {
        /* Read what the client has already sent (typically its close_notify): closing
           a socket with unread data makes the system send a reset instead of a normal
           close, and a reset can make the client drop data it has not read yet. */
        char unread[4096];
        while (recv(ftpData->clients[theSocketId].workerData.socketConnection, unread, sizeof(unread), MSG_DONTWAIT) > 0)
            ;

        shutdown(ftpData->clients[theSocketId].workerData.socketConnection, SHUT_RDWR);
        returnCode = close(ftpData->clients[theSocketId].workerData.socketConnection);
    }

    if (ftpData->clients[theSocketId].workerData.passiveListeningSocket >= 0)
    {
        shutdown(ftpData->clients[theSocketId].workerData.passiveListeningSocket, SHUT_RDWR);
        returnCode = close(ftpData->clients[theSocketId].workerData.passiveListeningSocket);
    }

    if (ftpData->clients[theSocketId].workerData.commandProcessed)
    {
        returnCode = socketPrintf(ftpData, theSocketId, "s", ftpData->clients[theSocketId].workerData.theCommandResponse);
        ftpData->clients[theSocketId].transferReplyPending = 0;
        if (returnCode <= 0)
        {
            ftpData->clients[theSocketId].closeTheClient = 1;
            my_printf("\n Closing the client 10");
        }
    }
    
    resetWorkerData(ftpData, theSocketId, 0);

    DYNMEM_free(args, &ftpData->clients[theSocketId].workerData.memoryTable);

    /* Free whatever the worker left in its memory table. A LIST/NLST cancelled
       while sending (ABOR, a new PASV/PORT, the client closing) left the whole directory
       listing allocated here, a few MB for a big directory, at every cancellation.
       Nothing in this table outlives the worker: its arguments are freed above, the
       LIST options by resetWorkerData(), STAT uses the client table, and a new
       PASV/EPSV/PORT/EPRT joins this thread before allocating again. */
    if (ftpData->clients[theSocketId].workerData.memoryTable != NULL)
    {
        DYNMEM_dump(ftpData->clients[theSocketId].workerData.memoryTable);
        DYNMEM_freeAll(&ftpData->clients[theSocketId].workerData.memoryTable);
    }

    /* the last thing: after this the control thread joins the thread and uses its data again */
    __atomic_store_n(&ftpData->clients[theSocketId].workerData.threadHasFinished, 1, __ATOMIC_RELEASE);
}

/* What fclose() returned, with its errno */
static int closeStorFile(ftpDataType *ftpData, int theSocketId)
{
    int previousCancelState, returnCode = 0, closeError = 0;
    FILE *file;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
    file = ftpData->clients[theSocketId].workerData.theStorFile;
    ftpData->clients[theSocketId].workerData.theStorFile = NULL;
    if (file != NULL)
    {
        returnCode = fclose(file);
        closeError = errno;
    }
    pthread_setcancelstate(previousCancelState, NULL);
    errno = closeError;
    return returnCode;
}

static int processStorAppe(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
    int theSocketId = args->socketId;
    int returnCode = 0;
    off_t restartPos = ftpData->clients[theSocketId].workerData.transferRestartAtByte;
    FILE *file = NULL;

    const char *filePath = ftpData->clients[theSocketId].fileToStor.text;
    const char *command = ftpData->clients[theSocketId].workerData.theCommandReceived;

    int isAppe = compareStringCaseInsensitive((char *)command, "APPE", strlen("APPE")) == 1;
    int atTheEnd = isAppe && restartPos == 0;       /* RFC 3659 5.3: after REST, APPE does what STOR does */

    ftpData->clients[theSocketId].workerData.transferStartedAt = monotonicSeconds();

    struct stat before;
    int isNewFile = (stat(filePath, &before) != 0);

    /* The stop of the worker (pthread_cancel) must not come while the file is open and not yet in the data of the worker, or while
       it is being closed and still there: the first lost the descriptor, the second closed the file twice. As for a download. */
    int fileCancelState;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &fileCancelState);

    /* UMASK: a new file is made with its permissions, without a moment in which it has more */
    if (isNewFile && restartPos == 0)
        file = FILE_CreateWithMask(filePath, ftpData->clients[theSocketId].login.fileMask, atTheEnd ? "ab" : "wb");

    if (file == NULL)
        file = FILE_OpenToWrite(filePath, atTheEnd ? "ab" : (restartPos > 0 ? "r+b" : "wb"));

    int openError = errno;
    ftpData->clients[theSocketId].workerData.theStorFile = file;
    pthread_setcancelstate(fileCancelState, NULL);

    if (file == NULL) {
        ftpData->clients[theSocketId].workerData.transferRecorded = 1;
        LOG_ACCESS(ftpData, theSocketId, "%s %s failed: %s", isAppe ? "APPE" : "STOR", filePath, strerror(openError));
        returnCode = socketPrintf(ftpData, theSocketId, "s", "553 Unable to write the file\r\n");
        ftpData->clients[theSocketId].transferReplyPending = 0;
        if (returnCode <= 0) {
            ftpData->clients[theSocketId].closeTheClient = 1;
            my_printf("\n Closing the client 6");
            return -1;
        }
        return -1;
    }

    /* A new file belongs to its owner from the beginning: one that is interrupted used to stay with the user of the server, and its owner could not
       write it again. Without a word when it is not possible: the chown at the end of the upload says it. */
    if (isNewFile && ftpData->clients[theSocketId].login.ownerShip.ownerShipSet == 1 &&
        fchown(fileno(file), ftpData->clients[theSocketId].login.ownerShip.uid, ftpData->clients[theSocketId].login.ownerShip.gid) != 0) {
        my_printf("\n the owner of the new file can not be set now");
    }

    /* not at the beginning of the file, over what is there */
    if (restartPos > 0 && fseeko(file, restartPos, SEEK_SET) != 0) {
        LOG_ACCESS(ftpData, theSocketId, "%s %s failed: %s", isAppe ? "APPE" : "STOR", filePath, strerror(errno));
        recordTransfer(ftpData, theSocketId, filePath, 0, 'i', 0);
        (void)closeStorFile(ftpData, theSocketId);
        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "451 Requested action aborted: local error in processing\r\n");
        return -1;
    }

    /* An upload used to end with "226 file stor ok" even when the data connection broke
       (read error) or the file could not be written (disk full, quota, file size limit):
       the client and the log were told that an incomplete file had been stored. */
    /* heap, not stack: see writeRetrFile (the worker is stopped with pthread_cancel; its cleanup frees the table) */
    char *block = (char *) DYNMEM_malloc(TRANSFER_BLOCK_SIZE, &ftpData->clients[theSocketId].workerData.memoryTable, "storBlock");

    if (block == NULL) {
        (void)closeStorFile(ftpData, theSocketId);
        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "451 Requested action aborted: local error in processing\r\n");
        return -1;
    }
    long long int bytesStored = 0;
    int recordPending = 0, recordEnded = 0;
    int useRecords = (ftpData->clients[theSocketId].recordStructure == 1);
    long long int bytesSinceSpaceCheck = 0;
    long long int minimumFreeBytes = (long long int)ftpData->ftpParameters.minimumFreeSpaceMb << 20;
    const char *failure = NULL;
    char failureText[160] = "";

    while (1) {
        int bytesRead = 0;
        errno = 0;

        /* with a speed limit the data is read in slices, and after each one the connection waits for its turn */
        int readSize = TRANSFER_BLOCK_SIZE;
        long long uploadLimitKb = ftpData->clients[theSocketId].login.speedUploadKb;

        if (uploadLimitKb > 0 && throttleSliceSize(uploadLimitKb) < readSize)
            readSize = (int)throttleSliceSize(uploadLimitKb);

        if (ftpData->clients[theSocketId].workerData.dataIsTls != 1) {
            bytesRead = read(ftpData->clients[theSocketId].workerData.socketConnection,
                             block, readSize);
        }
    #ifdef OPENSSL_ENABLED
        else {
            if (ftpData->clients[theSocketId].workerData.passiveModeOn == 1 ||
                ftpData->clients[theSocketId].workerData.activeModeOn == 1) {
                /* The TLS object of the data connection is made by acceptSSLConnection(): if the handshake was never done there is none,
                   and that is a failed read, not a crash. */
                if (ftpData->clients[theSocketId].workerData.serverSsl == NULL) {
                    errno = ENOTCONN;
                    bytesRead = -1;
                } else {
                    ERR_clear_error();
                    bytesRead = SSL_read(ftpData->clients[theSocketId].workerData.serverSsl,
                                         block, readSize);
                }
            }
        }
    #endif

    #ifdef OPENSSL_ENABLED
        /* With TLS a broken connection can also show up as 0. A connection closed
           without the TLS closure alert is the end of the file, as many clients do
           just that; a reset or another system error is a failure. */
        if (bytesRead <= 0 && ftpData->clients[theSocketId].workerData.dataIsTls == 1) {
            int readError = errno;
            SSL *dataSsl = ftpData->clients[theSocketId].workerData.serverSsl;
            int sslError = (dataSsl != NULL) ? SSL_get_error(dataSsl, bytesRead) : SSL_ERROR_SSL;
            unsigned long tlsErrorCode = ERR_peek_last_error();
            int endOfFile = (sslError == SSL_ERROR_ZERO_RETURN);

            /* OpenSSL reports the plain close and the reset as "unexpected EOF" (3.x: SSL_ERROR_SSL with that reason;
               before: SSL_ERROR_SYSCALL with nothing in the queue): only the system error (EPIPE, ECONNRESET...) tells
               one from the other. Anything else, as a record that can not be decrypted, is a failure. */
            if (endOfFile == 0 && readError == 0) {
                if (sslError == SSL_ERROR_SYSCALL && tlsErrorCode == 0)
                    endOfFile = 1;
                #ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
                if (sslError == SSL_ERROR_SSL && ERR_GET_REASON(tlsErrorCode) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
                    endOfFile = 1;
                #endif
            }
            ERR_clear_error();

            if (endOfFile == 1) {
                bytesRead = 0;
            } else {
                errno = (readError != 0) ? readError : EPROTO;
                bytesRead = -1;
            }
        }
    #endif

        if (bytesRead == 0) {
            break;
        } else if (bytesRead > 0) {
            if (uploadLimitKb > 0)
                throttleWait(ftpData, theSocketId, 1, uploadLimitKb, bytesRead);

            if (useRecords) {
                /* STRU R: the markers are taken out, the data is the file */
                bytesRead = recordDecode(block, bytesRead, &recordPending, &recordEnded);
                if (bytesRead < 0) {
                    snprintf(failureText, sizeof(failureText), "invalid record marker");
                    failure = "501 Invalid record marker\r\n";
                    break;
                }
            }

            if (bytesRead > 0 && fwrite(block, bytesRead, 1, file) != 1) {
                snprintf(failureText, sizeof(failureText), "write error: %s", strerror(errno));
                failure = "451 Requested action aborted: local error in processing\r\n";
                break;
            }
            bytesStored += bytesRead;
            ftpData->clients[theSocketId].workerData.transferBytes = bytesStored;

            /* MIN_FREE_SPACE_MB: look at the disk every megabyte, so that an upload that
               has started with enough space can not go on until the disk is full */
            bytesSinceSpaceCheck += bytesRead;
            if (minimumFreeBytes > 0 && bytesSinceSpaceCheck >= (1 << 20)) {
                bytesSinceSpaceCheck = 0;
                if (FILE_FreeSpaceIsBelow(filePath, minimumFreeBytes) == 1) {
                    snprintf(failureText, sizeof(failureText), "the free space of the disk is below MIN_FREE_SPACE_MB (%d MB)",
                             ftpData->ftpParameters.minimumFreeSpaceMb);
                    failure = "452 Insufficient storage space in system.\r\n";
                    break;
                }
            }

            ftpData->clients[theSocketId].lastActivityTimeStamp = monotonicSeconds();

            if (recordEnded) {
                break;      /* end-of-file marker: what follows is not part of the file */
            }
        } else {
            snprintf(failureText, sizeof(failureText), "data connection error: %s", strerror(errno));
            failure = "426 Connection closed; transfer aborted\r\n";
            break;
        }
    }

    DYNMEM_free(block, &ftpData->clients[theSocketId].workerData.memoryTable);

    /* buffered data is written by fclose: a full disk can show up only here */
    if (closeStorFile(ftpData, theSocketId) != 0 && failure == NULL) {
        snprintf(failureText, sizeof(failureText), "write error: %s", strerror(errno));
        failure = "451 Requested action aborted: local error in processing\r\n";
    }

    if (failure != NULL) {
        LOG_ACCESS(ftpData, theSocketId, "%s %s failed after %lld bytes: %s", isAppe ? "APPE" : "STOR", filePath, bytesStored, failureText);
        recordTransfer(ftpData, theSocketId, filePath, bytesStored, 'i', 0);
        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "%s", failure);
        return -1;
    }

    LOG_ACCESS(ftpData, theSocketId, "%s %s: %lld bytes received", isAppe ? "APPE" : "STOR", filePath, bytesStored);
    recordTransfer(ftpData, theSocketId, filePath, bytesStored, 'i', 1);

    if (ftpData->clients[theSocketId].login.ownerShip.ownerShipSet == 1) {
        FILE_doChownFromUidGid(filePath, ftpData->clients[theSocketId].login.ownerShip.uid,
                               ftpData->clients[theSocketId].login.ownerShip.gid);
    }

    ftpData->clients[theSocketId].workerData.commandProcessed = 1;
    snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "226 file stor ok\r\n");

    return 1;
}

/* "The data connection is ready": from now on a transfer command is accepted (see
   giveCommandToDataWorker). It must be set BEFORE the reply of PASV/EPSV is written: a client
   sends STOR/RETR/LIST as soon as it has read the reply, and the control thread, if the worker was not
   yet running again after the write, answered 425 "Use PORT or PASV first" (seen with the control
   connection in TLS, under load). It is set under the mutex that the control thread takes to read it. */
static void dataConnectionIsReady(ftpDataType *ftpData, int theSocketId)
{
    pthread_mutex_lock(&ftpData->clients[theSocketId].conditionMutex);
    ftpData->clients[theSocketId].workerData.socketIsReadyForConnection = 1;
    pthread_mutex_unlock(&ftpData->clients[theSocketId].conditionMutex);
}

static void fixDataProtection(ftpDataType *ftpData, int theSocketId)
{
    pthread_mutex_lock(&ftpData->clients[theSocketId].conditionMutex);
    if (ftpData->clients[theSocketId].workerData.dataIsTls == -1)
        ftpData->clients[theSocketId].workerData.dataIsTls = ftpData->clients[theSocketId].dataChannelIsTls;
    pthread_mutex_unlock(&ftpData->clients[theSocketId].conditionMutex);
}

/* The reply of PASV/EPSV (227, 229) is sent by the worker between these two calls (the one
   of PORT/EPRT by the control thread, see startActiveDataChannel).
   It must not be cut by pthread_cancel (write() is a cancellation point), and replaceDataWorker() must know whether it has been sent. */
static int dataReplyBegin(void)
{
    int previousCancelState;
    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
    return previousCancelState;
}

static void dataReplyEnd(ftpDataType *ftpData, int theSocketId, int replyReturnCode, int previousCancelState)
{
    if (replyReturnCode > 0)
        ftpData->clients[theSocketId].dataReplyPending = 0;

    pthread_setcancelstate(previousCancelState, NULL);
}

static int acceptConnection(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
    int theSocketId = args->socketId;
    int returnCode;

    //Passive data connection mode
    if (ftpData->clients[theSocketId].workerData.passiveModeOn == 1)
    {
        int tries = 30;

        while (tries > 0)
        {
            if (setRandomicPort(ftpData, theSocketId) == 0)
                break;
            ftpData->clients[theSocketId].workerData.passiveListeningSocket = createPassiveSocket(ftpData->clients[theSocketId].workerData.connectionPort, &ftpData->clients[theSocketId].workerData.passiveListeningSocket);

            if (ftpData->clients[theSocketId].workerData.passiveListeningSocket != -1)
            {
                break;
            }
            tries--;
        }

        if (ftpData->clients[theSocketId].workerData.passiveListeningSocket == -1)
        {
            LOG_CLIENT(ftpData, theSocketId, LOG_ERROR_PREFIX, "no free passive port between RANDOM_PORT_START and RANDOM_PORT_END");
            int failedCancelState = dataReplyBegin();
            returnCode = socketPrintf(ftpData, theSocketId, "s", "425 Can't open data connection.\r\n");
            dataReplyEnd(ftpData, theSocketId, returnCode, failedCancelState);
            if (returnCode <= 0)
                markClientForClosing(ftpData, theSocketId, "no passive port available");
            return -1;
        }

        if (ftpData->clients[theSocketId].workerData.socketIsConnected == 0)
        {
            dataConnectionIsReady(ftpData, theSocketId);
            int previousCancelState = dataReplyBegin();

            if (ftpData->clients[theSocketId].workerData.passiveModeOn == 1 && ftpData->clients[theSocketId].workerData.extendedPassiveModeOn == 0)
            {
                if(strnlen(ftpData->ftpParameters.natIpAddress, STRING_SZ_SMALL) > 0) 
                {
                    my_printf("\n Using nat ip: %s", ftpData->ftpParameters.natIpAddress);
                    returnCode = socketPrintf(ftpData, theSocketId, "sssdsds", "227 Entering Passive Mode (", ftpData->ftpParameters.natIpAddress, ",", (ftpData->clients[theSocketId].workerData.connectionPort / 256), ",", (ftpData->clients[theSocketId].workerData.connectionPort % 256), ")\r\n");
                }
                else
                {
                    my_printf("\n Using server ip: %s", ftpData->ftpParameters.natIpAddress);
                    returnCode = socketPrintf(ftpData, theSocketId, "sdsdsdsdsdsds", "227 Entering Passive Mode (", ftpData->clients[theSocketId].serverIpV4AddressInteger[0], ",", ftpData->clients[theSocketId].serverIpV4AddressInteger[1], ",", ftpData->clients[theSocketId].serverIpV4AddressInteger[2], ",", ftpData->clients[theSocketId].serverIpV4AddressInteger[3], ",", (ftpData->clients[theSocketId].workerData.connectionPort / 256), ",", (ftpData->clients[theSocketId].workerData.connectionPort % 256), ")\r\n");
                }
            }
            else if (ftpData->clients[theSocketId].workerData.passiveModeOn == 1 && ftpData->clients[theSocketId].workerData.extendedPassiveModeOn == 1)
            {
                returnCode = socketPrintf(ftpData, theSocketId, "sds", "229 Entering Extended Passive Mode (|||", ftpData->clients[theSocketId].workerData.connectionPort, "|)\r\n");
            }
            else
            {
                returnCode = -1;
                my_printfError("\nUnknown passive state, should be PASV or EPSV");
                LOGF("%sUnknown passive state, should be PASV or EPSV", LOG_ERROR_PREFIX);
            }

            dataReplyEnd(ftpData, theSocketId, returnCode, previousCancelState);

            if (returnCode <= 0)
            {
                ftpData->clients[theSocketId].closeTheClient = 1;
                my_printf("\n Closing the client 2");
                return -1;
            }

            /* Wait for the data connection. RFC 2577: it must come from the host of the
               control connection, otherwise anybody who reaches the passive port first
               (the port is announced in clear text and comes from a small range) gets
               the transfer. Connections from other addresses are closed and the server
               keeps waiting for the client. PASV_PROMISCUOUS = true disables the check. */
            /* The worker is stopped with pthread_cancel (a new PASV, QUIT, a closed connection). accept() is a
               cancellation point: when the cancel arrived just as it returned, the connection was accepted and
               the descriptor lost (a socket in CLOSE-WAIT for ever, one every few minutes under load). So the
               wait is a poll(), where the worker holds nothing and can be stopped, and the accept() on the
               listening socket (non blocking) is done with the cancellation disabled until the descriptor is
               stored, where the cleanup of the worker closes it. */
            fcntl(ftpData->clients[theSocketId].workerData.passiveListeningSocket, F_SETFL,
                  fcntl(ftpData->clients[theSocketId].workerData.passiveListeningSocket, F_GETFL, 0) | O_NONBLOCK);

            while (1)
            {
                struct sockaddr_storage peerAddress;
                socklen_t peerAddressLength = sizeof(peerAddress);
                struct pollfd waiting;
                int previousAcceptCancelState;
                int dataSocket;
                int fromTheClient;

                waiting.fd = ftpData->clients[theSocketId].workerData.passiveListeningSocket;
                waiting.events = POLLIN;
                waiting.revents = 0;

                if (poll(&waiting, 1, -1) < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    ftpData->clients[theSocketId].workerData.socketConnection = -1;
                    break;
                }

                pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousAcceptCancelState);
                dataSocket = accept(ftpData->clients[theSocketId].workerData.passiveListeningSocket, (struct sockaddr *)&peerAddress, &peerAddressLength);

                if (dataSocket == -1)
                {
                    int acceptError = errno;
                    pthread_setcancelstate(previousAcceptCancelState, NULL);

                    /* the connection went away between the poll and the accept: wait for another */
                    if (acceptError == EAGAIN || acceptError == EWOULDBLOCK || acceptError == ECONNABORTED || acceptError == EINTR)
                    {
                        continue;
                    }
                    ftpData->clients[theSocketId].workerData.socketConnection = -1;
                    break;
                }

                /* some systems give the accepted socket the non blocking flag of the listening one */
                fcntl(dataSocket, F_SETFL, fcntl(dataSocket, F_GETFL, 0) & ~O_NONBLOCK);

                fromTheClient = (ftpData->ftpParameters.pasvPromiscuous == 1 ||
                                 isPeerFromAddress((struct sockaddr *)&peerAddress, ftpData->clients[theSocketId].clientIpAddress) == 1);

                if (fromTheClient)
                {
                    ftpData->clients[theSocketId].workerData.socketConnection = dataSocket;
                    pthread_setcancelstate(previousAcceptCancelState, NULL);
                    break;
                }

                close(dataSocket);
                pthread_setcancelstate(previousAcceptCancelState, NULL);
                LOGF("%sPassive data connection from another address refused (client %s)", LOG_SECURITY_PREFIX, ftpData->clients[theSocketId].clientIpAddress);
            }

            if (ftpData->clients[theSocketId].workerData.socketConnection != -1)
            {
                ftpData->clients[theSocketId].workerData.socketIsConnected = 1;
                __atomic_store_n(&ftpData->clients[theSocketId].dataConnectionOpened, 1, __ATOMIC_RELEASE);
                fixDataProtection(ftpData, theSocketId);
                #ifdef OPENSSL_ENABLED
                if (ftpData->clients[theSocketId].workerData.dataIsTls == 1)
                {
                    if (acceptSSLConnection(theSocketId, ftpData) < 0)
                    {
                        my_printf("\nSSL_Accept failed");
                        return -1;
                    }
                }
                #endif
            }
            else
            {
                LOG_CLIENT(ftpData, theSocketId, LOG_ERROR_PREFIX, "passive data connection: accept failed: %s", strerror(errno));
                markClientForClosing(ftpData, theSocketId, "passive data connection failed");
                my_printf("\n Closing the client 3");
                return -1;
            }
        }
        else
            my_printf("\n Socket already connected");
    }

  return 1;
}

/* Active mode (PORT, EPRT): the connection to the client is opened when the transfer command has arrived (RFC 959 section 3.2: the
   client must listen before that command, not before PORT). It used to be opened by PORT, which was answered 425 when nobody was
   listening yet. Returns 1, or -1 when there is no connection: the final reply of the command is the one of the cleanup. */
static int openActiveConnection(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
    int theSocketId = args->socketId;
    workerDataType *worker = &ftpData->clients[theSocketId].workerData;

    /* for QUIT (transferIsInProgress): the attempt has its own limit of time */
    __atomic_store_n(&ftpData->clients[theSocketId].dataConnectionOpened, 1, __ATOMIC_RELEASE);

    if (worker->addressType == 1)
        worker->socketConnection = createActiveSocket(worker->connectionPort, worker->activeIpAddress, &worker->socketConnection);
    #ifdef IPV6_ENABLED
    else if (worker->addressType == 2)
        worker->socketConnection = createActiveSocketV6(worker->connectionPort, worker->activeIpAddress, &worker->socketConnection);
    #endif

    if (worker->socketConnection < 0)
    {
        /* The client announced a port where nobody listens, or that is not reachable: its doing, not a problem of the server.
           RFC 959: 425 after the 150, and the session goes on (the client can send another PORT). */
        int connectError = errno;
        const char *command = worker->theCommandReceived;

        LOG_CLIENT(ftpData, theSocketId, LOG_DEBUG_PREFIX, "active data connection to %s port %d failed: %s",
                   worker->activeIpAddress, worker->connectionPort, strerror(connectError));

        if (strncasecmp(command, "RETR", 4) == 0)
        {
            LOG_ACCESS(ftpData, theSocketId, "RETR %s failed: can not open the data connection: %s", ftpData->clients[theSocketId].fileToRetr.text, strerror(connectError));
            recordTransfer(ftpData, theSocketId, ftpData->clients[theSocketId].fileToRetr.text, 0, 'o', 0);
        }
        else if (strncasecmp(command, "STOR", 4) == 0 || strncasecmp(command, "APPE", 4) == 0)
        {
            LOG_ACCESS(ftpData, theSocketId, "%.4s %s failed: can not open the data connection: %s", command, ftpData->clients[theSocketId].fileToStor.text, strerror(connectError));
            recordTransfer(ftpData, theSocketId, ftpData->clients[theSocketId].fileToStor.text, 0, 'i', 0);
        }
        else
        {
            LOG_ACCESS(ftpData, theSocketId, "%.4s failed: can not open the data connection: %s", command, strerror(connectError));
        }

        snprintf(worker->theCommandResponse, STRING_SZ_SMALL, "425 Can't open data connection.\r\n");
        worker->commandProcessed = 1;
        return -1;
    }

    worker->socketIsConnected = 1;

    #ifdef OPENSSL_ENABLED
    /* RFC 4217 section 7: the server is the TLS server on the data connection also when it is the one that opens the TCP connection. */
    if (worker->dataIsTls == 1 && acceptSSLConnection(theSocketId, ftpData) < 0)
        return -1;
    #endif

    return 1;
}

static int processRetr(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
	int theSocketId = args->socketId;
    long long int writenSize = 0, writeReturn = 0;

    ftpData->clients[theSocketId].workerData.transferStartedAt = monotonicSeconds();
    ftpData->clients[theSocketId].workerData.transferBytes = 0;

    my_printf("\n ftpData->clients[theSocketId].workerData.transferRestartAtByte = %lld", ftpData->clients[theSocketId].workerData.transferRestartAtByte);

    writenSize = writeRetrFile(ftpData, theSocketId, ftpData->clients[theSocketId].workerData.transferRestartAtByte, ftpData->clients[theSocketId].workerData.theStorFile);

    if (writenSize == RETR_TRANSFER_FAILED)
    {
        /* the file was being sent and the data connection failed: it used to be
           answered "550 unable to open the file for reading" */
        LOG_ACCESS(ftpData, theSocketId, "RETR %s failed: data connection error: %s", ftpData->clients[theSocketId].fileToRetr.text, strerror(errno));
        recordTransfer(ftpData, theSocketId, ftpData->clients[theSocketId].fileToRetr.text, ftpData->clients[theSocketId].workerData.transferBytes, 'o', 0);
        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "426 Connection closed; transfer aborted\r\n");
        return -1;
    }

    if (writenSize <= -1)
    {
        ftpData->clients[theSocketId].workerData.transferRecorded = 1;
        LOG_ACCESS(ftpData, theSocketId, "RETR %s failed", ftpData->clients[theSocketId].fileToRetr.text);
        writeReturn = socketPrintf(ftpData, theSocketId, "s", "550 unable to open the file for reading\r\n");
        ftpData->clients[theSocketId].transferReplyPending = 0;

        if (writeReturn <= 0)
        {
        ftpData->clients[theSocketId].closeTheClient = 1;
        my_printf("\n Closing the client 12");
        return -1;
        }

        return -1;
    }

    LOG_ACCESS(ftpData, theSocketId, "RETR %s: %lld bytes sent", ftpData->clients[theSocketId].fileToRetr.text, writenSize);
    recordTransfer(ftpData, theSocketId, ftpData->clients[theSocketId].fileToRetr.text, writenSize, 'o', 1);
    ftpData->clients[theSocketId].workerData.commandProcessed = 1;
    snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "226-File successfully transferred\r\n226 done\r\n");

    return 1;
}

/* A listing fails only when it can not be written on the data connection: closed by the client (a cancelled listing) or too slow.
   As for RETR (RFC 959): 426, and the session goes on. It used to be closed. */
static int listingFailed(ftpDataType *ftpData, int theSocketId)
{
    LOG_ACCESS(ftpData, theSocketId, "%.4s failed: data connection error", ftpData->clients[theSocketId].workerData.theCommandReceived);
    ftpData->clients[theSocketId].workerData.commandProcessed = 1;
    snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "426 Connection closed; transfer aborted\r\n");
    return -1;
}

static int processListNlst(cleanUpWorkerArgs *args)
{
    ftpDataType *ftpData = args->ftpData;
	int theSocketId = args->socketId;
	int returnCode = 0;

    int theFiles = 0, theCommandType = 0;
    const char *nameAsTyped = "";

    if (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "MLSD", strlen("MLSD")) == 1)
    {
        /* RFC 3659: machine readable listing, with the facts the client chose with OPTS MLST */
        if (FTP_WriteMlsdToSocket(ftpData, theSocketId, ftpData->clients[theSocketId].listPath.text,
                                  ftpData->clients[theSocketId].mlstFacts, &theFiles,
                                  &ftpData->clients[theSocketId].workerData.memoryTable) <= 0)
        {
            return listingFailed(ftpData, theSocketId);
        }

        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "226 %d matches total\r\n", theFiles);
        return 1;
    }

    if (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "LIST", strlen("LIST")) == 1)
        theCommandType = COMMAND_TYPE_LIST;
    else if (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "NLST", strlen("NLST")) == 1)
    {
        theCommandType = COMMAND_TYPE_NLST;
        nameAsTyped = getFtpCommandArg("NLST", ftpData->clients[theSocketId].workerData.theCommandReceived, 1);
    }

    /* listPath and the options are not touched by the control thread while this worker
       has a command (dataWorkerHasCommand() in ftpCommandElaborate.c) */
    returnCode = writeListDataInfoToSocket(ftpData, theSocketId,
                                           ftpData->clients[theSocketId].listPath.text, nameAsTyped,
                                           ftpData->clients[theSocketId].workerData.ftpCommand.commandOps.text,
                                           &theFiles, theCommandType, &ftpData->clients[theSocketId].workerData.memoryTable);
    if (returnCode <= 0)
    {
        return listingFailed(ftpData, theSocketId);
    }

    ftpData->clients[theSocketId].workerData.commandProcessed = 1;
    snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL, "226 %d matches total\r\n", theFiles);

    return 1;
}

void *connectionWorkerHandle(cleanUpWorkerArgs *args)
{
  signalBlockReloadInThisThread();
  ftpDataType *ftpData = args->ftpData;
  int theSocketId = args->socketId;

  // Enable cancellation for this thread
  pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
  pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);

  pthread_cleanup_push((void (*)(void *))workerCleanup,  args);
  /* threadIsAlive and threadHasBeenCreated are set by startDataWorker() before the
     thread is created, see library/serverHelpers.c */

  my_printf("\n -----------------  WORKER CREATED --------------!");

  // deal with connections (in active mode there is none until the transfer command arrives)
  if (ftpData->clients[theSocketId].workerData.activeModeOn != 1 && acceptConnection(args) != 1)
  {
    my_printf("\n Connection error on the worker, exit from thread.");
    goto data_channel_exit;
  }

 //Endless loop ftp process

  while (1)
  {

    if (ftpData->clients[theSocketId].workerData.socketIsConnected > 0 || ftpData->clients[theSocketId].workerData.activeModeOn == 1)
    {
    	my_printf("\nWorker %d is waiting for commands!", theSocketId);
        //Conditional lock on tconditionVariablehread actions
        pthread_mutex_lock(&ftpData->clients[theSocketId].conditionMutex);

        /* pthread_cond_wait is a cancellation point and a cancelled thread owns the
           mutex again when its cleanup handlers run: without this handler the mutex
           stays locked forever and the next PASV/PORT of the client, or its
           disconnection, blocks the whole server. */
        pthread_cleanup_push((void (*)(void *))pthread_mutex_unlock, &ftpData->clients[theSocketId].conditionMutex);
        while (ftpData->clients[theSocketId].workerData.commandReceived == 0)
        {
            pthread_cond_wait(&ftpData->clients[theSocketId].conditionVariable, &ftpData->clients[theSocketId].conditionMutex);
        }
        pthread_cleanup_pop(1);

        if (ftpData->clients[theSocketId].workerData.activeModeOn == 1 && openActiveConnection(args) != 1)
        {
            my_printf("\nWorker %d: no active data connection!", theSocketId);
            break;
        }

        if (ftpData->clients[theSocketId].workerData.commandReceived == 1 &&
            (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "STOR", strlen("STOR")) == 1 || 
            compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "APPE", strlen("APPE")) == 1) &&
            ftpData->clients[theSocketId].fileToStor.textLen > 0)
        {
            if (processStorAppe(args) != 1)
            {
                my_printf("\nWorker %d errors on STOR APPE!", theSocketId);
            }
            break;
        }
        else if (ftpData->clients[theSocketId].workerData.commandReceived == 1 &&
               (  (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "LIST", strlen("LIST")) == 1)
               || (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "NLST", strlen("NLST")) == 1)
               || (compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "MLSD", strlen("MLSD")) == 1)))
        {
            if (processListNlst(args) != 1)
            {
                my_printf("\nWorker %d errors on LIST NLST!", theSocketId);
            }
            break;
        }
        else if (ftpData->clients[theSocketId].workerData.commandReceived == 1 &&
                 compareStringCaseInsensitive(ftpData->clients[theSocketId].workerData.theCommandReceived, "RETR", strlen("RETR")) == 1)
        {
            if (processRetr(args) != 1)
            {
                my_printf("\nWorker %d errors on RETR!", theSocketId);
            }
            break;
        }
      break;
    }
    else
    {
        break;
    }
  }

  data_channel_exit:
  pthread_cleanup_pop(1);
  pthread_exit((void *)1);
}

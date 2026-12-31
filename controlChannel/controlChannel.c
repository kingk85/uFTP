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
#include <netdb.h>
#include <errno.h>

/* FTP LIBS */
#include "library/fileManagement.h"
#include "library/configRead.h"
#include "library/signals.h"
#include "library/openSsl.h"
#include "library/connection.h"
#include "library/dynamicMemory.h"
#include "library/errorHandling.h"
#include "library/daemon.h"
#include "library/log.h"
#include "library/serverHelpers.h"

#include "ftpServer.h"
#include "ftpData.h"
#include "ftpCommandsElaborate.h"
#include "debugHelper.h"
#include "controlChannel.h"

/* Private function definition */
static int processCommand(int processingElement, ftpDataType *ftpData);
static int isCommandByte(struct clientData *client, unsigned char byte);
static void memoryDebug(ftpDataType *ftpData);
static int isTransferCommand(int processingElement, ftpDataType *ftpData);

/* Telnet (RFC 854) on the control connection. RFC 959 section 4.1.3 and RFC 1123 section
   4.1.2.12: a client aborts a transfer with IAC IP IAC DM (the Telnet synch) followed by
   ABOR, and a Telnet client may negotiate options. Those bytes are not part of the command.

   Only the bytes before the first character of a line are looked at: a 0xFF inside a
   command (a file name in latin-1) is left as it is. The state is kept in the client
   because a sequence can arrive in two reads. */
enum { TELNET_DATA = 0, TELNET_IAC, TELNET_OPTION, TELNET_SUBNEGOTIATION, TELNET_SUBNEGOTIATION_IAC };

#define TELNET_IAC_BYTE 255
#define TELNET_SB 250
#define TELNET_SE 240
#define TELNET_WILL 251
#define TELNET_DONT 254

/* 1 if the byte belongs to the command, 0 if it is a Telnet byte to be skipped */
static int isCommandByte(struct clientData *client, unsigned char byte)
{
    if (client->commandIndex != 0 && client->telnetState == TELNET_DATA)
        return 1;

    switch (client->telnetState)
    {
        case TELNET_IAC:
            if (byte == TELNET_IAC_BYTE)                      /* IAC IAC: the byte 255 as data */
            {
                client->telnetState = TELNET_DATA;
                return 1;
            }
            if (byte >= TELNET_WILL && byte <= TELNET_DONT)   /* WILL WONT DO DONT <option> */
                client->telnetState = TELNET_OPTION;
            else if (byte == TELNET_SB)                       /* subnegotiation until IAC SE */
                client->telnetState = TELNET_SUBNEGOTIATION;
            else                                              /* NOP, DM, IP, AO...: one byte */
                client->telnetState = TELNET_DATA;
            return 0;

        case TELNET_OPTION:
            client->telnetState = TELNET_DATA;
            return 0;

        case TELNET_SUBNEGOTIATION:
            if (byte == TELNET_IAC_BYTE)
                client->telnetState = TELNET_SUBNEGOTIATION_IAC;
            return 0;

        case TELNET_SUBNEGOTIATION_IAC:
            client->telnetState = (byte == TELNET_SE) ? TELNET_DATA : TELNET_SUBNEGOTIATION;
            return 0;

        default:                                              /* TELNET_DATA at the start of a line */
            if (byte == TELNET_IAC_BYTE)
            {
                client->telnetState = TELNET_IAC;
                return 0;
            }
            return 1;
    }
}

static void forgetRename(clientDataType *client)
{
    cleanDynamicStringDataType(&client->renameFromFile, 0, &client->memoryTable);
    cleanDynamicStringDataType(&client->renameFromFileWd, 0, &client->memoryTable);
}

/* What a command that ended means for the client: the answer of an unknown command, the activity time, a failed write. */
static void commandIsFinished(ftpDataType *ftpData, int sock, int commandProcessStatus)
{
    if (commandProcessStatus == FTP_COMMAND_NOT_RECONIZED)
    {
        int returnCode = socketPrintf(ftpData, sock, "s", "500 Unknown command\r\n");
        if (returnCode < 0)
        {
            ftpData->clients[sock].closeTheClient = 1;
        }
        LOGF("%sCommand not supported", LOG_DEBUG_PREFIX);
    }
    else if (commandProcessStatus == FTP_COMMAND_PROCESSED)
    {
        ftpData->clients[sock].lastActivityTimeStamp = monotonicSeconds();
    }
    else if (commandProcessStatus == FTP_COMMAND_PROCESSED_WRITE_ERROR)
    {
        ftpData->clients[sock].closeTheClient = 1;
        my_printf("\n Write error WARNING!");
    }
}

/* What came in clear text after AUTH TLS, before the handshake, is thrown away: anybody on the network can add it to the packet of
   the client, and it used to be run (a login put there was still valid in the TLS session). 1 if the last command started TLS. */
static int tlsHasStarted(ftpDataType *ftpData, int sock, int wasClear, int bytesLeft)
{
    clientDataType *client = &ftpData->clients[sock];

    if (wasClear == 0 || (client->tlsIsNegotiating == 0 && client->tlsIsEnabled == 0))
        return 0;

    if (bytesLeft > 0)
        LOG_CLIENT(ftpData, sock, LOG_SECURITY_PREFIX, "%d bytes in clear text after AUTH TLS thrown away", bytesLeft);
    client->telnetState = 0;
    return 1;
}

/* The bytes that a client has sent: split in commands, each one processed. When a command goes to a thread of its own (FTP_COMMAND_DEFERRED) the
   bytes after it are kept (pendingInput) and processed when it ends, so that the commands of a client stay in order. */
static void consumeClientBytes(ftpDataType *ftpData, int sock, const char *bytes, int length)
{
    int i = 0;
    int commandProcessStatus = 0;
    clientDataType *client = &ftpData->clients[sock];

    for (i = 0; i < length; i++)
    {
        /* A reply could not be written (the client does not read): the client is going to be closed,
           and every command of the same buffer that followed waited again for the write, up to the
           timeout each, with the whole server stopped (a client that sends HELP a few hundred times
           and reads nothing stopped it for about a minute). Nothing is run after QUIT, also when it
           waits for the end of a transfer. */
        if (client->closeTheClient == 1 || client->quitRequested == 1)
        {
            break;
        }

        if (isCommandByte(client, (unsigned char)bytes[i]) == 0)
        {
            continue;
        }

        /* the rest of a line that was too long is not a command */
        if (client->discardLine == 1)
        {
            if (bytes[i] == '\n')
            {
                client->discardLine = 0;
            }
            continue;
        }

        if (client->commandIndex < CLIENT_COMMAND_STRING_SIZE)
        {
            if (bytes[i] != '\r' && bytes[i] != '\n')
            {
                client->theCommandReceived[client->commandIndex++] = bytes[i];
            }

            if (bytes[i] == '\n')
            {
                int wasClear = (client->tlsIsEnabled == 0);

                client->socketCommandReceived = 1;
                commandProcessStatus = processCommand(sock, ftpData);

                if (commandProcessStatus == FTP_COMMAND_DEFERRED)
                {
                    int rest = length - (i + 1);

                    if (rest > 0)
                    {
                        char *kept = (char *)malloc((size_t)client->pendingInputLength + (size_t)rest);

                        if (kept == NULL)
                        {
                            client->closeTheClient = 1;
                        }
                        else
                        {
                            if (client->pendingInputLength > 0)
                                memcpy(kept, client->pendingInput, (size_t)client->pendingInputLength);
                            memcpy(kept + client->pendingInputLength, bytes + i + 1, (size_t)rest);
                            free(client->pendingInput);
                            client->pendingInput = kept;
                            client->pendingInputLength += rest;
                        }
                    }
                    return;
                }

                commandIsFinished(ftpData, sock, commandProcessStatus);

                if (tlsHasStarted(ftpData, sock, wasClear, length - (i + 1)) == 1)
                    return;
            }
        }
        else
        {
            //Command overflow can't be processed
            int returnCode;
            client->commandIndex = 0;
            forgetRename(client);
            client->discardLine = (bytes[i] != '\n');
            memset(client->theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
            returnCode = socketPrintf(ftpData, sock, "s", "500 Unknown command\r\n");
            if (returnCode <= 0)
            {
                client->closeTheClient = 1;
            }
            my_printf("\n Command too long, the line is thrown away.");
        }
    }
}

/* What the client sent after a command that was put aside, now that it has ended (it can put another one aside) */
static void processPendingInput(ftpDataType *ftpData, int sock)
{
    clientDataType *client = &ftpData->clients[sock];
    char *pending = client->pendingInput;
    int pendingLength = client->pendingInputLength;

    client->pendingInput = NULL;
    client->pendingInputLength = 0;

    if (pending != NULL)
    {
        if (client->closeTheClient == 0)
            consumeClientBytes(ftpData, sock, pending, pendingLength);
        free(pending);
    }
}

/* The thread of a slow command has ended: the control thread finishes the command as if it had just run it, gives the client its input again
   and processes what the client sent meanwhile (which can start another slow command). */
static void completeSlowJob(ftpDataType *ftpData, int sock)
{
    clientDataType *client = &ftpData->clients[sock];
    int status, kind = client->jobKind;
    joinSlowJob(ftpData, sock);
    status = client->jobResult;

    if (kind == SLOW_JOB_PAM)
    {
        /* PASS runs again, now with the answer of PAM */
        client->pamStage = 2;
        status = parseCommandPass(ftpData, sock);
        client->pamStage = 0;
    }
    else if (kind == SLOW_JOB_HOOK)
    {
        /* the same with the answer of the authentication hook */
        client->hookStage = 2;
        status = parseCommandPass(ftpData, sock);
        client->hookStage = 0;
    }
    else if (kind == SLOW_JOB_PASSWORD)
    {
        /* the same with the answer of the check of the password */
        client->passwordStage = 2;
        status = parseCommandPass(ftpData, sock);
        client->passwordStage = 0;
    }

    /* PASS goes on with another check (PAM, then the hook, then the password) in its own thread: the command stays where it is. It used to be
       cleared here, and a user that the hook accepted after PAM had refused it was answered 530. */
    if (status == FTP_COMMAND_DEFERRED)
        return;

    client->commandIndex = 0;
    memset(client->theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
    client->lastActivityTimeStamp = monotonicSeconds();
    fdResume(ftpData, sock);

    commandIsFinished(ftpData, sock, status);
    processPendingInput(ftpData, sock);
}

/* The data worker that a command was waiting for has ended: the command, still in theCommandReceived, is run again from its beginning
   (it had done nothing yet, see replaceDataWorker), then what the client sent meanwhile. */
static void resumeCommand(ftpDataType *ftpData, int sock)
{
    int status;
    int wasClear = (ftpData->clients[sock].tlsIsEnabled == 0);

    fdResume(ftpData, sock);
    ftpData->clients[sock].resumedCommand = 1;
    dataWorkerIsNotAwaited(ftpData, sock);
    status = processCommand(sock, ftpData);
    ftpData->clients[sock].resumedCommand = 0;

    /* not expected: the worker has been joined, there is no other to wait for; a slow command can follow */
    if (status == FTP_COMMAND_DEFERRED)
        return;

    commandIsFinished(ftpData, sock, status);

    if (tlsHasStarted(ftpData, sock, wasClear, ftpData->clients[sock].pendingInputLength) == 1)
    {
        free(ftpData->clients[sock].pendingInput);
        ftpData->clients[sock].pendingInput = NULL;
        ftpData->clients[sock].pendingInputLength = 0;
        return;
    }

    processPendingInput(ftpData, sock);
}

void evaluateControlChannel(ftpDataType *ftpData)
{
    //Update watchdog timer
   	updateWatchDogTime(monotonicSeconds());

    //debug memory usage
    memoryDebug(ftpData);

    /* waits for socket activity */
    waitForClientEvents(ftpData);

    /* Timeouts must be checked regardless of socket activity: checking them only
       when select() times out lets a single busy client prevent every other idle
       client from ever being disconnected. Run the check at most once per second. */
    static time_t lastTimeoutCheck = 0;
    time_t now = time(NULL);
    if (now != lastTimeoutCheck)
    {
        lastTimeoutCheck = now;
        checkClientConnectionTimeout(ftpData);
        flushLoginWrongTriesData(ftpData);
        logFlushRepeated();
    }

    /*Main loop handle client commands */
    for (int processingSock = 0; processingSock < ftpData->ftpParameters.maxClients; processingSock++)
    {
        /* close the connection if quit flag has been set */
        if (ftpData->clients[processingSock].closeTheClient == 1)
        {
            /* not while a thread of the client is running: it would have to be waited for, with every client */
            (void)closeClientIfPossible(ftpData, processingSock);
            continue;
        }

        /* Check if there are client pending connections, accept the connection if possible otherwise reject */  
        if (evaluateClientSocketConnection(ftpData) == 1)
        {
            /* one for each turn, and the clients are served in the same turn: they used to wait until there was nobody to accept */
            ftpData->connectionData.mainSocketReady = 0;
        }

        /* no data to check client is not connected, continue to check other clients */
        if (isClientConnected(ftpData, processingSock) == 0) 
        {
            /* socket is not conneted */
            continue;
        }

        /* QUIT during a transfer (RFC 959 4.1.1): the 221 and the end of the connection come after the reply of the transfer. The socket is
           still read meanwhile, below: a client that goes away stops its transfer. */
        if (ftpData->clients[processingSock].quitRequested == 1 && transferIsInProgress(ftpData, processingSock) == 0)
        {
            answerQuit(ftpData, processingSock);
            continue;
        }

        /* a command waits for the end of the data worker: this client is not read until it has ended */
        if (ftpData->clients[processingSock].waitingForWorker == 1)
        {
            if (dataWorkerHasEnded(ftpData, processingSock, 0) == 1)
                resumeCommand(ftpData, processingSock);
            continue;
        }

        /* a slow command is running in its own thread: this client is not read until it has ended */
        if (ftpData->clients[processingSock].jobRunning == 1)
        {
            if (__atomic_load_n(&ftpData->clients[processingSock].jobFinished, __ATOMIC_ACQUIRE) == 1)
                completeSlowJob(ftpData, processingSock);
            continue;
        }

        if (ftpData->clients[processingSock].socketEventReady == 1)
        {

        #ifdef OPENSSL_ENABLED
            if (ftpData->clients[processingSock].tlsIsNegotiating == 1)
            {
                /* SSL_get_error() looks at the errors of the thread: one left by another client would be taken for one of this */
                ERR_clear_error();
                int returnCode = SSL_accept(ftpData->clients[processingSock].ssl);

                if (returnCode <= 0)
                {
                    //my_printf("\nSSL NOT YET ACCEPTED: %d", returnCode);
                    ftpData->clients[processingSock].tlsIsEnabled = 0;
                    ftpData->clients[processingSock].tlsIsNegotiating = 1;

                    /* Only WANT_READ/WANT_WRITE mean the handshake is still in progress.
                       Any other error (EOF, SSL_ERROR_SYSCALL, protocol error) is fatal:
                       keeping the client would make the wait return immediately forever
                       on the readable-at-EOF socket and spin the CPU. */
                    int sslError = SSL_get_error(ftpData->clients[processingSock].ssl, returnCode);
                    if (sslError != SSL_ERROR_WANT_READ && sslError != SSL_ERROR_WANT_WRITE)
                    {
                        ftpData->clients[processingSock].tlsIsNegotiating = 0;
                        logTlsHandshakeFailure(ftpData, processingSock, sslError);
                        markClientForClosing(ftpData, processingSock, "TLS handshake failed");
                    }
                    else if ( (monotonicSeconds() - ftpData->clients[processingSock].tlsNegotiatingTimeStart) > TLS_NEGOTIATING_TIMEOUT )
                    {
                        markClientForClosing(ftpData, processingSock, "TLS handshake not completed in time");
                        //my_printf("\nTLS timeout closing the client time:%lld, start time: %lld..", monotonicSeconds(), ftpData->clients[processingSock].tlsNegotiatingTimeStart);
                    }
                }
                else
                {
                    //my_printf("\nSSL ACCEPTED");
                    ftpData->clients[processingSock].tlsIsEnabled = 1;
                    ftpData->clients[processingSock].tlsIsNegotiating = 0;
                    LOG_ACCESS(ftpData, processingSock, "TLS established (%s)", SSL_get_version(ftpData->clients[processingSock].ssl));
                }

                continue;
            }
        #endif

        #ifdef OPENSSL_ENABLED
        /* After CCC: read the TLS closure alert of the client (RFC 4217 12.3) before
           reading clear text. A TLS record starts with a content type byte 0x14-0x17;
           anything else means the client went on in clear text without closing TLS.
           The first byte is looked at only until the record has started to be read
           (CCC_SHUTDOWN_READING): the rest of a record that arrives in more than one
           TCP segment does not start with a content type byte. */
        if (ftpData->clients[processingSock].cccShutdownPending != CCC_SHUTDOWN_DONE)
        {
            unsigned char firstByte = 0;
            ssize_t peeked = 1;

            if (ftpData->clients[processingSock].cccShutdownPending == CCC_SHUTDOWN_WAITING)
            {
                peeked = recv(ftpData->clients[processingSock].socketDescriptor, &firstByte, 1, MSG_PEEK);
            }

            if (ftpData->clients[processingSock].cccShutdownPending == CCC_SHUTDOWN_READING ||
                (peeked == 1 && firstByte >= 0x14 && firstByte <= 0x17))
            {
                pthread_mutex_lock(&ftpData->clients[processingSock].writeMutex);
                ERR_clear_error();
                int shutdownReturn = SSL_shutdown(ftpData->clients[processingSock].ssl);
                int shutdownError = (shutdownReturn < 0) ? SSL_get_error(ftpData->clients[processingSock].ssl, shutdownReturn) : SSL_ERROR_NONE;
                pthread_mutex_unlock(&ftpData->clients[processingSock].writeMutex);

                /* finished (1), or anything but "record not complete yet" (WANT_READ /
                   WANT_WRITE: try again at the next read event): stop waiting. 0 is
                   included so that a readable socket can never make the loop spin. */
                if (shutdownReturn >= 0 ||
                    (shutdownError != SSL_ERROR_WANT_READ && shutdownError != SSL_ERROR_WANT_WRITE))
                {
                    ftpData->clients[processingSock].cccShutdownPending = CCC_SHUTDOWN_DONE;
                }
                else
                {
                    ftpData->clients[processingSock].cccShutdownPending = CCC_SHUTDOWN_READING;
                }

                continue;
            }

            if (peeked != 0)
            {
                ftpData->clients[processingSock].cccShutdownPending = CCC_SHUTDOWN_DONE;
            }
            /* peeked == 0: the client closed, the read below sees it */
        }
        #endif

            if (ftpData->clients[processingSock].tlsIsEnabled == 1)
            {
                #ifdef OPENSSL_ENABLED
                /* the worker may be writing a reply on the same SSL object: this client is read at the next turn, the others are
                   not kept waiting (a short pause, because its socket stays readable) */
                if (pthread_mutex_trylock(&ftpData->clients[processingSock].writeMutex) != 0)
                {
                    poll(NULL, 0, 1);
                    continue;
                }
                ERR_clear_error();           /* the errors of the clients served before this one */
                ftpData->clients[processingSock].bufferIndex = SSL_read(ftpData->clients[processingSock].ssl, ftpData->clients[processingSock].buffer, CLIENT_BUFFER_STRING_SIZE);
                pthread_mutex_unlock(&ftpData->clients[processingSock].writeMutex);
                #endif
            }
            else
            {
                ftpData->clients[processingSock].bufferIndex = read(ftpData->clients[processingSock].socketDescriptor, ftpData->clients[processingSock].buffer, CLIENT_BUFFER_STRING_SIZE);
            }

        //The client is not connected anymore
        if ((ftpData->clients[processingSock].bufferIndex) == 0)
        {
            setCloseReason(ftpData, processingSock, "closed by the client");
            (void)closeClientIfPossible(ftpData, processingSock);
        }
        else if (ftpData->clients[processingSock].bufferIndex < 0)
        {
            /* A failed read is final unless it only means "try again later". Otherwise
               (TLS protocol error, connection reset...) the unread bytes stay on the
               socket, select() reports it readable forever and the loop spins the CPU
               until the idle timeout. */
            int readErrorIsFatal = 1;

            if (ftpData->clients[processingSock].tlsIsEnabled == 1)
            {
                #ifdef OPENSSL_ENABLED
                int sslReadError = SSL_get_error(ftpData->clients[processingSock].ssl, ftpData->clients[processingSock].bufferIndex);
                if (sslReadError == SSL_ERROR_WANT_READ || sslReadError == SSL_ERROR_WANT_WRITE)
                    readErrorIsFatal = 0;
                #endif
            }
            else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                readErrorIsFatal = 0;
            }

            if (readErrorIsFatal == 1)
            {
                /* A peer that resets, times out or breaks the TLS stream is the client's doing:
                   [ERROR] stays for problems of the server. */
                int clientCaused = ftpData->clients[processingSock].tlsIsEnabled == 1 ||
                                   errno == ECONNRESET || errno == ECONNABORTED || errno == ETIMEDOUT ||
                                   errno == EPIPE || errno == EHOSTUNREACH || errno == ENETUNREACH;

                LOG_CLIENT(ftpData, processingSock, clientCaused ? LOG_DEBUG_PREFIX : LOG_ERROR_PREFIX,
                           "control connection read error: %s",
                           ftpData->clients[processingSock].tlsIsEnabled == 1 ? "TLS protocol error" : strerror(errno));
                markClientForClosing(ftpData, processingSock, "control connection read error");
            }
        }


        //Some commands has been received
        if (ftpData->clients[processingSock].bufferIndex > 0)
        {
            consumeClientBytes(ftpData, processingSock, ftpData->clients[processingSock].buffer, ftpData->clients[processingSock].bufferIndex);
            memset(ftpData->clients[processingSock].buffer, 0, CLIENT_BUFFER_STRING_SIZE+1);
        }
    }
    }
}

/* Private static functions */
static void memoryDebug(ftpDataType *ftpData)
{
	my_printf("\nUsed memory : %lld", DYNMEM_GetTotalMemory());
	for (int memCount = 0; memCount < ftpData->ftpParameters.maxClients; memCount++)
	{
		if (ftpData->clients[memCount].memoryTable != NULL)
		{
			my_printf("\nftpData->clients[%d].memoryTable = %s", memCount, ftpData->clients[memCount].memoryTable->theName);
		}
		if (ftpData->clients[memCount].workerData.memoryTable != NULL)
		{
			my_printf("\nftpData->clients[%d].workerData.memoryTable = %s", memCount, ftpData->clients[memCount].workerData.memoryTable->theName);
		}

		if (ftpData->clients[memCount].workerData.directoryInfo.memoryTable != NULL)
		{
			my_printf("\nftpData->clients[%d].workerData.directoryInfo.memoryTable = %s", memCount, ftpData->clients[memCount].workerData.directoryInfo.memoryTable->theName);
		}
	}
}

static int isTransferCommand(int processingElement, ftpDataType *ftpData)
{
    if (IS_CMD(ftpData->clients[processingElement].theCommandReceived, "RETR") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "STOR") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "PASV") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "EPSV") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "PORT") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "EPRT") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "TYPE") ||
        IS_CMD(ftpData->clients[processingElement].theCommandReceived, "APPE"))
    {
        return 1;
    }

    return 0;
}

/* The commands that read a lot (a whole file, a whole directory): HASH and the X checksums (when they are on), STAT of a path. */
static int commandIsSlow(const char *name, ftpDataType *ftpData, int sock)
{
    const char *argument;

    if (strcmp(name, "HASH") == 0 || strcmp(name, "XCRC") == 0 || strcmp(name, "XMD5") == 0 || strcmp(name, "XSHA1") == 0 || strcmp(name, "XSHA256") == 0)
        return ftpData->ftpParameters.hashMaxSizeMb > 0;

    /* SITE RUN makes the output files of the job before its reply */
    if (strcmp(name, "SITE") == 0)
    {
        argument = getFtpCommandArg("SITE", ftpData->clients[sock].theCommandReceived, 0);
        return ftpData->ftpParameters.siteCommandCount > 0 && argument != NULL && strncasecmp(argument, "RUN", 3) == 0 && (argument[3] == ' ' || argument[3] == '\0');
    }

    if (strcmp(name, "STAT") == 0)
    {
        argument = getFtpCommandArg("STAT", ftpData->clients[sock].theCommandReceived, 1);
        return argument != NULL && *argument != '\0';
    }

    return 0;
}

static int processCommand(int processingElement, ftpDataType *ftpData)
{
    //command handler structure
     static CommandMapEntry commandMap[] = {
        {"USER", parseCommandUser},
        {"PASS", parseCommandPass},
        {"SITE", parseCommandSite},
        {"AUTH", parseCommandAuth},
        {"PROT", parseCommandProt},
        {"PBSZ", parseCommandPbsz},
        {"CCC", parseCommandCcc},
        {"PWD", parseCommandPwd},
        {"XPWD", parseCommandPwd},
        {"SYST", parseCommandSyst},
        {"FEAT", parseCommandFeat},
        {"TYPE", parseCommandType},
        {"STRU", parseCommandStru},
        {"MODE", parseCommandMode},
        {"EPSV", parseCommandEpsv},
        {"PASV", parseCommandPasv},
        {"PORT", parseCommandPort},
        {"EPRT", parseCommandEprt},
        {"LIST", parseCommandList},
        {"STAT", parseCommandStat},
        {"CDUP", parseCommandCdup},
        {"XCUP", parseCommandCdup},
        {"CWD ..", parseCommandCdup},
        {"CWD", parseCommandCwd},
        {"REST", parseCommandRest},
        {"RETR", parseCommandRetr},
        {"STOR", parseCommandStor},
        {"MKD", parseCommandMkd},
        {"XMKD", parseCommandMkd},
        {"ABOR", parseCommandAbor},
        {"DELE", parseCommandDele},
        {"OPTS", parseCommandOpts},
        {"MDTM", parseCommandMdtm},
        {"MFMT", parseCommandMfmt},
        {"HASH", parseCommandHash},
        {"XCRC", parseCommandXcrc},
        {"XMD5", parseCommandXmd5},
        {"XSHA1", parseCommandXsha1},
        {"XSHA256", parseCommandXsha256},
        {"NLST", parseCommandNlst},
        {"MLSD", parseCommandMlsd},
        {"MLST", parseCommandMlst},
        {"LANG", parseCommandLang},
        {"HOST", parseCommandHost},
        {"QUIT", parseCommandQuit},
        {"RMD", parseCommandRmd},
        {"XRMD", parseCommandRmd},
        {"RNFR", parseCommandRnfr},
        {"RNTO", parseCommandRnto},
        {"SIZE", parseCommandSize},
        {"APPE", parseCommandAppe},
        {"NOOP", parseCommandNoop},
        {"ACCT", parseCommandAcct},
        {"HELP", parseCommandHelp},
        {"ALLO", parseCommandAllo},
        {"REIN", parseCommandNotImplemented},
        {"STOU", parseCommandNotImplemented},
        {"SMNT", parseCommandNotImplemented}
    };

    #define COMMAND_MAP_SIZE (sizeof(commandMap) / sizeof(CommandMapEntry))

    int toReturn = 0;
    int commandIndex = -1;

    //printTimeStamp();
    my_printf("\nCommand received from (%d): %s", processingElement, ftpData->clients[processingElement].theCommandReceived);

    for (int i = 0; i < COMMAND_MAP_SIZE; ++i)
    {
        if (IS_CMD(ftpData->clients[processingElement].theCommandReceived, (char *)commandMap[i].command))
        {
            commandIndex = i;
            break;
        }
    }

    /* RFC 959: RNTO comes right after RNFR. A client that only asks whether the connection is alive in between does no harm; with any other command
       the name of RNFR is forgotten, and an RNTO sent by mistake later does not move a file. */
    if (commandIndex == -1 || (strcmp(commandMap[commandIndex].command, "RNTO") != 0 && strcmp(commandMap[commandIndex].command, "NOOP") != 0 &&
                               strcmp(commandMap[commandIndex].command, "STAT") != 0))
    {
        forgetRename(&ftpData->clients[processingElement]);
    }

    if (commandIndex == -1)
    {
        toReturn = invalidCommandResponse(ftpData, processingElement);
        ftpData->clients[processingElement].commandIndex = 0;
        memset(ftpData->clients[processingElement].theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
        return toReturn;        
    }

    if(!isTransferCommand(processingElement, ftpData) && 
        ftpData->clients[processingElement].workerData.retrRestartAtByte != 0)
    {
        my_printf("Reset: retrRestartAtByte");
        ftpData->clients[processingElement].workerData.retrRestartAtByte = 0;
    }

    cleanDynamicStringDataType(&ftpData->clients[processingElement].ftpCommand.commandArgs, 0, &ftpData->clients[processingElement].memoryTable);
    cleanDynamicStringDataType(&ftpData->clients[processingElement].ftpCommand.commandOps, 0, &ftpData->clients[processingElement].memoryTable);

    if (ftpData->clients[processingElement].login.userLoggedIn == 0 &&
        (IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "USER") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "PASS") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "QUIT") &&
		 IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "PBSZ") &&
		 IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "PROT") &&
         /* FEAT, SYST, HELP and NOOP carry no user data: clients use them before
            logging in (e.g. FEAT to discover AUTH TLS, RFC 2389 / RFC 4217) */
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "FEAT") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "HOST") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "LANG") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "SYST") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "HELP") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "NOOP") &&
         IS_NOT_CMD(ftpData->clients[processingElement].theCommandReceived, "AUTH")))
    {
        toReturn = notLoggedInMessage(ftpData, processingElement);
        ftpData->clients[processingElement].commandIndex = 0;
        memset(ftpData->clients[processingElement].theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
        return 1;
    }

    /* PERMISSIONS_n / READ_ONLY_n: the commands that need a permission. STOR, APPE and SITE CHMOD check theirs in their own function (STOR needs
       upload or overwrite depending on the file). */
    if (ftpData->clients[processingElement].login.userLoggedIn == 1)
    {
        const char *name = commandMap[commandIndex].command;
        unsigned int needed = 0;
        const char *whatItDoes = NULL;

        if (strcmp(name, "LIST") == 0 || strcmp(name, "NLST") == 0 || strcmp(name, "MLSD") == 0 || strcmp(name, "MLST") == 0)
        {
            needed = USER_PERMISSION_LIST;
            whatItDoes = "list directories";
        }
        else if (strcmp(name, "STAT") == 0)
        {
            /* STAT without a path is the status of the server: it shows nothing of the files */
            const char *argument = ftpData->clients[processingElement].theCommandReceived + strlen("STAT");

            while (*argument == ' ')
                argument++;
            if (*argument != '\0')
            {
                needed = USER_PERMISSION_LIST;
                whatItDoes = "list directories";
            }
        }
        else if (strcmp(name, "RETR") == 0 || strcmp(name, "HASH") == 0 || strcmp(name, "XCRC") == 0 || strcmp(name, "XMD5") == 0 ||
                 strcmp(name, "XSHA1") == 0 || strcmp(name, "XSHA256") == 0)
        {
            /* a checksum tells what is in the file: it needs the same permission as reading it */
            needed = USER_PERMISSION_DOWNLOAD;
            whatItDoes = "download files";
        }
        else if (strcmp(name, "SIZE") == 0 || strcmp(name, "MDTM") == 0)
        {
            needed = USER_PERMISSION_LIST | USER_PERMISSION_DOWNLOAD;
            whatItDoes = "see the files (list or download)";
        }
        else if (strcmp(name, "MFMT") == 0)
        {
            needed = USER_PERMISSION_OVERWRITE;
            whatItDoes = "change the date of files";
        }
        else if (strcmp(name, "DELE") == 0 || strcmp(name, "RMD") == 0 || strcmp(name, "XRMD") == 0)
        {
            needed = USER_PERMISSION_DELETE;
            whatItDoes = "delete files and directories";
        }
        else if (strcmp(name, "RNFR") == 0 || strcmp(name, "RNTO") == 0)
        {
            needed = USER_PERMISSION_RENAME;
            whatItDoes = "rename files";
        }
        else if (strcmp(name, "MKD") == 0 || strcmp(name, "XMKD") == 0)
        {
            needed = USER_PERMISSION_MKDIR;
            whatItDoes = "create directories";
        }

        if (needed != 0 && replyIfNotPermitted(ftpData, processingElement, needed, name, whatItDoes, &toReturn) == 1)
        {
            ftpData->clients[processingElement].commandIndex = 0;
            memset(ftpData->clients[processingElement].theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
            return toReturn;
        }
    }

    my_printf("\n%s COMMAND RECEIVED", commandMap[commandIndex].command);

    /* The commands that can take seconds run in a thread of their own: the others are not kept waiting. */
    if (commandIsSlow(commandMap[commandIndex].command, ftpData, processingElement))
    {
        if (startSlowJob(ftpData, processingElement, SLOW_JOB_HANDLER, (int (*)(ftpDataType *, int))commandMap[commandIndex].handler) == 0)
        {
            fdPause(ftpData, processingElement);
            return FTP_COMMAND_DEFERRED;
        }

        /* too many at the same time: it was done here, with every client waiting. The client stays and tries again later. */
        toReturn = (socketPrintf(ftpData, processingElement, "s", "450 Server busy, try again later.\r\n") <= 0) ?
            FTP_COMMAND_PROCESSED_WRITE_ERROR : FTP_COMMAND_PROCESSED;
        ftpData->clients[processingElement].commandIndex = 0;
        memset(ftpData->clients[processingElement].theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
        return toReturn;
    }

    toReturn = ((int (*)(ftpDataType *, int))commandMap[commandIndex].handler)(ftpData, processingElement);

    if (toReturn == FTP_COMMAND_DEFERRED)
    {
        /* PASS with PAM: the check runs in a thread (startSlowJob was called by the handler) */
        fdPause(ftpData, processingElement);
        return toReturn;
    }

    ftpData->clients[processingElement].commandIndex = 0;
    memset(ftpData->clients[processingElement].theCommandReceived, 0, CLIENT_COMMAND_STRING_SIZE+1);
    return toReturn;
}
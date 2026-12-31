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


#include <stdatomic.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#define _REENTRANT
#include <pthread.h>
#include <time.h>
#include <poll.h>
#include <stdarg.h>

#include "health.h"
#include "../debugHelper.h"
#include "../ftpData.h"
#include "connection.h"
#include "serverHelpers.h"
#include "signals.h"
#include "openSsl.h"
#include "addressKey.h"
#include "addressTable.h"
#include "daemon.h"
#include "log.h"

#include "debug_defines.h"

#ifdef IPV6_ENABLED
static int is_ipv4_mapped_ipv6(const char *ip);

int is_ipv4_mapped_ipv6(const char *ip) {
  size_t prefix_len = strlen("::ffff:");

  // Check if the address starts with the mapped address prefix
  if (strncmp(ip, "::ffff:", prefix_len) != 0) {
    return 0;
  }

  // Check if the remaining part is a valid IPv4 address using existing logic
  return 1;
}
#endif

void logClientf(ftpDataType *ftpData, int clientId, int isAccessRecord, const char *file, int line,
                const char *function, const char *prefix, const char *fmt, ...)
{
    char message[2048];
    int used;
    va_list args;
    clientDataType *client = &ftpData->clients[clientId];

    used = snprintf(message, sizeof(message), "%s[%d %s %s] ", prefix, clientId,
                    client->clientIpAddress[0] != '\0' ? client->clientIpAddress : "-",
                    (client->login.userLoggedIn == 1 && client->logUserName[0] != '\0') ? client->logUserName : "-");
    if (used < 0 || used >= (int)sizeof(message))
        return;

    va_start(args, fmt);
    vsnprintf(message + used, sizeof(message) - used, fmt, args);
    va_end(args);

    logMessageRecord(message, file, line, function, isAccessRecord);
}

#ifdef OPENSSL_ENABLED
/* Why a TLS handshake on the control connection failed: the OpenSSL error queue, or
   the system error (connection closed or reset by the client) */
void logTlsHandshakeFailure(ftpDataType *ftpData, int clientId, int sslError)
{
    char reason[200] = "";
    unsigned long queued = ERR_get_error();

    if (queued != 0)
        ERR_error_string_n(queued, reason, sizeof(reason));
    else if (sslError == SSL_ERROR_SYSCALL)
        snprintf(reason, sizeof(reason), "%s", errno != 0 ? strerror(errno) : "connection closed by the client");
    else if (sslError == SSL_ERROR_ZERO_RETURN)
        snprintf(reason, sizeof(reason), "connection closed by the client");
    else
        snprintf(reason, sizeof(reason), "TLS error %d", sslError);

    ERR_clear_error();
    LOG_CLIENT(ftpData, clientId, LOG_ERROR_PREFIX, "TLS handshake failed: %s", reason);
}
#endif

void setCloseReason(ftpDataType *ftpData, int clientId, const char *reason)
{
    const char *none = NULL;

    /* the first reason stays: this is called by the control thread and by the data worker */
    (void)atomic_compare_exchange_strong(&ftpData->clients[clientId].closeReason, &none, reason);
}

void markClientForClosing(ftpDataType *ftpData, int clientId, const char *reason)
{
    setCloseReason(ftpData, clientId, reason);
    ftpData->clients[clientId].closeTheClient = 1;
}

/* Text address (ipv4 or ipv6) to ipv6 binary form, ipv4 becomes ipv4-mapped
   (::ffff:a.b.c.d): addresses can then be compared whatever the socket family.
   Returns 1, or 0 if theAddress is not an address. */
int ipAddressToBinary(const char *theAddress, struct in6_addr *binary)
{
    struct in_addr ipv4;

    if (theAddress == NULL)
        return 0;

    if (inet_pton(AF_INET, theAddress, &ipv4) == 1)
    {
        memset(binary, 0, sizeof(struct in6_addr));
        binary->s6_addr[10] = 0xff;
        binary->s6_addr[11] = 0xff;
        memcpy(&binary->s6_addr[12], &ipv4, sizeof(ipv4));
        return 1;
    }

    return inet_pton(AF_INET6, theAddress, binary) == 1;
}

/* 1 if two text addresses are the same host (an ipv4 address and its ipv4-mapped
   ipv6 form are the same) */
int isSameIpAddress(const char *firstAddress, const char *secondAddress)
{
    struct in6_addr first, second;

    if (ipAddressToBinary(firstAddress, &first) == 0 || ipAddressToBinary(secondAddress, &second) == 0)
        return 0;

    return memcmp(&first, &second, sizeof(struct in6_addr)) == 0;
}

/* 1 if the peer of a socket (sockaddr_in or sockaddr_in6) is the host theAddress
   (text form), so a dual stack socket and an ipv4 control connection match. */
int isPeerFromAddress(const struct sockaddr *peer, const char *theAddress)
{
    char peerText[INET6_ADDRSTRLEN];

    if (peer == NULL)
        return 0;

    if (peer->sa_family == AF_INET)
    {
        if (inet_ntop(AF_INET, &((const struct sockaddr_in *)peer)->sin_addr, peerText, sizeof(peerText)) == NULL)
            return 0;
    }
    else if (peer->sa_family == AF_INET6)
    {
        if (inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)peer)->sin6_addr, peerText, sizeof(peerText)) == NULL)
            return 0;
    }
    else
    {
        return 0;
    }

    return isSameIpAddress(peerText, theAddress);
}

/* One item of the format string of socketPrintf() / socketWorkerPrintf():
   d = int, c = char, f = double, l = long long, s = string.

   Returns the bytes to copy and sets *length. Numbers are written into buffer; a
   string is returned as it is, with its real length (it used to be copied
   through snprintf into buffer, and the value returned by snprintf, the length the
   string WOULD have had, was then used to read from buffer: with a longer string the
   copy ran past the buffer and sent stack memory to the client). */
static const char *formatReplyItem(char theFormat, va_list *args, char *buffer, size_t bufferSize, int *length)
{
	int written = 0;

	switch (theFormat)
	{
		case 'd':
		case 'D':
			written = snprintf(buffer, bufferSize, "%d", va_arg(*args, int));
			break;

		case 'c':
		case 'C':
			written = snprintf(buffer, bufferSize, "%c", va_arg(*args, int));
			break;

		case 'f':
		case 'F':
			written = snprintf(buffer, bufferSize, "%f", (float)va_arg(*args, double));
			break;

		case 'l':
		case 'L':
			written = snprintf(buffer, bufferSize, "%lld", va_arg(*args, long long int));
			break;

		case 's':
		case 'S':
		{
			const char *theString = va_arg(*args, char *);

			if (theString == NULL)
				theString = "(null)";

			*length = (int)strlen(theString);
			return theString;
		}

		default:
			my_printf("\n Switch is default (%c)", theFormat);
			buffer[0] = '\0';
			break;
	}

	/* snprintf returns the untruncated length, or a negative value on error */
	if (written < 0)
		written = 0;
	if ((size_t)written > bufferSize - 1)
		written = (int)(bufferSize - 1);

	*length = written;
	return buffer;
}

/* write() of a whole reply on the control socket, which is non-blocking. A single
   write() used to be enough: a full send buffer (EAGAIN, the client not reading for a
   moment) closed the client at once, and a partial write lost the rest of the reply
   without an error. Now it waits for the socket, like the TLS replies, up to
   CONTROL_WRITE_TIMEOUT_MS. Returns the bytes written (all) or -1 with errno set. */
static ssize_t writeControlBounded(int fd, const char *buffer, size_t length, int timeoutMs)
{
    size_t written = 0;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long long int deadline = (long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000 + timeoutMs;

    while (written < length)
    {
        ssize_t result = write(fd, buffer + written, length - written);

        if (result > 0)
        {
            written += (size_t)result;
            continue;
        }

        if (result < 0 && errno == EINTR)
            continue;

        if (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            clock_gettime(CLOCK_MONOTONIC, &now);
            long long int remaining = deadline - ((long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000);
            struct pollfd descriptor = { .fd = fd, .events = POLLOUT, .revents = 0 };

            if (remaining <= 0)
            {
                errno = ETIMEDOUT;
                return -1;
            }

            if (poll(&descriptor, 1, (int)remaining) < 0 && errno != EINTR)
                return -1;
            continue;
        }

        return -1;
    }

    return (ssize_t)written;
}

int socketPrintf(ftpDataType * ftpData, int clientId, const char *__restrict __fmt, ...)
{
	#define COMMAND_BUFFER								9600
	#define SOCKET_PRINTF_BUFFER						2048
	ssize_t bytesWritten = 0;
	char theBuffer[SOCKET_PRINTF_BUFFER+1];
	char commandBuffer[COMMAND_BUFFER+1];
	int theStringSize = 0, theCommandSize = 0;
	memset(&theBuffer, 0, SOCKET_PRINTF_BUFFER+1);
	memset(&commandBuffer, 0, COMMAND_BUFFER+1);
	//my_printf("\nWriting to socket id %d, TLS %d: ", clientId, ftpData->clients[clientId].tlsIsEnabled);

	/* bytes of the current item to copy, see formatReplyItem() */
	const char *theSource = theBuffer;

	va_list args;
	va_start(args, __fmt);
	while (*__fmt != '\0')
	{
		int i = 0;
		theStringSize = 0;
		theSource = formatReplyItem(*__fmt, &args, theBuffer, sizeof(theBuffer), &theStringSize);

		for (i = 0; i <theStringSize; i++)
		{
			if (theCommandSize < COMMAND_BUFFER)
			{
				commandBuffer[theCommandSize++] = theSource[i];
			}
		}

		++__fmt;
	}
	va_end(args);

	if (ftpData->clients[clientId].socketIsConnected != 1 ||
		ftpData->clients[clientId].socketDescriptor < 0)
	{
		my_printf("\n Client is not connected!");
		return -1;
	}

	/* The control thread and the data worker (227/229/200/226/550 replies) both write
	   here: one reply at a time, and never two SSL calls on the same SSL object at once
	   (OpenSSL objects are not thread safe). Cancellation is disabled while the mutex
	   is held: a worker cancelled inside write() would leave it locked for ever. */
	int previousCancelState;
	/* The control thread is one for the whole server: a client that does not read stops it for as long as the
	   write waits. A client that has not logged in has no reason to be slow (its replies are a few bytes): it is
	   given a tenth of a second, a logged in client the CONTROL_WRITE_TIMEOUT_MS of a slow link. */
	int writeTimeoutMs = (ftpData->clients[clientId].login.userLoggedIn == 1) ? CONTROL_WRITE_TIMEOUT_MS : CONTROL_WRITE_TIMEOUT_UNAUTHENTICATED_MS;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
	pthread_mutex_lock(&ftpData->clients[clientId].writeMutex);

	if (ftpData->clients[clientId].tlsIsEnabled != 1)
	{
		bytesWritten = writeControlBounded(ftpData->clients[clientId].socketDescriptor, commandBuffer,
		                                   (size_t)theCommandSize, writeTimeoutMs);
	}
	else if (ftpData->clients[clientId].tlsIsEnabled == 1)
	{
		#ifdef OPENSSL_ENABLED
		/* The control socket is non-blocking: under load (many parallel
		   transfers, as FileZilla does) SSL_write() can return
		   WANT_READ/WANT_WRITE. It used to be a fatal error and the client
		   was closed ("reply could not be sent: TLS error 3"). */
		bytesWritten = tlsWriteBounded(ftpData->clients[clientId].ssl,
		                               ftpData->clients[clientId].socketDescriptor,
		                               commandBuffer, theCommandSize,
		                               writeTimeoutMs);
		#endif
	}

	/* the cause, before anything else can change errno or the OpenSSL error queue */
	char failureCause[160] = "";
	if (bytesWritten <= 0)
	{
		if (ftpData->clients[clientId].tlsIsEnabled == 1)
		{
			#ifdef OPENSSL_ENABLED
			snprintf(failureCause, sizeof(failureCause), "TLS write: %s", strerror(errno));
			#endif
		}
		else
		{
			snprintf(failureCause, sizeof(failureCause), "%s", bytesWritten < 0 ? strerror(errno) : "nothing written");
		}
	}

	pthread_mutex_unlock(&ftpData->clients[clientId].writeMutex);
	pthread_setcancelstate(previousCancelState, NULL);

	/* Every caller closes the client after a failed reply: say it once, here, with the
	   client and the cause (it used to be "socketPrintfError" in dozens of places) */
	if (bytesWritten <= 0)
	{
		setCloseReason(ftpData, clientId, "the reply could not be sent");
		LOG_CLIENT(ftpData, clientId, LOG_ERROR_PREFIX, "reply could not be sent: %s", failureCause);
	}

	return bytesWritten;
}

/* How long a TLS data block may wait for the client to take it: the idle timeout of
   the server (one hour if it is disabled). A client that reads nothing for that long
   is closed by the idle timeout anyway; a shorter limit failed the downloads of
   clients that pause for a few seconds (slow disk, slow link, throttling). The limit
   starts again at every block. */
int dataWriteTimeoutMs(ftpDataType *ftpData)
{
    int seconds = ftpData->ftpParameters.maximumIdleInactivity;

    if (seconds <= 0 || seconds > 86400)
        seconds = 3600;

    return seconds * 1000;
}

/* Writes a block on the data channel, plain or TLS. Plain write() can be
   partial; SSL_write() on a non-blocking socket can return WANT_READ/WANT_WRITE
   and the old code ignored both cases. Returns the bytes written (the whole
   block) or -1. */
static ssize_t writeDataChannelBuffer(ftpDataType *ftpData, int clientId, const char *buffer, int length)
{
    if (ftpData->clients[clientId].workerData.dataIsTls != 1)
    {
        ssize_t total = 0;

        while (total < length)
        {
            ssize_t written = write(ftpData->clients[clientId].workerData.socketConnection,
                                    buffer + total, length - total);
            if (written > 0)
            {
                total += written;
                /* a long listing to a slow client is not idle */
                ftpData->clients[clientId].lastActivityTimeStamp = monotonicSeconds();
                continue;
            }
            if (written < 0 && errno == EINTR)
                continue;
            return -1;
        }
        return total;
    }

#ifdef OPENSSL_ENABLED
    {
        SSL *dataSsl = NULL;

        if (ftpData->clients[clientId].workerData.passiveModeOn == 1 ||
            ftpData->clients[clientId].workerData.activeModeOn == 1)
            dataSsl = ftpData->clients[clientId].workerData.serverSsl;

        if (dataSsl == NULL)
            return -1;

        return tlsWriteBounded(dataSsl, ftpData->clients[clientId].workerData.socketConnection,
                               buffer, length, dataWriteTimeoutMs(ftpData));
    }
#else
    return -1;
#endif
}

int socketWorkerPrintf(ftpDataType * ftpData, int clientId, const char *__restrict __fmt, ...)
{
	#define COMMAND_BUFFER								9600
	#define SOCKET_PRINTF_BUFFER2						4096

	int bytesWritten = 0, i = 0, theStringToWriteSize = 0;
	char theBuffer[SOCKET_PRINTF_BUFFER2+1];
	char writeBuffer[COMMAND_BUFFER+1];
	int theStringSize = 0;

	memset(&theBuffer, 0, SOCKET_PRINTF_BUFFER2+1);
	memset(&writeBuffer, 0, COMMAND_BUFFER+1);

	/* bytes of the current item to copy, see formatReplyItem() */
	const char *theSource = theBuffer;

	va_list args;
	va_start(args, __fmt);
	while (*__fmt != '\0')
	{
		theStringSize = 0;

		theSource = formatReplyItem(*__fmt, &args, theBuffer, sizeof(theBuffer), &theStringSize);
		++__fmt;


		for (i = 0; i <theStringSize; i++)
		{
			//Write the buffer
			if (theStringToWriteSize >= COMMAND_BUFFER)
			{
				my_printf("\nwriting:\n%s", writeBuffer);

				ssize_t theReturnCode = writeDataChannelBuffer(ftpData, clientId, writeBuffer, theStringToWriteSize);

				if (theReturnCode > 0)
				{
					bytesWritten += theReturnCode;
				}

				if (theReturnCode < 0)
				{
					my_printf("\nWrite error");
					va_end(args);
					return theReturnCode;
				}

				memset(&writeBuffer, 0, COMMAND_BUFFER+1);
				theStringToWriteSize = 0;
			}

			if (theStringToWriteSize < COMMAND_BUFFER)
			{
				writeBuffer[theStringToWriteSize++] = theSource[i];
			}
		}
	}
	va_end(args);


	//my_printf("\nData to write: %s (%d bytes)", writeBuffer, theStringToWriteSize);
	//Write the buffer
	if (theStringToWriteSize > 0)
	{

		my_printf("\nwriting:\n%s", writeBuffer);
		//my_printf("\nwriting data size %d", theStringToWriteSize);
		ssize_t theReturnCode = writeDataChannelBuffer(ftpData, clientId, writeBuffer, theStringToWriteSize);

		if (theReturnCode > 0)
		{
			bytesWritten += theReturnCode;
		}

		if (theReturnCode < 0)
		{
			return theReturnCode;
		}

		memset(&writeBuffer, 0, COMMAND_BUFFER+1);
		theStringToWriteSize = 0;
	}

	//my_printf("\nbytesWritten = %d", bytesWritten);

	return bytesWritten;
}

/* The worker of a data connection is stopped with pthread_cancel (a new PORT/PASV, ABOR, QUIT) and connect()
   is a cancellation point: a socket created here and not yet known to anybody was lost when the worker was stopped while
   connecting. The descriptor is put in the data of the worker (descriptorSlot) as soon as it exists, with the
   cancellation disabled, so the cleanup of the worker closes it; the failure paths close it the same way. */
static int socketForTheWorker(int family, volatile int *descriptorSlot)
{
    int previousCancelState;
    int sockfd;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
    sockfd = socket(family, SOCK_STREAM, 0);
    if (sockfd >= 0 && descriptorSlot != NULL)
    {
        *descriptorSlot = sockfd;
    }
    pthread_setcancelstate(previousCancelState, NULL);
    return sockfd;
}

static void closeSocketOfTheWorker(int sockfd, volatile int *descriptorSlot)
{
    int previousCancelState;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
    if (descriptorSlot != NULL)
    {
        *descriptorSlot = -1;
    }
    close(sockfd);
    pthread_setcancelstate(previousCancelState, NULL);
}

/* Return the higher socket available*/
#ifdef IPV6_ENABLED

static int portIsInUse(int port) {
    int sockfd;
    struct sockaddr_in6 addr;

    sockfd = socket(AF_INET6, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return 1; // Assume port is in use if we can't create a socket
    }

    int reuse = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr = in6addr_any;

    int result = bind(sockfd, (struct sockaddr*)&addr, sizeof(addr));
    close(sockfd);  // Always close after test

    if (result == 0) {
        return 0; // Port is free
    } else if (errno == EADDRINUSE) {
        return 1; // Port is in use
    } else {
        perror("bind");
        return 1; // Other error, treat as in-use
    }
}


/* The listening socket of the control connections, or -1 with errno set (the caller logs it) */
int createSocket(ftpDataType * ftpData)
{
  //my_printf("\nCreating main socket on port %d", ftpData->ftpParameters.port);
  int sock = -1, errorCode = -1;
  struct sockaddr_in6 serveraddr;

  //Socket creation IPV6
  if ((sock = socket(AF_INET6, SOCK_STREAM, 0)) < 0)
  {
	perror("socket() failed");
	LOG_ERROR("Socket creation failed");
	return -1;
  }

  //No blocking socket
  errorCode = fcntl(sock, F_SETFL, O_NONBLOCK);

  int reuse = 1;

#ifdef SO_REUSEADDR
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char*)&reuse, sizeof(reuse)) < 0) 
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("socketopt failed");
	}
#endif

	memset(&serveraddr, 0, sizeof(serveraddr));
	serveraddr.sin6_family = AF_INET6;
	serveraddr.sin6_port   = htons(ftpData->ftpParameters.port);
	serveraddr.sin6_addr   = in6addr_any;

	if (bind(sock, (struct sockaddr *)&serveraddr, sizeof(serveraddr)) < 0)
	{
		int bindError = errno;
		close(sock);
		perror("bind() failed");
		errno = bindError;
		return -1;
	}

  //Number of client allowed
  errorCode = listen(sock, ftpData->ftpParameters.maxClients + 1);
  if (errorCode < 0)
  {
	  int listenError = errno;
	  close(sock);
	  errno = listenError;
	  return -1;
  }
 
  return sock;
}

int createPassiveSocket(int port, volatile int *descriptorSlot)
{
    int sock, returnCode;
    struct sockaddr_in6 serveraddr;
    int max_retries = 12;       // number of bind retries
    int retry_delay_sec = 1;   // delay between retries

    if ((sock = socketForTheWorker(AF_INET6, descriptorSlot)) < 0)
    {
        perror("socket() failed");
        LOG_ERROR("socket failed");
        return -1;
    }

    memset(&serveraddr, 0, sizeof(serveraddr));
    serveraddr.sin6_family = AF_INET6;
    serveraddr.sin6_port   = htons(port);
    serveraddr.sin6_addr   = in6addr_any;

    int reuse = 1;
#ifdef SO_REUSEADDR
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0)
    {
        perror("setsockopt(SO_REUSEADDR) failed");
        my_printfError("setsockopt(SO_REUSEADDR) failed");
        LOG_ERROR("setsocketerror");
    }
#endif

    /* not SO_REUSEPORT: two clients that chose the same port at the same moment would share its connections */

    // Retry bind if fails with EADDRINUSE
    for (int i = 0; i < max_retries; i++)
    {
        returnCode = bind(sock, (struct sockaddr *)&serveraddr, sizeof(serveraddr));
        if (returnCode == 0)
		{
			if(i > 0)
				LOGF("%sbind succeeded after %d attempts", LOG_INFO_PREFIX, i);
			break;
		}

        if (errno == EADDRINUSE)
        {
            my_printf("Bind failed with EADDRINUSE on port: %d, retrying %d/%d...\n",port,  i + 1, max_retries);
            sleep(retry_delay_sec); // wait before retrying
        }
        else
        {
            // Other bind errors: fail immediately
            perror("bind() failed");
            LOG_ERROR("bind failed");
            closeSocketOfTheWorker(sock, descriptorSlot);
            return -1;
        }
    }

    if (returnCode != 0)
    {
        my_printf("Bind failed after %d retries, errno=%d\n", max_retries, errno);
		LOGF("%sBind failed after %d retries, errno=%d\n", LOG_ERROR_PREFIX, max_retries, errno);
        closeSocketOfTheWorker(sock, descriptorSlot);
        return -1;
    }

    // Listen
    returnCode = listen(sock, 1);
    if (returnCode == -1)
    {
        LOG_ERROR("listen failed");
        my_printf("\nCould not listen %d errno = %d", sock, errno);
        if (sock != -1)
            closeSocketOfTheWorker(sock, descriptorSlot);
        return -1;
    }

    return sock;
}

#else

static int portIsInUse(int port) {
    int sockfd;
    struct sockaddr_in addr;

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return 1; // Assume port is in use if we can't create a socket
    }

    int reuse = 1;
    setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    int result = bind(sockfd, (struct sockaddr*)&addr, sizeof(addr));
    close(sockfd);  // Always close after test

    if (result == 0) {
        return 0; // Port is free
    } else if (errno == EADDRINUSE) {
        return 1; // Port is in use
    } else {
        perror("bind");
        return 1; // Other error, treat as in-use
    }
}

/* The listening socket of the control connections, or -1 with errno set (the caller logs it) */
int createSocket(ftpDataType * ftpData)
{
  //my_printf("\nCreating main socket on port %d", ftpData->ftpParameters.port);
  int sock, errorCode;
  struct sockaddr_in temp;

  //Socket creation
  sock = socket(AF_INET, SOCK_STREAM, 0);
  if (sock == -1)
  {
	  return -1;
  }
  temp.sin_family = AF_INET;
  temp.sin_addr.s_addr = INADDR_ANY;
  temp.sin_port = htons(ftpData->ftpParameters.port);

  //No blocking socket
  errorCode = fcntl(sock, F_SETFL, O_NONBLOCK);

    int reuse = 1;
    
#ifdef SO_REUSEADDR
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0) 
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("socketopt failed");
	}

#endif

  //Bind socket
  errorCode = bind(sock,(struct sockaddr*) &temp,sizeof(temp));
  if (errorCode == -1)
  {
	  int bindError = errno;
	  close(sock);
	  errno = bindError;
	  return -1;
  }

  //Number of client allowed
  errorCode = listen(sock, ftpData->ftpParameters.maxClients + 1);
  if (errorCode == -1)
  {
	  int listenError = errno;
	  close(sock);
	  errno = listenError;
	  return -1;
  }
 
  return sock;
}

int createPassiveSocket(int port, volatile int *descriptorSlot)
{
    int sock, returnCode;
    struct sockaddr_in serveraddr;
    int max_retries = 12;       // number of bind retries
    int retry_delay_sec = 1;    // delay between retries

    if ((sock = socketForTheWorker(AF_INET, descriptorSlot)) < 0)
    {
        perror("socket() failed");
        LOG_ERROR("socket failed");
        return -1;
    }

    memset(&serveraddr, 0, sizeof(serveraddr));
    serveraddr.sin_family = AF_INET;
    serveraddr.sin_port = htons(port);
    serveraddr.sin_addr.s_addr = INADDR_ANY;

    int reuse = 1;
#ifdef SO_REUSEADDR
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0)
    {
        perror("setsockopt(SO_REUSEADDR) failed");
        my_printfError("setsockopt(SO_REUSEADDR) failed");
        LOG_ERROR("setsocketerror");
    }
#endif

    /* not SO_REUSEPORT: two clients that chose the same port at the same moment would share its connections */

    // Retry bind if it fails with EADDRINUSE
    for (int i = 0; i < max_retries; i++)
    {
        returnCode = bind(sock, (struct sockaddr *)&serveraddr, sizeof(serveraddr));
        if (returnCode == 0)
        {
            if (i > 0)
                LOGF("%sbind succeeded after %d attempts", LOG_INFO_PREFIX, i);
            break;
        }

        if (errno == EADDRINUSE)
        {
            my_printf("Bind failed with EADDRINUSE on port: %d, retrying %d/%d...\n", port, i + 1, max_retries);
            sleep(retry_delay_sec);
        }
        else
        {
            perror("bind() failed");
            LOG_ERROR("bind failed");
            closeSocketOfTheWorker(sock, descriptorSlot);
            return -1;
        }
    }

    if (returnCode != 0)
    {
        my_printf("bind failed after %d retries, errno=%d\n", max_retries, errno);
        LOGF("%sbind failed after %d retries, errno=%d\n", LOG_ERROR_PREFIX, max_retries, errno);
        closeSocketOfTheWorker(sock, descriptorSlot);
        return -1;
    }

    // Start listening
    returnCode = listen(sock, 1);
    if (returnCode == -1)
    {
        LOG_ERROR("listen failed");
        my_printf("\nCould not listen %d errno = %d", sock, errno);
        closeSocketOfTheWorker(sock, descriptorSlot);
        return -1;
    }

    return sock;
}

#endif

/* connect() with a limit (ACTIVE_CONNECT_TIMEOUT_MS). The socket is blocking again when it is connected. 0, or -1 with errno set.
   The worker can be stopped while it waits in poll(): its cleanup closes the socket (descriptorSlot). */
static int connectWithLimit(int sockfd, const struct sockaddr *address, socklen_t addressLength)
{
    struct timespec now;
    long long int deadline, left;
    int flags = fcntl(sockfd, F_GETFL, 0);
    int connectError = 0;
    socklen_t errorLength = sizeof(connectError);

    if (flags == -1 || fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) == -1)
        return -1;

    if (connect(sockfd, address, addressLength) < 0)
    {
        /* interrupted by a signal: the connection goes on by itself, as with EINPROGRESS */
        if (errno != EINPROGRESS && errno != EINTR)
            return -1;

        clock_gettime(CLOCK_MONOTONIC, &now);
        deadline = (long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000 + ACTIVE_CONNECT_TIMEOUT_MS;

        while (1)
        {
            struct pollfd waiting = {sockfd, POLLOUT, 0};
            int ready;

            clock_gettime(CLOCK_MONOTONIC, &now);
            left = deadline - ((long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000);
            ready = poll(&waiting, 1, left > 0 ? (int)left : 0);

            if (ready > 0)
                break;
            if (ready == 0)
            {
                errno = ETIMEDOUT;
                return -1;
            }
            if (errno != EINTR)
                return -1;
        }

        if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &connectError, &errorLength) < 0)
            return -1;
        if (connectError != 0)
        {
            errno = connectError;
            return -1;
        }
    }

    return fcntl(sockfd, F_SETFL, flags) == -1 ? -1 : 0;
}

#ifdef IPV6_ENABLED
int createActiveSocketV6(int port, char *ipAddress, volatile int *descriptorSlot)
{
	int sockfd;
	struct sockaddr_in6 serv_addr6;
	struct sockaddr *serv_addr_any;

    // Creating socket
    if ((sockfd = socketForTheWorker(AF_INET6, descriptorSlot)) < 0) 
	{
		my_printfError("Socket creation failed");
		LOG_ERROR("Socket creation failed");
        return -1;
    }

  int reuse = 1;
#ifdef SO_REUSEADDR
   if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0)
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("set socket error");
	}
#endif

#ifdef SO_REUSEPORT
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse)) < 0) 
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("setsockopt error");
	}
#endif

    // Prepare the sockaddr structure (the scope and the flow too: they were what was on the stack)
    memset(&serv_addr6, 0, sizeof(serv_addr6));
    if (inet_pton(AF_INET6, ipAddress, &serv_addr6.sin6_addr) == 1) 
	{
        serv_addr6.sin6_family = AF_INET6;
        serv_addr6.sin6_port = htons(port);
        serv_addr_any = (struct sockaddr *)&serv_addr6;
    } 
	else 
	{
		my_printfError("Invalid ip address");
		closeSocketOfTheWorker(sockfd, descriptorSlot);
		errno = EINVAL;
        return -1;
    }

    // Connect to server (errno is kept for the caller, which logs it with the client)
    if (connectWithLimit(sockfd, serv_addr_any, sizeof(serv_addr6)) < 0)
	{
		int connectError = errno;
		my_printfError("Connection failed");
		closeSocketOfTheWorker(sockfd, descriptorSlot);
		errno = connectError;
		return -1;
    }

  return sockfd;
}
#endif

/* Called by the data worker. Its stop (pthread_cancel) must not come between socket() and close(): close() is a cancellation point,
   and a stop that was already waiting ended the worker there with the descriptor still open. "PASV" and "ABOR" in one packet lost
   a descriptor each time. */
int isPortInUse(int port)
{
    int previousCancelState;
    int inUse;

    pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previousCancelState);
    inUse = portIsInUse(port);
    pthread_setcancelstate(previousCancelState, NULL);
    return inUse;
}

/* The replies of the control connection are small and come one after the other (150 then 226). Without
   TCP_NODELAY the second one waits for the ACK of the first, which the client delays by about 40 ms: every
   transfer took at least 41 ms, whatever its size. */
void setTcpNoDelay(int fd)
{
    int enable = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enable, sizeof(enable));
}

int createActiveSocket(int port, char *ipAddress, volatile int *descriptorSlot)
{
  int sockfd;
  struct sockaddr_in serv_addr;

  my_printf("\n Connection socket is going to start ip: %s:%d \n", ipAddress, port);
  memset(&serv_addr, 0, sizeof(struct sockaddr_in)); 
  serv_addr.sin_family = AF_INET;
  serv_addr.sin_port = htons(port); 
  if(inet_pton(AF_INET, ipAddress, &serv_addr.sin_addr)<=0)
  {
      my_printf("\n inet_pton error occured at address: %s:%d\n", ipAddress, port);
      return -1;
  } 

  if((sockfd = socketForTheWorker(AF_INET, descriptorSlot)) < 0)
  {
      my_printf("\n2 Error : Could not create socket \n");
      return -1;
  }
  else
  {
      my_printf("\ncreateActiveSocket created socket = %d \n", sockfd);
  }
  
  
  int reuse = 1;
#ifdef SO_REUSEADDR
   if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&reuse, sizeof(reuse)) < 0)
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("set socket error");
	}
#endif

#ifdef SO_REUSEPORT
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEPORT, (const char*)&reuse, sizeof(reuse)) < 0) 
	{
		perror("setsockopt(SO_REUSEADDR) failed");
		my_printfError("setsockopt(SO_REUSEADDR) failed");
		LOG_ERROR("setsockopt error");
	}
#endif
  

  // errno is kept for the caller, which logs it with the client
  if(connectWithLimit(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0)
  {
     int connectError = errno;
     my_printf("\n3 Error : Connect Failed \n");
     closeSocketOfTheWorker(sockfd, descriptorSlot);
     errno = connectError;
     return -1;
  }

 // my_printf("\n Connection socket %d is going to start ip: %s:%d \n",sockfd, ipAddress, port);

  return sockfd;
}

/* The control channel waits with epoll (Linux) or poll(), not select(): select() can not watch a descriptor of
   1024 or more (FD_SET wrote outside its sets and the server fell at about the 1020th connection), and it scans
   every descriptor at every turn. The events are level triggered, as the sets of select() were: a client with
   data left unread is reported again at the next wait. With epoll the data of the event is the index of the
   client plus one (0 is the socket that listens); with poll() the list of the descriptors is built at every wait. */
#ifdef UFTP_USE_EPOLL

void fdInit(ftpDataType * ftpData)
{
    struct epoll_event event;

    ftpData->connectionData.mainSocketReady = 0;
    ftpData->connectionData.epollFd = epoll_create1(EPOLL_CLOEXEC);
    ftpData->connectionData.events = (struct epoll_event *) DYNMEM_malloc(sizeof(struct epoll_event) * ((size_t)ftpData->ftpParameters.maxClients + 1), &ftpData->generalDynamicMemoryTable, "EpollEvents");

    if (ftpData->connectionData.epollFd == -1 || ftpData->connectionData.events == NULL)
    {
        LOGF_NOW("%sCan not create the epoll instance: %s, exiting", LOG_FATAL_PREFIX, strerror(errno));
        exit(EXIT_FAILURE);
    }

    memset(&event, 0, sizeof(event));
    event.events = EPOLLIN;
    event.data.u32 = 0;

    if (epoll_ctl(ftpData->connectionData.epollFd, EPOLL_CTL_ADD, ftpData->connectionData.theMainSocket, &event) == -1)
    {
        LOGF_NOW("%sCan not watch the listening socket: %s, exiting", LOG_FATAL_PREFIX, strerror(errno));
        exit(EXIT_FAILURE);
    }
}

void fdAdd(ftpDataType * ftpData, int index)
{
    struct epoll_event event;

    memset(&event, 0, sizeof(event));
    event.events = EPOLLIN | EPOLLPRI;
    event.data.u32 = (uint32_t)index + 1;

    if (epoll_ctl(ftpData->connectionData.epollFd, EPOLL_CTL_ADD, ftpData->clients[index].socketDescriptor, &event) == -1)
    {
        /* the client is not watched: it would stay connected until the idle timeout, without being served */
        LOGF("%sCan not watch the client %d: %s", LOG_ERROR_PREFIX, index, strerror(errno));
        markClientForClosing(ftpData, index, "can not be watched (epoll)");
    }
}

static void fdRemove(ftpDataType * ftpData, int index)
{
    /* not watched any more (the close would do it too, but not with a copy of the descriptor around) */
    epoll_ctl(ftpData->connectionData.epollFd, EPOLL_CTL_DEL, ftpData->clients[index].socketDescriptor, NULL);
}

#else /* poll() */

void fdInit(ftpDataType * ftpData)
{
    ftpData->connectionData.mainSocketReady = 0;
    ftpData->connectionData.pollDescriptors = (struct pollfd *) DYNMEM_malloc(sizeof(struct pollfd) * ((size_t)ftpData->ftpParameters.maxClients + 1), &ftpData->generalDynamicMemoryTable, "PollDescriptors");
    ftpData->connectionData.pollClientIndex = (int *) DYNMEM_malloc(sizeof(int) * ((size_t)ftpData->ftpParameters.maxClients + 1), &ftpData->generalDynamicMemoryTable, "PollClientIndex");

    if (ftpData->connectionData.pollDescriptors == NULL || ftpData->connectionData.pollClientIndex == NULL)
    {
        LOGF_NOW("%sCan not allocate the list of descriptors, exiting", LOG_FATAL_PREFIX);
        exit(EXIT_FAILURE);
    }
}

void fdAdd(ftpDataType * ftpData, int index)
{
    /* nothing to do: the connected clients are all in the list built by waitForClientEvents() */
    (void)ftpData;
    (void)index;
}

static void fdRemove(ftpDataType * ftpData, int index)
{
    (void)ftpData;
    (void)index;
}

#endif

void fdPause(ftpDataType * ftpData, int index)
{
    /* with poll() the list of the descriptors is built at every wait and leaves out the clients with a job (waitForClientEvents) */
    fdRemove(ftpData, index);
}

void fdResume(ftpDataType * ftpData, int index)
{
    fdAdd(ftpData, index);
}

void closeSocket(ftpDataType * ftpData, int processingSocket)
{
    /* a slow command still running in its thread writes on this socket and on its TLS object: it ends first (the descriptor number could be
       reused, and SSL_shutdown() below must not run together with its SSL_write()). The control loop comes here only when it has ended. */
    joinSlowJob(ftpData, processingSocket);

#ifdef OPENSSL_ENABLED
	/* The condition used to be dataChannelIsTls (the protection of the data
	   channel) and the shutdown was attempted only in passive mode. Whenever
	   the control connection uses TLS, close it properly (see
	   tlsShutdownBounded()). */
	if (ftpData->clients[processingSocket].tlsIsEnabled == 1 &&
	    ftpData->clients[processingSocket].ssl != NULL)
	{
		/* Our close_notify is sent, the one of the client is not waited for (it is
		   not required, RFC 8446 6.1, and many clients never send it). This runs in
		   the control thread: waiting here, even for a short time, let any client
		   that stays connected after QUIT slow down everybody else. */
		tlsShutdownBounded(ftpData->clients[processingSocket].ssl,
		                   ftpData->clients[processingSocket].socketDescriptor, 0, 0, NULL);
	}
#endif

    //Close the socket
    shutdown(ftpData->clients[processingSocket].socketDescriptor, SHUT_RDWR);
    close(ftpData->clients[processingSocket].socketDescriptor);

    resetClientData(ftpData, processingSocket, 0);
    //resetWorkerData(ftpData, processingSocket, 0);
    
    //Update client connecteds
    ftpData->connectedClients--;
    if (ftpData->connectedClients < 0) 
    {
        ftpData->connectedClients = 0;
    }

    //my_printf("Client id: %d disconnected", processingSocket);
    //my_printf("\nServer: Clients connected:%d", ftpData->connectedClients);
    return;
}

/* Closes the connection, or says that it must be closed and comes back later if a thread of the client is still running: waiting for
   it here would stop every client. Returns 1 if it is closed. */
int closeClientIfPossible(ftpDataType * ftpData, int processingSocket)
{
    clientDataType *client = &ftpData->clients[processingSocket];

    client->closeTheClient = 1;

    /* a slow command is running in its thread: the connection is shut down, what the thread writes fails at once */
    if (client->jobRunning == 1 && __atomic_load_n(&client->jobFinished, __ATOMIC_ACQUIRE) == 0)
    {
        shutdown(client->socketDescriptor, SHUT_RDWR);
        return 0;
    }

    /* the data worker: the first time it has a moment to end, as it nearly always does */
    if (dataWorkerHasEnded(ftpData, processingSocket, client->waitingForWorker == 0 ? WORKER_STOP_WAIT_US : 0) == 0)
    {
        waitForDataWorker(ftpData, processingSocket);
        return 0;
    }

    closeClient(ftpData, processingSocket);
    return 1;
}

void closeClient(ftpDataType * ftpData, int processingSocket)
{
    clientDataType *client = &ftpData->clients[processingSocket];

    dataWorkerIsNotAwaited(ftpData, processingSocket);

    /* refused connections (too many from an address) are not logged one by one */
    if (client->accessLogged == 1)
    {
        LOG_ACCESS(ftpData, processingSocket, "connection closed: %s (after %d s)",
                   client->closeReason != NULL ? client->closeReason : "closed by the server",
                   monotonicSeconds() - (int)client->connectionTimeStamp);
    }

    if (ftpData->clients[processingSocket].workerData.threadIsAlive == 1)
    {
    	handleThreadReuse(ftpData, processingSocket);
    }

    fdRemove(ftpData, processingSocket);
    ftpData->clients[processingSocket].socketEventReady = 0;

    closeSocket(ftpData, processingSocket);
    return;
}

void checkClientConnectionTimeout(ftpDataType * ftpData)
{
    int processingSock;
    int now = monotonicSeconds();

    for (processingSock = 0; processingSock < ftpData->ftpParameters.maxClients; processingSock++)
    {
        const char *theReason = NULL;

        /* No connection active*/
        if (ftpData->clients[processingSock].socketDescriptor < 0 ||
            ftpData->clients[processingSock].socketIsConnected == 0) 
            {
                continue;
            }

        /* A slow command is running in its thread (STAT, HASH, PAM, the authentication hook): it is not idle, and the 421 would
           wait for the reply that the thread is writing. The times are looked at again when the command has ended. */
        if (ftpData->clients[processingSock].jobRunning == 1 || ftpData->clients[processingSock].waitingForWorker == 1)
        {
            continue;
        }

        #ifdef OPENSSL_ENABLED
        /* A handshake that has stopped half way gives no more events on the socket: its time is looked at here too */
        if (ftpData->clients[processingSock].tlsIsNegotiating == 1 && ftpData->clients[processingSock].closeTheClient == 0 &&
            now - (int)ftpData->clients[processingSock].tlsNegotiatingTimeStart > TLS_NEGOTIATING_TIMEOUT)
        {
            markClientForClosing(ftpData, processingSock, "TLS handshake not completed in time");
            continue;
        }
        #endif

        /* Max idle time check, close the connection if time is elapsed */
        if (ftpData->ftpParameters.maximumIdleInactivity != 0 &&
            now - (int)ftpData->clients[processingSock].lastActivityTimeStamp > ftpData->ftpParameters.maximumIdleInactivity)
        {
            theReason = "421 Timeout, closing control connection.\r\n";
            setCloseReason(ftpData, processingSock, "idle timeout (IDLE_MAX_TIMEOUT)");
        }
        /* Login time check: activity does not extend it, otherwise a client could hold a
           slot forever without authenticating by sending NOOP (or USER, AUTH...) */
        else if (ftpData->ftpParameters.loginTimeout != 0 &&
                 ftpData->clients[processingSock].login.userLoggedIn == 0 &&
                 now - (int)ftpData->clients[processingSock].loginTimerStart > ftpData->ftpParameters.loginTimeout)
        {
            theReason = "421 Login timeout, closing control connection.\r\n";
            setCloseReason(ftpData, processingSock, "login not completed in time (LOGIN_TIMEOUT)");
        }

        if (theReason != NULL && ftpData->clients[processingSock].closeTheClient == 0)
        {
            /* RFC 959: 421 when the server closes the control connection. Not sent in
               the middle of a TLS handshake, where it would only corrupt it. */
            if (ftpData->clients[processingSock].tlsIsNegotiating == 0)
            {
                socketPrintf(ftpData, processingSock, "s", theReason);
            }

            ftpData->clients[processingSock].closeTheClient = 1;
        }
    }
}

void flushLoginWrongTriesData(ftpDataType * ftpData)
{
    static time_t last = 0;
    time_t now = monotonicSeconds();

    (void)ftpData;
    if (now - last >= 60)
    {
        last = now;
        addressTablesClean(WRONG_PASSWORD_ALLOWED_RETRY_TIME, now);
    }
}

#ifdef OPENSSL_ENABLED
/* A TLS record (up to 16 KB) is decrypted as a whole at the first read, but the control
   channel reads 4096 bytes at a time: the rest stays inside OpenSSL, where select()
   does not see it. 1 = yes, 0 = no, -1 = not known now (a reply is being written): ask again soon. */
static int hasDecryptedDataWaiting(ftpDataType * ftpData, int index)
{
    int pending;

    if (isClientConnected(ftpData, index) == 0 ||
        ftpData->clients[index].tlsIsEnabled == 0 ||
        ftpData->clients[index].ssl == NULL)
    {
        return 0;
    }

    /* a slow command is running: the client is not read until it has ended (and STAT keeps the mutex meanwhile) */
    if (ftpData->clients[index].jobRunning == 1 || ftpData->clients[index].waitingForWorker == 1)
    {
        return 0;
    }

    /* the worker may be writing a reply on the same SSL object: the control thread serves every client and does not wait for it */
    if (pthread_mutex_trylock(&ftpData->clients[index].writeMutex) != 0)
    {
        return -1;
    }
    pending = SSL_pending(ftpData->clients[index].ssl);
    pthread_mutex_unlock(&ftpData->clients[index].writeMutex);

    return pending > 0;
}
#endif

/* Waits (at most 10 seconds) for activity and marks who has it: the listening socket
   (mainSocketReady) and every client with something to read, an error or a hang up (socketEventReady). */
void stopAcceptingConnections(ftpDataType *ftpData)
{
    if (ftpData->connectionData.theMainSocket < 0)
        return;

#ifdef UFTP_USE_EPOLL
    epoll_ctl(ftpData->connectionData.epollFd, EPOLL_CTL_DEL, ftpData->connectionData.theMainSocket, NULL);
#endif
    shutdown(ftpData->connectionData.theMainSocket, SHUT_RDWR);
    close(ftpData->connectionData.theMainSocket);
    ftpData->connectionData.theMainSocket = -1;       /* poll() ignores a negative descriptor */
    ftpData->connectionData.mainSocketReady = 0;
}

int waitForClientEvents(ftpDataType * ftpData)
{
    int timeoutMilliseconds = 10000;
    int count;

    /* an orderly stop is going on: the transfers in progress are looked at often (and a signal ends the wait anyway) */
    if (uftpShutdownRequested)
        timeoutMilliseconds = 200;
    else if (ftpData->ftpParameters.controlSocket[0] != '\0')
        timeoutMilliseconds = 200;          /* what uftpctl waits, at most */
    else if (ftpData->ftpParameters.healthPort != 0)
        timeoutMilliseconds = 1000;         /* what the metrics say is at most a second or two old */

    /* a slow command is running in a thread: its end is seen at the next turn, so do not sleep long (a few ms of delay for its client) */
    if ((ftpData->jobsRunning > 0 || ftpData->workersAwaited > 0) && timeoutMilliseconds > 10)
        timeoutMilliseconds = 10;

    #ifdef OPENSSL_ENABLED
    /* a client with data already decrypted is readable now: do not wait for the socket */
    for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        int waiting = hasDecryptedDataWaiting(ftpData, i);

        if (waiting == 1)
        {
            timeoutMilliseconds = 0;
            break;
        }
        if (waiting == -1 && timeoutMilliseconds > 10)
        {
            timeoutMilliseconds = 10;
        }
    }
    #endif

    ftpData->connectionData.mainSocketReady = 0;
    for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        ftpData->clients[i].socketEventReady = 0;

        /* A client that is to be closed (QUIT, a failed login, a refused connection...) is closed at the next turn of the
           loop: with nothing else happening that turn started only after the 10 seconds of the wait, and the connection
           stayed open that long after the 221 of QUIT (a client that waits for the server to close it waited 10 s). */
        /* (not one with a slow command in progress: it is closed when the command has ended) */
        if (ftpData->clients[i].closeTheClient == 1 && ftpData->clients[i].jobRunning == 0 && ftpData->clients[i].waitingForWorker == 0)
        {
            timeoutMilliseconds = 0;
        }

        /* QUIT during a transfer: the connection is closed soon after the end of the transfer */
        if (ftpData->clients[i].quitRequested == 1 && timeoutMilliseconds > QUIT_CHECK_MS)
        {
            timeoutMilliseconds = QUIT_CHECK_MS;
        }
    }

#ifdef UFTP_USE_EPOLL
    count = epoll_wait(ftpData->connectionData.epollFd, ftpData->connectionData.events, ftpData->ftpParameters.maxClients + 1, timeoutMilliseconds);

    for (int e = 0; e < count; e++)
    {
        uint32_t who = ftpData->connectionData.events[e].data.u32;

        if (who == 0)
        {
            ftpData->connectionData.mainSocketReady = 1;
        }
        else if (who <= (uint32_t)ftpData->ftpParameters.maxClients)
        {
            ftpData->clients[who - 1].socketEventReady = 1;
        }
    }
#else
    {
        struct pollfd *list = ftpData->connectionData.pollDescriptors;
        int used = 0;

        list[0].fd = ftpData->connectionData.theMainSocket;
        list[0].events = POLLIN;
        list[0].revents = 0;
        ftpData->connectionData.pollClientIndex[0] = -1;
        used = 1;

        for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
        {
            if (isClientConnected(ftpData, i) == 1 && ftpData->clients[i].jobRunning == 0 && ftpData->clients[i].waitingForWorker == 0)
            {
                list[used].fd = ftpData->clients[i].socketDescriptor;
                list[used].events = POLLIN | POLLPRI;
                list[used].revents = 0;
                ftpData->connectionData.pollClientIndex[used] = i;
                used++;
            }
        }

        count = poll(list, (nfds_t)used, timeoutMilliseconds);

        /* any event, an error or a hang up included, is "ready": the read finds out */
        for (int e = 0; count > 0 && e < used; e++)
        {
            if (list[e].revents == 0)
            {
                continue;
            }
            if (e == 0)
            {
                ftpData->connectionData.mainSocketReady = 1;
            }
            else
            {
                ftpData->clients[ftpData->connectionData.pollClientIndex[e]].socketEventReady = 1;
            }
        }
    }
#endif

    #ifdef OPENSSL_ENABLED
    for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        if (hasDecryptedDataWaiting(ftpData, i) == 1)
        {
            ftpData->clients[i].socketEventReady = 1;
        }
    }
    #endif

    return count;
}

int isClientConnected(ftpDataType * ftpData, int cliendId)
{
    if (ftpData->clients[cliendId].socketDescriptor < 0 ||
        ftpData->clients[cliendId].socketIsConnected == 0) 
    {
        return 0;
    }

    return 1;
}

int getAvailableClientSocketIndex(ftpDataType * ftpData)
{
    int socketIndex;
    for (socketIndex = 0; socketIndex < ftpData->ftpParameters.maxClients; socketIndex++)
    {
        if (isClientConnected(ftpData, socketIndex) == 0) 
        {
            return socketIndex;
        }
    }

    /* no socket are available for a new client connection */
    return -1;
}


/* 1 if this address has opened more than MAX_CONNECTION_RATE_PER_IP connections in the current
   minute (this one included). Every connection counts, whatever it does next: a flood is what the
   limit is for. IPv4 as it is, IPv6 as its /64 network (addressKey.h). */
static int connectionRateIsExceeded(ftpDataType * ftpData, const char *address)
{
    char key[INET6_ADDRSTRLEN];

    if (ftpData->ftpParameters.maximumConnectionRatePerIp <= 0)
    {
        return 0;
    }

    addressKey(address, key, sizeof(key));
    return addressNewConnection(key, CONNECTION_RATE_WINDOW, monotonicSeconds()) > ftpData->ftpParameters.maximumConnectionRatePerIp;
}

/* A connection that gets no slot: the reply and the end (it used to take a slot until the next turn of the loop, up to 10 seconds) */
static void refuseSocket(int refusedSocket, const char *message)
{
    healthCount(HEALTH_CONNECTION_REFUSED);
    ssize_t written = send(refusedSocket, message, strlen(message), MSG_NOSIGNAL);
    (void)written;
    shutdown(refusedSocket, SHUT_RDWR);
    close(refusedSocket);
}

/* The server is full. The connections that have not logged in are the ones that can go: they
   are what an attacker fills the slots with, keeping the users out until LOGIN_TIMEOUT. The one
   that has been there for the longest time is sent away (421) and its slot is given to the new
   connection; a client that is logged in is never touched. Returns the free slot, or -1 if
   everybody is logged in. */
static int sendAwayTheOldestUnauthenticatedClient(ftpDataType * ftpData)
{
    int victim = -1;

    for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        if (isClientConnected(ftpData, i) == 1 &&
            ftpData->clients[i].login.userLoggedIn == 0 &&
            ftpData->clients[i].closeTheClient == 0 &&
            ftpData->clients[i].waitingForWorker == 0 &&
            ftpData->clients[i].jobRunning == 0 &&          /* closing it would wait for the end of the job */
            (victim == -1 || ftpData->clients[i].connectionId < ftpData->clients[victim].connectionId))     /* not the time: many can come in one second */
        {
            victim = i;
        }
    }

    if (victim == -1)
    {
        return -1;
    }

    /* not in the middle of a TLS handshake, where a clear text reply would only corrupt it */
    if (ftpData->clients[victim].tlsIsNegotiating == 0)
    {
        socketPrintf(ftpData, victim, "s", "421 Server is full, closing the connection.\r\n");
    }

    setCloseReason(ftpData, victim, "sent away to make room: the server is full");
    closeClient(ftpData, victim);
    return victim;
}

/* accept() failed: there is no connection, so nothing to close (the slot used to be closed, and the clients were not served). Without free
   descriptors or memory the connection stays in the queue and the listening socket stays ready: a short pause, so that the loop does not spin;
   the clients are served meanwhile, and the ones that leave give their descriptors back. */
static void acceptFailed(ftpDataType *ftpData)
{
    int acceptError = errno;

    ftpData->connectionData.mainSocketReady = 0;      /* once for each turn of the control loop */

    /* gone before it was accepted */
    if (acceptError == EAGAIN || acceptError == EWOULDBLOCK || acceptError == EINTR || acceptError == ECONNABORTED)
    {
        return;
    }

    LOGF("%sCan not accept a connection: %s", LOG_ERROR_PREFIX, strerror(acceptError));

    if (acceptError == EMFILE || acceptError == ENFILE || acceptError == ENOMEM || acceptError == ENOBUFS)
    {
        poll(NULL, 0, 10);
    }
}

/* The address of a peer as text: the same form as in clientIpAddress */
static void peerAddressText(const struct sockaddr_storage *peer, char *text, size_t size)
{
    text[0] = '\0';
#ifdef IPV6_ENABLED
    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)peer)->sin6_addr, text, (socklen_t)size);
#else
    inet_ntop(AF_INET, &((const struct sockaddr_in *)peer)->sin_addr, text, (socklen_t)size);
#endif
}

/* A new connection. Who it is comes first: the limits of the address are looked at before a slot is taken, so that a connection that is refused
   does not send anybody away from a full server. Returns 1 if a connection has been accepted or refused, 0 if there was none. */
static unsigned long lastConnectionId = 0;

int evaluateClientSocketConnection(ftpDataType * ftpData)
{
    struct sockaddr_storage peer;
    socklen_t peerSize = sizeof(peer);
    char address[INET6_ADDRSTRLEN];
    int newSocket, index, fromTheSameAddress = 0, rateExceeded;
    clientDataType *client;

    if (ftpData->connectionData.mainSocketReady != 1)
    {
        return 0;
    }

    memset(&peer, 0, sizeof(peer));
    newSocket = accept(ftpData->connectionData.theMainSocket, (struct sockaddr *)&peer, &peerSize);

    if (newSocket == -1)
    {
        acceptFailed(ftpData);
        return 0;
    }

    fcntl(newSocket, F_SETFL, O_NONBLOCK);
    peerAddressText(&peer, address, sizeof(address));

    for (int i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        if (strcmp(address, ftpData->clients[i].clientIpAddress) == 0)
        {
            fromTheSameAddress++;
        }
    }

    /* every connection counts for the limit of the rate, also the ones refused below for another
       reason (it used to be asked only if the limit per address had not been reached) */
    rateExceeded = connectionRateIsExceeded(ftpData, address);

    if (ftpData->ftpParameters.maximumConnectionsPerIp > 0 && fromTheSameAddress >= ftpData->ftpParameters.maximumConnectionsPerIp)
    {
        char message[INET6_ADDRSTRLEN + 80];

        snprintf(message, sizeof(message), "530 too many connection from your ip address %s \r\n", address);
        refuseSocket(newSocket, message);
        LOGF("%stoo many connection from ip address: %s maximum allowed: %d", LOG_SECURITY_PREFIX, address, ftpData->ftpParameters.maximumConnectionsPerIp);
        return 1;
    }

    if (rateExceeded == 1)
    {
        refuseSocket(newSocket, "421 Too many connections from your address, please try again later.\r\n");
        LOGF("%sConnection refused: %s opened more than %d connections in the last minute", LOG_SECURITY_PREFIX,
             address, ftpData->ftpParameters.maximumConnectionRatePerIp);
        return 1;
    }

    index = getAvailableClientSocketIndex(ftpData);

    if (index == -1)
    {
        index = sendAwayTheOldestUnauthenticatedClient(ftpData);
    }

    if (index == -1)
    {
        refuseSocket(newSocket, "421 Server reached the maximum number of connections, please try later.\r\n");
        LOGF("%sConnection refused: the server has reached the maximum number of clients (%d)", LOG_DEBUG_PREFIX, ftpData->ftpParameters.maxClients);
        return 1;
    }

    client = &ftpData->clients[index];

    /* the buffers of the connection (about 20 KB): made now, freed when it ends */
    if (clientBuffersAllocate(ftpData, index) != 0)
    {
        LOGF("%sNo memory for a new connection: refused", LOG_ERROR_PREFIX);
        close(newSocket);
        return 1;
    }

    client->socketDescriptor = newSocket;
    ftpData->connectedClients++;
    setTcpNoDelay(newSocket);
    client->socketIsConnected = 1;
    fdAdd(ftpData, index);

    memcpy(&client->client_sockaddr_in, &peer, sizeof(client->client_sockaddr_in));
    client->sockaddr_in_size = sizeof(client->client_sockaddr_in);
    snprintf(client->clientIpAddress, sizeof(client->clientIpAddress), "%s", address);
    client->sockaddr_in_server_size = sizeof(client->server_sockaddr_in);
    getsockname(newSocket, (struct sockaddr *)&client->server_sockaddr_in, &client->sockaddr_in_server_size);

#ifdef IPV6_ENABLED
    client->clientPort = (int) ntohs(client->client_sockaddr_in.sin6_port);
    inet_ntop(AF_INET6, &client->server_sockaddr_in.sin6_addr, client->serverIpAddress, sizeof(client->serverIpAddress));

    /* an IPv4 client on the IPv6 socket */
    client->isIpV6 = is_ipv4_mapped_ipv6(client->clientIpAddress) ? 0 : 1;
    if (client->isIpV6 == 0)
    {
        sscanf(client->serverIpAddress, "::ffff:%d.%d.%d.%d", &client->serverIpV4AddressInteger[0], &client->serverIpV4AddressInteger[1],
               &client->serverIpV4AddressInteger[2], &client->serverIpV4AddressInteger[3]);
    }
#else
    client->clientPort = (int) ntohs(client->client_sockaddr_in.sin_port);
    inet_ntop(AF_INET, &client->server_sockaddr_in.sin_addr, client->serverIpAddress, INET_ADDRSTRLEN);
    sscanf(client->serverIpAddress, "%d.%d.%d.%d", &client->serverIpV4AddressInteger[0], &client->serverIpV4AddressInteger[1],
           &client->serverIpV4AddressInteger[2], &client->serverIpV4AddressInteger[3]);
#endif

    client->connectionTimeStamp = monotonicSeconds();
    client->lastActivityTimeStamp = monotonicSeconds();
    client->loginTimerStart = monotonicSeconds();

    client->accessLogged = 1;
    client->connectionId = ++lastConnectionId;
    client->transferCommand[0] = '\0';
    healthCount(HEALTH_CONNECTION_OPENED);
    LOG_CLIENT(ftpData, index, LOG_ACCESS_PREFIX, "connection opened");

    if (socketPrintf(ftpData, index, "s", ftpData->welcomeMessage) <= 0)
    {
        client->closeTheClient = 1;
    }

    return 1;
}

#ifdef OPENSSL_ENABLED
/* The data connection of a client can not be used any more (the client closed it during
   the TLS handshake, or never started TLS). Only the data connection is closed, by the
   worker; the session stays and the client can open a new data connection.

   If a transfer command had already been accepted (150 sent), it gets its final reply
   (426): the client used to wait for it for ever. The flag is changed under the mutex
   used to give commands to the worker, so a command arriving right now is either seen
   here or refused with 425. */
static void abandonDataConnection(ftpDataType *ftpData, int theSocketId, const char *reason)
{
    pthread_mutex_lock(&ftpData->clients[theSocketId].conditionMutex);
    ftpData->clients[theSocketId].workerData.socketIsReadyForConnection = 0;
    int commandAccepted = ftpData->clients[theSocketId].workerData.commandReceived;
    pthread_mutex_unlock(&ftpData->clients[theSocketId].conditionMutex);

    if (commandAccepted == 1)
    {
        LOG_ACCESS(ftpData, theSocketId, "transfer aborted: %s", reason);
        ftpData->clients[theSocketId].workerData.commandProcessed = 1;
        snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL,
                 "426 Connection closed; transfer aborted\r\n");
    }
}

static long long int monotonicMs(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int acceptSSLConnection(int theSocketId, ftpDataType * ftpData)
{
    SSL *ssl = ftpData->clients[theSocketId].workerData.serverSsl;
    int sockfd = ftpData->clients[theSocketId].workerData.socketConnection;

    if (ssl == NULL)
    {
        /* made here, when the data connection needs it (it is freed when the transfer is over) */
        /* the context of the control connection, not the one of now: after a new certificate (SIGHUP) a session of before is resumed all the same.
           The control thread does not change ssl while there is a worker (resetSessionForAuth). */
        ssl = SSL_new(SSL_get_SSL_CTX(ftpData->clients[theSocketId].ssl));
        if (ssl == NULL)
        {
            markClientForClosing(ftpData, theSocketId, "TLS setup of the data connection failed (SSL_new)");
            return -1;
        }
        #if OPENSSL_VERSION_NUMBER >= 0x10101000L
        /* No TLS 1.3 session ticket on the data connection. A client that uploads starts to send
           the file right after its Finished; over a link with some latency the ticket of the
           server crosses with the data and GnuTLS clients (lftp, FileZilla) answer with a reset:
           426 and a file cut after the first TLS record. The control connection still sends the
           tickets, which are what a client resumes. */
        SSL_set_num_tickets(ssl, 0);
        #endif
        ftpData->clients[theSocketId].workerData.serverSsl = ssl;

        /* only the sessions of the control connection of this client (see resetSessionForAuth) */
        if (ftpData->ftpParameters.tlsRequireSessionReuse == 1 &&
            SSL_set_session_id_context(ssl, ftpData->clients[theSocketId].tlsSessionContext, sizeof(ftpData->clients[theSocketId].tlsSessionContext)) != 1)
        {
            markClientForClosing(ftpData, theSocketId, "TLS setup of the data connection failed (SSL_set_session_id_context)");
            return -1;
        }
    }

    my_printf("\nSSL SSL_set_fd start");
    
    int rc = SSL_set_fd(ssl, sockfd);
    if (rc == 0)
    {
        my_printf("\nSSL ERRORS ON SSL_set_fd");
        markClientForClosing(ftpData, theSocketId, "TLS setup of the data connection failed (SSL_set_fd)");
        return -1;
    }
    my_printf("\nSSL SSL_set_fd end");

    int flags = fcntl(sockfd, F_GETFL, 0);
    if (flags == -1)
    {
        LOGF("%sfcntl (get flags) failed on the data connection: %s", LOG_ERROR_PREFIX, strerror(errno));
        ftpData->clients[theSocketId].closeTheClient = 1;
        return -1;
    }

    if (fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) == -1)
    {
        LOGF("%sfcntl (non blocking) failed on the data connection: %s", LOG_ERROR_PREFIX, strerror(errno));
        ftpData->clients[theSocketId].closeTheClient = 1;
        return -1;
    }

    my_printf("\nSSL accept start");

    /* The server side of a handshake never calls SSL_set_session(): that is a client
       API and it corrupts the ServerHello (clients abort with "unsolicited extension").
       A client that wants to resume the session of the control connection offers it
       in its ClientHello and the session cache of the SSL_CTX takes care of it. */

    SSL_set_accept_state(ssl);

    /* The error queue is thread-local: start the handshake with it empty so
       that the reason of a failure below is the one of this handshake. */
    ERR_clear_error();

    /* Some clients start TLS only after the 150 reply, which needs the transfer
       command: TLS_DATA_HANDSHAKE_TIMEOUT_MS leaves room for that and for slow links.
       The wait is in the data worker and delays nobody else; usleep() is a
       cancellation point, so a new PASV or ABOR still stops the worker at once. */
    long long int deadline = monotonicMs() + TLS_DATA_HANDSHAKE_TIMEOUT_MS;

    while (1)
    {
        ERR_clear_error();
        rc = SSL_accept(ssl);

        if (rc == 1)
        {
            my_printf("\n------------------------------------------- SSL_accept success");
            break;
        }

        int err = SSL_get_error(ssl, rc);

        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        {
            if (monotonicMs() >= deadline)
            {
                /* It used to close the whole session, after 5 seconds */
                LOG_CLIENT(ftpData, theSocketId, LOG_DEBUG_PREFIX,
                           "TLS handshake of the data connection not completed in %d s, data connection closed",
                           TLS_DATA_HANDSHAKE_TIMEOUT_MS / 1000);
                ERR_clear_error();
                abandonDataConnection(ftpData, theSocketId, "TLS handshake of the data connection not completed in time");
                return -1;
            }

            /* wait for the message of the client (or for the socket to be writable) at most 10 ms, and try
               again at once when it arrives: a usleep() of 10 ms made every transfer wait 10 to 20 ms.
               poll() is a cancellation point too, like the usleep() it replaces. */
            {
                struct pollfd waiting;
                waiting.fd = ftpData->clients[theSocketId].workerData.socketConnection;
                waiting.events = (err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN;
                waiting.revents = 0;
                if (poll(&waiting, 1, 10) < 0 && errno != EINTR)
                    usleep(1000);
            }
            continue;
        }
        else
        {
            unsigned long tlsErrorCode = ERR_peek_last_error();
            int clientAbort = 0;

            /* A client that closes the data connection before or during the
               handshake (for example after a transfer command was refused) is
               not a reason to close the control connection too. */
            #ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
            if (ERR_GET_REASON(tlsErrorCode) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
                clientAbort = 1;
            #endif
            if (err == SSL_ERROR_ZERO_RETURN ||
                (err == SSL_ERROR_SYSCALL && tlsErrorCode == 0))
                clientAbort = 1;

            if (clientAbort)
            {
                LOG_CLIENT(ftpData, theSocketId, LOG_DEBUG_PREFIX,
                           "TLS handshake of the data connection aborted by the client");
                ERR_clear_error();
                abandonDataConnection(ftpData, theSocketId, "data connection closed by the client before the TLS handshake");
                return -1;
            }

            my_printf("\n-------------------------------------------SSL_accept failed:");
            char tlsError[160] = "";
            ERR_error_string_n(tlsErrorCode, tlsError, sizeof(tlsError));
            LOG_CLIENT(ftpData, theSocketId, LOG_ERROR_PREFIX, "TLS handshake of the data connection failed: %s", tlsError);
            ERR_print_errors_fp(stderr);
            markClientForClosing(ftpData, theSocketId, "TLS handshake of the data connection failed");
            return -1;
        }
    }

    if (SSL_session_reused(ssl)) {
        my_printf("\n**** FTPS data connection reused control TLS session.\n");
    } else {
        my_printf("\n**** FTPS data connection did NOT reuse TLS session.\n");

        /* TLS_REQUIRE_SESSION_REUSE: a data connection that starts a new session could be one of somebody else who
           reached the passive port before the client (the TLS session of the control connection proves who it is). */
        if (ftpData->ftpParameters.tlsRequireSessionReuse == 1)
        {
            LOG_CLIENT(ftpData, theSocketId, LOG_SECURITY_PREFIX,
                       "data connection refused: it did not resume the TLS session of the control connection (TLS_REQUIRE_SESSION_REUSE)");
            ERR_clear_error();
            abandonDataConnection(ftpData, theSocketId, "the data connection did not reuse the TLS session of the control connection");
            if (ftpData->clients[theSocketId].workerData.commandProcessed == 1)
                snprintf(ftpData->clients[theSocketId].workerData.theCommandResponse, STRING_SZ_SMALL,
                         "522 The data connection must reuse the TLS session\r\n");
            return -1;
        }
    }

    if (fcntl(sockfd, F_SETFL, flags) == -1)
    {
        LOGF("%sfcntl (blocking) failed on the data connection: %s", LOG_ERROR_PREFIX, strerror(errno));
        ftpData->clients[theSocketId].closeTheClient = 1;
        return -1;
    }

    return 1;
}
#endif

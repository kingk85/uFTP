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
/*
 * The MIT License
 * Copyright 2018 Ugo Cirmignani.
 * [license text unchanged...]
 */

#ifdef OPENSSL_ENABLED
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <string.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/conf.h>

#include "openSsl.h"
#include "fileManagement.h"
#include "../debugHelper.h"
#include "log.h"

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#define NEED_OPENSSL_THREADING 1
#else
#define NEED_OPENSSL_THREADING 0
#endif

#if NEED_OPENSSL_THREADING
#define MUTEX_TYPE       pthread_mutex_t
#define MUTEX_SETUP(x)   pthread_mutex_init(&(x), NULL)
#define MUTEX_CLEANUP(x) pthread_mutex_destroy(&(x))
#define MUTEX_LOCK(x)    pthread_mutex_lock(&(x))
#define MUTEX_UNLOCK(x)  pthread_mutex_unlock(&(x))
#define THREAD_ID        pthread_self()
static MUTEX_TYPE *mutex_buf = NULL;
#endif

void initOpenssl()
{
#if NEED_OPENSSL_THREADING
    thread_setup();
#endif
    // No longer needed in OpenSSL >= 1.1.0
    // OpenSSL_add_all_algorithms();
    // SSL_load_error_strings();
    // ERR_load_BIO_strings();
    // ERR_load_crypto_strings();
    // SSL_library_init();
}

void cleanupOpenssl()
{
#if NEED_OPENSSL_THREADING
    thread_cleanup();
#endif
    // Deprecated in OpenSSL >= 1.1.0
    // EVP_cleanup();
}

/* What went wrong, with the first error of OpenSSL. Always 0. */
static int tlsSetupError(char *error, size_t errorSize, const char *what, const char *path)
{
    char reason[256] = "";
    unsigned long errorCode = ERR_get_error();

    if (errorCode != 0)
        ERR_error_string_n(errorCode, reason, sizeof(reason));

    snprintf(error, errorSize, "%s %s %s", what, path != NULL ? path : "", reason);
    return 0;
}

#define KEY_PASSWORD_SIZE 1024

typedef struct
{
    char text[KEY_PASSWORD_SIZE];
    int isSet;
    int asked;          /* the key has asked for it: it is protected */
} keyPasswordType;

/* The first line of the file. 0 if there is none: a key that needs it could not be read. */
static int readKeyPassword(const char *path, keyPasswordType *password, char *error, size_t errorSize)
{
    struct stat info;
    ssize_t got = 0, length = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);

    if (fd < 0 || fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
    {
        if (fd >= 0)
            close(fd);
        return tlsSetupError(error, errorSize, "TLS_KEY_PASSWORD_FILE can not be read:", path);
    }

    while (length < KEY_PASSWORD_SIZE && (got = read(fd, password->text + length, (size_t)(KEY_PASSWORD_SIZE - length))) > 0)
        length += got;
    close(fd);

    if (got < 0)
    {
        OPENSSL_cleanse(password->text, sizeof(password->text));
        return tlsSetupError(error, errorSize, "TLS_KEY_PASSWORD_FILE can not be read:", path);
    }

    for (ssize_t i = 0; i < length; i++)
    {
        if (password->text[i] == '\n' || password->text[i] == '\r')
        {
            OPENSSL_cleanse(password->text + i, (size_t)(KEY_PASSWORD_SIZE - i));
            length = i;
        }
    }

    if (length == 0 || length >= KEY_PASSWORD_SIZE)
    {
        OPENSSL_cleanse(password->text, sizeof(password->text));
        return tlsSetupError(error, errorSize, length == 0 ? "TLS_KEY_PASSWORD_FILE has no password in its first line:" : "the password in TLS_KEY_PASSWORD_FILE is too long:", path);
    }

    password->isSet = 1;
    return 1;
}

/* The question of OpenSSL when the key is protected. Without a password the answer is "none": the default would ask the terminal, and a server that
   starts with nobody in front of it would wait for ever. */
static int keyPasswordCallback(char *buffer, int size, int forWriting, void *data)
{
    keyPasswordType *password = (keyPasswordType *)data;
    int length;

    (void)forWriting;
    password->asked = 1;
    length = (int)strlen(password->text);

    if (password->isSet == 0 || length > size)
        return -1;

    memcpy(buffer, password->text, (size_t)length);
    return length;
}

static int loadPrivateKey(SSL_CTX *ctx, const char *keyPath, const char *keyPasswordFile, char *error, size_t errorSize)
{
    keyPasswordType password;
    int loaded;

    memset(&password, 0, sizeof(password));
    if (keyPasswordFile != NULL && keyPasswordFile[0] != '\0' && readKeyPassword(keyPasswordFile, &password, error, errorSize) == 0)
        return 0;

    SSL_CTX_set_default_passwd_cb(ctx, keyPasswordCallback);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, &password);
    ERR_clear_error();
    loaded = SSL_CTX_use_PrivateKey_file(ctx, keyPath, SSL_FILETYPE_PEM);
    SSL_CTX_set_default_passwd_cb(ctx, NULL);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, NULL);
    OPENSSL_cleanse(password.text, sizeof(password.text));

    if (loaded > 0)
        return 1;

    if (password.asked == 1 && password.isSet == 0)
        return tlsSetupError(error, errorSize, "the private key is protected by a password, set TLS_KEY_PASSWORD_FILE:", keyPath);

    /* a key that could be read but is not the one of the certificate: the error is of the X.509 library */
    if (password.asked == 1 && ERR_GET_LIB(ERR_peek_error()) != ERR_LIB_X509)
        return tlsSetupError(error, errorSize, "what is in TLS_KEY_PASSWORD_FILE is not the password of the private key:", keyPath);

    return tlsSetupError(error, errorSize, "invalid private key:", keyPath);
}

static int configureContext(SSL_CTX *ctx, const char *certPath, const char *keyPath, const char *keyPasswordFile,
                            const char *minVersion, const char *ciphers, const char *cipherSuites, char *error, size_t errorSize)
{
    if (!FILE_IsFile(certPath, 1)) {
        return tlsSetupError(error, errorSize, "certificate file not found (CERTIFICATE_PATH):", certPath);
    }

    if (!FILE_IsFile(keyPath, 1)) {
        return tlsSetupError(error, errorSize, "private key file not found (PRIVATE_CERTIFICATE_PATH):", keyPath);
    }

    // Removed SSL_CTX_set_ecdh_auto (no-op since OpenSSL 1.1.0)

    /* TLS_MIN_VERSION: 1.0 and 1.1 are never offered */
    if (strcmp(minVersion, "1.2") == 0) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    }
    else if (strcmp(minVersion, "1.3") == 0) {
#ifdef TLS1_3_VERSION
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
#else
        return tlsSetupError(error, errorSize, "TLS_MIN_VERSION = 1.3 is not possible: this OpenSSL has no TLS 1.3. Value:", minVersion);
#endif
    }
    else {
        return tlsSetupError(error, errorSize, "TLS_MIN_VERSION must be 1.2 or 1.3 (1.0 and 1.1 are not offered), not:", minVersion);
    }

    /* TLS_CIPHERS: the ciphers of TLS 1.2 and lower; the call fails if the list matches no cipher */
    if (SSL_CTX_set_cipher_list(ctx, ciphers) != 1) {
        return tlsSetupError(error, errorSize, "TLS_CIPHERS matches no cipher of this OpenSSL:", ciphers);
    }

    /* TLS_CIPHERSUITES: the suites of TLS 1.3, unset = those of OpenSSL */
    if (cipherSuites != NULL && cipherSuites[0] != '\0') {
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
        if (SSL_CTX_set_ciphersuites(ctx, cipherSuites) != 1) {
            return tlsSetupError(error, errorSize, "TLS_CIPHERSUITES matches no TLS 1.3 suite of this OpenSSL:", cipherSuites);
        }
#else
        return tlsSetupError(error, errorSize, "TLS_CIPHERSUITES needs OpenSSL 1.1.1 or later:", cipherSuites);
#endif
    }

    /* the whole chain: the first certificate is the one of the server, the others (fullchain.pem) are sent to the client too */
    if (SSL_CTX_use_certificate_chain_file(ctx, certPath) <= 0) {
        return tlsSetupError(error, errorSize, "invalid certificate:", certPath);
    }

    if (loadPrivateKey(ctx, keyPath, keyPasswordFile, error, errorSize) == 0)
        return 0;

    // Enable session cache on server side
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    return 1;
}

SSL_CTX *createServerContext(const char *certPath, const char *keyPath, const char *keyPasswordFile,
                             const char *minVersion, const char *ciphers, const char *cipherSuites, char *error, size_t errorSize)
{
    SSL_CTX *ctx;

    ERR_clear_error();
    ctx = SSL_CTX_new(TLS_server_method());

    if (ctx == NULL)
        (void)tlsSetupError(error, errorSize, "unable to create the server context", NULL);
    else if (configureContext(ctx, certPath, keyPath, keyPasswordFile, minVersion, ciphers, cipherSuites, error, errorSize) == 0)
    {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }

    return ctx;
}

long long int tlsCertificateEndTime(SSL_CTX *ctx)
{
    X509 *certificate = SSL_CTX_get0_certificate(ctx);
    int days = 0, seconds = 0;

    if (certificate == NULL || ASN1_TIME_diff(&days, &seconds, NULL, X509_get0_notAfter(certificate)) != 1)
        return 0;

    return (long long int)time(NULL) + (long long int)days * 86400 + seconds;
}

const char *tlsCertificateEnd(SSL_CTX *ctx, char *text, size_t size)
{
    X509 *certificate = SSL_CTX_get0_certificate(ctx);
    BIO *out = BIO_new(BIO_s_mem());
    int length = 0;

    if (certificate != NULL && out != NULL && ASN1_TIME_print(out, X509_get0_notAfter(certificate)) == 1)
        length = BIO_read(out, text, (int)size - 1);

    text[length > 0 ? length : 0] = '\0';
    BIO_free(out);
    return length > 0 ? text : "?";
}

static long long int monotonicMilliseconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long long int)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Waits until the socket is ready for the requested event, the timeout expires or
   *stopRequested becomes non zero (checked every few milliseconds; NULL = not used).
   Returns 1 when ready, 0 otherwise. */
static int waitSocketEvent(int fd, short events, long long int timeoutMilliseconds, const _Atomic int *stopRequested)
{
    struct pollfd descriptor;
    long long int deadline = monotonicMilliseconds() + timeoutMilliseconds;

    descriptor.fd = fd;
    descriptor.events = events;

    for (;;)
    {
        long long int remaining = deadline - monotonicMilliseconds();
        int result;

        if (remaining <= 0)
            return 0;

        if (stopRequested != NULL)
        {
            if (*stopRequested != 0)
                return 0;
            if (remaining > TLS_STOP_CHECK_INTERVAL_MS)
                remaining = TLS_STOP_CHECK_INTERVAL_MS;
        }

        descriptor.revents = 0;
        result = poll(&descriptor, 1, (int)remaining);

        if (result > 0)
            return 1;
        if (result < 0 && errno != EINTR)
            return 0;
    }
}

/* The TLS close is bidirectional (RFC 8446 6.1, RFC 5246 7.2.1): each side sends its
   close_notify and reads the one of the peer. If the TCP connection is closed before
   our close_notify is complete, strict clients abort the transfer with a TLS decode
   error (FileZilla logs "GnuTLS -9 ... The server did not properly shut down TLS
   connection").

   sendTimeoutMs: how long to wait for the socket to take our close_notify.
   peerTimeoutMs: how long to wait for the close_notify of the peer. Many clients never
                  send it, and waiting is not required (RFC 8446 6.1): 0 = do not wait.
   stopRequested: when it becomes non zero the waits end at once (NULL = not used).

   Whoever waits here keeps other work waiting: the control thread serves every client,
   and it also waits for a data worker that is closing. So the control connection is
   closed with both timeouts at 0, and the data worker passes a stop flag.

   The socket is made non-blocking for the call and its flags are restored.

   Returns 1 when both close_notify messages have been exchanged, 0 when ours has been
   sent but the one of the peer has not been read, -1 on error or if ours was not sent. */
int tlsShutdownBounded(SSL *ssl, int fd, int sendTimeoutMs, int peerTimeoutMs, const _Atomic int *stopRequested)
{
    long long int deadline;
    int flags;
    int result = -1;
    int sslError = SSL_ERROR_NONE;

    if (ssl == NULL || fd < 0)
        return -1;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1)
        return -1;

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
        return -1;

    /* Send our close_notify; WANT_WRITE means it has not been sent completely
       yet, so wait for the socket and retry. */
    deadline = monotonicMilliseconds() + (sendTimeoutMs > 0 ? sendTimeoutMs : 0);

    for (;;)
    {
        ERR_clear_error();
        result = SSL_shutdown(ssl);
        if (result >= 0)
            break;

        sslError = SSL_get_error(ssl, result);
        if (sslError != SSL_ERROR_WANT_READ && sslError != SSL_ERROR_WANT_WRITE)
            break;

        if (!waitSocketEvent(fd, sslError == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,
                             deadline - monotonicMilliseconds(), stopRequested))
            break;
    }

    /* result 0: our close_notify is out, wait for the one of the peer */
    deadline = monotonicMilliseconds() + (peerTimeoutMs > 0 ? peerTimeoutMs : 0);

    while (result == 0)
    {
        if (!waitSocketEvent(fd, POLLIN, deadline - monotonicMilliseconds(), stopRequested))
            break;

        ERR_clear_error();
        result = SSL_shutdown(ssl);
        if (result >= 0)
            break;

        sslError = SSL_get_error(ssl, result);
        if (sslError != SSL_ERROR_WANT_READ && sslError != SSL_ERROR_WANT_WRITE)
            break;

        result = 0;         /* the record of the peer is not complete yet: keep waiting */
    }

    (void)fcntl(fd, F_SETFL, flags);

    if (result < 0)
    {
        ERR_clear_error();
        return -1;
    }

    return result;
}

/* SSL_write() on a socket that may be non-blocking, with a bounded wait on
   WANT_READ/WANT_WRITE. It is used for the data channel and for the replies on
   the control connection (non-blocking): a single SSL_write() used to be
   enough and a WANT_WRITE was treated as a fatal error, closing the client.

   Returns the bytes written (always the whole buffer) or -1 with errno set:
   ETIMEDOUT if the peer did not take the data in time, the system error for a
   broken connection, EPROTO for a TLS error. */
int tlsWriteBounded(SSL *ssl, int fd, const void *buffer, int length, int timeoutMs)
{
    long long int deadline;
    int flags;
    int written = 0;
    int failure = 0;

    if (ssl == NULL || fd < 0 || length < 0)
    {
        errno = EINVAL;
        return -1;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1)
        return -1;

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
        return -1;

    deadline = monotonicMilliseconds() + (timeoutMs > 0 ? timeoutMs : 0);

    while (written < length)
    {
        errno = 0;
        ERR_clear_error();           /* one left by another client would be taken for an error of this write */
        int result = SSL_write(ssl, (const char *)buffer + written, length - written);

        if (result > 0)
        {
            written += result;
            continue;
        }

        int systemError = errno;
        int sslError = SSL_get_error(ssl, result);
        if (sslError == SSL_ERROR_WANT_READ || sslError == SSL_ERROR_WANT_WRITE)
        {
            if (!waitSocketEvent(fd, sslError == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,
                                 deadline - monotonicMilliseconds(), NULL))
            {
                failure = ETIMEDOUT;
                break;
            }
            continue;
        }

        failure = (sslError == SSL_ERROR_SYSCALL && systemError != 0) ? systemError : EPROTO;
        break;
    }

    (void)fcntl(fd, F_SETFL, flags);

    /* The callers (control replies, file blocks) need the whole buffer. With
       the default OpenSSL semantics SSL_write() either writes everything or
       fails; the check also covers partial writes, if they are ever enabled. */
    if (written != length)
    {
        ERR_clear_error();
        errno = failure != 0 ? failure : EPROTO;
        return -1;
    }

    return written;
}

#if NEED_OPENSSL_THREADING
static void locking_function(int mode, int n, const char *file, int line)
{
    if (mode & CRYPTO_LOCK)
        MUTEX_LOCK(mutex_buf[n]);
    else
        MUTEX_UNLOCK(mutex_buf[n]);
}

static unsigned long id_function(void)
{
    return (unsigned long)THREAD_ID;
}

int thread_setup(void)
{
    int i;
    mutex_buf = malloc(CRYPTO_num_locks() * sizeof(MUTEX_TYPE));
    if (!mutex_buf) return 0;

    for (i = 0; i < CRYPTO_num_locks(); i++)
        MUTEX_SETUP(mutex_buf[i]);

    CRYPTO_set_id_callback(id_function);
    CRYPTO_set_locking_callback(locking_function);
    return 1;
}

int thread_cleanup(void)
{
    int i;
    if (!mutex_buf) return 0;

    CRYPTO_set_id_callback(NULL);
    CRYPTO_set_locking_callback(NULL);

    for (i = 0; i < CRYPTO_num_locks(); i++)
        MUTEX_CLEANUP(mutex_buf[i]);

    free(mutex_buf);
    mutex_buf = NULL;
    return 1;
}
#endif
#endif

/* ---- Password hashes (see openSsl.h) ---- */
#include "openSsl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef OPENSSL_ENABLED
#include <openssl/rand.h>
#include <openssl/crypto.h>

#define PASSWORD_SALT_BYTES 16
#define PASSWORD_HASH_BYTES 32
/* the same bytes in base64 without padding: ceil(bytes * 8 / 6) characters */
#define PASSWORD_SALT_CHARS 22
#define PASSWORD_HASH_CHARS 43
#endif

int passwordIsHashed(const char *stored)
{
    return strncmp(stored, PASSWORD_HASH_PREFIX, strlen(PASSWORD_HASH_PREFIX)) == 0;
}

#ifdef OPENSSL_ENABLED
/* base64 without padding and with '.' instead of '+' (exactly `chars` characters of the
   alphabet and nothing else) to `bytes` bytes. 1 if it is well formed. */
static int ab64Decode(const char *text, size_t chars, unsigned char *out, size_t bytes)
{
    char padded[PASSWORD_HASH_CHARS + 4];
    unsigned char decoded[PASSWORD_HASH_CHARS + 4];
    size_t length = chars;

    for (size_t i = 0; i < chars; i++)
    {
        char c = text[i];
        if (c == '.')
            c = '+';
        else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '/'))
            return 0;
        padded[i] = c;
    }

    while (length % 4 != 0)
        padded[length++] = '=';

    if (EVP_DecodeBlock(decoded, (const unsigned char *)padded, (int)length) < (int)bytes)
        return 0;

    memcpy(out, decoded, bytes);
    return 1;
}

/* "$pbkdf2-sha256$<iterations>$<salt>$<hash>" to its parts. 1 if it is well formed. */
static int parsePasswordHash(const char *stored, int *iterations, unsigned char *salt, unsigned char *hash)
{
    const char *cursor = stored + strlen(PASSWORD_HASH_PREFIX);
    char *end = NULL;
    long count;

    if (*cursor < '0' || *cursor > '9')
        return 0;

    count = strtol(cursor, &end, 10);
    if (*end != '$' || count < 1 || count > PASSWORD_HASH_MAX_ITERATIONS)
        return 0;

    cursor = end + 1;
    if (strlen(cursor) != PASSWORD_SALT_CHARS + 1 + PASSWORD_HASH_CHARS || cursor[PASSWORD_SALT_CHARS] != '$')
        return 0;

    if (!ab64Decode(cursor, PASSWORD_SALT_CHARS, salt, PASSWORD_SALT_BYTES) ||
        !ab64Decode(cursor + PASSWORD_SALT_CHARS + 1, PASSWORD_HASH_CHARS, hash, PASSWORD_HASH_BYTES))
        return 0;

    *iterations = (int)count;
    return 1;
}
#endif

int passwordHashIterations(const char *stored)
{
#ifdef OPENSSL_ENABLED
    int iterations;
    unsigned char salt[PASSWORD_SALT_BYTES], hash[PASSWORD_HASH_BYTES];

    if (passwordIsHashed(stored) && parsePasswordHash(stored, &iterations, salt, hash))
        return iterations;
#else
    (void)stored;
#endif
    return 0;
}

int passwordHashIsValid(const char *stored)
{
#ifdef OPENSSL_ENABLED
    int iterations;
    unsigned char salt[PASSWORD_SALT_BYTES], hash[PASSWORD_HASH_BYTES];

    return passwordIsHashed(stored) && parsePasswordHash(stored, &iterations, salt, hash);
#else
    (void)stored;
    return 0;
#endif
}

int passwordMatches(const char *stored, const char *given)
{
    if (!passwordIsHashed(stored))
        return strcmp(stored, given) == 0;

#ifdef OPENSSL_ENABLED
    int iterations;
    unsigned char salt[PASSWORD_SALT_BYTES], hash[PASSWORD_HASH_BYTES], derived[PASSWORD_HASH_BYTES];

    if (!parsePasswordHash(stored, &iterations, salt, hash))
        return 0;

    if (PKCS5_PBKDF2_HMAC(given, (int)strlen(given), salt, PASSWORD_SALT_BYTES, iterations, EVP_sha256(),
                          PASSWORD_HASH_BYTES, derived) != 1)
        return 0;

    /* the time does not say how many bytes were right */
    int equal = CRYPTO_memcmp(derived, hash, PASSWORD_HASH_BYTES) == 0;
    OPENSSL_cleanse(derived, sizeof(derived));
    return equal;
#else
    return 0;
#endif
}

void passwordDummyVerify(const char *given, int iterations)
{
#ifdef OPENSSL_ENABLED
    static const unsigned char salt[PASSWORD_SALT_BYTES] = {0};
    unsigned char derived[PASSWORD_HASH_BYTES];

    if (iterations < 1)
        iterations = PASSWORD_HASH_DEFAULT_ITERATIONS;
    if (iterations > PASSWORD_HASH_MAX_ITERATIONS)
        iterations = PASSWORD_HASH_MAX_ITERATIONS;

    PKCS5_PBKDF2_HMAC(given, (int)strlen(given), salt, PASSWORD_SALT_BYTES, iterations,
                      EVP_sha256(), PASSWORD_HASH_BYTES, derived);
    OPENSSL_cleanse(derived, sizeof(derived));       /* the result is used for nothing: this keeps the call */
#else
    (void)given;
    (void)iterations;
#endif
}

int passwordHashCreate(const char *password, int iterations, char *out, size_t outSize)
{
#ifdef OPENSSL_ENABLED
    unsigned char salt[PASSWORD_SALT_BYTES], derived[PASSWORD_HASH_BYTES];
    char saltText[PASSWORD_SALT_BYTES * 2], hashText[PASSWORD_HASH_BYTES * 2];

    if (outSize < PASSWORD_HASH_BUFFER_SIZE || iterations < 1 || iterations > PASSWORD_HASH_MAX_ITERATIONS)
        return 0;

    if (RAND_bytes(salt, PASSWORD_SALT_BYTES) != 1 ||
        PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, PASSWORD_SALT_BYTES, iterations, EVP_sha256(),
                          PASSWORD_HASH_BYTES, derived) != 1)
        return 0;

    EVP_EncodeBlock((unsigned char *)saltText, salt, PASSWORD_SALT_BYTES);
    EVP_EncodeBlock((unsigned char *)hashText, derived, PASSWORD_HASH_BYTES);
    OPENSSL_cleanse(derived, sizeof(derived));

    /* base64 to the format of the file: no padding, '.' instead of '+' */
    for (char *text = saltText; *text != '\0'; text++)
        if (*text == '+') *text = '.';
    for (char *text = hashText; *text != '\0'; text++)
        if (*text == '+') *text = '.';
    saltText[PASSWORD_SALT_CHARS] = '\0';
    hashText[PASSWORD_HASH_CHARS] = '\0';

    snprintf(out, outSize, "%s%d$%s$%s", PASSWORD_HASH_PREFIX, iterations, saltText, hashText);
    return 1;
#else
    (void)password; (void)iterations; (void)out; (void)outSize;
    return 0;
#endif
}

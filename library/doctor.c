#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "doctor.h"
#include "control.h"
#include "openSsl.h"
#include "configRead.h"
#include "health.h"
#include "openSsl.h"
#include "../ftpServer.h"

static int errors, warnings;

static void say(const char *kind, const char *format, va_list arguments)
{
    printf("%-8s", kind);
    vprintf(format, arguments);
    printf("\n");
}

static void ok(const char *format, ...)
{
    va_list arguments;

    va_start(arguments, format);
    say("ok", format, arguments);
    va_end(arguments);
}

static void warning(const char *format, ...)
{
    va_list arguments;

    warnings++;
    va_start(arguments, format);
    say("warning", format, arguments);
    va_end(arguments);
}

static void error(const char *format, ...)
{
    va_list arguments;

    errors++;
    va_start(arguments, format);
    say("ERROR", format, arguments);
    va_end(arguments);
}

/* As the server does, but without SO_REUSEPORT: a server that is running is seen */
static void checkPort(const char *option, int port)
{
#ifdef IPV6_ENABLED
    struct sockaddr_in6 address;
    int fd = socket(AF_INET6, SOCK_STREAM, 0);

    memset(&address, 0, sizeof(address));
    address.sin6_family = AF_INET6;
    address.sin6_port = htons((unsigned short)port);
#else
    struct sockaddr_in address;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)port);
#endif
    int enable = 1;

    if (fd < 0)
    {
        error("%s: no socket: %s", option, strerror(errno));
        return;
    }

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0)
        ok("%s %d can be opened", option, port);
    else if (errno == EADDRINUSE)
        warning("%s %d is in use: is the server running already?", option, port);
    else
        error("%s %d can not be opened: %s%s", option, port, strerror(errno), errno == EACCES ? " (ports below 1024 need root or CAP_NET_BIND_SERVICE)" : "");
    close(fd);
}

static void checkFolder(const char *what, const char *path, int mode, int missingIsAnError)
{
    struct stat info;
    const char *reason = NULL;

    if (stat(path, &info) != 0)
        reason = strerror(errno);
    else if (!S_ISDIR(info.st_mode))
        reason = "not a directory";
    else if (access(path, mode) != 0)
        reason = (mode & W_OK) ? "not writable" : "not readable";

    if (reason == NULL)
        ok("%s %s", what, path);
    else if (missingIsAnError)
        error("%s %s: %s", what, path, reason);
    else
        warning("%s %s: %s", what, path, reason);
}

static void checkUsers(ftpParameters_DataType *parameters)
{
    if (parameters->usersVector.Size == 0)
    {
        if (parameters->authHookPath[0] == '\0' && parameters->pamAuthEnabled != 1)
            warning("no users: nobody can log in");
        else
            ok("no users in the configuration (PAM or AUTH_HOOK are on)");
    }

    for (int i = 0; i < parameters->usersVector.Size; i++)
    {
        const usersParameters_DataType *user = (const usersParameters_DataType *)parameters->usersVector.Data[i];
        char what[300];
        int writes = (user->permissions & (USER_PERMISSION_UPLOAD | USER_PERMISSION_OVERWRITE | USER_PERMISSION_DELETE | USER_PERMISSION_RENAME | USER_PERMISSION_MKDIR)) != 0;

        snprintf(what, sizeof(what), "user %.200s, home", user->name);
        checkFolder(what, user->homePath, R_OK | X_OK | (writes ? W_OK : 0), 0);

        if (strcmp(user->homePath, "/") == 0)
            warning("user %.200s: the home is the whole disk", user->name);
        if (passwordIsHashed(user->password) == 0)
            warning("user %.200s: the password is in plain text (make a hash with --hash-password)", user->name);

        if (user->ownerShip.ownerNotFound & OWNER_USER_NOT_FOUND)
            warning("user %.200s: the owner %s does not exist, root is used in its place", user->name, user->ownerShip.userOwnerString);
        if (user->ownerShip.ownerNotFound & OWNER_GROUP_NOT_FOUND)
            warning("user %.200s: the group %s does not exist, root is used in its place", user->name, user->ownerShip.groupOwnerString);
        if (user->ownerShip.ownerShipSet == 1 && geteuid() != 0 && (uid_t)user->ownerShip.uid != geteuid())
            warning("user %.200s: giving the files to the owner %s needs root", user->name, user->ownerShip.userOwnerString);
    }
}

#ifdef OPENSSL_ENABLED
static void checkCertificate(ftpParameters_DataType *parameters)
{
    char text[TLS_ERROR_SIZE];
    SSL_CTX *context = createServerContext(parameters->certificatePath, parameters->privateCertificatePath, parameters->tlsKeyPasswordFile,
                                           parameters->tlsMinVersion, parameters->tlsCiphers, parameters->tlsCipherSuites, text, sizeof(text));
    long long int left;

    if (context == NULL)
    {
        error("TLS: %s", text);
        ERR_clear_error();
        return;
    }

    left = tlsCertificateEndTime(context) - (long long int)time(NULL);
    tlsCertificateEnd(context, text, sizeof(text));
    if (left < 0)
        warning("TLS: the certificate %s expired: %s", parameters->certificatePath, text);
    else if (left < 14 * 86400)
        warning("TLS: the certificate %s ends in %lld days: %s", parameters->certificatePath, left / 86400, text);
    else
        ok("TLS: certificate %s, valid until %s", parameters->certificatePath, text);
    SSL_CTX_free(context);
}
#endif

int doctorRun(const char *configurationFile)
{
    static ftpParameters_DataType parameters;
    DYNMEM_MemoryTable_DataType *memory = NULL;
    const char *text;

    setvbuf(stdout, NULL, _IOLBF, 0);           /* in order with the errors of the reader of the configuration, which end the program */
    printf("uFTP %s: check of the configuration (as the user with id %d: run it as the one of the server)\n", UFTP_SERVER_VERSION, (int)geteuid());

    configurationSetFile(configurationFile);
    configurationRead(&parameters, &memory);
    ok("the configuration can be read");

    while ((text = configurationNextWarning()) != NULL)
        warning("%s", text);

    checkPort("FTP_PORT", parameters.port);
    if (parameters.healthPort != 0)
    {
        checkPort("HEALTH_PORT", parameters.healthPort);
        if (healthAddressIsValid(parameters.healthAddress) == 0)
            error("HEALTH_LISTEN_ADDRESS is not an address: %.100s", parameters.healthAddress);
    }

    if (parameters.controlSocket[0] != '\0' && controlSocketPathIsValid(parameters.controlSocket) == 0)
        error("CONTROL_SOCKET must be an absolute path that fits this platform");

    if (parameters.connectionPortMax - parameters.connectionPortMin + 1 < parameters.maxClients)
        warning("RANDOM_PORT_START - RANDOM_PORT_END has %d ports for %d clients", parameters.connectionPortMax - parameters.connectionPortMin + 1, parameters.maxClients);
    else
        ok("passive ports %d-%d (the firewall must let them in)", parameters.connectionPortMin, parameters.connectionPortMax);

    if (parameters.maximumLogFileCount > 0)
        checkFolder("log folder", parameters.logFolder, W_OK | X_OK, 0);

#ifdef OPENSSL_ENABLED
    checkCertificate(&parameters);
#else
    warning("this uFTP has no TLS: passwords and files are in clear text on the network");
    if (parameters.forceTLS == 1)
        error("FORCE_TLS is enabled but this uFTP has no TLS support");
#endif

#ifndef PAM_SUPPORT_ENABLED
    if (parameters.pamAuthEnabled == 1)
        error("ENABLE_PAM_AUTH is enabled but this uFTP has no PAM support");
#endif

    checkUsers(&parameters);

    if (parameters.usersFileReadableByOthers == 1)
        warning("USERS_FILE %s is readable by everybody (mode %04o)", parameters.usersFilePath, (unsigned int)parameters.usersFileMode);

    printf("%d errors, %d warnings\n", errors, warnings);
    return errors > 0 ? 1 : 0;
}

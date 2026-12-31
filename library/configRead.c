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


#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>

#include "configRead.h"
#include "../ftpData.h"
#include "dynamicVectors.h"
#include "../debugHelper.h"
#include "log.h"

#include "openSsl.h"
#include "health.h"

#include "fileManagement.h"
#include "daemon.h"
#include "dynamicMemory.h"

#define PARAMETER_SIZE_LIMIT        1024
/* upper limit of MAXIMUM_ALLOWED_FTP_CONNECTION: 1,000,000 slots are about 37 GB */
#define CONFIG_MAXIMUM_ALLOWED_CLIENTS 1000000

/* ---- the users at run time: read at start, and again on SIGHUP (configurationReloadUsers) ----------------------------------------- */

/* The readers (the login of a client) copy a user under this lock; the reload replaces the vector under the write lock. A vector that is replaced
   is kept until the server stops: a check of a hashed password can still point into it (client.passwordHash). */
static pthread_rwlock_t usersLock = PTHREAD_RWLOCK_INITIALIZER;
static DYNV_VectorGenericDataType *retiredUserVectors = NULL;
static int retiredUserVectorCount = 0;
static char userConfigurationPath[PATH_MAX];
static char configurationStartDirectory[PATH_MAX];

/* An error of the reader during a reload must not stop the server: it goes back to configurationReloadUsers, which keeps the users of before. The
   server stops at start, as before. */
static jmp_buf configurationRecovery;
static int configurationRecovering = 0;

_Noreturn static void configurationStop(void)
{
    if (configurationRecovering)
        longjmp(configurationRecovery, 1);
    exit(1);
}

/* Private Functions */
static int parseConfigurationFile(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector);
static int searchParameter(char *name, DYNV_VectorGenericDataType *parametersVector);
static int configNonNegativeInteger(const parameter_DataType *parameter);
static int configBoolean(const parameter_DataType *parameter);
static int readConfigurationFile(char *path, DYNV_VectorGenericDataType *parametersVector, DYNMEM_MemoryTable_DataType ** memoryTable);
static void parseUsers(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector);
static long long parseSpeedLimit(const char *name, DYNV_VectorGenericDataType *parametersVector);
static void mergeUsersFile(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector);
static void checkConfigurationFile(const char *path, DYNV_VectorGenericDataType *parametersVector, int onlyUsers);
static void makePathAbsolute(char *path, size_t size, const char *option);
static void configurationWarning(const char *format, ...);
static void optionSaysNothing(const char *name, const char *problem, int lineNumber);
static void makePathsAbsolute(ftpParameters_DataType *ftpParameters);

void destroyConfigurationVectorElement(DYNV_VectorGenericDataType *theVector)
{
    int i;
    for (i = 0; i < theVector->Size; i++)
    {
		//my_printf("\n(parameter_DataType *)theVector->Data[%d])->value = %ld", i, ((parameter_DataType *)theVector->Data)->value);
		DYNMEM_free(((parameter_DataType *)theVector->Data[i])->value, &theVector->memoryTable);
		//my_printf("\n(parameter_DataType *)theVector->Data[%d])->name = %ld", i, ((parameter_DataType *)theVector->Data)->name);
		DYNMEM_free(((parameter_DataType *)theVector->Data[i])->name, &theVector->memoryTable);
		DYNMEM_free(theVector->Data[i], &theVector->memoryTable);
    }
}

static const char *configurationFile = NULL;

void configurationSetFile(const char *path)
{
    configurationFile = path;
}

void configurationRead(ftpParameters_DataType *ftpParameters, DYNMEM_MemoryTable_DataType **memoryTable)
{
    int returnCode = 0;
    DYNV_VectorGenericDataType configParameters;
    DYNV_VectorGeneric_Init(&configParameters);
    memset(ftpParameters, 0, sizeof(ftpParameters_DataType));

    const char *path = DEFAULT_CONFIGURATION_FILENAME;

    if (configurationFile != NULL)
        path = configurationFile;
    else if (FILE_IsFile(LOCAL_CONFIGURATION_FILENAME, 1) == 1)
        path = LOCAL_CONFIGURATION_FILENAME;

    if (FILE_IsFile((char *)path, 1) == 1)
    {
        my_printf("\nReading configuration from \n -> %s \n", path);
        returnCode = readConfigurationFile((char *)path, &configParameters, memoryTable);
    }

    if (returnCode == 1)
    {
        /* the reload of the users (SIGHUP) reads the same file and resolves a relative HOME_n from the folder of the start, as this does */
        snprintf(userConfigurationPath, sizeof(userConfigurationPath), "%s", path);
        if (getcwd(configurationStartDirectory, sizeof(configurationStartDirectory)) == NULL)
            configurationStartDirectory[0] = '\0';

        if (configurationStartDirectory[0] != '\0')
            makePathAbsolute(userConfigurationPath, sizeof(userConfigurationPath), "the configuration file");  /* DAEMON_MODE moves to / */

        checkConfigurationFile(path, &configParameters, 0);
        parseConfigurationFile(ftpParameters, &configParameters);

        if (ftpParameters->daemonModeOn == 1)
        {
            makePathsAbsolute(ftpParameters);
        }
    }
    else
    {
        /* the log is not configured yet: stderr is the only place (my_printf is off in
           the normal build, so nothing at all was printed) */
        if (configurationFile != NULL)
            fprintf(stderr, "uFTP: could not read the configuration file %s\n", configurationFile);
        else
            fprintf(stderr, "uFTP: could not read the configuration file %s or %s\n", DEFAULT_CONFIGURATION_FILENAME, LOCAL_CONFIGURATION_FILENAME);
        configurationStop();
    }

    DYNV_VectorGeneric_Destroy(&configParameters, destroyConfigurationVectorElement);
    //my_printf("\n\nconfigParameters.memoryTable = %d ***", configParameters.memoryTable);

    return;
}

void applyConfiguration(ftpParameters_DataType *ftpParameters)
{
    /* Fork the process daemon mode */
    if (ftpParameters->daemonModeOn == 1)
    {
        daemonize("uFTP");
    }

    if (ftpParameters->singleInstanceModeOn == 1)
    {
        int returnCode = isProcessAlreadyRunning();

        if (returnCode == 1)
        {
            my_printf("\nThe process is already running..");
            LOGF_NOW("%sAnother uFTP is already running (SINGLE_INSTANCE = true), exiting", LOG_ERROR_PREFIX);
            exit(0);
        }
    }
}

void initFtpData(ftpDataType *ftpData)
{
    int i;
     /* Intializes random number generator */
    srand(time(NULL));    

    ftpData->generalDynamicMemoryTable = NULL;

	#ifdef OPENSSL_ENABLED
	initOpenssl();
	char tlsError[TLS_ERROR_SIZE];
	ftpData->serverCtx = createServerContext(ftpData->ftpParameters.certificatePath, ftpData->ftpParameters.privateCertificatePath, ftpData->ftpParameters.tlsKeyPasswordFile,
	                                         ftpData->ftpParameters.tlsMinVersion, ftpData->ftpParameters.tlsCiphers, ftpData->ftpParameters.tlsCipherSuites,
	                                         tlsError, sizeof(tlsError));
	if (ftpData->serverCtx != NULL)
		healthCertificate(tlsCertificateEndTime(ftpData->serverCtx));
	if (ftpData->serverCtx == NULL)
	{
		LOGF_NOW("%sTLS setup failed: %s", LOG_FATAL_PREFIX, tlsError);
		ERR_print_errors_fp(stderr);
		configurationStop();
	}
	#endif

    ftpData->connectedClients = 0;
    ftpData->jobsRunning = 0;
    ftpData->workersAwaited = 0;
    ftpData->hooksRunning = 0;
    ftpData->clients = (clientDataType *) DYNMEM_malloc((sizeof(clientDataType) * ftpData->ftpParameters.maxClients), &ftpData->generalDynamicMemoryTable, "ClientData");

	//my_printf("\nDYNMEM_malloc called");
	//my_printf("\nElement location: %ld", (long int) ftpData->generalDynamicMemoryTable);
	//my_printf("\nElement size: %ld", ftpData->generalDynamicMemoryTable->size);
	//my_printf("\nElement address: %ld", (long int) ftpData->generalDynamicMemoryTable->address);
	//my_printf("\nElement nextElement: %ld",(long int) ftpData->generalDynamicMemoryTable->nextElement);
	//my_printf("\nElement previousElement: %ld",(long int) ftpData->generalDynamicMemoryTable->previousElement);


    ftpData->serverIp.ip[0] = 127;
    ftpData->serverIp.ip[1] = 0;
    ftpData->serverIp.ip[2] = 0;
    ftpData->serverIp.ip[3] = 1;

    memset(ftpData->welcomeMessage, 0, 1024);
    strcpy(ftpData->welcomeMessage, "220 Hello\r\n");


    //Client data reset to zero
    for (i = 0; i < ftpData->ftpParameters.maxClients; i++)
    {
        resetWorkerData(ftpData, i, 1);
        resetClientData(ftpData, i, 1);
        ftpData->clients[i].clientProgressiveNumber = i;
    }

    return;
}

/*Private functions*/
static int readConfigurationFile(char *path, DYNV_VectorGenericDataType *parametersVector, DYNMEM_MemoryTable_DataType ** memoryTable)
{
    #define STATE_START              0
    #define STATE_NAME               1
    #define STATE_VALUE              2
    #define STATE_STORE              3
    #define STATE_TO_NEW_LINE        4

    int theFileSize = 0;
    int i, state, nameIndex, valueIndex, allowSpacesInValue;
    char * theFileContent;

    theFileSize = FILE_GetStringFromFile(path, &theFileContent, memoryTable);

    /* it can not be read: half a configuration, or none, is not a configuration */
    if (theFileSize < 0)
    {
        return 0;
    }

    /* A last line without its end of line is a line like the others: its last character used to be lost, and all of it when the
       character was a quote. There is room: FILE_GetStringFromFile() allocates 100 bytes more than the file. */
    if (theFileSize > 0 && theFileContent[theFileSize - 1] != '\n')
    {
        theFileContent[theFileSize++] = '\n';
        theFileContent[theFileSize] = '\0';
    }

    /* one byte more than the longest name or value kept: a line with 1024 characters or more filled the array to
       the end, without the terminator, and strcpy() read past it (and wrote past the copy made for it) */
    char name[PARAMETER_SIZE_LIMIT + 1];
    char value[PARAMETER_SIZE_LIMIT + 1];
    memset(name, 0, sizeof(name));
    memset(value, 0, sizeof(value));
    nameIndex = 0;
    valueIndex = 0;
    i = 0;
    state = STATE_START;

    allowSpacesInValue = 0;

    while (i < theFileSize)
    {

        switch (state)
         {
            case STATE_START:
            {
                /* Skip Special chars not allowed in the name */
                if (theFileContent[i] == ' ' ||
                    theFileContent[i] == '\r' ||
                    theFileContent[i] == '\n' ||
                    theFileContent[i] == '\t')
                {
                i++;
                }
                /* 1st char is a sharp comment case */
                else if (theFileContent[i] == '#')
                {
                    state = STATE_TO_NEW_LINE;
                    i++;
                }
                /* Name Start */
                else
                {
                    state = STATE_NAME;
                }
            }
            break;

            case STATE_NAME:
            {
                /* Not allowed chars in the name */
                if (theFileContent[i] == ' ' ||
                    theFileContent[i] == '\r' ||
                    theFileContent[i] == '\t')
                {
                    i++;
                }
                /* Unexpected end of line no parameter acquisition */
                else if (theFileContent[i] == '\n')
                {
                    /* the first word of the line: name has the whole line, without its spaces */
                    int lineStart = i, lineNumber = 1;
                    char word[64] = "";

                    while (lineStart > 0 && theFileContent[lineStart - 1] != '\n')
                        lineStart--;
                    for (int c = 0; c < i; c++)
                        lineNumber += (theFileContent[c] == '\n');
                    lineStart += (int)strspn(theFileContent + lineStart, " \t\r");
                    snprintf(word, sizeof(word), "%.*s", (int)strcspn(theFileContent + lineStart, " \t\r\n"), theFileContent + lineStart);
                    optionSaysNothing(word, "has no '='", lineNumber);

                    i++;
                    nameIndex = 0;
                    memset(name, 0, sizeof(name));
                    state = STATE_START;
                }
                /* Name ends and value starts */
                else if (theFileContent[i] == '=')
                {
                    i++;
                    /* Name stored proceed to value*/
                    if (nameIndex > 0)
                        state = STATE_VALUE;
                    else if (nameIndex == 0) /* No void name allowed*/
                        state = STATE_TO_NEW_LINE;
                }
                else
                {
                    if (nameIndex < PARAMETER_SIZE_LIMIT)
                        name[nameIndex++] = theFileContent[i];
                    i++;
                }
            }
            break;

            case STATE_VALUE:
            {
                /* Skip not allowed values */
                if ((theFileContent[i] == ' ' && allowSpacesInValue == 0) ||
                    theFileContent[i] == '\r' ||
                    theFileContent[i] == '\t')
                {
                    i++;
                }
                /* Toggle the allow spaces flag */
                else if (theFileContent[i] == '"')
                {
                    i++;

                    if (allowSpacesInValue == 0)
                        allowSpacesInValue = 1;
                    else
                        allowSpacesInValue = 0;
                }    
                else if (theFileContent[i] == '\n' ||
                         i == (theFileSize-1))
                {
                    allowSpacesInValue = 0;          /* a quote that is not closed ends with its line */

                    /* Value stored proceed to save */
                    if (valueIndex > 0) 
                    {
                        state = STATE_STORE;
                    }
                    else if (valueIndex == 0) /* No void value allowed*/
                    {
                        optionSaysNothing(name, "is empty", 0);
                        memset(name, 0, sizeof(name));
                        memset(value, 0, sizeof(value));
                        nameIndex = 0;
                        valueIndex = 0;
                        state = STATE_START;
                    }
                    i++;
                }
                else
                {
                    if (valueIndex < PARAMETER_SIZE_LIMIT)
                        value[valueIndex++] = theFileContent[i];
                    i++;
                }
            }
            break;

            case STATE_TO_NEW_LINE:
            {
                /* Wait until a new line is found */
                if (theFileContent[i] == '\n')
                {
                    state = STATE_START;
                }
                i++;
            }
            break;
            
            case STATE_STORE:
            {
                parameter_DataType parameter;
                parameter.name = DYNMEM_malloc(nameIndex+1, &parametersVector->memoryTable, "readConfig");
                parameter.value = DYNMEM_malloc(valueIndex+1, &parametersVector->memoryTable, "readConfig");
                strcpy(parameter.name, name);
                strcpy(parameter.value, value);
                parameter.name[nameIndex]  = '\0';
                parameter.value[valueIndex] = '\0';
                memset(name, 0, sizeof(name));
                memset(value, 0, sizeof(value));
                nameIndex = 0;
                valueIndex = 0;
                state = STATE_START;
                //my_printf("\nParameter read: %s = %s", parameter.name, parameter.value);
                parametersVector->PushBack(parametersVector, &parameter, sizeof(parameter_DataType));
            }
            break;

            default:
            break;
         }
    }
    
    /* che if there is a value to store */
    if (state == STATE_STORE &&
        valueIndex > 0)
    {
        parameter_DataType parameter;
        parameter.name = DYNMEM_malloc(nameIndex+1, &parametersVector->memoryTable, "readConfig");
        parameter.value = DYNMEM_malloc(valueIndex+1, &parametersVector->memoryTable, "readConfig");
        strcpy(parameter.name, name);
        strcpy(parameter.value, value);
        parameter.name[nameIndex]  = '\0';
        parameter.value[valueIndex] = '\0';
        memset(name, 0, sizeof(name));
        memset(value, 0, sizeof(value));
        nameIndex = 0;
        valueIndex = 0;
        //my_printf("\nParameter read: %s = %s", parameter.name, parameter.value);
        parametersVector->PushBack(parametersVector, &parameter, sizeof(parameter_DataType));
    }

    if (theFileSize > 0)
    {
        DYNMEM_free(theFileContent, memoryTable);
    }

    return 1;
}

static int searchParameter(char *name, DYNV_VectorGenericDataType *parametersVector)
{
    int returnCode = -1;
    int i = 0;
    
    for (i = 0; i <parametersVector->Size; i++)
    {
        if (strcmp(name, ((parameter_DataType *) parametersVector->Data[i])->name) == 0)
        {
            return i;
        }
    }
    return returnCode;
}

/* ---- what is not right in the configuration but does not stop the server: kept until the log is ready (configurationLogWarnings) ------------------- */

#define CONFIGURATION_WARNINGS_MAX 64
static char *configurationWarnings[CONFIGURATION_WARNINGS_MAX];
static int configurationWarningsCount = 0;

/* Never the value of a parameter: it can be a password */
static void configurationWarning(const char *format, ...)
{
    char text[600];
    va_list arguments;

    if (configurationWarningsCount >= CONFIGURATION_WARNINGS_MAX)
        return;

    va_start(arguments, format);
    vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);

    configurationWarnings[configurationWarningsCount] = strdup(text);
    if (configurationWarnings[configurationWarningsCount] != NULL)
        configurationWarningsCount++;
}

const char *configurationNextWarning(void)
{
    static int next = 0;

    return next < configurationWarningsCount ? configurationWarnings[next++] : NULL;
}

void configurationLogWarnings(void)
{
    for (int i = 0; i < configurationWarningsCount; i++)
    {
        LOGF_NOW("%sConfiguration: %s", LOG_INFO_PREFIX, configurationWarnings[i]);
        free(configurationWarnings[i]);
        configurationWarnings[i] = NULL;
    }
    configurationWarningsCount = 0;
}

/* A whole number. "abc" used to be 0, which turns many limits off: the server does not start. A comment after the number is allowed. */
static int configInteger(const parameter_DataType *parameter)
{
    char *end = NULL;
    long long number;

    errno = 0;
    number = strtoll(parameter->value, &end, 10);

    if (end == parameter->value || (*end != '\0' && *end != '#'))
    {
        fprintf(stderr, "uFTP: %s must be a whole number, not \"%.40s\"\n", parameter->name, parameter->value);
        configurationStop();
    }
    if (errno == ERANGE || number > INT_MAX || number < INT_MIN)
    {
        fprintf(stderr, "uFTP: %s is out of range: %.40s\n", parameter->name, parameter->value);
        configurationStop();
    }

    return (int)number;
}

/* A negative limit is not another spelling of 0 (no limit): reject it instead of silently disabling the limit. */
static int configNonNegativeInteger(const parameter_DataType *parameter)
{
    int value = configInteger(parameter);

    if (value < 0)
    {
        fprintf(stderr, "uFTP: %s must be 0 or more\n", parameter->name);
        configurationStop();
    }

    return value;
}

static int configBoolean(const parameter_DataType *parameter)
{
    const char *value = parameter->value;
    size_t length = strlen(value);

    if (length == strlen("true") && compareStringCaseInsensitive((char *)value, "true", length) == 1)
        return 1;
    if (length == strlen("false") && compareStringCaseInsensitive((char *)value, "false", length) == 1)
        return 0;

    fprintf(stderr, "uFTP: %s must be true or false, not \"%.40s\"\n", parameter->name, value);
    configurationStop();
}

/* The options of a user: the number at the end is the user. BLOCK_USER_n is a list of names, not the options of one user. */
static const char *const ofAUser[] = {
    "USER", "PASSWORD", "HOME", "GROUP_NAME_OWNER", "USER_NAME_OWNER", "MAX_CONNECTION_PER_ACCOUNT", "PERMISSIONS", "READ_ONLY",
    "MAX_DOWNLOAD_SPEED", "MAX_UPLOAD_SPEED", "ALLOW_FROM", "DENY_FROM", "UMASK", "BLOCK_USER"
};

/* The names of the options: one that is not here is not read by anybody (a typo: PERMISSION_0 leaves the user with every permission). */
static int isKnownParameter(const char *name, int onlyUsers)
{
    static const char *const options[] = {
        "AUTH_HOOK", "AUTH_HOOK_MAX_PARALLEL", "AUTH_HOOK_TIMEOUT_SECONDS", "CERTIFICATE_PATH", "DAEMON_MODE", "ENABLE_PAM_AUTH", "FORCE_TLS",
        "FTP_PORT", "FTP_SERVER_IP", "HASH_MAX_SIZE_MB", "IDLE_MAX_TIMEOUT", "LOGIN_TIMEOUT", "LOG_FOLDER", "LOG_TO_STDERR",
        "CONTROL_SOCKET", "HEALTH_LISTEN_ADDRESS", "HEALTH_PORT", "MAXIMUM_ALLOWED_FTP_CONNECTION", "MAXIMUM_LOG_FILES", "MAX_CONNECTION_NUMBER_PER_IP", "MAX_CONNECTION_PER_ACCOUNT",
        "MAX_CONNECTION_RATE_PER_IP", "MAX_CONNECTION_TRY_PER_IP", "MAX_DOWNLOAD_SPEED", "MAX_UPLOAD_SPEED", "MIN_FREE_SPACE_MB", "PAM_SERVICE_NAME",
        "PASV_PROMISCUOUS", "PRIVATE_CERTIFICATE_PATH", "RANDOM_PORT_END", "RANDOM_PORT_START", "RESPAWN_PROCESS", "SERVER_IP",
        "SHUTDOWN_GRACE_SECONDS", "SINGLE_INSTANCE", "SITE_COMMAND_MAX_OUTPUT_MB", "SITE_COMMAND_MAX_PARALLEL", "SITE_COMMAND_TIMEOUT_SECONDS",
        "SYSLOG_ENABLED", "SYSLOG_FACILITY", "TLS_CIPHERS", "TLS_CIPHERSUITES", "TLS_KEY_PASSWORD_FILE", "TLS_MIN_VERSION", "TLS_REQUIRE_SESSION_REUSE", "UMASK", "USERS_FILE",
        "XFERLOG_FILE"
    };

    for (size_t i = 0; i < sizeof(ofAUser) / sizeof(ofAUser[0]); i++)
    {
        size_t length = strlen(ofAUser[i]);

        if (strncmp(name, ofAUser[i], length) == 0 && name[length] == '_' && name[length + 1] != '\0' &&
            strspn(name + length + 1, "0123456789") == strlen(name + length + 1))
            return (onlyUsers == 0 || strcmp(ofAUser[i], "BLOCK_USER") != 0);
    }

    if (onlyUsers)
        return 0;

    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++)
    {
        if (strcmp(name, options[i]) == 0)
            return 1;
    }

    return strncmp(name, "SITE_COMMAND_", 13) == 0;      /* checked one by one where they are read */
}

/* An option that is there without a value, or without the '='. It was as if it was not set, without a word. For the ones that limit what a user can
   do, who gets in, or the clear text, that is more than what was meant (PERMISSIONS_0 with no list = every permission): the server does not start. */
static void optionSaysNothing(const char *name, const char *problem, int lineNumber)
{
    static const char *const ofAUserThatStop[] = {"ALLOW_FROM_", "DENY_FROM_", "PERMISSIONS_", "READ_ONLY_", "UMASK_"};
    static const char *const thatStop[] = {"FORCE_TLS", "TLS_CIPHERS", "TLS_MIN_VERSION", "TLS_REQUIRE_SESSION_REUSE", "UMASK"};
    int stop = 0;

    for (size_t i = 0; i < sizeof(ofAUserThatStop) / sizeof(ofAUserThatStop[0]); i++)
        stop |= (strncmp(name, ofAUserThatStop[i], strlen(ofAUserThatStop[i])) == 0);
    for (size_t i = 0; i < sizeof(thatStop) / sizeof(thatStop[0]); i++)
        stop |= (strcmp(name, thatStop[i]) == 0);

    if (stop)
    {
        fprintf(stderr, "uFTP: %.60s %s\n", name, problem);
        configurationStop();
    }

    /* a line that is not an option can be anything, a password too: only its number is said */
    if (lineNumber > 0 && isKnownParameter(name, 0) == 0)
        configurationWarning("line %d %s: it is ignored", lineNumber, problem);
    else
        configurationWarning("%.60s %s: it is ignored", name, problem);
}

/* 1 and the number of "PREFIX_<number>"; 0 if the name does not end with a number; -1 if the number does not fit an int; -2 if it has leading
   zeros (USER_01, which is not the USER_1 that the rest of the file uses). */
static int nameNumber(const char *name, const char *prefix, int *number)
{
    size_t length = strlen(prefix);
    char *end = NULL;
    long value;

    if (strncmp(name, prefix, length) != 0 || name[length] != '_' || name[length + 1] == '\0')
        return 0;
    if (strspn(name + length + 1, "0123456789") != strlen(name + length + 1))
        return 0;
    if (name[length + 1] == '0' && name[length + 2] != '\0')
        return -2;

    errno = 0;
    value = strtol(name + length + 1, &end, 10);
    if (errno == ERANGE || value > INT_MAX)
        return -1;
    *number = (int)value;
    return 1;
}

/* 1 and the number if the name is one of the options of a user (USER_n, PASSWORD_n ...); 0 if it is not; negative if the number is not valid. */
static int userOptionNumber(const char *name, int *number)
{
    for (size_t i = 0; i < sizeof(ofAUser) / sizeof(ofAUser[0]); i++)
    {
        int result;

        if (strcmp(ofAUser[i], "BLOCK_USER") == 0)
            continue;
        result = nameNumber(name, ofAUser[i], number);
        if (result != 0)
            return result;
    }
    return 0;
}

static int compareUserNumbers(const void *left, const void *right)
{
    int first = *(const int *)left, second = *(const int *)right;

    return (first > second) - (first < second);
}

/* The numbers n of the USER_n lines of a file, in increasing order and once each: the users of a file need not be numbered 0, 1, 2 ...
   malloc(): free() it. */
static int *userNumbersOf(DYNV_VectorGenericDataType *parametersVector, int *count)
{
    int *numbers = NULL, size = 0, capacity = 0;

    *count = 0;
    for (int i = 0; i < parametersVector->Size; i++)
    {
        const char *name = ((parameter_DataType *) parametersVector->Data[i])->name;
        int number, seen = 0, result = nameNumber(name, "USER", &number);

        if (result == 0)
            continue;
        if (result < 0)
        {
            if (result == -2)
            {
                fprintf(stderr, "uFTP: %.60s: write the number of a user without leading zeros (USER_0, not USER_00)\n", name);
            }
            else
            {
                fprintf(stderr, "uFTP: %.60s has a number that is too big for a user\n", name);
            }
            configurationStop();
        }
        for (int j = 0; j < size; j++)
        {
            if (numbers[j] == number)
                seen = 1;
        }
        if (seen)
            continue;
        if (size == capacity)
        {
            int newCapacity = capacity == 0 ? 8 : capacity * 2;
            int *bigger = (int *)realloc(numbers, sizeof(int) * (size_t)newCapacity);

            if (bigger == NULL)
            {
                free(numbers);
                fprintf(stderr, "uFTP: no memory for the users\n");
                configurationStop();
            }
            numbers = bigger;
            capacity = newCapacity;
        }
        numbers[size++] = number;
    }

    if (size > 1)
        qsort(numbers, (size_t)size, sizeof(int), compareUserNumbers);
    *count = size;
    return numbers;
}

static int userNumberExists(const int *numbers, int count, int number)
{
    for (int i = 0; i < count; i++)
    {
        if (numbers[i] == number)
            return 1;
    }
    return 0;
}

/* The options of a number that has no USER_n in this file (a PERMISSIONS_5 with no USER_5): a mistake that used to be ignored. BLOCK_USER_n is a
   list of names, not the option of a user. */
static void checkUserOptionsOf(const char *path, DYNV_VectorGenericDataType *parametersVector)
{
    int userCount = 0;
    int *userNumbers = userNumbersOf(parametersVector, &userCount);

    for (int i = 0; i < parametersVector->Size; i++)
    {
        const char *name = ((parameter_DataType *) parametersVector->Data[i])->name;
        int number, userLineNumber, result;

        if (isKnownParameter(name, 0) == 0)
            continue;                       /* not an option: the warning of checkConfigurationFile says so */
        result = userOptionNumber(name, &number);
        if (result < 0)
        {
            if (result == -2)
            {
                fprintf(stderr, "uFTP: %.60s in %.200s: write the number of a user without leading zeros (USER_0, not USER_00)\n", name, path);
            }
            else
            {
                fprintf(stderr, "uFTP: %.60s in %.200s has a number that is too big for a user\n", name, path);
            }
            configurationStop();
        }
        if (result == 1 && nameNumber(name, "USER", &userLineNumber) == 0 && userNumberExists(userNumbers, userCount, number) == 0)
        {
            fprintf(stderr, "uFTP: %.60s in %.200s has no USER_%d: the options of a user need its USER_n line\n", name, path, number);
            configurationStop();
        }
    }

    free(userNumbers);
}

/* The names that are not known or come twice, and who else can change or read the file */
static void checkConfigurationFile(const char *path, DYNV_VectorGenericDataType *parametersVector, int onlyUsers)
{
    struct stat info;
    int hasPasswords = 0;

    checkUserOptionsOf(path, parametersVector);

    for (int i = 0; i < parametersVector->Size; i++)
    {
        const char *name = ((parameter_DataType *) parametersVector->Data[i])->name;

        if (strncmp(name, "PASSWORD_", 9) == 0)
            hasPasswords = 1;

        if (isKnownParameter(name, onlyUsers) == 0)
        {
            configurationWarning("%.60s in %.200s is not an option%s: it is ignored", name, path, onlyUsers ? " of the users file" : "");
        }
        else if (searchParameter((char *)name, parametersVector) != i)
        {
            configurationWarning("%.60s is more than once in %.200s: the first one counts", name, path);
        }
    }

    if (stat(path, &info) != 0)
        return;
    if ((info.st_mode & S_IWOTH) != 0)
        configurationWarning("%.200s can be changed by everybody (mode %04o): use chmod 600 or 640", path, (unsigned int)(info.st_mode & 07777));
    else if ((info.st_mode & S_IWGRP) != 0)
        configurationWarning("%.200s can be changed by its group (mode %04o)", path, (unsigned int)(info.st_mode & 07777));
    if (hasPasswords && onlyUsers == 0 && (info.st_mode & S_IROTH) != 0)
        configurationWarning("%.200s holds passwords and can be read by everybody (mode %04o): use chmod 600 or 640", path, (unsigned int)(info.st_mode & 07777));
}

/* A program that uFTP starts (AUTH_HOOK, SITE_COMMAND_<name>) has its privileges: who else can change or replace it. Everybody = the server does not
   start (checked by the caller); the group, another owner and the folder are said. */
static void checkProgramPermissions(const char *option, const char *path, const struct stat *info)
{
    char folder[MAXIMUM_INODE_NAME];
    char *slash;
    struct stat folderInfo;

    if ((info->st_mode & S_IWGRP) != 0)
        configurationWarning("%.60s: %.200s can be changed by its group (mode %04o), and runs with the privileges of uFTP", option, path, (unsigned int)(info->st_mode & 07777));
    if (info->st_uid != 0 && info->st_uid != geteuid())
        configurationWarning("%.60s: %.200s belongs to the user %u, who can change it, and runs with the privileges of uFTP", option, path, (unsigned int)info->st_uid);

    snprintf(folder, sizeof(folder), "%s", path);
    slash = strrchr(folder, '/');
    if (slash == NULL)
        return;
    slash[slash == folder ? 1 : 0] = '\0';
    if (stat(folder, &folderInfo) == 0 && (folderInfo.st_mode & (S_IWGRP | S_IWOTH)) != 0 && (folderInfo.st_mode & S_ISVTX) == 0)
        configurationWarning("%.60s: the folder %.200s can be changed by others (mode %04o), who can replace the program", option, folder, (unsigned int)(folderInfo.st_mode & 07777));
}

/* DAEMON_MODE moves to / : a path that is not absolute is the one of the folder where the server was started */
static void makePathAbsolute(char *path, size_t size, const char *option)
{
    char folder[PATH_MAX], absolute[2 * PATH_MAX];
    const char *relative = (strncmp(path, "./", 2) == 0) ? path + 2 : path;

    if (path[0] == '\0' || path[0] == '/')
        return;

    /* the reload of the users must resolve a relative HOME_n from the folder of the start, also after the daemon has changed its own */
    if (configurationStartDirectory[0] != '\0')
        snprintf(folder, sizeof(folder), "%s", configurationStartDirectory);
    else if (getcwd(folder, sizeof(folder)) == NULL)
        folder[0] = '\0';

    if (folder[0] == '\0' ||
        snprintf(absolute, sizeof(absolute), "%s%s%s", folder, strcmp(folder, "/") == 0 ? "" : "/", relative) >= (int)size)
    {
        fprintf(stderr, "uFTP: the path of %s can not be made absolute: %.200s\n", option, path);
        configurationStop();
    }
    memcpy(path, absolute, strlen(absolute) + 1);
}

static void makePathsAbsolute(ftpParameters_DataType *ftpParameters)
{
    makePathAbsolute(ftpParameters->logFolder, sizeof(ftpParameters->logFolder), "LOG_FOLDER");
    makePathAbsolute(ftpParameters->xferLogPath, sizeof(ftpParameters->xferLogPath), "XFERLOG_FILE");
    makePathAbsolute(ftpParameters->certificatePath, sizeof(ftpParameters->certificatePath), "CERTIFICATE_PATH");
    makePathAbsolute(ftpParameters->tlsKeyPasswordFile, sizeof(ftpParameters->tlsKeyPasswordFile), "TLS_KEY_PASSWORD_FILE");
    makePathAbsolute(ftpParameters->privateCertificatePath, sizeof(ftpParameters->privateCertificatePath), "PRIVATE_CERTIFICATE_PATH");

    for (int i = 0; i < ftpParameters->usersVector.Size; i++)
    {
        usersParameters_DataType *user = (usersParameters_DataType *) ftpParameters->usersVector.Data[i];
        char home[2 * PATH_MAX];

        if (user->homePath[0] == '/' || user->homePath[0] == '\0')
            continue;
        snprintf(home, sizeof(home), "%s", user->homePath);
        makePathAbsolute(home, PATH_MAX, "HOME_n");
        user->homePath = DYNMEM_malloc(strlen(home) + 1, &ftpParameters->usersVector.memoryTable, "userHome");
        strcpy(user->homePath, home);
    }
}

/* A list of permission names, separated by commas (or spaces, in a value with quotes). 1 and the mask if the list is valid; 0 if it is empty or
   has a name that is not a permission (badName: the name). */
int parsePermissionList(const char *text, unsigned int *mask, char *badName, size_t badSize)
{
    static const struct { const char *name; unsigned int bit; } permissions[] = {
        {"list", USER_PERMISSION_LIST}, {"download", USER_PERMISSION_DOWNLOAD}, {"upload", USER_PERMISSION_UPLOAD},
        {"overwrite", USER_PERMISSION_OVERWRITE}, {"delete", USER_PERMISSION_DELETE}, {"rename", USER_PERMISSION_RENAME},
        {"mkdir", USER_PERMISSION_MKDIR}, {"chmod", USER_PERMISSION_CHMOD}, {"run", USER_PERMISSION_RUN}, {"all", USER_PERMISSION_ALL}, {"none", 0}
    };
    size_t i = 0;
    int names = 0;

    *mask = 0;
    badName[0] = '\0';

    while (text[i] != '\0')
    {
        char name[24];
        size_t length = 0;
        int known = 0;

        while (text[i] == ',' || text[i] == ' ' || text[i] == '\t')
            i++;
        if (text[i] == '\0')
            break;

        while (text[i] != '\0' && text[i] != ',' && text[i] != ' ' && text[i] != '\t')
        {
            if (length + 1 < sizeof(name))
                name[length] = (char)((text[i] >= 'A' && text[i] <= 'Z') ? text[i] + ('a' - 'A') : text[i]);
            length++;
            i++;
        }
        name[length < sizeof(name) ? length : sizeof(name) - 1] = '\0';

        for (size_t p = 0; p < sizeof(permissions) / sizeof(permissions[0]); p++)
        {
            if (length < sizeof(name) && strcmp(name, permissions[p].name) == 0)
            {
                *mask |= permissions[p].bit;
                known = 1;
                break;
            }
        }
        if (known == 0)
        {
            snprintf(badName, badSize, "%s", name);
            return 0;
        }
        names++;
    }

    return names > 0 ? 1 : 0;
}

/* The users of one file (uftpd.cfg or USERS_FILE): every USER_n, in increasing order, with the first number with no user not ending the list.
   Added to ftpParameters->usersVector. USER_n, PASSWORD_n and HOME_n are all needed. */
/* A speed limit in KB/s: a whole number, 0 or more. -1 when the name is not in the file. Anything else stops the server (a typo must not mean "no limit"). */
static long long parseSpeedLimit(const char *name, DYNV_VectorGenericDataType *parametersVector)
{
    int index = searchParameter((char *)name, parametersVector);
    const char *value;
    char *end = NULL;
    long long speed;

    if (index == -1)
        return -1;

    value = ((parameter_DataType *) parametersVector->Data[index])->value;
    speed = strtoll(value, &end, 10);
    if (*value == '\0' || *end != '\0' || speed < 0 || speed > 100000000LL)
    {
        fprintf(stderr, "uFTP: %s = %s is not valid: a speed in KB/s, a whole number from 0 (no limit) up\n", name, value);
        configurationStop();
    }
    return speed;
}

/* UMASK, UMASK_n: -1 when it is not in the file. Octal, and the owner keeps reading and writing: a value that is not valid stops the server. */
int parseMaskValue(const char *value)
{
    char *end = NULL;
    long mask = (value[0] >= '0' && value[0] <= '7') ? strtol(value, &end, 8) : -1;

    if (mask < 0 || mask > 0777 || (*end != '\0' && *end != '#') || (mask & 0700) != 0)
        return -1;

    return (int)mask;
}

static int parseMask(const char *name, DYNV_VectorGenericDataType *parametersVector)
{
    int index = searchParameter((char *)name, parametersVector);
    const char *value;
    int mask;

    if (index == -1)
        return -1;

    value = ((parameter_DataType *) parametersVector->Data[index])->value;
    mask = parseMaskValue(value);
    if (mask < 0)
    {
        fprintf(stderr, "uFTP: %s must be an octal number from 000 to 077 (the bits that new files do not have), not \"%.40s\"\n", name, value);
        configurationStop();
    }

    return mask;
}

/* ALLOW_FROM_n or DENY_FROM_n. A value that is not valid stops the server: it must not become "from everywhere". */
static networkType *parseNetworks(const char *option, int userIndex, int *count, ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector)
{
    networkType networks[NETWORK_LIST_MAX], *kept;
    char name[64], error[256] = "";
    int index;

    *count = 0;
    snprintf(name, sizeof(name), "%s_%d", option, userIndex);
    index = searchParameter(name, parametersVector);
    if (index == -1)
        return NULL;

    if (strlen(((parameter_DataType *) parametersVector->Data[index])->value) >= PARAMETER_SIZE_LIMIT - 1)
    {
        fprintf(stderr, "uFTP: %s is too long\n", name);
        configurationStop();
    }

    *count = networkListParse(((parameter_DataType *) parametersVector->Data[index])->value, networks, error, sizeof(error));
    if (*count < 0)
    {
        fprintf(stderr, "uFTP: %s %s\n", name, error);
        configurationStop();
    }

    kept = DYNMEM_malloc(sizeof(networkType) * (size_t)*count, &ftpParameters->usersVector.memoryTable, "userNetworks");
    memcpy(kept, networks, sizeof(networkType) * (size_t)*count);
    return kept;
}

static void parseUsers(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector)
{
    int userIndex, userCount = 0;
    int *userNumbers = userNumbersOf(parametersVector, &userCount);
    char    userX[PARAMETER_SIZE_LIMIT],
            passwordX[PARAMETER_SIZE_LIMIT],
            homeX[PARAMETER_SIZE_LIMIT],
            userOwnerX[PARAMETER_SIZE_LIMIT],
            maximumConnectionsX[PARAMETER_SIZE_LIMIT],
            permissionsX[PARAMETER_SIZE_LIMIT],
            readOnlyX[PARAMETER_SIZE_LIMIT],
            groupOwnerX[PARAMETER_SIZE_LIMIT],
            speedDownloadX[PARAMETER_SIZE_LIMIT],
            speedUploadX[PARAMETER_SIZE_LIMIT],
            maskX[64];

    userIndex = 0;
    memset(userX, 0, PARAMETER_SIZE_LIMIT);
    memset(passwordX, 0, PARAMETER_SIZE_LIMIT);
    memset(homeX, 0, PARAMETER_SIZE_LIMIT);
    memset(userOwnerX, 0, PARAMETER_SIZE_LIMIT);
    memset(maximumConnectionsX, 0, PARAMETER_SIZE_LIMIT);
    memset(permissionsX, 0, PARAMETER_SIZE_LIMIT);
    memset(readOnlyX, 0, PARAMETER_SIZE_LIMIT);
    memset(groupOwnerX, 0, PARAMETER_SIZE_LIMIT);
    
    for (int position = 0; position < userCount; position++)
    {
        int searchUserIndex, searchPasswordIndex, searchHomeIndex, searchUserOwnerIndex, searchGroupOwnerIndex, searchMaximumConnectionsIndex;
        usersParameters_DataType userData;

        userIndex = userNumbers[position];
        snprintf(userX, PARAMETER_SIZE_LIMIT, "USER_%d", userIndex);
        snprintf(passwordX, PARAMETER_SIZE_LIMIT, "PASSWORD_%d", userIndex);
        snprintf(homeX, PARAMETER_SIZE_LIMIT, "HOME_%d", userIndex);
        snprintf(groupOwnerX, PARAMETER_SIZE_LIMIT, "GROUP_NAME_OWNER_%d", userIndex);
        snprintf(userOwnerX, PARAMETER_SIZE_LIMIT, "USER_NAME_OWNER_%d", userIndex);
        snprintf(maximumConnectionsX, PARAMETER_SIZE_LIMIT, "MAX_CONNECTION_PER_ACCOUNT_%d", userIndex);
        snprintf(permissionsX, PARAMETER_SIZE_LIMIT, "PERMISSIONS_%d", userIndex);
        snprintf(readOnlyX, PARAMETER_SIZE_LIMIT, "READ_ONLY_%d", userIndex);
        snprintf(speedDownloadX, PARAMETER_SIZE_LIMIT, "MAX_DOWNLOAD_SPEED_%d", userIndex);
        snprintf(speedUploadX, PARAMETER_SIZE_LIMIT, "MAX_UPLOAD_SPEED_%d", userIndex);
        
        searchUserIndex = searchParameter(userX, parametersVector);
        searchPasswordIndex = searchParameter(passwordX, parametersVector);
        searchHomeIndex = searchParameter(homeX, parametersVector);
        searchUserOwnerIndex = searchParameter(userOwnerX, parametersVector);
        searchGroupOwnerIndex = searchParameter(groupOwnerX, parametersVector);        
        searchMaximumConnectionsIndex = searchParameter(maximumConnectionsX, parametersVector);
        int searchPermissionsIndex = searchParameter(permissionsX, parametersVector);
        int searchReadOnlyIndex = searchParameter(readOnlyX, parametersVector);
        
        //my_printf("\ngroupOwnerX = %s", groupOwnerX);
        //my_printf("\nuserOwnerX = %s", userOwnerX);
        //my_printf("\nsearchUserOwnerIndex = %d", searchUserOwnerIndex);
        //my_printf("\nsearchGroupOwnerIndex = %d", searchGroupOwnerIndex);

        
        if (searchPasswordIndex == -1 || searchHomeIndex == -1)
        {
            if (searchPasswordIndex == -1 && searchHomeIndex == -1)
            {
                fprintf(stderr, "uFTP: USER_%d has no PASSWORD_%d and no HOME_%d: every user needs USER_n, PASSWORD_n and HOME_n\n",
                        userIndex, userIndex, userIndex);
            }
            else if (searchPasswordIndex == -1)
            {
                fprintf(stderr, "uFTP: USER_%d has no PASSWORD_%d: every user needs USER_n, PASSWORD_n and HOME_n\n", userIndex, userIndex);
            }
            else
            {
                fprintf(stderr, "uFTP: USER_%d has no HOME_%d: every user needs USER_n, PASSWORD_n and HOME_n\n", userIndex, userIndex);
            }
            configurationStop();
        }

        userData.ownerShip.groupOwnerString = NULL;
        userData.ownerShip.userOwnerString = NULL;

        /* PERMISSIONS_n / READ_ONLY_n: a user without them may do everything, as before. A value that is not valid stops the server:
           a typo that gave more rights than meant would go unnoticed. */
        userData.permissions = USER_PERMISSION_ALL;
        if (searchReadOnlyIndex != -1)
        {
            char *readOnlyValue = ((parameter_DataType *) parametersVector->Data[searchReadOnlyIndex])->value;

            if (compareStringCaseInsensitive(readOnlyValue, "true", strlen("true")) == 1 && strlen(readOnlyValue) == strlen("true"))
            {
                if (searchPermissionsIndex != -1)
                {
                    fprintf(stderr, "uFTP: READ_ONLY_%d = true and PERMISSIONS_%d can not be used together: use only one of them\n", userIndex, userIndex);
                    configurationStop();
                }
                userData.permissions = USER_PERMISSION_LIST | USER_PERMISSION_DOWNLOAD;
            }
            else if (!(compareStringCaseInsensitive(readOnlyValue, "false", strlen("false")) == 1 && strlen(readOnlyValue) == strlen("false")))
            {
                fprintf(stderr, "uFTP: READ_ONLY_%d must be true or false, not \"%.40s\"\n", userIndex, readOnlyValue);
                configurationStop();
            }
        }
        if (searchPermissionsIndex != -1)
        {
            char badName[40] = "";

            if (parsePermissionList(((parameter_DataType *) parametersVector->Data[searchPermissionsIndex])->value, &userData.permissions, badName, sizeof(badName)) != 1)
            {
                fprintf(stderr, "uFTP: PERMISSIONS_%d %s%s%s: use list, download, upload, overwrite, delete, rename, mkdir, chmod, all or none, separated by commas\n",
                        userIndex, badName[0] != '\0' ? "has \"" : "is empty", badName, badName[0] != '\0' ? "\", which is not a permission" : "");
                configurationStop();
            }
        }
        snprintf(maskX, sizeof(maskX), "UMASK_%d", userIndex);
        userData.fileMask = parseMask(maskX, parametersVector);
        userData.allowFrom = parseNetworks("ALLOW_FROM", userIndex, &userData.allowFromCount, ftpParameters, parametersVector);
        userData.denyFrom = parseNetworks("DENY_FROM", userIndex, &userData.denyFromCount, ftpParameters, parametersVector);
        userData.speedDownloadKb = parseSpeedLimit(speedDownloadX, parametersVector);
        userData.speedUploadKb = parseSpeedLimit(speedUploadX, parametersVector);
        userData.maximumConnections = (searchMaximumConnectionsIndex != -1) ?
            configNonNegativeInteger((parameter_DataType *) parametersVector->Data[searchMaximumConnectionsIndex]) : -1;

        userData.name = DYNMEM_malloc((strlen(((parameter_DataType *) parametersVector->Data[searchUserIndex])->value) + 1), &ftpParameters->usersVector.memoryTable, "userData");
        userData.password = DYNMEM_malloc((strlen(((parameter_DataType *) parametersVector->Data[searchPasswordIndex])->value) + 1), &ftpParameters->usersVector.memoryTable, "userData");
        userData.homePath = DYNMEM_malloc((strlen(((parameter_DataType *) parametersVector->Data[searchHomeIndex])->value) + 1), &ftpParameters->usersVector.memoryTable, "userData");

        strcpy(userData.name, ((parameter_DataType *) parametersVector->Data[searchUserIndex])->value);
        strcpy(userData.password, ((parameter_DataType *) parametersVector->Data[searchPasswordIndex])->value);
        strcpy(userData.homePath, ((parameter_DataType *) parametersVector->Data[searchHomeIndex])->value);

        userData.name[strlen(((parameter_DataType *) parametersVector->Data[searchUserIndex])->value)] = '\0';
        userData.password[strlen(((parameter_DataType *) parametersVector->Data[searchPasswordIndex])->value)] = '\0';
        userData.homePath[strlen(((parameter_DataType *) parametersVector->Data[searchHomeIndex])->value)] = '\0';

        /* A mistyped hash, or a hash in a build without OpenSSL, would lock the user out
           without a word: the server does not start. */
        if (passwordIsHashed(userData.password))
        {
            ftpParameters->hashedPasswordsPresent = 1;
        }

        if (passwordIsHashed(userData.password) && passwordHashIsValid(userData.password) != 1)
        {
            fprintf(stderr, "uFTP: PASSWORD_%d is not a valid %s hash (or this build of uFTP has no OpenSSL: hashed passwords need it)\n",
                    userIndex, "pbkdf2-sha256");
            configurationStop();
        }

        if (passwordHashIterations(userData.password) > ftpParameters->hashedPasswordsIterations)
        {
            ftpParameters->hashedPasswordsIterations = passwordHashIterations(userData.password);
        }
        
        if (searchUserOwnerIndex != -1 &&
            searchGroupOwnerIndex != -1)
        {
            userData.ownerShip.groupOwnerString = DYNMEM_malloc((strlen(((parameter_DataType *) parametersVector->Data[searchGroupOwnerIndex])->value) + 1), &ftpParameters->usersVector.memoryTable, "userOwnershipData");
            userData.ownerShip.userOwnerString  = DYNMEM_malloc((strlen(((parameter_DataType *) parametersVector->Data[searchUserOwnerIndex])->value) + 1), &ftpParameters->usersVector.memoryTable, "userOwnershipData");

            strcpy(userData.ownerShip.groupOwnerString, ((parameter_DataType *) parametersVector->Data[searchGroupOwnerIndex])->value);
            strcpy(userData.ownerShip.userOwnerString, ((parameter_DataType *) parametersVector->Data[searchUserOwnerIndex])->value);

            userData.ownerShip.groupOwnerString[strlen(((parameter_DataType *) parametersVector->Data[searchGroupOwnerIndex])->value)] = '\0';
            userData.ownerShip.userOwnerString[strlen(((parameter_DataType *) parametersVector->Data[searchUserOwnerIndex])->value)] = '\0';
            
            /* An owner that does not exist on the system means root (uid/gid 0), by
               design. It used to be the content of a struct never filled: root or a
               random id. Now it is always root, and it is logged at startup. */
            userData.ownerShip.uid = 0;
            userData.ownerShip.gid = 0;
            userData.ownerShip.ownerNotFound = 0;

            if (FILE_lookupUID(userData.ownerShip.userOwnerString, &userData.ownerShip.uid) == 0)
                userData.ownerShip.ownerNotFound |= OWNER_USER_NOT_FOUND;

            if (FILE_lookupGID(userData.ownerShip.groupOwnerString, &userData.ownerShip.gid) == 0)
                userData.ownerShip.ownerNotFound |= OWNER_GROUP_NOT_FOUND;


            if (userData.ownerShip.gid != -1 &&
            	userData.ownerShip.uid != -1)
            {
            	userData.ownerShip.ownerShipSet = 1;
            }
            else
            {
                userData.ownerShip.gid = 0;
                userData.ownerShip.uid = 0;
            	userData.ownerShip.ownerShipSet = 0;
            }
        }
        else
        {
            userData.ownerShip.ownerShipSet = 0;
            userData.ownerShip.ownerNotFound = 0;
            userData.ownerShip.gid = 0;
            userData.ownerShip.uid = 0;
            userData.ownerShip.groupOwnerString = NULL;
            userData.ownerShip.userOwnerString  = NULL;
        }
//
//        my_printf("\n\nUser parameter found");
//        my_printf("\nName: %s", userData.name);
//        my_printf("\nPassword: %s", userData.password);
//        my_printf("\nHomePath: %s", userData.homePath);
//        my_printf("\ngroupOwnerStr: %s", userData.ownerShip.groupOwnerString);
//        my_printf("\nuserOwnerStr: %s", userData.ownerShip.userOwnerString);
//        my_printf("\nuserData.gid = %d", userData.ownerShip.gid);
//        my_printf("\nuserData.uid = %d", userData.ownerShip.uid);
//        my_printf("\nuserData.ownerShipSet = %d", userData.ownerShip.ownerShipSet);
         ftpParameters->usersVector.PushBack(&ftpParameters->usersVector, &userData, sizeof(usersParameters_DataType));
    }

    free(userNumbers);
}

/* USERS_FILE: a second file with users, in the same format. Its users are added to the ones of uftpd.cfg. The same name twice (in the two files, or in the
   users file) stops the server: with a name that comes first the one that comes later would never log in. Two users with the same name inside uftpd.cfg were
   always accepted and stay so. */
static void mergeUsersFile(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector)
{
    int searchIndex = searchParameter("USERS_FILE", parametersVector);
    int usersOfTheMainFile = ftpParameters->usersVector.Size;
    DYNV_VectorGenericDataType usersFileParameters;
    struct stat info;

    ftpParameters->usersFilePath[0] = '\0';
    ftpParameters->usersFileReadableByOthers = 0;
    ftpParameters->usersFileMode = 0;

    if (searchIndex == -1)
        return;

    snprintf(ftpParameters->usersFilePath, sizeof(ftpParameters->usersFilePath), "%s", ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    /* a reload: DAEMON_MODE has moved to / since the start */
    if (configurationRecovering)
        makePathAbsolute(ftpParameters->usersFilePath, sizeof(ftpParameters->usersFilePath), "USERS_FILE");

    if (FILE_IsFile(ftpParameters->usersFilePath, 1) != 1)
    {
        fprintf(stderr, "uFTP: USERS_FILE %s does not exist or is not a file\n", ftpParameters->usersFilePath);
        configurationStop();
    }

    if (stat(ftpParameters->usersFilePath, &info) == 0 && (info.st_mode & 0007) != 0)
    {
        ftpParameters->usersFileReadableByOthers = 1;
        ftpParameters->usersFileMode = (int)(info.st_mode & 07777);
    }

    DYNV_VectorGeneric_Init(&usersFileParameters);
    if (readConfigurationFile(ftpParameters->usersFilePath, &usersFileParameters, &usersFileParameters.memoryTable) != 1)
    {
        fprintf(stderr, "uFTP: could not read USERS_FILE %s\n", ftpParameters->usersFilePath);
        configurationStop();
    }

    checkConfigurationFile(ftpParameters->usersFilePath, &usersFileParameters, 1);
    parseUsers(ftpParameters, &usersFileParameters);
    DYNV_VectorGeneric_Destroy(&usersFileParameters, destroyConfigurationVectorElement);

    for (int i = usersOfTheMainFile; i < ftpParameters->usersVector.Size; i++)
    {
        const char *name = ((usersParameters_DataType *) ftpParameters->usersVector.Data[i])->name;

        for (int j = 0; j < i; j++)
        {
            if (strcmp(name, ((usersParameters_DataType *) ftpParameters->usersVector.Data[j])->name) == 0)
            {
                fprintf(stderr, "uFTP: the user \"%.60s\" is defined twice: in USERS_FILE %s and %s\n", name, ftpParameters->usersFilePath,
                        j < usersOfTheMainFile ? "in the configuration file" : "again in the same users file");
                configurationStop();
            }
        }
    }
}

/* ---- the users at run time: the copy for a login, and the reload of SIGHUP ------------------------------------------------------------ */

/* A copy of the user with this name for the login, under the read lock. The strings stay valid: a vector that is replaced is kept (see
   configurationReplaceUsers). 1 = found. */
int configurationCopyUser(ftpParameters_DataType *ftpParameters, const char *name, usersParameters_DataType *user)
{
    int found = 0;

    pthread_rwlock_rdlock(&usersLock);
    for (int i = 0; i < ftpParameters->usersVector.Size; i++)
    {
        const usersParameters_DataType *candidate = (const usersParameters_DataType *)ftpParameters->usersVector.Data[i];

        if (strcmp(candidate->name, name) == 0)
        {
            *user = *candidate;
            found = 1;
            break;
        }
    }
    pthread_rwlock_unlock(&usersLock);
    return found;
}

/* The new vector takes the place of the one in use, under the write lock. The old one is kept until the server stops: a slow check of a hashed
   password can still point into it. 0 = not enough memory (the vector in use stays). */
static int configurationReplaceUsers(ftpParameters_DataType *ftpParameters, ftpParameters_DataType *temporary)
{
    DYNV_VectorGenericDataType *bigger = (DYNV_VectorGenericDataType *)realloc(retiredUserVectors, sizeof(*retiredUserVectors) * (size_t)(retiredUserVectorCount + 1));

    if (bigger == NULL)
        return 0;
    retiredUserVectors = bigger;

    pthread_rwlock_wrlock(&usersLock);
    retiredUserVectors[retiredUserVectorCount++] = ftpParameters->usersVector;
    ftpParameters->usersVector = temporary->usersVector;
    snprintf(ftpParameters->usersFilePath, sizeof(ftpParameters->usersFilePath), "%s", temporary->usersFilePath);
    ftpParameters->usersFileReadableByOthers = temporary->usersFileReadableByOthers;
    ftpParameters->usersFileMode = temporary->usersFileMode;
    ftpParameters->hashedPasswordsPresent = temporary->hashedPasswordsPresent;
    ftpParameters->hashedPasswordsIterations = temporary->hashedPasswordsIterations;
    pthread_rwlock_unlock(&usersLock);

    temporary->usersVector.Data = NULL;             /* it is in use by the server now */
    temporary->usersVector.ElementSize = NULL;
    temporary->usersVector.Size = 0;
    return 1;
}

/* SIGHUP and uftpctl reload: the users of the configuration file and of USERS_FILE are read again. A mistake in either file leaves the users in
   use, and the reason is in message (and on standard error from the reader). 1 = the new users are in use. */
int configurationReloadUsers(ftpParameters_DataType *ftpParameters, char *message, size_t messageSize)
{
    /* the pointers are static: their value must be valid after the longjmp (the local variables of this function are not) */
    static ftpParameters_DataType *temporary = NULL;
    static DYNV_VectorGenericDataType *mainParameters = NULL;

    if (userConfigurationPath[0] == '\0')
    {
        snprintf(message, messageSize, "the users are not reloaded, the ones of before stay: no configuration file");
        return 0;
    }

    temporary = (ftpParameters_DataType *)calloc(1, sizeof(*temporary));
    mainParameters = (DYNV_VectorGenericDataType *)calloc(1, sizeof(*mainParameters));
    if (temporary == NULL || mainParameters == NULL)
    {
        free(temporary);
        free(mainParameters);
        temporary = NULL;
        mainParameters = NULL;
        snprintf(message, messageSize, "the users are not reloaded, the ones of before stay: not enough memory");
        return 0;
    }
    DYNV_VectorGeneric_Init(&temporary->usersVector);
    DYNV_VectorGeneric_Init(mainParameters);

    configurationRecovering = 1;
    if (setjmp(configurationRecovery) != 0)
    {
        configurationRecovering = 0;
        DYNV_VectorGeneric_Destroy(mainParameters, destroyConfigurationVectorElement);
        DYNMEM_freeAll(&mainParameters->memoryTable);
        DYNV_VectorGeneric_Destroy(&temporary->usersVector, destroyConfigurationVectorElement);
        free(mainParameters);
        free(temporary);
        mainParameters = NULL;
        temporary = NULL;
        snprintf(message, messageSize, "the users are not reloaded, the ones of before stay (see the error above)");
        return 0;
    }

    if (readConfigurationFile(userConfigurationPath, mainParameters, &mainParameters->memoryTable) != 1)
    {
        snprintf(message, messageSize, "the users are not reloaded, the ones of before stay: %s can not be read", userConfigurationPath);
        configurationRecovering = 0;
        DYNV_VectorGeneric_Destroy(mainParameters, destroyConfigurationVectorElement);
        DYNMEM_freeAll(&mainParameters->memoryTable);
        DYNV_VectorGeneric_Destroy(&temporary->usersVector, destroyConfigurationVectorElement);
        free(mainParameters);
        free(temporary);
        mainParameters = NULL;
        temporary = NULL;
        return 0;
    }

    checkUserOptionsOf(userConfigurationPath, mainParameters);
    parseUsers(temporary, mainParameters);
    if (searchParameter("USERS_FILE", mainParameters) != -1)
        mergeUsersFile(temporary, mainParameters);

    DYNV_VectorGeneric_Destroy(mainParameters, destroyConfigurationVectorElement);
    DYNMEM_freeAll(&mainParameters->memoryTable);
    free(mainParameters);
    mainParameters = NULL;

    makePathsAbsolute(temporary);

    configurationRecovering = 0;
    if (configurationReplaceUsers(ftpParameters, temporary) == 0)
    {
        DYNV_VectorGeneric_Destroy(&temporary->usersVector, destroyConfigurationVectorElement);
        free(temporary);
        temporary = NULL;
        snprintf(message, messageSize, "the users are not reloaded, the ones of before stay: not enough memory");
        return 0;
    }
    free(temporary);
    temporary = NULL;

    snprintf(message, messageSize, "users read again (%d)", ftpParameters->usersVector.Size);
    return 1;
}

/* At the end of the server: the vectors replaced by a reload are freed now. */
void configurationFreeRetiredUsers(void)
{
    for (int i = 0; i < retiredUserVectorCount; i++)
        DYNV_VectorGeneric_Destroy(&retiredUserVectors[i], destroyConfigurationVectorElement);
    free(retiredUserVectors);
    retiredUserVectors = NULL;
    retiredUserVectorCount = 0;
}

static int parseConfigurationFile(ftpParameters_DataType *ftpParameters, DYNV_VectorGenericDataType *parametersVector)
{
    int searchIndex;

    my_printf("\nReading configuration settings..");
    
    searchIndex = searchParameter("MAXIMUM_ALLOWED_FTP_CONNECTION", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->maxClients = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        //my_printf("\nMAXIMUM_ALLOWED_FTP_CONNECTION: %d", ftpParameters->maxClients);
    }
    else
    {
        ftpParameters->maxClients = 10;
        //my_printf("\nMAXIMUM_ALLOWED_FTP_CONNECTION parameter not found in the configuration file, using the default value: %d", ftpParameters->maxClients);
    }

    /* a size that can not be allocated made the server stop with a message about memory, or (in a build with
       AddressSanitizer) crash; a value that does not fit an int was read with atoi(), which is not defined then */
    if (ftpParameters->maxClients < 1 || ftpParameters->maxClients > CONFIG_MAXIMUM_ALLOWED_CLIENTS)
    {
        LOGF_NOW("%sMAXIMUM_ALLOWED_FTP_CONNECTION must be between 1 and %d (it is %d), exiting", LOG_FATAL_PREFIX, CONFIG_MAXIMUM_ALLOWED_CLIENTS, ftpParameters->maxClients);
        fprintf(stderr, "\nMAXIMUM_ALLOWED_FTP_CONNECTION must be between 1 and %d\n", CONFIG_MAXIMUM_ALLOWED_CLIENTS);
        configurationStop();
    }

    searchIndex = searchParameter("MIN_FREE_SPACE_MB", parametersVector);
    ftpParameters->minimumFreeSpaceMb = (searchIndex != -1) ?
        configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 0;
    if (ftpParameters->minimumFreeSpaceMb < 0)
    {
        LOGF_NOW("%sMIN_FREE_SPACE_MB must be 0 or more, exiting", LOG_FATAL_PREFIX);
        fprintf(stderr, "uFTP: MIN_FREE_SPACE_MB must be 0 or more\n");
        configurationStop();
    }

    ftpParameters->maxDownloadSpeedKb = parseSpeedLimit("MAX_DOWNLOAD_SPEED", parametersVector);
    ftpParameters->maxUploadSpeedKb = parseSpeedLimit("MAX_UPLOAD_SPEED", parametersVector);
    if (ftpParameters->maxDownloadSpeedKb < 0)
        ftpParameters->maxDownloadSpeedKb = 0;
    if (ftpParameters->maxUploadSpeedKb < 0)
        ftpParameters->maxUploadSpeedKb = 0;

    searchIndex = searchParameter("CONTROL_SOCKET", parametersVector);
    snprintf(ftpParameters->controlSocket, sizeof(ftpParameters->controlSocket), "%s",
             searchIndex != -1 ? ((parameter_DataType *) parametersVector->Data[searchIndex])->value : "");

    ftpParameters->fileMask = parseMask("UMASK", parametersVector);

    searchIndex = searchParameter("HEALTH_PORT", parametersVector);
    ftpParameters->healthPort = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 0;
    if (ftpParameters->healthPort < 0 || ftpParameters->healthPort > 65535)
    {
        LOGF_NOW("%sHEALTH_PORT must be between 1 and 65535, or 0 (off), exiting", LOG_FATAL_PREFIX);
        fprintf(stderr, "uFTP: HEALTH_PORT must be between 1 and 65535, or 0 (off)\n");
        configurationStop();
    }

    searchIndex = searchParameter("HEALTH_LISTEN_ADDRESS", parametersVector);
    snprintf(ftpParameters->healthAddress, sizeof(ftpParameters->healthAddress), "%s",
             searchIndex != -1 ? ((parameter_DataType *) parametersVector->Data[searchIndex])->value : "127.0.0.1");
    if (ftpParameters->healthPort != 0 && healthAddressIsLocal(ftpParameters->healthAddress) == 0)
        configurationWarning("HEALTH_LISTEN_ADDRESS is not an address of this host only: whoever reaches HEALTH_PORT reads the metrics, without a password");

    searchIndex = searchParameter("SHUTDOWN_GRACE_SECONDS", parametersVector);
    ftpParameters->shutdownGraceSeconds = (searchIndex != -1) ?
        configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 30;
    if (ftpParameters->shutdownGraceSeconds < 0)
        ftpParameters->shutdownGraceSeconds = 0;
    if (ftpParameters->shutdownGraceSeconds > 86400)
        ftpParameters->shutdownGraceSeconds = 86400;

    /* AUTH_HOOK: a program for the users that the configuration does not know (the contract: https://www.uftpserver.com/docs/auth-hook/). Checked now, so a
       wrong path stops the server at start and not at the first login. */
    ftpParameters->authHookPath[0] = '\0';
    searchIndex = searchParameter("AUTH_HOOK", parametersVector);
    if (searchIndex != -1)
    {
        const char *hookPath = ((parameter_DataType *) parametersVector->Data[searchIndex])->value;
        struct stat hookInfo;

        if (hookPath[0] != '/' || strlen(hookPath) >= sizeof(ftpParameters->authHookPath))
        {
            fprintf(stderr, "uFTP: AUTH_HOOK %s must be an absolute path\n", hookPath);
            configurationStop();
        }
        if (stat(hookPath, &hookInfo) != 0 || !S_ISREG(hookInfo.st_mode) || access(hookPath, X_OK) != 0)
        {
            fprintf(stderr, "uFTP: AUTH_HOOK %s is not an executable file\n", hookPath);
            configurationStop();
        }
        if ((hookInfo.st_mode & S_IWOTH) != 0)
        {
            fprintf(stderr, "uFTP: AUTH_HOOK %s can be changed by everybody (mode %04o): anyone could choose who logs in. Use chmod o-w\n", hookPath, (unsigned int)(hookInfo.st_mode & 07777));
            configurationStop();
        }
        checkProgramPermissions("AUTH_HOOK", hookPath, &hookInfo);
        snprintf(ftpParameters->authHookPath, sizeof(ftpParameters->authHookPath), "%s", hookPath);
    }

    searchIndex = searchParameter("AUTH_HOOK_TIMEOUT_SECONDS", parametersVector);
    ftpParameters->authHookTimeoutSeconds = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 5;
    searchIndex = searchParameter("AUTH_HOOK_MAX_PARALLEL", parametersVector);
    ftpParameters->authHookMaxParallel = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 4;
    if (ftpParameters->authHookTimeoutSeconds < 1 || ftpParameters->authHookTimeoutSeconds > 60 ||
        ftpParameters->authHookMaxParallel < 1 || ftpParameters->authHookMaxParallel > 32)
    {
        fprintf(stderr, "uFTP: AUTH_HOOK_TIMEOUT_SECONDS must be from 1 to 60 and AUTH_HOOK_MAX_PARALLEL from 1 to 32\n");
        configurationStop();
    }

    /* SITE_COMMAND_<name> = /path: the programs that SITE RUN can start. Checked now: a wrong one stops the server at start. */
    ftpParameters->siteCommandCount = 0;
    for (int i = 0; i < parametersVector->Size; i++)
    {
        const char *key = ((parameter_DataType *) parametersVector->Data[i])->name;
        const char *value = ((parameter_DataType *) parametersVector->Data[i])->value;
        struct stat commandInfo;

        if (strncmp(key, "SITE_COMMAND_", 13) != 0 || strncmp(key, "SITE_COMMAND_OUTPUT_DIR_", 24) == 0 ||
            strcmp(key, "SITE_COMMAND_TIMEOUT_SECONDS") == 0 ||
            strcmp(key, "SITE_COMMAND_MAX_OUTPUT_MB") == 0 || strcmp(key, "SITE_COMMAND_MAX_PARALLEL") == 0)
            continue;

        key += 13;
        {
            size_t length = strlen(key);
            int nameOk = length >= 1 && length <= 32;

            for (size_t k = 0; nameOk && k < length; k++)
            {
                if (!((key[k] >= 'a' && key[k] <= 'z') || (key[k] >= '0' && key[k] <= '9') || key[k] == '_' || key[k] == '-'))
                    nameOk = 0;
            }
            if (!nameOk)
            {
                fprintf(stderr, "uFTP: SITE_COMMAND_%s: the name is 1 to 32 characters of a-z, 0-9, _ and -\n", key);
                configurationStop();
            }
        }
        if (ftpParameters->siteCommandCount >= 32)
        {
            fprintf(stderr, "uFTP: at most 32 SITE_COMMAND_<name>\n");
            configurationStop();
        }
        if (value[0] != '/' || strlen(value) >= MAXIMUM_INODE_NAME || stat(value, &commandInfo) != 0 || !S_ISREG(commandInfo.st_mode) || access(value, X_OK) != 0)
        {
            fprintf(stderr, "uFTP: SITE_COMMAND_%s = %s is not an absolute path to an executable file\n", key, value);
            configurationStop();
        }
        if ((commandInfo.st_mode & S_IWOTH) != 0)
        {
            fprintf(stderr, "uFTP: SITE_COMMAND_%s = %s can be changed by everybody (mode %04o): use chmod o-w\n", key, value, (unsigned int)(commandInfo.st_mode & 07777));
            configurationStop();
        }
        checkProgramPermissions(((parameter_DataType *) parametersVector->Data[i])->name, value, &commandInfo);
        snprintf(ftpParameters->siteCommandName[ftpParameters->siteCommandCount], sizeof(ftpParameters->siteCommandName[0]), "%s", key);
        snprintf(ftpParameters->siteCommandPath[ftpParameters->siteCommandCount], MAXIMUM_INODE_NAME, "%s", value);
        ftpParameters->siteCommandCount++;
    }

    /* SITE_COMMAND_OUTPUT_DIR_<name>: a physical directory for that command's .out/.err; by default they go in each user's home. */
    for (int i = 0; i < parametersVector->Size; i++)
    {
        const char *key = ((parameter_DataType *) parametersVector->Data[i])->name;
        const char *value = ((parameter_DataType *) parametersVector->Data[i])->value;

        if (strncmp(key, "SITE_COMMAND_OUTPUT_DIR_", 24) == 0)
        {
            const char *commandName = key + 24;
            struct stat directoryInfo;
            int command = -1;

            for (int j = 0; j < ftpParameters->siteCommandCount; j++)
            {
                if (strcmp(ftpParameters->siteCommandName[j], commandName) == 0)
                {
                    command = j;
                    break;
                }
            }
            if (command < 0)
            {
                fprintf(stderr, "uFTP: %s refers to no SITE_COMMAND_<name>\n", key);
                configurationStop();
            }
            if (value[0] != '/' || strlen(value) >= sizeof(ftpParameters->siteCommandOutputDir[command]) ||
                stat(value, &directoryInfo) != 0 || !S_ISDIR(directoryInfo.st_mode) || access(value, W_OK | X_OK) != 0)
            {
                fprintf(stderr, "uFTP: %s must be an absolute path to an existing writable directory (the daemon must have write and search permission)\n", key);
                configurationStop();
            }
            snprintf(ftpParameters->siteCommandOutputDir[command], sizeof(ftpParameters->siteCommandOutputDir[command]), "%s", value);
        }
    }

    searchIndex = searchParameter("SITE_COMMAND_TIMEOUT_SECONDS", parametersVector);
    ftpParameters->siteCommandTimeoutSeconds = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 600;
    searchIndex = searchParameter("SITE_COMMAND_MAX_OUTPUT_MB", parametersVector);
    ftpParameters->siteCommandMaxOutputMb = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 1024;
    searchIndex = searchParameter("SITE_COMMAND_MAX_PARALLEL", parametersVector);
    ftpParameters->siteCommandMaxParallel = (searchIndex != -1) ? configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 2;
    if (ftpParameters->siteCommandTimeoutSeconds < 1 || ftpParameters->siteCommandTimeoutSeconds > 86400 ||
        ftpParameters->siteCommandMaxOutputMb < 1 || ftpParameters->siteCommandMaxOutputMb > 1048576 ||
        ftpParameters->siteCommandMaxParallel < 1 || ftpParameters->siteCommandMaxParallel > 16)
    {
        fprintf(stderr, "uFTP: SITE_COMMAND_TIMEOUT_SECONDS must be from 1 to 86400, SITE_COMMAND_MAX_OUTPUT_MB from 1 and SITE_COMMAND_MAX_PARALLEL from 1 to 16\n");
        configurationStop();
    }

    searchIndex = searchParameter("HASH_MAX_SIZE_MB", parametersVector);
    ftpParameters->hashMaxSizeMb = (searchIndex != -1) ?
        configInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 256;
    if (ftpParameters->hashMaxSizeMb < 0)
        ftpParameters->hashMaxSizeMb = 0;

    searchIndex = searchParameter("MAX_CONNECTION_RATE_PER_IP", parametersVector);
    ftpParameters->maximumConnectionRatePerIp = (searchIndex != -1) ?
        configNonNegativeInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 0;

    searchIndex = searchParameter("MAX_CONNECTION_PER_ACCOUNT", parametersVector);
    ftpParameters->maximumConnectionsPerAccount = (searchIndex != -1) ?
        configNonNegativeInteger((parameter_DataType *) parametersVector->Data[searchIndex]) : 0;

    searchIndex = searchParameter("MAX_CONNECTION_NUMBER_PER_IP", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->maximumConnectionsPerIp = configNonNegativeInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        //my_printf("\nMAX_CONNECTION_NUMBER_PER_IP: %d", ftpParameters->maximumConnectionsPerIp);
    }
    else
    {
        ftpParameters->maximumConnectionsPerIp = 4;
        //my_printf("\nMAX_CONNECTION_NUMBER_PER_IP parameter not found in the configuration file, using the default value: %d", ftpParameters->maximumConnectionsPerIp);
    }

    searchIndex = searchParameter("MAX_CONNECTION_TRY_PER_IP", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->maximumUserAndPassowrdLoginTries = configNonNegativeInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        //my_printf("\nMAX_CONNECTION_TRY_PER_IP: %d", ftpParameters->maximumUserAndPassowrdLoginTries);
    }
    else
    {
        ftpParameters->maximumUserAndPassowrdLoginTries = 3;
        //my_printf("\nMAX_CONNECTION_TRY_PER_IP parameter not found in the configuration file, using the default value: %d", ftpParameters->maximumUserAndPassowrdLoginTries);
    }

    searchIndex = searchParameter("MAXIMUM_LOG_FILES", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->maximumLogFileCount = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        if (ftpParameters->maximumLogFileCount < 0)
        {
            LOGF_NOW("%sMAXIMUM_LOG_FILES must be 0 or more, exiting", LOG_FATAL_PREFIX);
            fprintf(stderr, "uFTP: MAXIMUM_LOG_FILES must be 0 or more\n");
            configurationStop();
        }
        my_printf("\n ftpParameters->maximumLogFileCount %d", ftpParameters->maximumLogFileCount);
    }
    else
    {
        ftpParameters->maximumLogFileCount = 30;
    }

    snprintf(ftpParameters->tlsMinVersion, sizeof(ftpParameters->tlsMinVersion), "1.2");
    snprintf(ftpParameters->tlsCiphers, sizeof(ftpParameters->tlsCiphers), "HIGH:!aNULL:!MD5");
    ftpParameters->tlsCipherSuites[0] = '\0';
    ftpParameters->tlsRequireSessionReuse = 1;

    searchIndex = searchParameter("TLS_KEY_PASSWORD_FILE", parametersVector);
    if (searchIndex != -1)
    {
        struct stat passwordInfo;

        snprintf(ftpParameters->tlsKeyPasswordFile, sizeof(ftpParameters->tlsKeyPasswordFile), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

        /* said and not refused: the files of the secrets of Docker and Kubernetes are often readable by everybody in their container */
        if (stat(ftpParameters->tlsKeyPasswordFile, &passwordInfo) == 0 && (passwordInfo.st_mode & (S_IRWXO | S_IWGRP)) != 0)
            configurationWarning("TLS_KEY_PASSWORD_FILE %.200s can be read or changed by others (mode %04o): use chmod 600 or 640",
                                 ftpParameters->tlsKeyPasswordFile, (unsigned int)(passwordInfo.st_mode & 07777));
    }

    searchIndex = searchParameter("TLS_MIN_VERSION", parametersVector);
    if (searchIndex != -1)
        snprintf(ftpParameters->tlsMinVersion, sizeof(ftpParameters->tlsMinVersion), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    searchIndex = searchParameter("TLS_CIPHERS", parametersVector);
    if (searchIndex != -1)
        snprintf(ftpParameters->tlsCiphers, sizeof(ftpParameters->tlsCiphers), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    searchIndex = searchParameter("TLS_CIPHERSUITES", parametersVector);
    if (searchIndex != -1)
        snprintf(ftpParameters->tlsCipherSuites, sizeof(ftpParameters->tlsCipherSuites), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    searchIndex = searchParameter("TLS_REQUIRE_SESSION_REUSE", parametersVector);
    if (searchIndex != -1)
        ftpParameters->tlsRequireSessionReuse = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);

    ftpParameters->syslogEnabled = 0;
    snprintf(ftpParameters->syslogFacility, sizeof(ftpParameters->syslogFacility), "ftp");
    ftpParameters->logToStderr = 0;
    ftpParameters->xferLogPath[0] = '\0';

    searchIndex = searchParameter("SYSLOG_ENABLED", parametersVector);
    if (searchIndex != -1)
        ftpParameters->syslogEnabled = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);

    searchIndex = searchParameter("SYSLOG_FACILITY", parametersVector);
    if (searchIndex != -1 && ((parameter_DataType *) parametersVector->Data[searchIndex])->value[0] != '\0')
        snprintf(ftpParameters->syslogFacility, sizeof(ftpParameters->syslogFacility), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    searchIndex = searchParameter("LOG_TO_STDERR", parametersVector);
    if (searchIndex != -1)
        ftpParameters->logToStderr = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);

    searchIndex = searchParameter("XFERLOG_FILE", parametersVector);
    if (searchIndex != -1)
        snprintf(ftpParameters->xferLogPath, sizeof(ftpParameters->xferLogPath), "%s",
                 ((parameter_DataType *) parametersVector->Data[searchIndex])->value);

    searchIndex = searchParameter("LOG_FOLDER", parametersVector);
    if (searchIndex != -1)
    {
        strcpy(ftpParameters->logFolder, ((parameter_DataType *)parametersVector->Data[searchIndex])->value);
        my_printf("\n ftpParameters->logFolder %s", ftpParameters->logFolder);
    }

    searchIndex = searchParameter("FTP_PORT", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->port = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        if (ftpParameters->port < 1 || ftpParameters->port > 65535)
        {
            LOGF_NOW("%sFTP_PORT must be between 1 and 65535, exiting", LOG_FATAL_PREFIX);
            fprintf(stderr, "uFTP: FTP_PORT must be between 1 and 65535\n");
            configurationStop();
        }
        //my_printf("\nFTP_PORT: %d", ftpParameters->port);
    }
    else
    {
        ftpParameters->port = 21;
        //my_printf("\nFTP_PORT parameter not found in the configuration file, using the default value: %d", ftpParameters->maxClients);
    }
    
    
    ftpParameters->daemonModeOn = 0;
    searchIndex = searchParameter("DAEMON_MODE", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->daemonModeOn = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);
        
        //my_printf("\nDAEMON_MODE value: %d", ftpParameters->daemonModeOn);
    }
    else
    {
        //my_printf("\nDAEMON_MODE parameter not found in the configuration file, using the default value: %d", ftpParameters->daemonModeOn);
    }
    
    ftpParameters->singleInstanceModeOn = 0;
    searchIndex = searchParameter("SINGLE_INSTANCE", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->singleInstanceModeOn = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);

    }
    else
    {
       // my_printf("\nSINGLE_INSTANCE parameter not found in the configuration file, using the default value: %d", ftpParameters->singleInstanceModeOn);
    }

    /* RESPAWN_PROCESS: a supervisor parent restarts the server if it dies (default true) */
    ftpParameters->respawnProcessOn = 1;
    searchIndex = searchParameter("RESPAWN_PROCESS", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->respawnProcessOn = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);
    }

    /* PASV_PROMISCUOUS: accept passive data connections from any address (default false) */
    ftpParameters->pasvPromiscuous = 0;
    searchIndex = searchParameter("PASV_PROMISCUOUS", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->pasvPromiscuous = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);
    }

    /* PAM_SERVICE_NAME: /etc/pam.d/<name>. It was always "sudo": the policy of sudo decided who could log in to the FTP server.
       The default stays, so the installations that exist keep working. A name is a word: letters, digits, '-', '_' and '.'. */
    snprintf(ftpParameters->pamServiceName, sizeof(ftpParameters->pamServiceName), "sudo");
    searchIndex = searchParameter("PAM_SERVICE_NAME", parametersVector);
    if (searchIndex != -1)
    {
        const char *serviceName = ((parameter_DataType *) parametersVector->Data[searchIndex])->value;
        size_t serviceLength = strlen(serviceName);
        int validName = serviceLength > 0 && serviceLength < sizeof(ftpParameters->pamServiceName);

        for (size_t i = 0; validName && i < serviceLength; i++)
        {
            char c = serviceName[i];

            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
                validName = 0;
        }

        if (!validName || serviceName[0] == '.')
        {
            /* the log is not configured yet: stderr, and the server does not start */
            fprintf(stderr, "uFTP: PAM_SERVICE_NAME is not a service name (letters, digits, '-', '_' and '.', at most %d characters, not starting with '.'): %.80s\n",
                    (int)sizeof(ftpParameters->pamServiceName) - 1, serviceName);
            configurationStop();
        }

        snprintf(ftpParameters->pamServiceName, sizeof(ftpParameters->pamServiceName), "%s", serviceName);
    }

    ftpParameters->pamAuthEnabled = 0;
    searchIndex = searchParameter("ENABLE_PAM_AUTH", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->pamAuthEnabled = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);
    }
    else
    {
       // my_printf("\nENABLE_PAM_AUTH parameter not found in the configuration file, using the default value: %d", ftpParameters->pamAuthEnabled);
    }


    ftpParameters->forceTLS = 0;
    searchIndex = searchParameter("FORCE_TLS", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->forceTLS = configBoolean((parameter_DataType *) parametersVector->Data[searchIndex]);
    }
    else
    {
        // my_printf("\FORCE_TLS parameter not found in the configuration file, using the default value: %d", ftpParameters->forceTLS);
    }

    searchIndex = searchParameter("SERVER_IP", parametersVector);
    if (searchIndex != -1)
    {
        snprintf(ftpParameters->natIpAddress, sizeof(ftpParameters->natIpAddress), "%.*s", STRING_SZ_SMALL - 1, ((parameter_DataType *) parametersVector->Data[searchIndex])->value);
        my_printf("\n SERVER_IP parameter:%s", ftpParameters->natIpAddress);
    }
    else
    {
        my_printf("\n SERVER_IP parameter not found in the configuration file, using the server IP.");
    }


    /* LOGIN_TIMEOUT: time allowed to complete the login, 0 = no limit (default 60) */
    ftpParameters->loginTimeout = 60;
    searchIndex = searchParameter("LOGIN_TIMEOUT", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->loginTimeout = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        if (ftpParameters->loginTimeout < 0)
            ftpParameters->loginTimeout = 0;
    }

    ftpParameters->maximumIdleInactivity = 3600;
    searchIndex = searchParameter("IDLE_MAX_TIMEOUT", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->maximumIdleInactivity = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        if (ftpParameters->maximumIdleInactivity < 0)
        {
            LOGF_NOW("%sIDLE_MAX_TIMEOUT must be 0 or more, exiting", LOG_FATAL_PREFIX);
            fprintf(stderr, "uFTP: IDLE_MAX_TIMEOUT must be 0 or more\n");
            configurationStop();
        }
        //my_printf("\nIDLE_MAX_TIMEOUT value: %d", ftpParameters->maximumIdleInactivity);
    }
    else
    {
        //my_printf("\nIDLE_MAX_TIMEOUT parameter not found in the configuration file, using the default value: %d", ftpParameters->maximumIdleInactivity);
    }

    searchIndex = searchParameter("FTP_SERVER_IP", parametersVector);
    if (searchIndex != -1)
    {
        sscanf (((parameter_DataType *) parametersVector->Data[searchIndex])->value,"%d.%d.%d.%d",  &ftpParameters->ftpIpAddressV4[0],
                                                                                                    &ftpParameters->ftpIpAddressV4[1],
                                                                                                    &ftpParameters->ftpIpAddressV4[2],
                                                                                                    &ftpParameters->ftpIpAddressV4[3]);
        //my_printf("\nFTP_SERVER_IP value: %d.%d.%d.%d",    ftpParameters->ftpIpAddress[0],
        //                                                ftpParameters->ftpIpAddress[1],
        //                                                ftpParameters->ftpIpAddress[2],
        //                                                ftpParameters->ftpIpAddress[3]);
    }
    else
    {
        ftpParameters->ftpIpAddressV4[0] = 127;
        ftpParameters->ftpIpAddressV4[1] = 0;
        ftpParameters->ftpIpAddressV4[2] = 0;
        ftpParameters->ftpIpAddressV4[3] = 1;       
        //my_printf("\nFTP_SERVER_IP parameter not found in the configuration file, listening on all available networks");
    }    
    

    searchIndex = searchParameter("CERTIFICATE_PATH", parametersVector);
    if (searchIndex != -1)
    {
        strcpy(ftpParameters->certificatePath, ((parameter_DataType *) parametersVector->Data[searchIndex])->value);
       // my_printf("\nCERTIFICATE_PATH: %s", ftpParameters->certificatePath);
    }
    else
    {
    	strcpy(ftpParameters->certificatePath, "cert.pem");
       // my_printf("\nCERTIFICATE_PATH parameter not found in the configuration file, using the default value: %s", ftpParameters->certificatePath);
    }

    searchIndex = searchParameter("PRIVATE_CERTIFICATE_PATH", parametersVector);
    if (searchIndex != -1)
    {
        strcpy(ftpParameters->privateCertificatePath, ((parameter_DataType *) parametersVector->Data[searchIndex])->value);
        //my_printf("\nPRIVATE_CERTIFICATE_PATH: %s", ftpParameters->certificatePath);
    }
    else
    {
    	strcpy(ftpParameters->privateCertificatePath, "key.pem");
        //my_printf("\nPRIVATE_CERTIFICATE_PATH parameter not found in the configuration file, using the default value: %s", ftpParameters->privateCertificatePath);
    }


    searchIndex = searchParameter("RANDOM_PORT_START", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->connectionPortMin = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        my_printf("\n RANDOM_PORT_START: %d", ftpParameters->connectionPortMin);
    }
    else
    {
        ftpParameters->connectionPortMin = 10000;
        my_printf("\n RANDOM_PORT_START parameter not found in the configuration file, using the default value: %d", ftpParameters->connectionPortMin);
    }


    searchIndex = searchParameter("RANDOM_PORT_END", parametersVector);
    if (searchIndex != -1)
    {
        ftpParameters->connectionPortMax = configInteger((parameter_DataType *) parametersVector->Data[searchIndex]);
        my_printf("\n RANDOM_PORT_END: %d", ftpParameters->connectionPortMax);
    }
    else
    {
        ftpParameters->connectionPortMax = 50000;
        my_printf("\n RANDOM_PORT_END parameter not found in the configuration file, using the default value: %d", ftpParameters->connectionPortMax);
    }

    /* The passive port is picked with rand() between the two and kept in an unsigned short: an inverted range answered
       "227 ... (127,0,0,1,0,0)" (port 0), a value above 65535 gave a port outside the range configured. */
    if (ftpParameters->connectionPortMin < 1 || ftpParameters->connectionPortMax > 65535 ||
        ftpParameters->connectionPortMin > ftpParameters->connectionPortMax)
    {
        LOGF_NOW("%sRANDOM_PORT_START (%d) and RANDOM_PORT_END (%d) must be ports from 1 to 65535, the first not above the second, exiting",
                 LOG_FATAL_PREFIX, ftpParameters->connectionPortMin, ftpParameters->connectionPortMax);
        fprintf(stderr, "\nRANDOM_PORT_START and RANDOM_PORT_END must be ports from 1 to 65535, the first not above the second\n");
        configurationStop();
    }


    /* USER SETTINGS: the users of this file, then the ones of USERS_FILE */
    DYNV_VectorGeneric_Init(&ftpParameters->usersVector);
    parseUsers(ftpParameters, parametersVector);
    mergeUsersFile(ftpParameters, parametersVector);

    /* the blocked users: every BLOCK_USER_n, whatever its number (the list used to end at the first number that was missing, and the names after it
       could log in) */
    DYNV_VectorString_Init(&ftpParameters->blockedUsersVector);
    for (int i = 0; i < parametersVector->Size; i++)
    {
        const parameter_DataType *parameter = (const parameter_DataType *) parametersVector->Data[i];
        const char *digits = parameter->name + strlen("BLOCK_USER_");

        if (strncmp(parameter->name, "BLOCK_USER_", strlen("BLOCK_USER_")) != 0 || digits[0] == '\0' || strspn(digits, "0123456789") != strlen(digits) ||
            searchParameter(parameter->name, parametersVector) != i)
            continue;

        ftpParameters->blockedUsersVector.PushBack(&ftpParameters->blockedUsersVector, parameter->value, (int)strlen(parameter->value));
    }

    for (int i = 0; i < ftpParameters->blockedUsersVector.Size; i++) 
    {
        my_printf("\n User %s is blocked", ftpParameters->blockedUsersVector.Data[i]);
    }

    return 1;
}

/* ---- ./uFTP --split-users --------------------------------------------------------------------------------------------------------- */

/* 0: not a line of a user; 1: a line of a user (PASSWORD_n, HOME_n, USER_NAME_OWNER_n ...); 2: the USER_n line. BLOCK_USER_n is a list of names, not a user.
   The number at the end of the name goes to *number: the blank line between the blocks of two users needs it. */
static int splitLineKind(const char *line, size_t length, int *number)
{
    static const char *prefixes[] = {"USER_NAME_OWNER_", "GROUP_NAME_OWNER_", "MAX_CONNECTION_PER_ACCOUNT_", "MAX_DOWNLOAD_SPEED_", "MAX_UPLOAD_SPEED_", "ALLOW_FROM_", "DENY_FROM_", "UMASK_", "PERMISSIONS_",
                                     "READ_ONLY_", "PASSWORD_", "USER_", "HOME_"};
    size_t start = 0, end;

    while (start < length && (line[start] == ' ' || line[start] == '\t'))
        start++;
    if (start >= length || line[start] == '#' || line[start] == '\n' || line[start] == '\r')
        return 0;

    end = start;
    while (end < length && line[end] != ' ' && line[end] != '\t' && line[end] != '=' && line[end] != '\n' && line[end] != '\r')
        end++;

    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
    {
        size_t prefixLength = strlen(prefixes[i]);
        int digits = 1;

        if (end - start <= prefixLength || strncmp(line + start, prefixes[i], prefixLength) != 0)
            continue;
        for (size_t k = start + prefixLength; k < end; k++)
        {
            if (line[k] < '0' || line[k] > '9')
                digits = 0;
        }
        if (digits)
        {
            int value = 0;

            if (line[start + prefixLength] == '0' && end - start - prefixLength > 1)
            {
                fprintf(stderr, "uFTP: %.60s: write the number of a user without leading zeros (USER_0, not USER_00)\n", line + start);
                configurationStop();
            }
            for (size_t k = start + prefixLength; k < end; k++)
            {
                int digit = line[k] - '0';

                if (value > (INT_MAX - digit) / 10)
                {
                    fprintf(stderr, "uFTP: %.60s has a number that is too big for a user\n", line + start);
                    configurationStop();
                }
                value = value * 10 + digit;
            }
            *number = value;
            return strcmp(prefixes[i], "USER_") == 0 ? 2 : 1;
        }
    }

    return 0;
}

static int splitWriteAll(int fd, const char *data, size_t length)
{
    while (length > 0)
    {
        ssize_t written = write(fd, data, length);

        if (written < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        data += written;
        length -= (size_t)written;
    }
    return 0;
}

/* ./uFTP --split-users [--config PATH] [--users-file PATH] [--apply]
   Makes the file of the users (USERS_FILE) from the users of the configuration file: the lines USER_n, PASSWORD_n, HOME_n, USER_NAME_OWNER_n,
   GROUP_NAME_OWNER_n, MAX_CONNECTION_PER_ACCOUNT_n, PERMISSIONS_n and READ_ONLY_n, copied as they are. The configuration file is not touched, unless --apply:
   then it is saved as <file>.bak and rewritten without the users and with USERS_FILE. The users file is not overwritten, nor is a backup. */
int splitUsersCommand(int argc, char **argv)
{
    const char *configPath = NULL, *usersArgument = NULL;
    char usersPath[PATH_MAX], absoluteUsersPath[PATH_MAX], backupPath[PATH_MAX + 8], realConfigPath[PATH_MAX], newPath[PATH_MAX + 8];
    int apply = 0, users = 0, movedLines = 0;
    struct stat info;
    FILE *file;
    char *content, *usersText, *newMain;
    size_t size, usersLength = 0, newLength = 0, position = 0;
    int firstMoved = 1, fd, lastUserNumber = -1;
    mode_t usersMode;

    for (int i = 2; i < argc; i++)
    {
        if (strcmp(argv[i], "--apply") == 0)
            apply = 1;
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc)
            configPath = argv[++i];
        else if (strcmp(argv[i], "--users-file") == 0 && i + 1 < argc)
            usersArgument = argv[++i];
        else
        {
            fprintf(stderr, "usage: %s --split-users [--config PATH] [--users-file PATH] [--apply]\n", argv[0]);
            return 2;
        }
    }

    if (configPath == NULL)
    {
        if (FILE_IsFile(LOCAL_CONFIGURATION_FILENAME, 1) == 1)
            configPath = LOCAL_CONFIGURATION_FILENAME;
        else if (FILE_IsFile(DEFAULT_CONFIGURATION_FILENAME, 1) == 1)
            configPath = DEFAULT_CONFIGURATION_FILENAME;
        else
        {
            fprintf(stderr, "uFTP: no configuration file (%s or %s): use --config PATH\n", LOCAL_CONFIGURATION_FILENAME, DEFAULT_CONFIGURATION_FILENAME);
            return 1;
        }
    }

    if (stat(configPath, &info) != 0 || !S_ISREG(info.st_mode))
    {
        fprintf(stderr, "uFTP: can not read the configuration file %s\n", configPath);
        return 1;
    }
    size = (size_t)info.st_size;

    content = (char *)malloc(size + 1);
    usersText = (char *)malloc(2 * size + 2 * PATH_MAX + 1024);
    newMain = (char *)malloc(size + 2 * PATH_MAX + 1024);
    file = fopen(configPath, "rb");
    if (content == NULL || usersText == NULL || newMain == NULL || file == NULL || fread(content, 1, size, file) != size)
    {
        fprintf(stderr, "uFTP: can not read the configuration file %s\n", configPath);
        if (file != NULL)
            fclose(file);
        free(content); free(usersText); free(newMain);
        return 1;
    }
    fclose(file);
    content[size] = '\0';

    if (usersArgument != NULL)
        snprintf(usersPath, sizeof(usersPath), "%s", usersArgument);
    else
    {
        const char *slash = strrchr(configPath, '/');

        if (slash == NULL)
            snprintf(usersPath, sizeof(usersPath), "uftpd-users.cfg");
        else
            snprintf(usersPath, sizeof(usersPath), "%.*s/uftpd-users.cfg", (int)(slash - configPath), configPath);
    }

    if (usersPath[0] == '/')
        snprintf(absoluteUsersPath, sizeof(absoluteUsersPath), "%s", usersPath);
    else
    {
        char directory[PATH_MAX];
        const char *relative = (strncmp(usersPath, "./", 2) == 0) ? usersPath + 2 : usersPath;

        size_t directoryLength, relativeLength;

        if (getcwd(directory, sizeof(directory)) == NULL)
            snprintf(directory, sizeof(directory), ".");
        directoryLength = strlen(directory);
        relativeLength = strlen(relative);
        if (directoryLength + 1 + relativeLength >= sizeof(absoluteUsersPath))
        {
            fprintf(stderr, "uFTP: the path of the users file is too long\n");
            free(content); free(usersText); free(newMain);
            return 1;
        }
        memcpy(absoluteUsersPath, directory, directoryLength);
        absoluteUsersPath[directoryLength] = '/';
        memcpy(absoluteUsersPath + directoryLength + 1, relative, relativeLength + 1);
    }

    snprintf(backupPath, sizeof(backupPath), "%s.bak", configPath);

    /* a link stays a link: the file it points to is the one that is replaced */
    if (realpath(configPath, realConfigPath) == NULL)
    {
        fprintf(stderr, "uFTP: can not find the configuration file %s: %s\n", configPath, strerror(errno));
        free(content); free(usersText); free(newMain);
        return 1;
    }
    snprintf(newPath, sizeof(newPath), "%s.new", realConfigPath);

    /* the users, and the configuration file without them */
    usersLength += (size_t)snprintf(usersText + usersLength, 2 * PATH_MAX + 1024, "# Users of uFTP, moved from %s. USERS_FILE = %s in the configuration file reads them.\n"
                                                                 "# It holds passwords: keep it readable only by the owner (and the group of the server).\n", configPath, absoluteUsersPath);
    while (position < size)
    {
        size_t lineEnd = position;
        int kind, userNumber = -1;

        while (lineEnd < size && content[lineEnd] != '\n')
            lineEnd++;
        if (lineEnd < size)
            lineEnd++;                                  /* with the end of line */

        kind = splitLineKind(content + position, lineEnd - position, &userNumber);
        if (kind != 0)
        {
            /* a blank line between the block of a user and the block of another one */
            if (lastUserNumber != -1 && userNumber != lastUserNumber)
                usersText[usersLength++] = '\n';
            lastUserNumber = userNumber;
            memcpy(usersText + usersLength, content + position, lineEnd - position);
            usersLength += lineEnd - position;
            if (usersText[usersLength - 1] != '\n')
                usersText[usersLength++] = '\n';
            movedLines++;
            if (kind == 2)
                users++;
            if (firstMoved)
            {
                newLength += (size_t)snprintf(newMain + newLength, PATH_MAX + 512, "# The users are in USERS_FILE (made by uFTP --split-users)\nUSERS_FILE = %s\n", absoluteUsersPath);
                firstMoved = 0;
            }
        }
        else
        {
            memcpy(newMain + newLength, content + position, lineEnd - position);
            newLength += lineEnd - position;
        }
        position = lineEnd;
    }

    if (users == 0)
    {
        fprintf(stderr, "uFTP: no users found in %s (USER_0, PASSWORD_0, HOME_0 ...)\n", configPath);
        free(content); free(usersText); free(newMain);
        return 1;
    }

    /* the owner, and the group of the configuration file if it could read that one (the server must be able to read both): nobody else gets in, and
       the group does not write. The copy of safety has the same passwords, so the same mode. */
    usersMode = (mode_t)((info.st_mode & 0040) | 0600);

    if (apply && access(backupPath, F_OK) == 0)
    {
        fprintf(stderr, "uFTP: %s exists: it is not overwritten. Move it away, then run the command again.\n", backupPath);
        free(content); free(usersText); free(newMain);
        return 1;
    }

    fd = open(usersPath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
    {
        fprintf(stderr, errno == EEXIST ? "uFTP: %s exists: it is not overwritten. Remove it or choose another with --users-file.\n"
                                        : "uFTP: can not make %s: %s\n", usersPath, errno == EEXIST ? "" : strerror(errno));
        free(content); free(usersText); free(newMain);
        return 1;
    }
    if (splitWriteAll(fd, usersText, usersLength) != 0 || fchmod(fd, usersMode) != 0)
    {
        fprintf(stderr, "uFTP: can not write %s: %s\n", usersPath, strerror(errno));
        close(fd);
        unlink(usersPath);
        free(content); free(usersText); free(newMain);
        return 1;
    }
    if (fchown(fd, (uid_t)-1, info.st_gid) != 0)
    {
        /* not allowed (not root, not in that group): the file stays with the group of the user that ran the command */
    }
    close(fd);

    printf("Users moved to %s: %d (%d lines), mode %04o\n", usersPath, users, movedLines, (unsigned int)usersMode);

    if (apply == 0)
    {
        printf("The configuration file %s was NOT changed. To use the new file:\n"
               "  1. remove from it the lines of the users (USER_n, PASSWORD_n, HOME_n and their other options)\n"
               "  2. add the line:  USERS_FILE = %s\n"
               "Or remove %s and run the same command again with --apply: it saves %s and does both.\n",
               configPath, absoluteUsersPath, usersPath, backupPath);
        free(content); free(usersText); free(newMain);
        return 0;
    }

    /* --apply: a copy of safety first, then the new configuration file, made aside and renamed over the old one */
    fd = open(backupPath, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || splitWriteAll(fd, content, size) != 0 || fchmod(fd, usersMode) != 0)
    {
        fprintf(stderr, "uFTP: can not save %s: %s. The configuration file was not changed (%s is made).\n", backupPath, strerror(errno), usersPath);
        if (fd >= 0)
            close(fd);
        free(content); free(usersText); free(newMain);
        return 1;
    }
    if (fchown(fd, (uid_t)-1, info.st_gid) != 0)
    {
        /* not allowed (not in that group): the file keeps the group of the user that ran the command */
    }
    close(fd);

    /* what is left of an interrupted run goes; a link is removed, not followed */
    (void)unlink(newPath);
    fd = open(newPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 || splitWriteAll(fd, newMain, newLength) != 0 || fchmod(fd, info.st_mode & 07777) != 0 || rename(newPath, realConfigPath) != 0)
    {
        fprintf(stderr, "uFTP: can not write the new %s: %s. It was not changed (the copy is %s, the users file %s).\n", configPath, strerror(errno), backupPath, usersPath);
        if (fd >= 0)
            close(fd);
        unlink(newPath);
        free(content); free(usersText); free(newMain);
        return 1;
    }
    if (fchown(fd, (uid_t)-1, info.st_gid) != 0)
    {
        /* not allowed (not in that group): the file keeps the group of the user that ran the command */
    }
    close(fd);

    printf("The configuration file %s was saved as %s and now has USERS_FILE = %s instead of the users.\nRestart uFTP to use it.\n",
           configPath, backupPath, absoluteUsersPath);
    free(content); free(usersText); free(newMain);
    return 0;
}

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


#ifndef FTPDATA_H
#define FTPDATA_H

#include <sys/types.h>
#include <sys/stat.h>
#include <netinet/in.h>
#define _REENTRANT
#include <pthread.h>
#include <sys/select.h>
#include <poll.h>

/* How the control channel waits for its clients: epoll on Linux, poll() elsewhere (BSD, macOS...).
   -D UFTP_USE_POLL forces poll() on Linux too (to test it). */
#if defined(__linux__) && !defined(UFTP_USE_POLL)
    #define UFTP_USE_EPOLL
    #include <sys/epoll.h>
#endif

#ifdef OPENSSL_ENABLED
	#include <openssl/ssl.h>
	#include <openssl/err.h>
#endif

#include "library/networkList.h"
#include "library/dynamicVectors.h"
#include "library/dynamicMemory.h"


#define STRING_SZ_SMALL                             100
#define STRING_SZ_LARGE                             4096

#define CLIENT_COMMAND_STRING_SIZE                  4096
#define CLIENT_BUFFER_STRING_SIZE                   4096
#define MAXIMUM_INODE_NAME							4096

#define LIST_DATA_TYPE_MODIFIED_DATA_STR_SIZE       1024

#define COMMAND_TYPE_LIST                           0
#define COMMAND_TYPE_NLST                           1
#define COMMAND_TYPE_STAT                           2
#define COMMAND_TYPE_MLSD                           3

/* Facts of MLST/MLSD (RFC 3659), the bits of a client's mlstFacts */
#define MLST_FACT_TYPE      1
#define MLST_FACT_SIZE      2
#define MLST_FACT_MODIFY    4
#define MLST_FACT_PERM      8
#define MLST_FACT_UNIX_MODE 16
#define MLST_FACT_UNIX_UID  32
#define MLST_FACT_UNIX_GID  64
#define MLST_FACTS_ALL      127
/* Seconds an address stays blocked after its last failed login (it was 60, while the
   reply, the sample configuration and the documentation say 5 minutes) */
#define WRONG_PASSWORD_ALLOWED_RETRY_TIME           300


#define IS_CMD(str, cmd) (compareStringCaseInsensitive(str, cmd, strlen(cmd)) == 1)
#define IS_NOT_CMD(str, cmd) (compareStringCaseInsensitive(str, cmd, strlen(cmd)) != 1)

#ifdef __cplusplus
extern "C" {
#endif

/* Data structures */
#ifdef LARGE_FILE_SUPPORT_ENABLED
/* a 32 bit system: compile with -D _FILE_OFFSET_BITS=64 (the Makefile does) */
_Static_assert(sizeof(off_t) == 8, "LARGE_FILE_SUPPORT_ENABLED needs -D _FILE_OFFSET_BITS=64");
#endif

struct parameter
{
    char* name;
    char* value;
} typedef parameter_DataType;

#define OWNER_USER_NOT_FOUND    1
#define OWNER_GROUP_NOT_FOUND   2

struct ownerShip
{
    int ownerShipSet;
    /* OWNER_USER_NOT_FOUND / OWNER_GROUP_NOT_FOUND: the configured owner does not exist
       on the system, root is used in its place (logged at startup) */
    int ownerNotFound;
    char* userOwnerString;
    char* groupOwnerString;
    uid_t uid;
    gid_t gid;
    
} typedef ownerShip_DataType;

/* What a user may do (PERMISSIONS_n, READ_ONLY_n); a user without options may do everything */
#define USER_PERMISSION_LIST        0x01u    /* LIST, NLST, MLSD, MLST, STAT of a path */
#define USER_PERMISSION_DOWNLOAD    0x02u    /* RETR */
#define USER_PERMISSION_UPLOAD      0x04u    /* STOR and APPE of a file that does not exist */
#define USER_PERMISSION_OVERWRITE   0x08u    /* STOR and APPE of a file that exists */
#define USER_PERMISSION_DELETE      0x10u    /* DELE and RMD */
#define USER_PERMISSION_RENAME      0x20u    /* RNFR and RNTO */
#define USER_PERMISSION_MKDIR       0x40u    /* MKD */
#define USER_PERMISSION_CHMOD       0x80u    /* SITE CHMOD */
#define USER_PERMISSION_RUN         0x100u   /* SITE RUN and SITE STATUS: NOT part of `all`, it is given by name */
#define USER_PERMISSION_ALL         0xFFu

struct usersParameters
{
    char* name;
    char* password;
    char* homePath;
    /* MAX_CONNECTION_PER_ACCOUNT_n: -1 = not set, the global limit applies; 0 = no limit */
    int maximumConnections;
    /* USER_PERMISSION_* */
    unsigned int permissions;
    /* MAX_DOWNLOAD_SPEED_n and MAX_UPLOAD_SPEED_n, in KB/s for all the connections of the user together: -1 = not set (the global value applies), 0 = no limit */
    long long speedDownloadKb;
    long long speedUploadKb;
    /* ALLOW_FROM_n and DENY_FROM_n: from where the user may log in (count 0 = not set) */
    networkType *allowFrom;
    int allowFromCount;
    networkType *denyFrom;
    int denyFromCount;
    int fileMask;                       /* UMASK_n, -1 = not set (the global value applies) */

    ownerShip_DataType ownerShip;
    
} typedef usersParameters_DataType;

struct ftpParameters
{
    int ftpIpAddressV4[4];
    int port;
    int maxClients;
    int daemonModeOn;
    int singleInstanceModeOn;
    int respawnProcessOn;
    /* PASV_PROMISCUOUS = true: accept passive data connections from any address
       (default false: only from the address of the control connection, RFC 2577) */
    int pasvPromiscuous;
    /* LOGIN_TIMEOUT: seconds a client may stay connected without completing the login
       (0 = no limit). Measured from the moment it entered the not-logged-in state. */
    int loginTimeout;
    DYNV_VectorGenericDataType usersVector;
    DYNV_VectorString_DataType blockedUsersVector;
    int maximumIdleInactivity;
    int maximumConnectionsPerIp;
    /* sessions of one user, from any address (0 = no limit); a user can have its own */
    int maximumConnectionsPerAccount;
    /* new connections per minute from one address (0 = no limit) */
    int maximumConnectionRatePerIp;
    /* an upload is refused, or stopped, when the free space of the disk goes below this (MB, 0 = no check) */
    int minimumFreeSpaceMb;
    /* HASH_MAX_SIZE_MB: the biggest file HASH, XCRC, XMD5, XSHA1 and XSHA256 work on (they run in a separate thread); 0 = the commands are off */
    int hashMaxSizeMb;
    /* SHUTDOWN_GRACE_SECONDS: after SIGTERM/SIGINT the server stops accepting, tells the idle clients and waits this long for the transfers in progress; 0 = stop at once */
    int shutdownGraceSeconds;
    int fileMask;                       /* UMASK, -1 = not set */
    int healthPort;                     /* HEALTH_PORT, 0 = off */
    char healthAddress[64];
    char controlSocket[MAXIMUM_INODE_NAME];     /* CONTROL_SOCKET, "" = off */
    /* AUTH_HOOK: a program that checks the users that the configuration does not know; empty = off */
    char authHookPath[MAXIMUM_INODE_NAME];
    int authHookTimeoutSeconds;
    int authHookMaxParallel;
    /* SITE_COMMAND_<name> = /path/script: the programs SITE RUN can start; none = SITE RUN is off */
    int siteCommandCount;
    char siteCommandName[32][33];
    char siteCommandPath[32][MAXIMUM_INODE_NAME];
    char siteCommandOutputDir[32][MAXIMUM_INODE_NAME]; /* optional physical directory for SITE job stdout/stderr; empty = user's home */
    int siteCommandTimeoutSeconds;       /* SITE_COMMAND_TIMEOUT_SECONDS */
    int siteCommandMaxOutputMb;          /* SITE_COMMAND_MAX_OUTPUT_MB */
    int siteCommandMaxParallel;          /* SITE_COMMAND_MAX_PARALLEL */
    /* MAX_DOWNLOAD_SPEED and MAX_UPLOAD_SPEED: KB/s of each user (all the connections of the user together), for the users with no value of their own; 0 = no limit */
    long long maxDownloadSpeedKb;
    long long maxUploadSpeedKb;
    /* 1 if a PASSWORD_n of the file is a hash: a wrong password then costs the same time for every name */
    int hashedPasswordsPresent;
    int hashedPasswordsIterations;     /* the highest of the iterations of the hashes: the dummy check of an unknown name costs the same */
    int maximumUserAndPassowrdLoginTries;
    char certificatePath[MAXIMUM_INODE_NAME];
    char privateCertificatePath[MAXIMUM_INODE_NAME];
    char tlsKeyPasswordFile[MAXIMUM_INODE_NAME];      /* TLS_KEY_PASSWORD_FILE, "" = the key has no password */
    /* TLS options (all with a default that keeps what uFTP did before) */
    char tlsMinVersion[16];                 /* "1.2" or "1.3" */
    char tlsCiphers[256];                   /* OpenSSL cipher list, TLS 1.2 and lower */
    char tlsCipherSuites[256];              /* TLS 1.3 cipher suites, empty = those of OpenSSL */
    int tlsRequireSessionReuse;             /* a data connection must resume the TLS session of the control connection */
    char logFolder[MAXIMUM_INODE_NAME];
    int maximumLogFileCount;
    /* where else the log goes (all off by default): syslog with its facility, stderr, and the standard log of the transfers */
    int syslogEnabled;
    char syslogFacility[32];
    int logToStderr;
    char xferLogPath[MAXIMUM_INODE_NAME];
    /* USERS_FILE: a second file with users; usersFileReadableByOthers: its mode lets anybody read it (it holds passwords) */
    char usersFilePath[MAXIMUM_INODE_NAME];
    int usersFileReadableByOthers;
    int usersFileMode;
    int pamAuthEnabled;
    char pamServiceName[64];                /* the PAM service that checks the password of a system user, default "sudo" */
    int forceTLS;

    /* If specified, use a port range for pasv connections */
    int connectionPortMin;
    int connectionPortMax;

    char natIpAddress[STRING_SZ_SMALL];

} typedef ftpParameters_DataType;
    
struct dynamicStringData
{
    char * text;
    int textLen;
} typedef dynamicStringDataType;

struct ftpCommandData
{
    dynamicStringDataType commandArgs;
    dynamicStringDataType commandOps;
} typedef ftpCommandDataType;

struct loginData
{
    int userLoggedIn;
    dynamicStringDataType name;
    dynamicStringDataType password;
    dynamicStringDataType homePath;
    dynamicStringDataType ftpPath;
    dynamicStringDataType absolutePath;
    ownerShip_DataType ownerShip;
    unsigned int permissions;           /* USER_PERMISSION_*, set when the user logs in */
    int fileMask;                       /* UMASK or UMASK_n, the bits that new files and directories do not have; -1 = not set: the umask of the process */
    long long speedDownloadKb;          /* KB/s of the user, all connections together, set when the user logs in; 0 = no limit */
    long long speedUploadKb;
} typedef loginDataType;

struct ipData
{
    int ip[4];
} typedef ipDataType;

struct workerData
{
	#ifdef OPENSSL_ENABLED
	SSL *serverSsl;
	#endif

    /* The _Atomic fields, here and in clientData, are written by the data worker and read by the control thread (or the other way round)
       with no mutex. */
    _Atomic int threadIsAlive;
    /* set by the control thread when it wants this worker to end (new PASV/PORT, ABOR,
       client closed): the worker must not keep it waiting, see workerCleanup() */
    _Atomic int stopRequested;
    int threadHasBeenCreated;
    /* the last thing a worker does (__atomic): from then on pthread_join() does not wait */
    int threadHasFinished;
    int cancelSent;             /* pthread_cancel() is asked once for each worker */
    _Atomic int connectionPort;         /* read by the workers of the other clients too: setRandomicPort() */
    int addressType;    
    int passiveModeOn;
    int extendedPassiveModeOn;
    int activeModeOn;

    pthread_t workerThread;
    int passiveListeningSocket;
    int socketConnection;
    int socketIsConnected;
    _Atomic int socketIsReadyForConnection;
    int bufferIndex;
    /* the five text buffers of a connection (here and in the client, theCommandReceived too) are one block, made when the connection is
       accepted and freed when it ends (clientBuffersAllocate / clientBuffersFree): a slot that is not used holds none. Each is NULL then. */
    char *buffer;

    int activeIpAddressIndex;
    char *activeIpAddress;
    
    int commandIndex;
    char *theCommandReceived;
    /* The protection of this data connection: -1 until it is accepted or it has its command, whichever comes first (dataProtectionFix), then it does
       not change: a PROT in the middle of a transfer is for the next one. */
    _Atomic int dataIsTls;
    _Atomic int commandReceived;

    int commandProcessed;
    char theCommandResponse[STRING_SZ_SMALL+1];    

    long long int retrRestartAtByte;           /* set by REST, waits for the transfer command that follows it */
    /* The offset that RETR, STOR or APPE took from retrRestartAtByte when it arrived. The transfer thread reads this one:
       it never writes the field of the control thread (and a command that fails leaves no offset behind). */
    long long int transferRestartAtByte;
    /* for the log of the transfers: when the transfer began, and the bytes sent so far by a download that failed */
    time_t transferStartedAt;
    long long int transferBytes;            /* of the transfer in progress: only its worker uses it */
    int transferRecorded;                   /* how the transfer ended is in the log: a worker that is stopped before was interrupted */
    char interruptedCommand[8];             /* "" or RETR, STOR, APPE: see recordInterruptedTransfer() */

    /* The PASV thread will wait the signal before start */
    ftpCommandDataType    ftpCommand;
    DYNV_VectorGenericDataType directoryInfo;
    FILE *theStorFile;
    FILE *theRetrFile;      /* the file of a download in progress: closed by resetWorkerData() if the worker is stopped */
    DYNMEM_MemoryTable_DataType *memoryTable;
} typedef workerDataType;

#define CCC_SHUTDOWN_DONE     0   /* no closure alert expected */
#define CCC_SHUTDOWN_WAITING  1   /* CCC accepted, nothing received from the client yet */
#define CCC_SHUTDOWN_READING  2   /* the closure alert is being read (record not complete) */

/* What the authentication hook answered (AUTH_HOOK): made by the thread that ran it, used by PASS, freed after */
#define AUTH_HOOK_REJECTED     0
#define AUTH_HOOK_ACCEPTED     1
#define AUTH_HOOK_UNAVAILABLE  2
struct authHookReply
{
    int status;                          /* AUTH_HOOK_* */
    char message[208];                   /* the first line of the stderr of the hook, or why it was not available: goes to the log */
    char home[MAXIMUM_INODE_NAME];       /* with a / at the end */
    int ownerShipSet;
    unsigned int uid, gid;
    unsigned int permissions;
    long long speedDownloadKb, speedUploadKb;    /* -1 = not set: the global value applies */
    int maximumConnections;              /* -1 = not set */
    networkType allowFrom[NETWORK_LIST_MAX], denyFrom[NETWORK_LIST_MAX];     /* as ALLOW_FROM_n and DENY_FROM_n (count 0 = not set) */
    int allowFromCount, denyFromCount;
    int fileMask;                        /* as UMASK_n, -1 = not set */
} typedef authHookReplyType;

struct clientData
{
	#ifdef OPENSSL_ENABLED
    SSL *ssl;
	#endif

    int isIpV6;
    /* 1 after EPSV ALL (RFC 2428 section 3): PASV, PORT and EPRT are refused */
    int epsvAllUsed;
    int tlsIsEnabled;
    int tlsIsNegotiating;
    /* where the control channel is in a Telnet sequence (RFC 854), see controlChannel.c */
    int telnetState;
    int pbszIsSet;
    /* 1 after an accepted CCC: PBSZ and PROT are refused until a new AUTH (RFC 4217
       section 5), the data protection chosen before CCC stays in force */
    int controlChannelCleared;
    /* Facts MLST and MLSD send (MLST_FACT_* bits), changed by OPTS MLST */
    int mlstFacts;
    /* HASH: the algorithm chosen with OPTS HASH (CHECKSUM_*), SHA-256 at the start of the connection */
    int hashAlgorithm;
    /* A slow command (a checksum, STAT of a path, the PAM check of a login) runs in a thread of its own, so that the other clients are not kept waiting:
       see startSlowJob(). While it runs the input of this client is not read (jobRunning), the replies stay in order. jobFinished is set by the thread. */
    int jobRunning;
    int jobFinished;
    int jobKind;
    int jobResult;                       /* what the handler returned */
    pthread_t jobThread;
    void *jobArgument;                   /* the arguments of the thread, freed when it is joined */
    char *pendingInput;                  /* what the client sent after the slow command, processed when it ends */
    int pendingInputLength;
    /* 1 after a command line that is too long (500): the rest of the line is thrown away, also when it comes later */
    int discardLine;
    /* 1 while the control thread waits for the data worker of this client to end (a disk that hangs), to run the command in
       theCommandReceived or to close the connection: its input is not read, the other clients are served */
    int waitingForWorker;
    int resumedCommand;                  /* the command is being run again after that wait */
    /* 1 after a QUIT that came during a transfer: no other command is run, and the connection is closed when the transfer has ended */
    int quitRequested;
    time_t quitRequestedAt;
    int dataConnectionOpened;            /* __atomic: the worker in use has got its data connection */
    int pamStage;                        /* PASS with PAM: 0 nothing, 1 the check is running, 2 its answer is in pamResult */
    int pamResult;
    int passwordStage;                   /* PASS with a hashed password: 0 nothing, 1 the check is running, 2 its answer is in passwordResult */
    int passwordResult;
    const char *passwordHash;            /* what the check compares with (in a users vector, which a reload can replace: the old ones are kept); NULL = the check of nobody */
    int hookStage;                       /* PASS with AUTH_HOOK: 0 nothing, 1 the hook is running, 2 its answer is in hookReply */
    authHookReplyType *hookReply;
    /* 1 after STRU R (RFC 959 section 3.4.2): the data of RETR and STOR use record markers */
    int recordStructure;
    /* After CCC, until the TLS closure alert of the client has been read (or the
       client turned out to send clear text right away): CCC_SHUTDOWN_*, see
       controlChannel.c */
    int cccShutdownPending;
    unsigned long long int tlsNegotiatingTimeStart;
    /* TLS_REQUIRE_SESSION_REUSE: made at every AUTH, a session can be resumed only by the connections that have the same */
    unsigned char tlsSessionContext[32];
    int dataChannelIsTls;               /* what PROT says now: for the next data connection (the one that is open has workerData.dataIsTls) */
    pthread_mutex_t writeMutex;
    
    int clientProgressiveNumber;
    int socketDescriptor;
    int socketIsConnected;
    int socketEventReady;                      /* activity seen by the last wait (data, error, hang up) */
    
    int bufferIndex;
    char *buffer;                                /* see workerData: a block of the connection, NULL while the slot is not used */
    char *buffersBlock;                          /* the start of that block (what is freed), for the client and its worker */
    
    int socketCommandReceived;
    
    int commandIndex;
    char *theCommandReceived;
    
    dynamicStringDataType renameFromFile;
    dynamicStringDataType renameFromFileWd;
    dynamicStringDataType renameToFile;
    
    dynamicStringDataType fileToStor;
    dynamicStringDataType fileToRetr;
    dynamicStringDataType listPath;

    
    //User authentication
    loginDataType login;
    workerDataType workerData;
    
    socklen_t sockaddr_in_size, sockaddr_in_server_size;

    #ifdef IPV6_ENABLED
    struct sockaddr_in6 client_sockaddr_in, server_sockaddr_in;
    #else
    struct sockaddr_in client_sockaddr_in, server_sockaddr_in;
    #endif

    int clientPort;
    char clientIpAddress[INET6_ADDRSTRLEN];

    int serverPort;
    char serverIpAddress[INET6_ADDRSTRLEN];
    int serverIpV4AddressInteger[4];
    ftpCommandDataType    ftpCommand;
    _Atomic int closeTheClient;
    /* why the connection is being closed, for the log (static string, NULL = not said) */
    const char * _Atomic closeReason;
    /* 1 once "connection opened" has been logged: refused connections log nothing more */
    int accessLogged;
    /* copy of the name of the logged in user for the log lines, also read by the data
       worker: a fixed array, never freed (login.name is freed by USER and AUTH) */
    char logUserName[64];
    unsigned long connectionId;             /* of this connection: never used again while the server runs */
    char transferCommand[8];                /* the last transfer command given to the worker (its path is fileToRetr, fileToStor or listPath) */
    /* 1 between the start of a data channel worker and the moment it has sent its
       reply (227 or 229; for PORT and EPRT, the 200 of the control thread), see replaceDataWorker() */
    _Atomic int dataReplyPending;
    /* 1 between the 150 of a transfer command and the final reply of the worker (226, 426, 553...):
       a worker stopped in between has left its client without one, see endSessionForNewUser() */
    _Atomic int transferReplyPending;

    unsigned long long int connectionTimeStamp;
    /* when the client entered the not-logged-in state (connection, USER from a logged
       in user, accepted AUTH): LOGIN_TIMEOUT is counted from here */
    unsigned long long int loginTimerStart;
    _Atomic int lastActivityTimeStamp;      /* seconds; 32 bits: a 64 bit atomic needs libatomic on small systems */

    pthread_mutex_t conditionMutex;
    pthread_cond_t conditionVariable;

    DYNMEM_MemoryTable_DataType *memoryTable;
} typedef clientDataType;

/* New connections of one address in the current minute. A table of a fixed size, indexed by a
   hash of the key: it does not grow with the number of addresses of a flood. */
#define CONNECTION_RATE_WINDOW      60

struct ConnectionParameters
{
    int theMainSocket;
    int mainSocketReady;                 /* set by waitForClientEvents(): a connection is waiting */
#ifdef UFTP_USE_EPOLL
    int epollFd;
    struct epoll_event *events;          /* room for every client and the listening socket */
#else
    struct pollfd *pollDescriptors;      /* the listening socket and the connected clients, built at every wait */
    int *pollClientIndex;                /* which client each entry is */
#endif
} typedef ConnectionData_DataType;

struct ftpData
{
	#ifdef OPENSSL_ENABLED
	SSL_CTX *serverCtx;
	#endif

    int connectedClients;
    int workersAwaited;                  /* clients with waitingForWorker = 1 */
    int jobsRunning;                     /* slow commands running in their own thread (startSlowJob) */
    int hooksRunning;                    /* of them, the authentication hooks (AUTH_HOOK_MAX_PARALLEL) */
    char welcomeMessage[1024];
    ConnectionData_DataType connectionData;
    clientDataType *clients;
    ipDataType serverIp;
    ftpParameters_DataType ftpParameters;
    DYNMEM_MemoryTable_DataType *generalDynamicMemoryTable;
} typedef ftpDataType;

struct ftpListData
{
    char *fileNameWithPath;
    char *fileNameNoPath;
    char *linkPath;
    char *finalStringPath;
    int numberOfSubDirectories;
    int isDirectory;
    int isFile;
    int isLink;
    char *owner;
    char *groupOwner;
    long long int fileSize;
    char *inodePermissionString;
    char **fileList;
    time_t lastModifiedData;
    char lastModifiedDataString[LIST_DATA_TYPE_MODIFIED_DATA_STR_SIZE];
} typedef ftpListDataType;

void cleanLoginData(loginDataType *loginData, int init, DYNMEM_MemoryTable_DataType **memoryTable);
void cleanDynamicStringDataType(dynamicStringDataType *dynamicString, int init, DYNMEM_MemoryTable_DataType **memoryTable);


void setDynamicStringDataType(dynamicStringDataType *dynamicString, char *theString, int stringLen, DYNMEM_MemoryTable_DataType **memoryTable);
int getSafePath(dynamicStringDataType *safePath, char *theDirectoryName, loginDataType *theHomePath, DYNMEM_MemoryTable_DataType **memoryTable);
int getSafePathNoFollow(dynamicStringDataType *safePath, char *theDirectoryName, loginDataType *theHomePath, DYNMEM_MemoryTable_DataType **memoryTable);
int getSafePathWithReason(dynamicStringDataType *safePath, char *theDirectoryName, loginDataType *theHomePath, DYNMEM_MemoryTable_DataType **memoryTable, int *failureReason);
void appendToDynamicStringDataType(dynamicStringDataType *dynamicString, char *theString, int stringLen, DYNMEM_MemoryTable_DataType **memoryTable);


int setRandomicPort(ftpDataType *data, int socketPosition);
/* One MLST/MLSD entry without the name: "type=file;size=5;...;". Returns the length written, 0 if the
   entry is neither a file nor a directory (it is not listed), -1 if the buffer is too small. */
int FTP_FormatMlsxFacts(char *out, size_t outSize, const struct stat *info, int facts, int uid, int gid, int canWriteParent);
int FTP_WriteMlsdToSocket(ftpDataType *data, int clientId, char *thePath, int facts, int *filesNumber, DYNMEM_MemoryTable_DataType **memoryTable);
int writeListDataInfoToSocket(ftpDataType *data, int clientId, char *thePath, const char *nameAsTyped, char *theOptions, int *filesNumber, int commandType, DYNMEM_MemoryTable_DataType **memoryTable);

void deleteListDataInfoVector(DYNV_VectorGenericDataType *theVector);
void resetWorkerData(ftpDataType *data, int clientId, int isInitialization);
int clientBuffersAllocate(ftpDataType *data, int clientId);
void clientBuffersFree(ftpDataType *data, int clientId);
void resetClientData(ftpDataType *data, int clientId, int isInitialization);
int compareStringCaseInsensitive(char *stringIn, char* stringRef, int stringLenght);
int isCharInString(char *theString, int stringLen, char theChar);
void destroyConfigurationVectorElement(DYNV_VectorGenericDataType *theVector);
int isPortInUse(int port);
void handleThreadReuse(ftpDataType *data, int clientId);

#ifdef __cplusplus
}
#endif

#endif /* FTPDATA_H */


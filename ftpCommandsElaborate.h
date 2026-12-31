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


#ifndef FTPCOMMANDSELABORATE_H
#define FTPCOMMANDSELABORATE_H

#define FTP_COMMAND_ELABORATE_CHAR_BUFFER       1024
#define FTP_COMMAND_ELABORATE_CHAR_BUFFER_BIG   4096
/* block of the data transfers (RETR, STOR, APPE), allocated in the memory table of the worker while it transfers */
#define TRANSFER_BLOCK_SIZE                     65536
/* bytes asked to one sendfile() call */
#define TRANSFER_SENDFILE_BLOCK_SIZE            (1 << 20)
#define FTP_COMMAND_NOT_RECONIZED               0
#define FTP_COMMAND_PROCESSED                   1
#define FTP_COMMAND_PROCESSED_WRITE_ERROR       2
#define FTP_COMMAND_DEFERRED                    3   /* running in a thread of its own (startSlowJob): the reply comes when it ends */


#define FTP_CHMODE_COMMAND_RETURN_CODE_OK               1
#define FTP_CHMODE_COMMAND_RETURN_CODE_NO_FILE          2
#define FTP_CHMODE_COMMAND_RETURN_CODE_NO_PERMISSIONS   3
#define FTP_CHMODE_COMMAND_RETURN_NAME_TOO_LONG         4
#define FTP_CHMODE_COMMAND_RETURN_CODE_SYNTAX_ERROR     5
#define FTP_CHMODE_COMMAND_RETURN_CODE_SPECIAL_BITS     6

#ifdef OPENSSL_ENABLED
	#include <openssl/ssl.h>
	#include <openssl/err.h>
#endif

#include "ftpData.h"

#ifdef __cplusplus
extern "C" {
#endif


/* Elaborate the User login command */
int parseCommandUser(ftpDataType * data, int socketId);
int parseCommandSite(ftpDataType * data, int socketId);
int parseCommandPass(ftpDataType * data, int socketId);
int parseCommandAuth(ftpDataType * data, int socketId);
int parseCommandPwd(ftpDataType * data, int socketId);
int parseCommandSyst(ftpDataType * data, int socketId);
int parseCommandFeat(ftpDataType * data, int socketId);
int parseCommandProt(ftpDataType * data, int socketId);
int parseCommandCcc(ftpDataType * data, int socketId);
int parseCommandPbsz(ftpDataType * data, int socketId);
int parseCommandStru(ftpDataType * data, int socketId);
int parseCommandType(ftpDataType * data, int socketId);
int parseCommandMode(ftpDataType * data, int socketId);
int parseCommandHelp(ftpDataType * data, int socketId);
int parseCommandAllo(ftpDataType * data, int socketId);
int parseCommandNotImplemented(ftpDataType * data, int socketId);
int parseCommandAbor(ftpDataType * data, int socketId);
int parseCommandPasv(ftpDataType * data, int socketId);
int parseCommandEpsv(ftpDataType * data, int socketId);
int parseCommandPort(ftpDataType * data, int socketId);
int parseCommandList(ftpDataType * data, int socketId);
int parseCommandStat(ftpDataType *data, int socketId);
int parseCommandNlst(ftpDataType * data, int socketId);
int parseCommandMlsd(ftpDataType * data, int socketId);
int parseCommandMlst(ftpDataType * data, int socketId);
int parseCommandLang(ftpDataType * data, int socketId);
int parseCommandHost(ftpDataType * data, int socketId);

/* STRU R: see ftpCommandElaborate.c */
int recordEncode(const char *in, int length, char *out);
int recordDecode(char *buffer, int length, int *pendingEscape, int *ended);
int parseCommandRetr(ftpDataType * data, int socketId);
int parseCommandMkd(ftpDataType * data, int socketId);
int parseCommandNoop(ftpDataType * data, int socketId);
int notLoggedInMessage(ftpDataType * data, int socketId);
int invalidCommandResponse(ftpDataType *data, int socketId);
int parseCommandRmd(ftpDataType * data, int socketId);
int parseCommandQuit(ftpDataType * data, int socketId);
int transferIsInProgress(ftpDataType *data, int socketId);
int answerQuit(ftpDataType *data, int socketId);
int parseCommandSize(ftpDataType * data, int socketId);
int parseCommandStor(ftpDataType * data, int socketId);
int parseCommandCwd(ftpDataType * data, int socketId);
int parseCommandRest(ftpDataType * data, int socketId);
int parseCommandAppe(ftpDataType * data, int socketId);
int parseCommandCdup(ftpDataType * data, int socketId);
int parseCommandDele(ftpDataType * data, int socketId);
int parseCommandMdtm(ftpDataType * data, int socketId);
int parseCommandMfmt(ftpDataType * data, int socketId);
/* speed limits: the slice to move between two waits, and the wait (direction 0 download, 1 upload) */
long long throttleSliceSize(long long limitKb);
void throttleWait(ftpDataType *data, int socketId, int direction, long long limitKb, long long bytes);
int parseCommandHash(ftpDataType * data, int socketId);
int parseCommandXcrc(ftpDataType * data, int socketId);
int parseCommandXmd5(ftpDataType * data, int socketId);
int parseCommandXsha1(ftpDataType * data, int socketId);
int parseCommandXsha256(ftpDataType * data, int socketId);
int parseCommandOpts(ftpDataType * data, int socketId);
int parseCommandRnfr(ftpDataType * data, int socketId);
int parseCommandRnto(ftpDataType * data, int socketId);
int parseCommandAcct(ftpDataType * data, int socketId);
int parseCommandEprt(ftpDataType *data, int socketId);

/* bytes sent, -1 if the file can not be opened, RETR_TRANSFER_FAILED (errno set) if the
   data connection failed while sending */
#define RETR_TRANSFER_FAILED    -2
/* 1 if the logged in user has none of the permissions in `needed` (USER_PERMISSION_*, at least one is enough): the command is refused with
   550 and written to the log, and *functionReturnCode is what the handler of the command returns. whatItDoes: "delete files and directories". */
int replyIfNotPermitted(ftpDataType *data, int socketId, unsigned int needed, const char *command, const char *whatItDoes, int *functionReturnCode);
/* The path of the user (from his home) of an absolute path of the server; 1 if it is inside the home. */
int absoluteToFtpPath(const char *absolutePath, loginDataType *login, char *ftpPath, size_t ftpPathSize);
long long int writeRetrFile(ftpDataType * data, int theSocketId, long long int startFrom, FILE *retrFP);
char *getFtpCommandArg(char * theCommand, char *theCommandString, int skipArgs);
int getFtpCommandArgWithOptions(char * theCommand, char *theCommandString, ftpCommandDataType *ftpCommand, DYNMEM_MemoryTable_DataType **memoryTable);
int setPermissions(char * permissionsCommand, loginDataType *login, DYNMEM_MemoryTable_DataType **memoryTable);

#ifdef __cplusplus
}
#endif

#endif /* FTPCOMMANDSELABORATE_H */


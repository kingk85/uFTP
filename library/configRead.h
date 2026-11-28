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

#ifndef CONFIGREAD_H
#define CONFIGREAD_H

#ifdef __cplusplus
extern "C" {
#endif

#include "dynamicVectors.h"
#include "dynamicMemory.h"
#include "configPaths.h"
#include "../ftpData.h"
    

/*Public functions */
void initFtpData(ftpDataType *ftpData);
void configurationLogWarnings(void);
const char *configurationNextWarning(void);         /* one after the other, NULL = no more */
void configurationSetFile(const char *path);         /* NULL uses the default search paths */
void configurationRead(ftpParameters_DataType *ftpParameters, DYNMEM_MemoryTable_DataType **memoryTable);
/* SIGHUP: the users of the configuration file and of USERS_FILE are read again. 1 = in use; 0 = the users of before stay (message says why) */
int configurationReloadUsers(ftpParameters_DataType *ftpParameters, char *message, size_t messageSize);
/* A copy of the user, for the login: the vector can be replaced by a reload while the login goes on */
int configurationCopyUser(ftpParameters_DataType *ftpParameters, const char *name, usersParameters_DataType *user);
/* At the end of the server: the vectors replaced by a reload */
void configurationFreeRetiredUsers(void);
void applyConfiguration(ftpParameters_DataType *ftpParameters);
/* ./uFTP --split-users [--config PATH] [--users-file PATH] [--apply]: the users of the configuration file go to a file of their own (USERS_FILE) */
int splitUsersCommand(int argc, char **argv);
/* "list,download,..." (as in PERMISSIONS_n) to the USER_PERMISSION_* mask; 1 = ok, 0 = a name that is not a permission (in badName) */
/* The value of UMASK: octal, 000 to 077 (a comment can follow); -1 = not valid */
int parseMaskValue(const char *value);
int parsePermissionList(const char *text, unsigned int *mask, char *badName, size_t badSize);


#ifdef __cplusplus
}
#endif

#endif /* CONFIGREAD_H */


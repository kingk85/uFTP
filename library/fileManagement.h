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

#ifndef GEN_FILE_MANAGEMENT_TYPES
    
    #include <stdio.h> 
    #include <time.h> 
    #include <sys/types.h>
    #include <sys/stat.h>
    #include "dynamicVectors.h"

    #define FILE_MAX_LINE_LENGHT			512
    #define FILE_MAX_PAR_VAR_SIZE			256


	#define FILE_PERMISSION_NO_RW			0
	#define FILE_PERMISSION_R				1
	#define FILE_PERMISSION_W				2
	#define FILE_PERMISSION_RW				3


    typedef struct FILE_StringParameterDataStruct
    {
		char Name[FILE_MAX_PAR_VAR_SIZE];
		char Value[FILE_MAX_PAR_VAR_SIZE];
    }
    FILE_StringParameter_DataType;

    typedef struct FILE_fileInfo_DataStruct
    {
        char    *fileName;
        char    *owner;
        char    *groupOwner;
        char    *permissions;
    }
    FILE_fileInfo_DataType;

    long long int  FILE_GetFileSize(FILE *theFilePointer);
    long long int FILE_GetFileSizeFromPath(char *TheFileName);
    int  FILE_IsFile(const char *theFileName, int checkExist);
    int  FILE_IsDirectory (char *directory_path, int checkExist);
    int  FILE_IsLink (char *directory_path);
    /* The permissions of what is made are 0666 and 0777 without the bits of the mask, whatever the umask of the process (which is of every thread).
       mask -1: as open() and mkdir() do. FILE_CreateWithMask: NULL if the file is there already, or the mask is not set. */
    FILE *FILE_CreateWithMask(const char *path, int mask, const char *mode);
FILE *FILE_OpenToWrite(const char *path, const char *mode);
    int FILE_MakeDirectory(const char *path, int mask);
    void FILE_GetDirectoryInodeList(char * DirectoryInodeName, char *** InodeList, int * filesandfolders, int recursive, char* commandOps, int checkIfInodeExist, DYNMEM_MemoryTable_DataType ** memoryTable);
    int  FILE_GetDirectoryInodeCount(char * DirectoryInodeName);
    int  FILE_GetStringFromFile(char * filename, char **file_content, DYNMEM_MemoryTable_DataType ** memoryTable);
    char * FILE_GetFilenameFromPath(char * filename);
    char * FILE_GetListPermissionsString(char *file, DYNMEM_MemoryTable_DataType ** memoryTable);
    char * FILE_GetOwner(char *fileName, DYNMEM_MemoryTable_DataType ** memoryTable);
    char * FILE_GetGroupOwner(char *fileName, DYNMEM_MemoryTable_DataType ** memoryTable);
    time_t FILE_GetLastModifiedData(char *path);
    void FILE_ClearOwnerCache(void);
    char * FILE_GetOwnerFromId(uid_t uid, DYNMEM_MemoryTable_DataType ** memoryTable);
    char * FILE_GetGroupOwnerFromId(gid_t gid, DYNMEM_MemoryTable_DataType ** memoryTable);
    char * FILE_GetListPermissionsStringFromStat(const struct stat *st, int statOk, const struct stat *stl, int lstatOk, DYNMEM_MemoryTable_DataType ** memoryTable);
    void FILE_AppendToString(char ** sourceString, char *theString, DYNMEM_MemoryTable_DataType ** memoryTable);
    int FILE_DirectoryToParent(char ** sourceString, DYNMEM_MemoryTable_DataType ** memoryTable);
    int FILE_LockFile(int fd);
    int FILE_doChownFromUidGid(const char *file_path, uid_t uid, gid_t gid);
    int FILE_lookupUID(const char *user_name, uid_t *uid);
    int FILE_lookupGID(const char *group_name, gid_t *gid);
    int fd_is_valid(int fd);
    int FILE_FreeSpaceIsBelow(const char *path, long long int minimumBytes);
    int checkUserFilePermissions(char *fileName, int uid, int gid);
    int checkParentDirectoryPermissions(char *fileName, int uid, int gid);
    int FILE_CheckIfLinkExist(const char * filename);
#define	GEN_FILE_MANAGEMENT_TYPES
#endif

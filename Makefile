#Linux Generic
CC=gcc

#uncomment next line to compile with musl, suitable for statical compile
#CC=musl-gcc
#CC=/opt/cross/bin/arm-linux-musleabihf-gcc

OUTPATH=./build/
SOURCE_MODULES_PATH=./library/

#uncommend next lines to enable printf
ENABLE_PRINTF=
#uncommend next lines to enable printf
#ENABLE_PRINTF=-D ENABLE_PRINTF -D ENABLE_PRINTF_ERROR

#FOR DEBUG PURPOSE
#CFLAGSTEMP=-c -Wall -I. -g -O0

ENDFLAG=
#uncomment next line to compile static no libc required, 
#ENDFLAG=-static

#FOR RELEASE
CFLAGSTEMP=-c -Wall -I.

OPTIMIZATION=-O3
HEADERS=-I
LIBPATH=./build/modules/
BUILDFILES=start uFTP end
OBJECT_TARGETS=daemon.o dynamicVectors.o openSsl.o auth.o configRead.o dynamicMemory.o errorHandling.o fileManagement.o signals.o connection.o addressTable.o control.o doctor.o networkList.o health.o ckeep.o log.o serverHelpers.o ftpCommandElaborate.o ftpData.o controlChannel.o dataChannel.o ftpServer.o
LIBS=-lpthread

.PHONY: all build-dirs start end clean

ENABLE_LARGE_FILE_SUPPORT=
#TO ENABLE THE LARGE FILE SUPPORT UNCOMMENT THE NEXT LINE
#(on a 32 bit system without _FILE_OFFSET_BITS=64 a file over 2 GB is not seen, and a REST over 4 GB writes in the wrong place)
ENABLE_LARGE_FILE_SUPPORT=-D LARGE_FILE_SUPPORT_ENABLED -D _LARGEFILE64_SOURCE -D _FILE_OFFSET_BITS=64

ENABLE_OPENSSL_SUPPORT=
#TO ENABLE OPENSSL SUPPORT UNCOMMENT NEXT 2 LINES
#ENABLE_OPENSSL_SUPPORT=-D OPENSSL_ENABLED
#LIBS=-lpthread -lssl -lcrypto

ENABLE_IPV6_SUPPORT=
#TO ENABLE IPV6 support uncomment next line
ENABLE_IPV6_SUPPORT=-D IPV6_ENABLED

ENABLE_PAM_SUPPORT=
PAM_AUTH_LIB=
#TO ENABLE PAM AUTH UNCOMMENT NEXT TWO LINES
#ENABLE_PAM_SUPPORT= -D PAM_SUPPORT_ENABLED
#PAM_AUTH_LIB= -lpam

CFLAGS=$(CFLAGSTEMP) $(OPTIMIZATION) -I$(SOURCE_MODULES_PATH)ckeep/include $(ENABLE_LARGE_FILE_SUPPORT) $(ENABLE_OPENSSL_SUPPORT) $(ENABLE_IPV6_SUPPORT) $(ENABLE_PAM_SUPPORT) $(ENABLE_PRINTF)

all: $(BUILDFILES)

build-dirs:
	@mkdir -p $(OUTPATH) $(LIBPATH)

start: build-dirs
	@echo Compiler: $(CC)
	@echo Output Directory: $(OUTPATH)
	@echo CGI FILES: $(BUILDFILES)
	@echo "Output directories ready"

end:
	@echo Build process end

uFTP: uFTP.c fileManagement.o configRead.o ftpCommandElaborate.o \
    ftpData.o ftpServer.o daemon.o signals.o connection.o openSsl.o \
	dynamicMemory.o errorHandling.o auth.o log.o controlChannel.o dataChannel.o serverHelpers.o \
	addressTable.o networkList.o health.o doctor.o control.o uftpctl ckeep.o | build-dirs
	@$(CC) -fPIE $(ENABLE_LARGE_FILE_SUPPORT) $(ENABLE_OPENSSL_SUPPORT) uFTP.c \
	$(LIBPATH)dynamicVectors.o $(LIBPATH)fileManagement.o $(LIBPATH)configRead.o \
	$(LIBPATH)ftpCommandElaborate.o $(LIBPATH)ftpData.o $(LIBPATH)ftpServer.o $(LIBPATH)daemon.o $(LIBPATH)signals.o \
	$(LIBPATH)connection.o $(LIBPATH)openSsl.o $(LIBPATH)dynamicMemory.o $(LIBPATH)errorHandling.o $(LIBPATH)auth.o \
	$(LIBPATH)log.o $(LIBPATH)controlChannel.o  $(LIBPATH)dataChannel.o $(LIBPATH)serverHelpers.o \
	$(LIBPATH)addressTable.o $(LIBPATH)networkList.o $(LIBPATH)health.o $(LIBPATH)doctor.o $(LIBPATH)control.o $(LIBPATH)ckeepAlloc.o $(LIBPATH)ckeepHash.o $(LIBPATH)ckeepList.o $(LIBPATH)ckeepMap.o $(LIBPATH)ckeepLru.o \
	-o $(OUTPATH)uFTP $(LIBS) $(PAM_AUTH_LIB) $(ENDFLAG)

daemon.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)daemon.c -o $(LIBPATH)daemon.o

dynamicVectors.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)dynamicVectors.c -o $(LIBPATH)dynamicVectors.o

openSsl.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)openSsl.c -o $(LIBPATH)openSsl.o

auth.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)auth.c -o $(LIBPATH)auth.o

configRead.o: dynamicVectors.o fileManagement.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)configRead.c -o $(LIBPATH)configRead.o

dynamicMemory.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)dynamicMemory.c -o $(LIBPATH)dynamicMemory.o

errorHandling.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)errorHandling.c -o $(LIBPATH)errorHandling.o

fileManagement.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)fileManagement.c -o $(LIBPATH)fileManagement.o

signals.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)signals.c -o $(LIBPATH)signals.o

connection.o: log.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)connection.c -o $(LIBPATH)connection.o

addressTable.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)addressTable.c -o $(LIBPATH)addressTable.o

control.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)control.c -o $(LIBPATH)control.o

uftpctl:
	@$(CC) -Wall -O2 -fPIE $(ENABLE_OPENSSL_SUPPORT) tools/uftpctl.c -o $(OUTPATH)uftpctl $(LIBS) $(ENDFLAG)

$(OBJECT_TARGETS) uftpctl: | build-dirs

doctor.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)doctor.c -o $(LIBPATH)doctor.o

networkList.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)networkList.c -o $(LIBPATH)networkList.o

health.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)health.c -o $(LIBPATH)health.o

# from the library ckeep, see library/ckeep/README.md
ckeep.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)ckeep/src/alloc.c -o $(LIBPATH)ckeepAlloc.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)ckeep/src/hash.c -o $(LIBPATH)ckeepHash.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)ckeep/src/list.c -o $(LIBPATH)ckeepList.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)ckeep/src/map.c -o $(LIBPATH)ckeepMap.o
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)ckeep/src/lru.c -o $(LIBPATH)ckeepLru.o

log.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)log.c -o $(LIBPATH)log.o

serverHelpers.o:
	@$(CC) $(CFLAGS) $(SOURCE_MODULES_PATH)serverHelpers.c -o $(LIBPATH)serverHelpers.o

ftpCommandElaborate.o:
	@$(CC) $(CFLAGS) ftpCommandElaborate.c -o $(LIBPATH)ftpCommandElaborate.o

ftpData.o:
	@$(CC) $(CFLAGS) ftpData.c -o $(LIBPATH)ftpData.o

controlChannel.o:
	@$(CC) $(CFLAGS) ./controlChannel/controlChannel.c -o $(LIBPATH)controlChannel.o

dataChannel.o:
	@$(CC) $(CFLAGS) ./dataChannel/dataChannel.c -o $(LIBPATH)dataChannel.o

ftpServer.o: openSsl.o controlChannel.o dataChannel.o
	@$(CC) $(CFLAGS) ftpServer.c -o $(LIBPATH)ftpServer.o

clean:
	@rm -rf $(LIBPATH)*.o $(OUTPATH)uFTP
	@echo "Clean ok"

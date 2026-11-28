#ifndef DATA_CHANNEL_H
#define DATA_CHANNEL_H

#include "ftpData.h"

typedef struct {
    ftpDataType *ftpData;
    int socketId;
} cleanUpWorkerArgs;

void workerCleanup(cleanUpWorkerArgs *args);
/* After the worker has been joined: the line in the logs of a transfer that it did not end */
void recordInterruptedTransfer(ftpDataType *ftpData, int theSocketId);
void *connectionWorkerHandle(cleanUpWorkerArgs *args);

#endif /* DATA_CHANNEL_H */


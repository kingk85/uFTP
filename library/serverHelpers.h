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

#ifndef SERVER_HELPERS_H
#define SERVER_HELPERS_H

void handleThreadReuse(ftpDataType *data, int socketId);
void cancelWorker(ftpDataType *data, int clientId);
int startDataWorker(ftpDataType *data, int socketId, char *label);
#define WORKER_STOP_WAIT_US 2000     /* how long the control thread waits for a worker that it has told to stop */
#define WORKER_STILL_RUNNING 1       /* replaceDataWorker(): return FTP_COMMAND_DEFERRED, the command is run again when the worker has ended */
int replaceDataWorker(ftpDataType *data, int socketId);
int dataWorkerHasEnded(ftpDataType *data, int socketId, int waitMicroseconds);
void waitForDataWorker(ftpDataType *data, int socketId);
void dataWorkerIsNotAwaited(ftpDataType *data, int socketId);

/* Slow commands in a thread of their own. At most SLOW_JOBS_MAX at the same time: with more, the command is refused (450, or 421 for a login). */
#define SLOW_JOBS_MAX 32
#define SLOW_JOB_HANDLER 1       /* the handler of the command runs in the thread and writes its reply */
#define SLOW_JOB_PAM     2       /* only the PAM check runs in the thread; PASS is run again with the answer */
#define SLOW_JOB_PASSWORD 4      /* only the check of a hashed password runs in the thread; PASS is run again with its answer (passwordResult) */
#define SLOW_JOB_HOOK    3       /* the authentication hook (AUTH_HOOK) runs in the thread; PASS is run again with its answer (hookReply) */
int slowJobsAvailable(ftpDataType *data);
/* 0 = started (the caller returns FTP_COMMAND_DEFERRED); -1 = not started (too many): refuse the command */
int startSlowJob(ftpDataType *data, int socketId, int kind, int (*handler)(ftpDataType *, int));
/* The thread has ended: waits for it, gives back what it held. Also at the closing of a client (before its socket is closed). */
void joinSlowJob(ftpDataType *data, int socketId);

/* SITE RUN and SITE STATUS programs listed by the administrator, started in the background. The contract: https://www.uftpserver.com/docs/site-run/ */
int siteCommandFind(ftpDataType *data, const char *name);                       /* index, or -1 */
int siteParameterIsValid(const char *parameter);                                /* 1 = ok */
/* 0 = started (jobId); else an error text for the reply, with the code first ("550 ..."). */
int siteJobStart(ftpDataType *data, int socketId, int command, const char *parameter, int *jobId, char *error, size_t errorSize);
/* One line about a job of the user, "Job 12 backup: finished, exit 0, ..."; 1 = found, 0 = no such job (also another user's) */
int siteJobDescribe(int jobId, const char *user, char *line, size_t size);
/* The last jobs of the user, one line each (at most 10); the number of lines */
int siteJobList(const char *user, char *text, size_t size);
int siteJobsRunning(void);
void siteJobsKillAll(void);

#endif
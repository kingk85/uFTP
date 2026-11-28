/*
 * The MIT License
 *
 * Copyright 2018 Ugo Cirmignani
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

#ifndef SIGNALS_H
#define SIGNALS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <signal.h>
#include <sys/types.h>

/* Orderly stop (SHUTDOWN_GRACE_SECONDS). SIGTERM and SIGINT the first time, and SIGUSR1 (what the supervisor sends to the server), only set the
   flag: the control loop stops accepting, tells the idle clients, waits for the transfers in progress and exits. The second SIGTERM or SIGINT, or a
   grace of 0, end the process at once, as before. */
extern _Atomic int uftpShutdownRequested;
extern volatile int uftpShutdownGraceSeconds;      /* set from the configuration; 0 = stop at once */
extern volatile pid_t uftpSupervisedChild;         /* the supervisor (RESPAWN_PROCESS) keeps here the pid of the server it started */
#define UFTP_EXIT_STOPPED_ON_REQUEST 97            /* exit status of the server process after an orderly stop: the supervisor does not restart it */

/* SIGHUP: the certificate and the users are read again by the control loop. The handler ends its wait (no SA_RESTART). The supervisor passes it on, and keeps the flag: the server that it starts after a
   crash has the context of the beginning. */
extern _Atomic int uftpReloadRequested;             /* the signal can be delivered to any thread */
void signalReloadInstall(void);                    /* again after daemonize(), which ignores SIGHUP */
/* The control loop is the only thread that handles SIGHUP: the others block it, so that the signal always ends its wait (epoll/poll). */
void signalBlockReloadInThisThread(void);

void signalHandlerInstall(void);
void onUftpClose(int sig);

#ifdef __cplusplus
}
#endif

#endif /* SIGNALS_H */


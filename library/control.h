#ifndef CONTROL_H
#define CONTROL_H

#include <stddef.h>

/* CONTROL_SOCKET (off by default): the local socket of uftpctl. A thread reads the requests; the control loop runs them, one at a time, so that nothing of
   a client is looked at or closed while another thread is at work on it. Only root and the user of the server are listened to. */

/* 0, or -1 with the reason in error */
int controlStart(const char *path, char *error, size_t errorSize);
/* 1 if path has the form accepted by controlStart() */
int controlSocketPathIsValid(const char *path);
/* A request that waits, or NULL. The control loop answers it with controlAnswer(). */
const char *controlRequest(void);
void controlAnswer(char *text);          /* from malloc(), NULL = no memory */
void controlStop(void);                  /* the socket is removed */

#endif

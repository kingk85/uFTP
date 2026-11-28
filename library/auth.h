/*
 * auth.h
 *
 *  Created on: 30 dic 2018
 *      Author: ugo
 */

#ifndef LIBRARY_AUTH_H_
#define LIBRARY_AUTH_H_

#ifdef PAM_SUPPORT_ENABLED

#include "ftpData.h"

/* service: the PAM service that checks the password (PAM_SERVICE_NAME, /etc/pam.d/<service>) */
void loginCheck(const char *service, char *name, char *password, loginDataType *login, DYNMEM_MemoryTable_DataType **memoryTable);
int authenticateSystem(const char *service, const char *username, const char *password);
/* the data of the system user, once the password is accepted: sets login->userLoggedIn */
void loginFillFromSystemUser(char *name, loginDataType *login, DYNMEM_MemoryTable_DataType **memoryTable);
#endif

#endif /* LIBRARY_AUTH_H_ */

#ifndef DOCTOR_H
#define DOCTOR_H

/* ./uFTP --check [FILE]: what the server would find at start, without starting it: nothing is written, no port stays open. The exit status:
   0 = it can start (there can be warnings), 1 = it can not. */
int doctorRun(const char *configurationFile);

#endif

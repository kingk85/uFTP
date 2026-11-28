#ifndef CKEEP_VERSION_H
#define CKEEP_VERSION_H

/* The version of the library. This file is the only place to change it: CMake reads
 * the three numbers from here (see CMakeLists.txt) and a test checks that the string
 * and the numbers agree.
 *
 * 0.x: the API may still change between minor versions. */
#define CKEEP_VERSION_MAJOR 0
#define CKEEP_VERSION_MINOR 8
#define CKEEP_VERSION_PATCH 3
#define CKEEP_VERSION_STRING "0.8.3"

/* One number for comparisons: #if CKEEP_VERSION_NUMBER >= 800 means 0.8.0 or later. */
#define CKEEP_VERSION_NUMBER \
    (CKEEP_VERSION_MAJOR * 10000 + CKEEP_VERSION_MINOR * 100 + CKEEP_VERSION_PATCH)

#endif

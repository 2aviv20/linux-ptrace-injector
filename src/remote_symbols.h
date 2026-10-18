#ifndef REMOTE_SYMBOLS_H
#define REMOTE_SYMBOLS_H

#include <stdint.h>
#include <sys/types.h>

/* Returns zero on error. Assumes matching local and target library builds. */
uintptr_t resolveRemoteDlopen(pid_t pid);

#endif

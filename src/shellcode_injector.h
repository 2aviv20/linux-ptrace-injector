#ifndef SHELLCODE_INJECTOR_H
#define SHELLCODE_INJECTOR_H

#include <sys/types.h>

int shellCodeInjector(pid_t pid, const char *path, long rip_offset, int debug);

#endif

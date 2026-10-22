#ifndef SHARED_OBJECT_INJECTOR_H
#define SHARED_OBJECT_INJECTOR_H

#include <sys/types.h>

int sharedObjectInjector(pid_t pid, const char *path, int debug);

#endif

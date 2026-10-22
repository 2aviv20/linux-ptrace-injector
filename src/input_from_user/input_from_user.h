#ifndef INPUT_FROM_USER_H
#define INPUT_FROM_USER_H

#include <sys/types.h>

typedef enum
{
  INJECTION_SHELLCODE,
  INJECTION_SHARED_OBJECT
} InjectionMode;

typedef struct
{
  InjectionMode mode;
  pid_t pid;
  const char *path;
  long rip_offset;
  int debug;
  int test_output;
} InjectorOptions;

/* Parses arguments without loading files or attaching to a process.
 * options->path borrows storage from argv.
 */
int inputFromUser(int argc, char **argv, InjectorOptions *options);

#endif

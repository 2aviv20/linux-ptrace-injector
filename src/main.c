#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

#include "arch/arch.h"
#include "input_from_user.h"
#include "shellcode_injector.h"
#include "shared_object_injector.h"
#include "test_output.h"

/* Runtime guard. The compile-time dispatch in arch.h already selects one
 * architecture (and #errors on anything unsupported); ARCH_UNAME_MACHINE is
 * the uname(2) machine string that build expects. A binary could still be run
 * under emulation or on a kernel reporting a different machine, so confirm the
 * running CPU matches the compiled-in architecture before touching a tracee.
 * Returns 0 on a match, non-zero otherwise. */
static int checkArchitecture(void)
{
  struct utsname u;
  if (uname(&u) != 0)
  {
    perror("uname");
    return 1;
  }

  if (strcmp(u.machine, ARCH_UNAME_MACHINE) != 0)
  {
    fprintf(stderr,
            "error: this injector was built for %s but is running on '%s'; "
            "architectures must match\n",
            ARCH_UNAME_MACHINE, u.machine);
    return 1;
  }

  return 0;
}

int main(int argc, char **argv)
{
  if (checkArchitecture() != 0)
    return 1;

  InjectorOptions options;
  if (inputFromUser(argc, argv, &options) != 0)
    return 1;

  /* Enable structured stage reporting; independent of the debug flag. */
  g_test_output = options.test_output;

  switch (options.mode)
  {
  case INJECTION_SHELLCODE:
    return shellCodeInjector(options.pid, options.path, options.rip_offset, options.debug);
  case INJECTION_SHARED_OBJECT:
    return sharedObjectInjector(options.pid, options.path, options.debug);
  }
  return 1;
}

#include <stdio.h>
#include <string.h>

#include "cpu_architecture.h"
#include "input_from_user.h"
#include "shellcode_injector.h"
#include "shared_object_injector.h"
#include "test_output.h"


int main(int argc, char **argv)
{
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

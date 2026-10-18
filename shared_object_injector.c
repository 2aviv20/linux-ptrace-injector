#include <string.h>
#include <dlfcn.h>
#include <stdio.h>
#include "shared_object_injector.h"
#include "injector_impl.h"
#include "remote_symbols.h"

int sharedObjectInjector(pid_t pid, const char *path, int debug)
{
  InjectorContext ctx = {
      .payload = NULL,
      .pid = 0,
      .attached = 0,
      .remote_memory_address = 0,
      .remote_memory_size = 0,
      .remote_memory_allocated = 0};

  unsigned long address = 0;
  size_t payload_size;
  struct user_regs_struct original_regs;
  struct user_regs_struct regs;
  int result = 1;

  g_debug = debug;

  if (attachToProcess(&ctx, pid) != 0)
  {
    fprintf(stderr, "Failed to attach to process\n");
    goto cleanup;
  }

  if (getRegisters(pid, &original_regs) != 0)
  {
    fprintf(stderr, "Failed to get registers\n");
    goto cleanup;
  }
  regs = original_regs;
  DEBUG_PRINT("Retrieved registers\n");

  // Read /proc/<pid>/maps to find the remote library base.
  // Resolve target dlopen using its libc base + local dlopen offset.
  uintptr_t dlopen_address = resolveRemoteDlopen(ctx.pid);
  if (dlopen_address == 0)
  {
    fprintf(stderr, "Failed to resolve remote dlopen\n");
    goto cleanup;
  }

  //remoteMmap - allocate memory for the path string you pass to dlopen()
  size_t pathSize = strlen(path) + 1;
  unsigned long remotePathAddress = 0;

  if (remoteMmap(pid, pathSize, &remotePathAddress) != 0)
  {
    fprintf(stderr, "Failed to allocate memory in remote process\n");
    goto cleanup;
  }
  ctx.remote_memory_address = remotePathAddress;
  ctx.remote_memory_size = pathSize;
  ctx.remote_memory_allocated = 1;


  // write the path string to the allocated memory in the target process
  if (writePayloadToProcess(pid,path,pathSize,remotePathAddress) != 0)
  {
    fprintf(stderr, "Failed to shared object path on remote target\n");
    goto cleanup;
  }

  // remote dlopen(path, RTLD_NOW)
  regs.rdi = remotePathAddress;
  regs.rsi = RTLD_NOW;
  regs.rip = dlopen_address;
  if (setRegs(pid, &regs) != 0)
  {
    fprintf(stderr, "Failed to set registers\n");
    goto cleanup;
  }
  printf("Set instruction pointer to dlopen + 0x%lx\n", remotePathAddress);

  if (processContinue(&ctx) != 0)
  {
    fprintf(stderr, "Failed to continue process\n");
    goto cleanup;
  }

  while (waitpid(pid, &status, 0) == -1)
  {
    if (errno == EINTR)
      continue;

    perror("waitpid");
    // setRegs(pid, &original_regs);
    return 1;
  }
cleanup:
  destroyInjectorContext(&ctx);
  return result;
}

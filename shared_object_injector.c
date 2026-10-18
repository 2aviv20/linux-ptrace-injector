#include "shared_object_injector.h"
#include "injector_impl.h"
#include <stdio.h>
#include "remote_symbols.h"

int sharedObjectInjector(pid_t pid, const char *path, int debug)
{
  InjectorContext ctx = {
      .payload = NULL,
      .pid = 0,
      .attached = 0,
      .remote_address = 0,
      .remote_size = 0,
      .remote_allocated = 0};

  unsigned long address = 0;
  size_t payload_size;
  struct user_regs_struct regs;
  int result = 1;

  g_debug = debug;

  // attach
  // ↓ save registers
  // ↓ find remote libc base
  // ↓ resolve remote dlopen()
  // ↓ remote mmap()
  // ↓ process_vm_writev("/tmp/lib.so")
  // ↓ prepare remote stack
  // ↓ RDI = path
  //     RSI = RTLD_NOW
  //         RIP = dlopen
  ↓ PTRACE_CONT
  ↓ SIGTRAP
  ↓ check RAX
  ↓ restore registers
  ↓ remote munmap
  ↓ detach(void) pid;
  (void)path;
  (void)debug;

  if (attachToProcess(&ctx, pid) != 0)
  {
    fprintf(stderr, "Failed to attach to process\n");
    goto cleanup;
  }

  if (getRegisters(pid, &regs) != 0)
  {
    fprintf(stderr, "Failed to get registers\n");
    goto cleanup;
  }
  DEBUG_PRINT("Retrieved registers\n");

  // Read /proc/<pid>/maps to find the remote library base.
  // Resolve target dlopen using its libc base + local dlopen offset.
  uintptr_t dlopen_address = resolveRemoteDlopen(ctx.pid);

  //remoteMmap - allocate memory for the path string you pass to dlopen()
  size_t pathSize = strlen(path) + 1;
  unsigned long * remotePathAddress = 0;
  void *remotePath = remoteMmap(
      pid,
      pathSize,
      remotePathAddress
  );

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

cleanup:
  destroyInjectorContext(&ctx);
  return result;
}

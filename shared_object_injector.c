#include <string.h>
#include <dlfcn.h>
#include <stdio.h>
#include "shared_object_injector.h"
#include "injector_impl.h"
#include "remote_symbols.h"

// attach
//  |
// save registers
//  |
// resolve dlopen
//  |
// remote mmap
//  |
// write "/path/payload.so"
//  |
// write INT3
//  |
// push INT3 address onto target stack
//  |
// RDI = path
// RSI = RTLD_NOW
// RIP = dlopen
//  |
// PTRACE_CONT
//  |
// dlopen loads .so
//  |
// constructor executes
//  |
// dlopen returns
//  |
// RET -> INT3
//  |
// SIGTRAP
//  |
// read RAX
//  |
// restore original registers
//  |
// munmap
//  |
// detach
int sharedObjectInjector(pid_t pid, const char *path, int debug)
{
  InjectorContext ctx = {
      .payload = NULL,
      .pid = 0,
      .attached = 0,
      .remote_memory_address = 0,
      .remote_memory_size = 0,
      .remote_memory_allocated = 0};

  struct user_regs_struct original_regs;
  struct user_regs_struct regs;
  struct user_regs_struct after_regs;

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

  // remoteMmap - allocate memory for the path string you pass to dlopen()
  size_t pathSize = strlen(path) + 1;
  size_t remoteSize = pathSize + 1; // +1 for INT3

  unsigned long remoteAddress = 0;

  if (remoteMmap(pid, remoteSize, &remoteAddress) != 0)
  {
    fprintf(stderr, "Failed to allocate remote memory\n");
    goto cleanup;
  }

  ctx.remote_memory_address = remoteAddress;
  ctx.remote_memory_size = remoteSize;
  ctx.remote_memory_allocated = 1;

  uintptr_t remotePathAddress = remoteAddress;
  uintptr_t trapAddress = remoteAddress + pathSize;

  // write the path string to the allocated memory in the target process
  if (writePayloadToProcess(pid, path, pathSize, remotePathAddress) != 0)
  {
    fprintf(stderr, "Failed to write shared object path to remote process\n");
    goto cleanup;
  }

  unsigned char int3 = 0xCC;

  if (writePayloadToProcess(
          pid,
          &int3,
          sizeof(int3),
          trapAddress) != 0)
  {
    fprintf(stderr, "Failed to write INT3\n");
    goto cleanup;
  }

  regs.rsp -= sizeof(uint64_t);

  uintptr_t returnAddress = trapAddress;

  if (writePayloadToProcess(
          pid,
          &returnAddress,
          sizeof(returnAddress),
          regs.rsp) != 0)
  {
    fprintf(stderr, "Failed to write fake return address\n");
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

  DEBUG_PRINT("Set instruction pointer to dlopen: 0x%lx\n", (unsigned long)dlopen_address);
  DEBUG_PRINT("Remote path: 0x%lx\n", (unsigned long)remotePathAddress);
  DEBUG_PRINT("Return trap: 0x%lx\n", (unsigned long)trapAddress);

  if (processContinue(&ctx) != 0)
  {
    fprintf(stderr, "Failed to continue process\n");
    goto cleanup;
  }

  int status = 0;
  while (1)
  {
    pid_t wait_result = waitpid(pid, &status, 0);

    if (wait_result == -1)
    {
      if (errno == EINTR)
        continue;

      perror("waitpid");
      goto cleanup;
    }
    enum StopReason stop = classifyAttachStop(status, NULL);
    if (stop == STOP_REASON_TRAP)
    {
      struct user_regs_struct after_regs;

      if (getRegisters(pid, &after_regs) != 0)
      {
        fprintf(stderr, "Failed to get registers after dlopen\n");
        goto cleanup;
      }

      /*
       * INT3 is one byte, so RIP should point immediately
       * after our trap instruction.
       */
      if (after_regs.rip != trapAddress + 1)
      {
        fprintf(stderr,
                "Received SIGTRAP from unexpected address: 0x%llx\n",
                after_regs.rip);

        goto cleanup;
      }

      DEBUG_PRINT("dlopen finished at expected INT3\n");

      if (after_regs.rax == 0)
      {
        fprintf(stderr, "Remote dlopen returned NULL\n");
        goto cleanup;
      }

      DEBUG_PRINT(
          "Remote dlopen handle: 0x%llx\n",
          after_regs.rax);

      break;
    }

    /*
     * Handle the other classifications according to your enum.
     */
    if (stop == STOP_REASON_EXITED)
    {
      fprintf(stderr, "Target exited while executing dlopen\n");
      goto cleanup;
    }

    if (stop == STOP_REASON_SIGNALED)
    {
      fprintf(stderr, "Target terminated by signal\n");
      goto cleanup;
    }

    /*
     * Unexpected stop.
     *
     * Depending on how classifyAttachStop() works, you may either:
     *   - treat this as an error
     *   - forward the signal and continue
     *   - handle another expected ptrace event
     */
    fprintf(stderr,
            "Unexpected stop while waiting for dlopen to return\n");

    goto cleanup;
  }

  DEBUG_PRINT("dlopen handle: 0x%llx\n", after_regs.rax);

  if (setRegs(pid, &original_regs) != 0)
  {
    fprintf(stderr, "Failed to restore registers\n");
    goto cleanup;
  }

  result = 0;
cleanup:
  destroyInjectorContext(&ctx);
  return result;
}

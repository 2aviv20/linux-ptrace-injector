#include <string.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include "shared_object_injector.h"
#include "injector_impl.h"
#include "remote_symbols.h"
#include "test_output.h"
#include <signal.h>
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

  /*
   * dlopen() in the target resolves a relative path (one containing a '/')
   * against the *target's* current working directory, not ours. Resolve it
   * to an absolute path here so injection does not depend on where the
   * target happens to be running. realpath() also fails fast if the file
   * does not exist, before we attach and disturb the target.
   */
  char resolvedPath[PATH_MAX];
  if (realpath(path, resolvedPath) == NULL)
  {
    fprintf(stderr, "Failed to resolve shared object path '%s': %s\n",
            path, strerror(errno));
    goto cleanup;
  }
  DEBUG_PRINT("Resolved shared object path: %s\n", resolvedPath);

  /* ATTACH */
  if (attachToProcess(&ctx, pid) != 0)
  {
    reportTestResult("ATTACH", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to attach to process\n");
    goto cleanup;
  }
  reportTestResult("ATTACH", TEST_RESULT_PASS);

  /* GET_REGISTERS */
  if (getRegisters(pid, &original_regs) != 0)
  {
    reportTestResult("GET_REGISTERS", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to get registers\n");
    goto cleanup;
  }
  reportTestResult("GET_REGISTERS", TEST_RESULT_PASS);
  regs = original_regs;
  DEBUG_PRINT("Retrieved registers\n");

  /* RESOLVE_DLOPEN: read /proc/<pid>/maps for the remote libc base and add the
   * local dlopen offset. */
  uintptr_t dlopen_address = resolveRemoteDlopen(ctx.pid);
  if (dlopen_address == 0)
  {
    reportTestResult("RESOLVE_DLOPEN", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to resolve remote dlopen\n");
    goto cleanup;
  }
  reportTestResult("RESOLVE_DLOPEN", TEST_RESULT_PASS);

  // remoteMmap - allocate memory for the path string you pass to dlopen()
  size_t pathSize = strlen(resolvedPath) + 1;
  size_t remoteSize = pathSize + 1; // +1 for INT3

  unsigned long remoteAddress = 0;

  /* REMOTE_MMAP: locate a syscall gadget (no separate stage in this mode), then
   * map remote memory through it. */
  unsigned long syscall_addr = 0;
  if (findSyscallInstruction(pid, &syscall_addr) != 0 ||
      remoteMmap(pid, syscall_addr, remoteSize, &remoteAddress) != 0)
  {
    reportTestResult("REMOTE_MMAP", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to allocate remote memory\n");
    goto cleanup;
  }
  reportTestResult("REMOTE_MMAP", TEST_RESULT_PASS);

  ctx.remote_memory_address = remoteAddress;
  ctx.remote_memory_size = remoteSize;
  ctx.remote_memory_allocated = 1;

  uintptr_t remotePathAddress = remoteAddress;
  uintptr_t trapAddress = remoteAddress + pathSize;

  /* WRITE_PATH: write the path string to the allocated remote memory. */
  if (writePayloadToProcess(pid, resolvedPath, pathSize, remotePathAddress) != 0)
  {
    reportTestResult("WRITE_PATH", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to write shared object path to remote process\n");
    goto cleanup;
  }
  reportTestResult("WRITE_PATH", TEST_RESULT_PASS);

  unsigned char int3 = 0xCC;

  /* WRITE_TRAP: write the int3 return-trap byte just past the path string. */
  if (writePayloadToProcess(
          pid,
          &int3,
          sizeof(int3),
          trapAddress) != 0)
  {
    reportTestResult("WRITE_TRAP", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to write INT3\n");
    goto cleanup;
  }
  reportTestResult("WRITE_TRAP", TEST_RESULT_PASS);

  /*
   * System V AMD64 ABI: on entry to a function RSP must satisfy
   * (RSP % 16) == 8, i.e. the stack is 16-byte aligned *before* the
   * call pushes the 8-byte return address. The target was stopped at
   * an arbitrary point, so its RSP alignment is unknown. Align down to
   * 16, then push the return address so dlopen's SSE code (movaps)
   * doesn't fault.
   */
  regs.rsp &= ~(uint64_t)0xF;
  regs.rsp -= sizeof(uint64_t);

  uintptr_t returnAddress = trapAddress;

  /* PREPARE_REMOTE_CALL: push the int3 trap as dlopen's return address onto the
   * aligned stack so the call traps back to us when it returns. */
  if (writePayloadToProcess(
          pid,
          &returnAddress,
          sizeof(returnAddress),
          regs.rsp) != 0)
  {
    reportTestResult("PREPARE_REMOTE_CALL", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to write fake return address\n");
    goto cleanup;
  }
  reportTestResult("PREPARE_REMOTE_CALL", TEST_RESULT_PASS);

  // remote dlopen(path, RTLD_NOW)
  regs.rdi = remotePathAddress;
  regs.rsi = RTLD_NOW;
  regs.rip = dlopen_address;

  /*
   * The target was likely stopped inside a blocking syscall (e.g. read()
   * from fgets). Its orig_rax still holds that syscall number and rax holds
   * -ERESTARTSYS, so on PTRACE_CONT the kernel would "restart" the syscall:
   * it rewinds RIP by 2 to re-run the `syscall` instruction and reloads rax
   * from orig_rax, clobbering the RIP we just set to dlopen. Setting
   * orig_rax to -1 tells the kernel we are not in a syscall, which disables
   * that restart path so control actually enters dlopen.
   */
  regs.orig_rax = (unsigned long long)-1;

  /* SET_REGISTERS */
  if (setRegs(pid, &regs) != 0)
  {
    reportTestResult("SET_REGISTERS", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to set registers\n");
    goto cleanup;
  }
  reportTestResult("SET_REGISTERS", TEST_RESULT_PASS);

  DEBUG_PRINT("Set instruction pointer to dlopen: 0x%lx\n", (unsigned long)dlopen_address);
  DEBUG_PRINT("Remote path: 0x%lx\n", (unsigned long)remotePathAddress);
  DEBUG_PRINT("Return trap: 0x%lx\n", (unsigned long)trapAddress);

  /* REMOTE_DLOPEN: run the call and wait for it to trap back. Reported PASS
   * only after an expected SIGTRAP stop at trapAddress+1 with a non-zero
   * handle in RAX; every failure path below reports FAIL exactly once. */
  if (processContinue(&ctx) != 0)
  {
    reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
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

      reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
      perror("waitpid");
      goto cleanup;
    }

    int stop_signal = WIFSTOPPED(status) ? WSTOPSIG(status) : 0;
    siginfo_t info;
    enum StopReason stop;
    if (WIFSTOPPED(status) && ((unsigned int)status >> 16) == 0 &&
        WSTOPSIG(status) != (SIGTRAP | 0x80))
      stop = classifyAttachStop(status,
          ptrace(PTRACE_GETSIGINFO, pid, NULL, &info) == 0 ? &info : NULL);
    else
      stop = classifyAttachStop(status, NULL);

    if (stop == STOP_REASON_SIGNAL_DELIVERY &&
        stop_signal == SIGTRAP)
    {
      if (getRegisters(pid, &after_regs) != 0)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "Failed to get registers after dlopen\n");
        goto cleanup;
      }

      if (after_regs.rip != trapAddress + 1)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "SIGTRAP came from unexpected RIP: 0x%llx\n",
                after_regs.rip);

        goto cleanup;
      }

      if (after_regs.rax == 0)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "Remote dlopen returned NULL\n");
        goto cleanup;
      }

      DEBUG_PRINT(
          "Remote dlopen returned handle: 0x%llx\n",
          after_regs.rax);

      break;
    }

    if (stop == STOP_REASON_EXITED)
    {
      reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
      fprintf(stderr,
              "Target exited while executing dlopen\n");
      goto cleanup;
    }

    if (stop == STOP_REASON_SIGNALED)
    {
      reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
      fprintf(stderr,
              "Target terminated by signal\n");
      goto cleanup;
    }

    if (stop == STOP_REASON_PTRACE_EVENT)
    {
      reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
      fprintf(stderr,
              "Unexpected ptrace event while waiting for dlopen\n");
      goto cleanup;
    }

    fprintf(stderr,
            "Unexpected stop while waiting for dlopen "
            "(reason=%d, signal=%d)\n",
            stop,
            stop_signal);

    /* Diagnose crashes inside the remote call: dump the faulting RIP,
       the fault address, and the arguments we set up so we can tell
       whether dlopen itself faulted and on what. */
    {
      struct user_regs_struct crash_regs;
      siginfo_t crash_info;
      if (getRegisters(pid, &crash_regs) == 0)
        fprintf(stderr,
                "  rip=0x%llx rsp=0x%llx rdi=0x%llx rsi=0x%llx\n",
                crash_regs.rip, crash_regs.rsp,
                crash_regs.rdi, crash_regs.rsi);
      if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &crash_info) == 0)
        fprintf(stderr,
                "  si_code=%d fault_addr=%p\n",
                crash_info.si_code, crash_info.si_addr);
      fprintf(stderr,
              "  dlopen=0x%lx path_arg=0x%lx trap=0x%lx\n",
              (unsigned long)dlopen_address,
              (unsigned long)remotePathAddress,
              (unsigned long)trapAddress);
    }

    reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
    goto cleanup;
  }

  /* Reached only via the successful break above: expected SIGTRAP at
   * trapAddress+1 with a non-zero handle. */
  reportTestResult("REMOTE_DLOPEN", TEST_RESULT_PASS);
  DEBUG_PRINT("dlopen handle: 0x%llx\n", after_regs.rax);

  /* RESTORE_REGISTERS */
  if (setRegs(pid, &original_regs) != 0)
  {
    reportTestResult("RESTORE_REGISTERS", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to restore registers\n");
    goto cleanup;
  }
  reportTestResult("RESTORE_REGISTERS", TEST_RESULT_PASS);

  result = 0;
cleanup:
  /* destroyInjectorContext reports REMOTE_MUNMAP and DETACH for the resources
   * that exist; a cleanup failure turns an otherwise-successful run non-zero. */
  if (destroyInjectorContext(&ctx) != 0)
    result = 1;
  return result;
}

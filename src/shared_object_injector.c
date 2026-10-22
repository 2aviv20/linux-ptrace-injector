#include <string.h>
#include <stdlib.h> /* realpath */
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

  Regs original_regs;
  Regs regs;
  Regs after_regs;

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
  /* The return breakpoint must land on an instruction boundary (4-byte aligned
   * on arm64; any byte on x86-64). Round the path length up so the trap -- and
   * the address dlopen returns to -- is always a fetchable PC; an unaligned one
   * faults with SIGBUS on arm64. */
  size_t trapOffset = (pathSize + (INSTRUCTION_ALIGNMENT - 1)) &
                      ~((size_t)INSTRUCTION_ALIGNMENT - 1);
  size_t remoteSize = trapOffset + BREAKPOINT_LEN; // path + aligned return trap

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
  uintptr_t trapAddress = remoteAddress + trapOffset;

  /* WRITE_PATH: write the path string to the allocated remote memory. */
  if (writePayloadToProcess(pid, (const unsigned char *)resolvedPath, pathSize,
                            remotePathAddress) != 0)
  {
    reportTestResult("WRITE_PATH", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to write shared object path to remote process\n");
    goto cleanup;
  }
  reportTestResult("WRITE_PATH", TEST_RESULT_PASS);

  /* WRITE_TRAP: write the software-breakpoint return trap just past the path
   * string. The opcode and its width are architecture-specific (x86-64 int3,
   * arm64 brk), supplied by the arch layer. */
  unsigned char trap_insn[] = BREAKPOINT_BYTES;
  if (writePayloadToProcess(
          pid,
          trap_insn,
          sizeof(trap_insn),
          trapAddress) != 0)
  {
    reportTestResult("WRITE_TRAP", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to write return trap\n");
    goto cleanup;
  }
  reportTestResult("WRITE_TRAP", TEST_RESULT_PASS);

  /* PREPARE_REMOTE_CALL: build the call frame for dlopen(path, RTLD_NOW) so it
   * traps back to us on return. The arch layer handles stack alignment and the
   * return-address convention (pushed on x86-64, link register on arm64) and
   * places the arguments and entry point in `regs`. */
  const unsigned long call_args[2] = {remotePathAddress, (unsigned long)RTLD_NOW};
  if (setupRemoteCall(pid, &regs, dlopen_address, trapAddress, call_args, 2) != 0)
  {
    reportTestResult("PREPARE_REMOTE_CALL", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to set up remote dlopen call frame\n");
    goto cleanup;
  }
  reportTestResult("PREPARE_REMOTE_CALL", TEST_RESULT_PASS);

  /*
   * The target was likely stopped inside a blocking syscall; left as-is the
   * kernel would restart it on resume and clobber the instruction pointer we
   * set to dlopen. Cancel the restart via the arch layer (x86-64 clears
   * orig_rax; arm64 writes NT_ARM_SYSTEM_CALL).
   */
  if (cancelSyscallRestart(pid, &regs) != 0)
  {
    reportTestResult("SET_REGISTERS", TEST_RESULT_FAIL);
    fprintf(stderr, "Failed to suppress syscall restart\n");
    goto cleanup;
  }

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

      if (getInstructionPointer(&after_regs) !=
          expectedInstructionPointerAfterBreakpoint(trapAddress))
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "SIGTRAP came from unexpected IP: 0x%lx\n",
                getInstructionPointer(&after_regs));

        goto cleanup;
      }

      if (getRet(&after_regs) == 0)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "Remote dlopen returned NULL\n");
        goto cleanup;
      }

      DEBUG_PRINT(
          "Remote dlopen returned handle: 0x%lx\n",
          getRet(&after_regs));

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
      Regs crash_regs;
      siginfo_t crash_info;
      if (getRegisters(pid, &crash_regs) == 0)
        fprintf(stderr,
                "  ip=0x%lx sp=0x%lx arg0=0x%lx arg1=0x%lx\n",
                getInstructionPointer(&crash_regs), getSp(&crash_regs),
                getArg(&crash_regs, 0), getArg(&crash_regs, 1));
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
  DEBUG_PRINT("dlopen handle: 0x%lx\n", getRet(&after_regs));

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

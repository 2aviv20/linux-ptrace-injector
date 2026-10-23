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
  STEP("ATTACH", attachToProcess(&ctx, pid), "Failed to attach to process");

  /* GET_REGISTERS */
  STEP("GET_REGISTERS", getRegisters(pid, &original_regs), "Failed to get registers");
  regs = original_regs;
  DEBUG_PRINT("Retrieved registers\n");

  /* RESOLVE_DLOPEN: read /proc/<pid>/maps for the remote libc base and add the
   * local dlopen offset. */
  uintptr_t dlopen_address = resolveRemoteDlopen(ctx.pid);
  STEP("RESOLVE_DLOPEN", (dlopen_address == 0), "Failed to resolve remote dlopen");

  // remoteMmap - allocate memory for the path string you pass to dlopen()
  size_t pathSize = strlen(resolvedPath) + 1;
  /* The return breakpoint must land on an instruction boundary (4-byte aligned
   * on arm64; any byte on x86-64). Round the path length up so the trap -- and
   * the address dlopen returns to -- is always a fetchable PC; an unaligned one
   * faults with SIGBUS on arm64. */
  size_t trapOffset = alignUp(pathSize);
  size_t remoteSize = trapOffset + BREAKPOINT_LEN; // path + aligned return trap

  unsigned long remoteAddress = 0;

  /* REMOTE_MMAP: locate a syscall gadget (no separate stage in this mode), then
   * map remote memory through it. */
  unsigned long syscall_addr = 0;
  STEP("REMOTE_MMAP",
       (findSyscallInstruction(pid, &syscall_addr) != 0 ||
        remoteMmap(pid, syscall_addr, remoteSize, &remoteAddress) != 0),
       "Failed to allocate remote memory");

  ctx.remote_memory_address = remoteAddress;
  ctx.remote_memory_size = remoteSize;
  ctx.remote_memory_allocated = 1;

  uintptr_t remotePathAddress = remoteAddress;
  uintptr_t trapAddress = remoteAddress + trapOffset;

  /* WRITE_PATH: write the path string to the allocated remote memory. */
  STEP("WRITE_PATH",
       writePayloadToProcess(pid, (const unsigned char *)resolvedPath, pathSize,
                             remotePathAddress),
       "Failed to write shared object path to remote process");

  /* WRITE_TRAP: write the software-breakpoint return trap just past the path
   * string. The opcode and its width are architecture-specific (x86-64 int3,
   * arm64 brk), supplied by the arch layer. */
  unsigned char trap_insn[] = BREAKPOINT_BYTES;
  STEP("WRITE_TRAP",
       writePayloadToProcess(pid, trap_insn, sizeof(trap_insn), trapAddress),
       "Failed to write return trap");

  /* PREPARE_REMOTE_CALL: build the call frame for dlopen(path, RTLD_NOW) so it
   * traps back to us on return. The arch layer handles stack alignment and the
   * return-address convention (pushed on x86-64, link register on arm64) and
   * places the arguments and entry point in `regs`. */
  const unsigned long call_args[2] = {remotePathAddress, (unsigned long)RTLD_NOW};
  STEP("PREPARE_REMOTE_CALL",
       setupRemoteCall(pid, &regs, dlopen_address, trapAddress, call_args, 2),
       "Failed to set up remote dlopen call frame");

  /*
   * The target was likely stopped inside a blocking syscall; left as-is the
   * kernel would restart it on resume and clobber the instruction pointer we
   * set to dlopen. Cancel the restart via the arch layer (x86-64 clears
   * orig_rax; arm64 writes NT_ARM_SYSTEM_CALL).
   */
  STEP_FAIL("SET_REGISTERS", cancelSyscallRestart(pid, &regs),
            "Failed to suppress syscall restart");

  /* SET_REGISTERS */
  STEP("SET_REGISTERS", setRegs(pid, &regs), "Failed to set registers");

  DEBUG_PRINT("Set instruction pointer to dlopen: 0x%lx\n", (unsigned long)dlopen_address);
  DEBUG_PRINT("Remote path: 0x%lx\n", (unsigned long)remotePathAddress);
  DEBUG_PRINT("Return trap: 0x%lx\n", (unsigned long)trapAddress);

  /* REMOTE_DLOPEN: run the call and wait for it to trap back. Reported PASS
   * only after an expected SIGTRAP stop at trapAddress+1 with a non-zero
   * handle in RAX; every failure path below reports FAIL exactly once. */
  STEP_FAIL("REMOTE_DLOPEN", processContinue(&ctx), "Failed to continue process");

  int status = 0;

  while (1)
  {
    pid_t wait_result = waitpid(pid, &status, 0);
    if (wait_result == -1)
    {
      if (errno == EINTR)
        continue; /* just an interrupted wait, retry */
      perror("waitpid");
      reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
      goto cleanup;
    }

    /* The one stop we want: dlopen returned into our planted breakpoint. With
     * plain PTRACE_CONT and no ptrace options set, the only SIGTRAP that can
     * reach us is that trap, so detecting it directly is enough. */
    if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP)
    {
      if (getRegisters(pid, &after_regs) != 0)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr, "Failed to get registers after dlopen\n");
        goto cleanup;
      }

      /* Confirm it is *our* trap, and that dlopen returned a real handle. */
      if (getInstructionPointer(&after_regs) !=
              expectedInstructionPointerAfterBreakpoint(trapAddress) ||
          getRet(&after_regs) == 0)
      {
        reportTestResult("REMOTE_DLOPEN", TEST_RESULT_FAIL);
        fprintf(stderr,
                "dlopen did not return a valid handle (ip=0x%lx ret=0x%lx)\n",
                getInstructionPointer(&after_regs), getRet(&after_regs));
        goto cleanup;
      }

      DEBUG_PRINT("Remote dlopen returned handle: 0x%lx\n", getRet(&after_regs));
      break; /* success */
    }

    /* Anything else: the remote call did not come back cleanly. */
    if (WIFEXITED(status))
      fprintf(stderr, "Target exited (code %d) during dlopen\n",
              WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
      fprintf(stderr, "Target killed by signal %d during dlopen\n",
              WTERMSIG(status));
    else
    {
      /* Stopped on an unexpected signal (e.g. SIGSEGV/SIGBUS = a crash inside
       * dlopen). Dump the faulting state so we can see what faulted and where. */
      Regs crash_regs;
      siginfo_t crash_info;
      fprintf(stderr, "Unexpected stop during dlopen (signal=%d)\n",
              WIFSTOPPED(status) ? WSTOPSIG(status) : 0);
      if (getRegisters(pid, &crash_regs) == 0)
        fprintf(stderr, "  ip=0x%lx sp=0x%lx arg0=0x%lx arg1=0x%lx\n",
                getInstructionPointer(&crash_regs), getSp(&crash_regs),
                getArg(&crash_regs, 0), getArg(&crash_regs, 1));
      if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &crash_info) == 0)
        fprintf(stderr, "  si_code=%d fault_addr=%p\n",
                crash_info.si_code, crash_info.si_addr);
      fprintf(stderr, "  dlopen=0x%lx path_arg=0x%lx trap=0x%lx\n",
              (unsigned long)dlopen_address, (unsigned long)remotePathAddress,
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
  STEP("RESTORE_REGISTERS", setRegs(pid, &original_regs), "Failed to restore registers");

  result = 0;
cleanup:
  /* destroyInjectorContext reports REMOTE_MUNMAP and DETACH for the resources
   * that exist; a cleanup failure turns an otherwise-successful run non-zero. */
  if (destroyInjectorContext(&ctx) != 0)
    result = 1;
  return result;
}

#include "shellcode_injector.h"
#include "injector_impl.h"
#include "test_output.h"

int shellCodeInjector(pid_t pid, const char *path, long rip_offset, int debug)
{
  InjectorContext ctx = {
      .payload = NULL,
      .pid = 0,
      .attached = 0,
      .remote_memory_address = 0,
      .remote_memory_size = 0,
      .remote_memory_allocated = 0};

  unsigned long address = 0;
  unsigned long syscall_addr = 0;
  size_t payload_size;
  Regs regs;
  Regs original_regs;
  int result = 1;

  g_debug = debug;

  /* LOAD_PAYLOAD */
  STEP("LOAD_PAYLOAD", loadPayloadFile(path, &ctx.payload, &payload_size),
       "Failed to load payload file");
  printf("payload loaded from %s, size: %zu bytes\n", path, payload_size);

  /* ATTACH */
  STEP("ATTACH", attachToProcess(&ctx, pid), "Failed to attach to process");
  printf("Attached to process %d\n", pid);

  /* GET_REGISTERS */
  STEP("GET_REGISTERS", getRegisters(pid, &regs), "Failed to get registers");
  DEBUG_PRINT("Retrieved registers\n");

  /* FIND_SYSCALL: locate a `syscall` gadget in the target, reused for mmap. */
  STEP("FIND_SYSCALL", findSyscallInstruction(pid, &syscall_addr),
       "Failed to find a syscall instruction in the target");

  /* The payload returns into a software-breakpoint trap we plant just past it.
   * Round the payload size up to an instruction boundary (4 bytes on arm64, any
   * byte on x86-64) so the trap -- and the address the payload returns to -- is
   * a fetchable PC, then size the mapping to hold both the payload and the trap. */
  size_t trapOffset = alignUp(payload_size);
  size_t remoteSize = trapOffset + BREAKPOINT_LEN;

  /* REMOTE_MMAP */
  STEP("REMOTE_MMAP", remoteMmap(pid, syscall_addr, remoteSize, &address),
       "Failed to allocate memory in remote process");

  ctx.remote_memory_address = address;
  ctx.remote_memory_size = remoteSize;
  ctx.remote_memory_allocated = 1;
  unsigned long trapAddress = address + trapOffset;
  printf("Allocated memory at address 0x%lx\n", address);

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  /* WRITE_PAYLOAD */
  STEP("WRITE_PAYLOAD", writePayloadToProcess(pid, ctx.payload, payload_size, address),
       "Failed to write payload");
  printf("Payload written to process memory\n");

  /* WRITE_TRAP: plant the return trap just past the payload. The payload ends
   * with `ret`, so when it returns here it executes this software breakpoint and
   * traps back to us. The opcode and its width are architecture-specific (x86-64
   * int3, arm64 brk), supplied by the arch layer. */
  unsigned char trap_insn[] = BREAKPOINT_BYTES;
  STEP("WRITE_TRAP",
       writePayloadToProcess(pid, trap_insn, sizeof(trap_insn), trapAddress),
       "Failed to write return trap");

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  /* Keep a pristine copy so the target can resume its original execution
   * (e.g. the read() it was blocked in) after the payload finishes, instead
   * of running off into spent payload memory and crashing. */
  original_regs = regs;

  /* PREPARE_REMOTE_CALL: enter the payload like a function call -- set the entry
   * PC (address + rip_offset), align the stack, and set the return address to
   * our trap (pushed on the stack on x86-64, link register x30 on arm64). The
   * payload's terminating `ret` then lands on the trap. No call arguments. */
  STEP("PREPARE_REMOTE_CALL",
       setupRemoteCall(pid, &regs, address + rip_offset, trapAddress, NULL, 0),
       "Failed to set up remote payload call frame");

  /*
   * The target is likely stopped inside a blocking syscall (read() from
   * fgets). Left as-is, the kernel would "restart" that syscall on resume,
   * rewinding the instruction pointer. The arch layer cancels the restart
   * (x86-64 clears orig_rax here; arm64 writes NT_ARM_SYSTEM_CALL).
   */
  STEP_FAIL("SET_REGISTERS", cancelSyscallRestart(pid, &regs),
            "Failed to suppress syscall restart");

  /* SET_REGISTERS */
  STEP("SET_REGISTERS", setRegs(pid, &regs), "Failed to set registers");
  printf("Set instruction pointer to payload entry (address + 0x%lx)\n", rip_offset);

  if (g_debug)
  {
    Regs verify_regs;
    if (getRegisters(pid, &verify_regs) != 0)
    {
      fprintf(stderr, "Failed to verify registers\n");
      goto cleanup;
    }

    printf("\n⚠️  VERIFYING REGISTERS IN REMOTE PROCESS:\n");
    printf("   Expected IP: 0x%016lx (address + 0x%lx)\n", address + rip_offset, rip_offset);
    printf("   Actual IP:   0x%016lx\n", getInstructionPointer(&verify_regs));
    if (getInstructionPointer(&verify_regs) != address + rip_offset)
    {
      printf("   ⚠️  IP offset mismatch (kernel may adjust on single-step)\n\n");
    }
    else
    {
      printf("   ✓ IP correctly set\n\n");
    }

    printRegisters(&verify_regs);
    printRemoteStack(pid, getSp(&verify_regs), 256);
  }

  /* EXECUTE_PAYLOAD: resume the target and let the payload run to completion.
   * With plain PTRACE_CONT the payload's own syscalls execute normally (they do
   * not trap); the only SIGTRAP that can reach us is the payload returning into
   * the trap we planted, so detecting it is enough. */
  STEP_FAIL("EXECUTE_PAYLOAD", processContinue(&ctx), "Failed to continue process");

  int status = 0;
  while (1)
  {
    pid_t wait_result = waitpid(pid, &status, 0);
    if (wait_result == -1)
    {
      if (errno == EINTR)
        continue; /* interrupted wait, retry */
      perror("waitpid");
      reportTestResult("EXECUTE_PAYLOAD", TEST_RESULT_FAIL);
      goto cleanup;
    }

    /* The stop we want: the payload returned into our planted trap. */
    if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP)
    {
      Regs after_regs;
      if (getRegisters(pid, &after_regs) != 0)
      {
        reportTestResult("EXECUTE_PAYLOAD", TEST_RESULT_FAIL);
        fprintf(stderr, "Failed to get registers after payload\n");
        goto cleanup;
      }

      /* Confirm it is *our* trap and not some other SIGTRAP. The arch layer
       * knows whether the breakpoint advances the PC (x86-64 int3 does, so the
       * PC is trapAddress+1; arm64 brk leaves it at trapAddress). */
      if (getInstructionPointer(&after_regs) !=
          expectedInstructionPointerAfterBreakpoint(trapAddress))
      {
        reportTestResult("EXECUTE_PAYLOAD", TEST_RESULT_FAIL);
        fprintf(stderr,
                "Payload stopped at unexpected address (ip=0x%lx, want 0x%lx)\n",
                getInstructionPointer(&after_regs),
                expectedInstructionPointerAfterBreakpoint(trapAddress));
        goto cleanup;
      }

      DEBUG_PRINT("Payload returned into trap at 0x%lx\n", (unsigned long)trapAddress);
      break; /* success */
    }

    /* Anything else: the payload did not come back cleanly. */
    if (WIFEXITED(status))
      fprintf(stderr, "Target exited (code %d) during payload\n", WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
      fprintf(stderr, "Target killed by signal %d during payload\n", WTERMSIG(status));
    else
      fprintf(stderr, "Unexpected stop during payload (signal=%d)\n", WIFSTOPPED(status) ? WSTOPSIG(status) : 0);

    reportTestResult("EXECUTE_PAYLOAD", TEST_RESULT_FAIL);
    goto cleanup;
  }
  reportTestResult("EXECUTE_PAYLOAD", TEST_RESULT_PASS);

  /* RESTORE_REGISTERS: put the target back the way we found it so it continues
   * normally after we detach (no core dump). */
  STEP("RESTORE_REGISTERS", setRegs(pid, &original_regs),
       "Failed to restore original registers");

  printf("Injection complete for PID %d\n", pid);
  result = 0;

cleanup:
  /* destroyInjectorContext reports REMOTE_MUNMAP and DETACH for the resources
   * that exist; a cleanup failure turns an otherwise-successful run into a
   * non-zero exit. */
  if (destroyInjectorContext(&ctx) != 0)
    result = 1;
  return result;
}

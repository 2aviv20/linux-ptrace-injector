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
      .remote_memory_allocated = 0
    };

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

  /* REMOTE_MMAP */
  STEP("REMOTE_MMAP", remoteMmap(pid, syscall_addr, payload_size, &address),
       "Failed to allocate memory in remote process");

  ctx.remote_memory_address = address;
  ctx.remote_memory_size = payload_size;
  ctx.remote_memory_allocated = 1;
  printf("Allocated memory at address 0x%lx\n", address);

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  /* WRITE_PAYLOAD */
  STEP("WRITE_PAYLOAD", writePayloadToProcess(pid, ctx.payload, payload_size, address),
       "Failed to write payload");
  printf("Payload written to process memory\n");

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  /* Keep a pristine copy so the target can resume its original execution
   * (e.g. the read() it was blocked in) after the payload finishes, instead
   * of running off into spent payload memory and crashing. */
  original_regs = regs;
  setInstructionPointer(&regs, address + rip_offset);

  /*
   * The target is likely stopped inside a blocking syscall (read() from
   * fgets). Left as-is, the kernel would "restart" that syscall on resume,
   * rewinding the instruction pointer and shifting where the payload starts.
   * The arch layer cancels the restart so the payload begins exactly at
   * rip_offset (x86-64 clears orig_rax here; arm64 writes NT_ARM_SYSTEM_CALL).
   */
  STEP_FAIL("SET_REGISTERS", cancelSyscallRestart(pid, &regs),
            "Failed to suppress syscall restart");

  /* SET_REGISTERS */
  STEP("SET_REGISTERS", setRegs(pid, &regs), "Failed to set registers");
  printf("Set instruction pointer to payload address + 0x%lx\n", rip_offset);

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

  /* EXECUTE_PAYLOAD: single-step until the payload's terminating int3. */
  STEP("EXECUTE_PAYLOAD", singleStepPayload(pid, payload_size),
       "Payload execution failed or completed");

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

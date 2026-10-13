#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/user.h>
#include <sys/mman.h>

#include "injector_impl.h"


int main(int argc, char **argv)
{
  InjectorContext ctx = {
      .payload = NULL,
      .pid = 0,
      .attached = 0,
      .remote_address = 0,
      .remote_size = 0,
      .remote_allocated = 0};

  pid_t pid;
  unsigned long address = 0;
  unsigned char *payload = NULL;
  size_t payload_size;
  struct user_regs_struct regs;
  long rip_offset = 2;
  int result = 1;

  // Extract the optional -debug flag from anywhere in the argument list,
  // compacting the remaining arguments so positional parsing is unaffected.
  int write_index = 1;
  for (int read_index = 1; read_index < argc; read_index++)
  {
    if (strcmp(argv[read_index], "-debug") == 0)
    {
      g_debug = 1;
    }
    else
    {
      argv[write_index++] = argv[read_index];
    }
  }
  argc = write_index;
  argv[argc] = NULL;

  if (argc < 3 || argc > 4)
  {
    fprintf(stderr, "Usage: %s <payload.bin> <pid> [rip_offset] [-debug]\n", argv[0]);
    fprintf(stderr, "  rip_offset: Instruction pointer offset (default: 2, skip 2 NOPs)\n");
    fprintf(stderr, "  -debug:     Enable verbose diagnostic output (register/memory dumps)\n");
    return 1;
  }

  if (argc == 4)
  {
    rip_offset = strtol(argv[3], NULL, 0);
    printf("Using custom RIP offset: %ld (0x%lx)\n", rip_offset, rip_offset);
  }
  else
  {
    printf("Using default RIP offset: %ld (0x%lx)\n", rip_offset, rip_offset);
  }

  if (loadPayloadFile(argv[1], &payload, &payload_size) != 0)
  {
    goto cleanup;
  }
  ctx.payload = payload;

  printf("payload loaded from %s, size: %zu bytes\n", argv[1], payload_size);

  if (parsePid(&pid, argv) != 0)
  {
    goto cleanup;
  }

  if (attachToProcess(pid) != 0)
  {
    fprintf(stderr, "Failed to attach to process\n");
    goto cleanup;
  }

  ctx.pid = pid;
  ctx.attached = 1;

  printf("Attached to process %d\n", pid);

  if (remoteMmap(pid, payload_size, &address) != 0)
  {
    fprintf(stderr, "Failed to allocate memory in remote process\n");
    goto cleanup;
  }

  ctx.remote_address = address;
  ctx.remote_size = payload_size;
  ctx.remote_allocated = 1;
  printf("Allocated memory at address 0x%lx\n", address);

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  if (writePayloadToProcess(pid, payload, payload_size, address) != 0)
  {
    fprintf(stderr, "Failed to write payload\n");
    goto cleanup;
  }
  printf("Payload written to process memory\n");

  if (g_debug)
    logProcessInfo(pid, address, payload_size);

  if (getRegisters(pid, &regs) != 0)
  {
    fprintf(stderr, "Failed to get registers\n");
    goto cleanup;
  }
  DEBUG_PRINT("Retrieved registers\n");
  regs.rip = address + rip_offset;

  if (setRegs(pid, &regs) != 0)
  {
    fprintf(stderr, "Failed to set registers\n");
    goto cleanup;
  }
  printf("Set instruction pointer to payload address + 0x%lx\n", rip_offset);

  if (g_debug)
  {
    struct user_regs_struct verify_regs;
    if (getRegisters(pid, &verify_regs) != 0)
    {
      fprintf(stderr, "Failed to verify registers\n");
      goto cleanup;
    }

    printf("\n⚠️  VERIFYING REGISTERS IN REMOTE PROCESS:\n");
    printf("   Expected RIP: 0x%016lx (address + 0x%lx)\n", address + rip_offset, rip_offset);
    printf("   Actual RIP:   0x%016lx\n", verify_regs.rip);
    if (verify_regs.rip != address + rip_offset)
    {
      printf("   ⚠️  RIP offset mismatch (kernel may adjust on single-step)\n\n");
    }
    else
    {
      printf("   ✓ RIP correctly set\n\n");
    }

    printAllRegisters(&verify_regs);
    printRemoteStack(pid, verify_regs.rsp, 256);
  }

  if (singleStepPayload(pid, payload_size) != 0)
  {
    fprintf(stderr, "Payload execution failed or completed\n");
    goto cleanup;
  }

  printf("Injection complete for PID %d\n", pid);
  result = 0;

cleanup:
  destroyInjectorContext(&ctx);
  return result;
}

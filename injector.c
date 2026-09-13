#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/user.h>
#include <sys/mman.h>

#include "injector_impl.h"

int main(int argc, char **argv)
{
  pid_t pid;
  unsigned long address = 0;
  unsigned char *payload = NULL;
  size_t payload_size;
  struct user_regs_struct regs;
  long rip_offset = 2;

  if (argc < 3 || argc > 4)
  {
    fprintf(stderr, "Usage: %s <payload.bin> <pid> [rip_offset]\n", argv[0]);
    fprintf(stderr, "  rip_offset: Instruction pointer offset (default: 2, skip 2 NOPs)\n");
    return 1;
  }

  if (argc == 4)
  {
    rip_offset = strtol(argv[3], NULL, 0);
    printf("Using custom RIP offset: %ld (0x%lx)\n", rip_offset, rip_offset);
  } else {
    printf("Using default RIP offset: %ld (0x%lx)\n", rip_offset, rip_offset);
  }

  if (loadPayloadFile(argv[1], &payload, &payload_size) != 0)
    return 1;

  printf("payload loaded from %s, size: %zu bytes\n", argv[1], payload_size);
    
  if (add2NopTOPayload(&payload, &payload_size) != 0)
  {
    free(payload);
    return 1;
  }

  if (parsePid(&pid, argv) != 0)
  {
    free(payload);
    return 1;
  }
  

  if (attachToProcess(pid) != 0) {
    fprintf(stderr, "Failed to attach to process\n");
    return 1;
  }
  printf("Attached to process %d\n", pid);

  if (remoteMmap(pid, payload_size, &address) != 0) {
    fprintf(stderr, "Failed to allocate memory in remote process\n");
    return 1;
  }
  printf("Allocated memory at address 0x%lx\n", address);

  if (remoteMprotect(pid, address, payload_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
    fprintf(stderr, "Failed to set memory protection\n");
    return 1;
  }
  printf("Set memory protection to PROT_READ | PROT_WRITE | PROT_EXEC\n");

  if (validateMemoryPermissions(pid, address, payload_size) != 0) {
    fprintf(stderr, "Memory permissions validation FAILED!\n");
    detachFromProcess(pid);
    free(payload);
    return 1;
  }

  logProcessInfo(pid, address, payload_size);

  if (writePayloadToProcess(pid, payload, payload_size, address) != 0) {
    fprintf(stderr, "Failed to write payload\n");
    return 1;
  }
  printf("Payload written to process memory\n");

  logProcessInfo(pid, address, payload_size);

  if (getRegisters(pid, &regs) != 0) {
    fprintf(stderr, "Failed to get registers\n");
    return 1;
  }
  printf("Retrieved registers\n");
  regs.rip = address + rip_offset;

  if (setRegs(pid, &regs) != 0) {
    fprintf(stderr, "Failed to set registers\n");
    return 1;
  }
  printf("Set instruction pointer to payload address + 0x%lx\n", rip_offset);

  struct user_regs_struct verify_regs;
  if (getRegisters(pid, &verify_regs) != 0) {
    fprintf(stderr, "Failed to verify registers\n");
    return 1;
  }

  printf("\n⚠️  VERIFYING REGISTERS IN REMOTE PROCESS:\n");
  printf("   Expected RIP: 0x%016lx (address + 0x%lx)\n", address + rip_offset, rip_offset);
  printf("   Actual RIP:   0x%016lx\n", verify_regs.rip);
  if (verify_regs.rip != address + rip_offset) {
    printf("   ⚠️  RIP offset mismatch (kernel may adjust on single-step)\n\n");
  } else {
    printf("   ✓ RIP correctly set\n\n");
  }

  printAllRegisters(&verify_regs);
  printRemoteStack(pid, verify_regs.rsp, 256);

  if (singleStepPayload(pid, payload_size) != 0) {
    fprintf(stderr, "Payload execution failed or completed\n");
  }

  if (detachFromProcess(pid) != 0) {
    fprintf(stderr, "Failed to detach from process\n");
    return 1;
  }
  printf("\nDetached from process %d\n", pid);

  printf("Injection complete for PID %d\n", pid);
  free(payload);

  return 0;
}

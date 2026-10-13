#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sys/uio.h>
#include <stdio.h>

#include "injector_impl.h"

/* Runtime diagnostic flag, enabled by the -debug command-line option. */
int g_debug = 0;

void destroyInjectorContext(InjectorContext *ctx)
{
  if (ctx->attached && ctx->remote_allocated)
  {
    if (remoteMunmap(ctx->pid,
                     ctx->remote_address,
                     ctx->remote_size) != 0)
    {
      fprintf(stderr, "Failed to release remote payload memory\n");
    }
    else
    {
      ctx->remote_allocated = 0;
      ctx->remote_address = 0;
      ctx->remote_size = 0;
    }
  }

  if (ctx->attached)
  {
    if (detachFromProcess(ctx) != 0)
    {
      fprintf(stderr, "Failed to detach from process\n");
    }

  }

  free(ctx->payload);
  ctx->payload = NULL;
}

int remoteMunmap(pid_t pid, unsigned long address, size_t size)
{
  struct user_regs_struct regs, original_regs;
  unsigned long syscall_addr;

  if (getRegisters(pid, &original_regs) != 0)
    return 1;

  if (findSyscallInstruction(pid, &syscall_addr) != 0)
    return 1;

  regs = original_regs;

  regs.rax = SYS_munmap;
  regs.rdi = address;
  regs.rsi = size;
  regs.rip = syscall_addr;

  if (setRegs(pid, &regs) != 0)
    return 1;

  if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1)
  {
    perror("ptrace SINGLESTEP failed");
    return 1;
  }

  int status;

  while (waitpid(pid, &status, 0) == -1)
  {
    if (errno == EINTR)
      continue;

    perror("waitpid");
    setRegs(pid, &original_regs);
    return 1;
  }

  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
  {
    fprintf(stderr, "Unexpected tracee state after munmap syscall\n");
    setRegs(pid, &original_regs);
    return 1;
  }

  if (getRegisters(pid, &regs) != 0)
  {
    setRegs(pid, &original_regs);
    return 1;
  }

  long result = (long)regs.rax;

  // munmap returns 0 on success.
  if (result != 0)
  {
    if (result < 0 && result >= -4095)
    {
      fprintf(stderr,
              "remote munmap failed: %s\n",
              strerror(-result));
    }
    else
    {
      fprintf(stderr,
              "remote munmap returned unexpected value: %ld\n",
              result);
    }

    setRegs(pid, &original_regs);
    return 1;
  }

  if (setRegs(pid, &original_regs) != 0)
    return 1;

  return 0;
}

int findSyscallInstruction(pid_t pid, unsigned long *syscall_addr)
{
  char maps_path[256];
  FILE *maps_file;
  char line[512];
  unsigned long start, end;
  char perms[5];

  snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
  maps_file = fopen(maps_path, "r");

  if (maps_file == NULL)
  {
    perror("Failed to open maps");
    return 1;
  }

  while (fgets(line, sizeof(line), maps_file))
  {
    if (sscanf(line, "%lx-%lx %s", &start, &end, perms) != 3)
      continue;

    if (perms[2] != 'x')
      continue;

    for (unsigned long addr = start; addr < end - 1; addr++)
    {
      unsigned char buf[2];
      errno = 0;

      long val = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
      if (errno != 0)
        break;

      buf[0] = val & 0xFF;
      buf[1] = (val >> 8) & 0xFF;

      if (buf[0] == 0x0f && buf[1] == 0x05)
      {
        *syscall_addr = addr;
        fclose(maps_file);
        printf("Found syscall instruction at 0x%lx\n", addr);
        return 0;
      }
    }
  }

  fclose(maps_file);
  fprintf(stderr, "Error: No syscall instruction found\n");
  return 1;
}

int executeSyscall(pid_t pid, unsigned long syscall_addr)
{
  struct user_regs_struct regs;

  if (getRegisters(pid, &regs) != 0)
    return 1;

  unsigned long saved_rip = regs.rip;
  regs.rip = syscall_addr;

  if (setRegs(pid, &regs) != 0)
    return 1;

  if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1)
  {
    perror("ptrace SINGLESTEP failed");
    return 1;
  }

  int status;
  if (waitpid(pid, &status, 0) == -1)
  {
    perror("waitpid");
    return 1;
  }

  return 0;
}

int loadPayloadFile(const char *path, unsigned char **payload,
                    size_t *payload_size)
{
  FILE *file = fopen(path, "rb");
  long file_size;
  unsigned char *buffer = NULL;
  int result = 1;

  if (file == NULL)
  {
    perror("Failed to open payload file");
    return 1;
  }

  if (fseek(file, 0, SEEK_END) != 0 ||
      (file_size = ftell(file)) <= 0 ||
      fseek(file, 0, SEEK_SET) != 0)
  {
    fprintf(stderr, "Error: Failed to determine payload size\n");
    goto cleanup;
  }

  *payload_size = (size_t)file_size;
  // Allocate space for the payload plus a 2-byte NOP prefix.
  buffer = malloc(*payload_size + 2);
  if (buffer == NULL)
  {
    fprintf(stderr, "Error: Memory allocation failed\n");
    goto cleanup;
  }
  // Prepend two NOP instructions without modifying the file contents.
  buffer[0] = 0x90;
  buffer[1] = 0x90;

  // buffer + 2  : the original file data is preserved and shifted by two bytes in memory
  if (fread(buffer + 2, 1, *payload_size, file) != *payload_size)
  {
    fprintf(stderr, "Error: Failed to read complete payload file\n");
    goto cleanup;
  }

  *payload_size += 2;
  // Transfer ownership of the buffer to the caller; skip the free below.
  *payload = buffer;
  buffer = NULL;
  result = 0;

cleanup:
  free(buffer);
  fclose(file);
  return result;
}

int remoteMmap(pid_t pid, size_t size, unsigned long *address)
{
  struct user_regs_struct regs, original_regs;
  unsigned long syscall_addr;

  if (getRegisters(pid, &original_regs) != 0)
    return 1;

  if (findSyscallInstruction(pid, &syscall_addr) != 0)
    return 1;

  // Preserve all register values and modify only
  // the registers required for the mmap syscall.
  regs = original_regs;
  
  // Set up the mmap syscall according to the x86-64 Linux syscall ABI.
  regs.rax = SYS_mmap;
  regs.rdi = 0;    // addr = NULL
  regs.rsi = size; // requested mapping size
  regs.rdx = PROT_READ | PROT_WRITE | PROT_EXEC;
  regs.r10 = MAP_PRIVATE | MAP_ANONYMOUS;
  regs.r8 = -1; // fd = -1 for anonymous mapping
  regs.r9 = 0;  // offset = 0

  // Force execution to start exactly at a `syscall` instruction.
  regs.rip = syscall_addr;

  if (setRegs(pid, &regs) != 0)
    return 1;

  // Execute exactly one instruction.
  // Since RIP points directly at the `syscall` instruction,
  // PTRACE_SINGLESTEP executes the syscall and stops the tracee
  // again immediately after returning to user space.
  if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1)
  {
    perror("ptrace SINGLESTEP failed");
    return 1;
  }

  int status;
  if (waitpid(pid, &status, 0) == -1)
  {
    perror("waitpid");
    return 1;
  }

  // A successful single-step should stop the tracee with SIGTRAP.
  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
  {
    fprintf(stderr,
            "Unexpected tracee state after mmap syscall\n");

    setRegs(pid, &original_regs);
    return 1;
  }
  if (getRegisters(pid, &regs) != 0)
  {
    return 1;
  }

  // Linux syscalls return their raw result in RAX.
  //
  // On success, mmap returns the address of the new mapping.
  //
  // On failure, Linux does not return -1 directly at the raw
  // syscall level. Instead, the kernel returns the negative errno
  // value, for example:
  //
  //   -ENOMEM
  //   -EINVAL
  //   -EACCES
  //
  // Linux reserves errno value,
  // therefore raw syscall return values in the range
  // [-4095, -1] represent failures.
  //
  // Values outside that range are not treated as errno results.
  long result = (long)regs.rax;

  if (result < 0 && result >= -4095)
  {
    fprintf(stderr,
            "remote mmap failed: %s\n",
            strerror(-result));

    setRegs(pid, &original_regs);
    return 1;
  }

  // mmap succeeded, so RAX contains the mapped address.
  *address = regs.rax;

  printf("DEBUG: mmap returned 0x%lx\n", *address);

  // Restore the tracee's original register state so that it can
  // continue from where it was interrupted.
  if (setRegs(pid, &original_regs) != 0)
    return 1;

  return 0;
}

int remoteMprotect(pid_t pid, unsigned long address, size_t size, int protection)
{
  struct user_regs_struct regs, original_regs;
  unsigned long syscall_addr;

  if (getRegisters(pid, &original_regs) != 0)
    return 1;

  if (findSyscallInstruction(pid, &syscall_addr) != 0)
    return 1;

  regs = original_regs;
  regs.rax = SYS_mprotect;
  regs.rdi = address;
  regs.rsi = size;
  regs.rdx = protection;
  regs.rip = syscall_addr;

  if (setRegs(pid, &regs) != 0)
    return 1;

  if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1)
  {
    perror("ptrace SINGLESTEP failed");
    return 1;
  }

  int status;
  if (waitpid(pid, &status, 0) == -1)
  {
    perror("waitpid");
    return 1;
  }

  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)
  {
    fprintf(stderr, "Unexpected tracee state after mprotect syscall\n");
    setRegs(pid, &original_regs);
    return 1;
  }

  if (getRegisters(pid, &regs) != 0)
    return 1;

  long result = (long)regs.rax;

  // mprotect returns 0 on success.
  // Raw Linux syscall errors are returned as negative errno values.
  if (result != 0)
  {
    if (result < 0 && result >= -4095)
    {
      fprintf(stderr,
              "remote mprotect failed: %s\n",
              strerror(-result));
    }
    else
    {
      fprintf(stderr,
              "remote mprotect returned unexpected value: %ld\n",
              result);
    }

    setRegs(pid, &original_regs);
    return 1;
  }
  return 0;
}

int processContinue(InjectorContext *ctx)
{
  if (ptrace(PTRACE_CONT, ctx->pid, NULL,
             (void *)(long)ctx->pending_signal) == -1)
  {
    perror("ptrace CONT failed");
    return 1;
  }
  ctx->pending_signal = 0;
  return 0;
}

int singleStepPayload(pid_t pid, int max_steps)
{
  int status;
  struct user_regs_struct regs;

  DEBUG_PRINT("\n🔍 SINGLE-STEPPING THROUGH PAYLOAD (%d instructions max):\n", max_steps);
  DEBUG_PRINT("╔════════════════════════════════════════════════════════════════╗\n");

  for (int step = 0; step < max_steps; step++)
  {
    if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) == -1)
    {
      perror("ptrace SINGLESTEP failed");
      return 1;
    }

    if (waitpid(pid, &status, 0) == -1)
    {
      perror("waitpid failed");
      return 1;
    }

    if (getRegisters(pid, &regs) != 0)
    {
      printf("Failed to get registers\n");
      return 1;
    }

    DEBUG_PRINT("║ Step %3d │ RIP: 0x%016lx │ RAX: 0x%016lx │ RSP: 0x%016lx ║\n",
           step, regs.rip, regs.rax, regs.rsp);

    if (WIFEXITED(status))
    {
      DEBUG_PRINT("║ ✓ Process exited with code: %d\n", WEXITSTATUS(status));
      DEBUG_PRINT("╚════════════════════════════════════════════════════════════════╝\n");
      return 0;
    }

    if (WIFSIGNALED(status))
    {
      DEBUG_PRINT("║ ❌ Process terminated by signal: %d at step %d\n", WTERMSIG(status), step);
      DEBUG_PRINT("╚════════════════════════════════════════════════════════════════╝\n");
      return 1;
    }

    if (WIFSTOPPED(status))
    {
      int sig = WSTOPSIG(status);
      if (sig != SIGTRAP)
      {
        DEBUG_PRINT("║ ❌ Process stopped by signal: %d at step %d\n", sig, step);
        DEBUG_PRINT("╚════════════════════════════════════════════════════════════════╝\n");
        return 1;
      }
    }
  }

  DEBUG_PRINT("║ ... (max steps reached)\n");
  DEBUG_PRINT("╚════════════════════════════════════════════════════════════════╝\n");
  return 0;
}

int waitForProcessStop(pid_t pid)
{
  int status;
  pid_t result = waitpid(pid, &status, 0);

  if (result == -1)
  {
    perror("waitpid failed");
    return 1;
  }

  if (WIFEXITED(status))
  {
    printf("Process %d exited with code: %d\n", pid, WEXITSTATUS(status));
  }
  else if (WIFSIGNALED(status))
  {
    printf("Process %d terminated by signal: %d\n", pid, WTERMSIG(status));
  }
  else if (WIFSTOPPED(status))
  {
    printf("Process %d stopped by signal: %d\n", pid, WSTOPSIG(status));
  }

  return 0;
}

/* GETSIGINFO is only meaningful after excluding event and syscall stops. */
static enum StopReason classifyAttachStop(int status, const siginfo_t *info)
{
  if (WIFEXITED(status))
    return STOP_REASON_EXITED;
  if (WIFSIGNALED(status))
    return STOP_REASON_SIGNALED;
  if (!WIFSTOPPED(status))
    return STOP_REASON_UNKNOWN;
  unsigned int event = (unsigned int)status >> 16;
  if (event == PTRACE_EVENT_STOP && WSTOPSIG(status) == SIGTRAP)
    return STOP_REASON_INTERRUPT;
  if (event != 0)
    return STOP_REASON_PTRACE_EVENT;
  if (WSTOPSIG(status) == (SIGTRAP | 0x80))
    return STOP_REASON_UNKNOWN;
  if (!info || (WSTOPSIG(status) == SIGTRAP && info->si_code == TRAP_TRACE))
    return STOP_REASON_UNKNOWN;
  return STOP_REASON_SIGNAL_DELIVERY;
}

int attachToProcess(InjectorContext *ctx, pid_t pid)
{
  if (ptrace(PTRACE_SEIZE, pid, NULL, NULL) == -1)
  {
    perror("PTRACE_SEIZE");
    return 1;
  }
  ctx->pid = pid;
  ctx->attached = 1;
  ctx->pending_signal = 0;

  while (1)
  {
    if (ptrace(PTRACE_INTERRUPT, pid, NULL, NULL) == -1)
    {
      perror("PTRACE_INTERRUPT");
      return 1;
    }
    int status;
    while (waitpid(pid, &status, 0) == -1)
    {
      if (errno == EINTR)
        continue;
      perror("waitpid");
      return 1;
    }
    enum StopReason stop = classifyAttachStop(status, NULL);
    siginfo_t info;
    if (WIFSTOPPED(status) && ((unsigned int)status >> 16) == 0 &&
        WSTOPSIG(status) != (SIGTRAP | 0x80))
      stop = classifyAttachStop(status,
          ptrace(PTRACE_GETSIGINFO, pid, NULL, &info) == 0 ? &info : NULL);
    switch (stop)
    {
    case STOP_REASON_INTERRUPT:
      return 0;
    case STOP_REASON_SIGNAL_DELIVERY:
      ctx->pending_signal = WSTOPSIG(status);
      /* Deliver with original registers intact; retain on restart failure. */
      if (processContinue(ctx) != 0)
        return 1;
      break;
    case STOP_REASON_EXITED:
    case STOP_REASON_SIGNALED:
      ctx->attached = 0;
      fprintf(stderr, "Tracee terminated during attach\n");
      return 1;
    case STOP_REASON_PTRACE_EVENT:
    case STOP_REASON_UNKNOWN:
      fprintf(stderr, "Unexpected ptrace stop during attach\n");
      return 1;
    }
  }
}

int writePayloadToProcess(pid_t pid,
                          const unsigned char *payload,
                          size_t payload_size,
                          unsigned long address)
{
  struct iovec local_iov = {
      .iov_base = (void *)payload,
      .iov_len = payload_size};

  struct iovec remote_iov = {
      .iov_base = (void *)address,
      .iov_len = payload_size};

  ssize_t written = process_vm_writev(
      pid,
      &local_iov,
      1,
      &remote_iov,
      1,
      0);

  if (written == -1)
  {
    perror("process_vm_writev failed");
    return 1;
  }

  if ((size_t)written != payload_size)
  {
    fprintf(stderr,
            "process_vm_writev performed a partial write: "
            "%zd/%zu bytes\n",
            written,
            payload_size);
    return 1;
  }

  return 0;
}

int readRemoteMemory(pid_t pid, unsigned long addr, unsigned char *buffer, size_t size)
{
  size_t bytes_read = 0;
  while (bytes_read < size)
  {
    long word = ptrace(PTRACE_PEEKTEXT, pid, addr + bytes_read, NULL);
    if (word == -1 && errno != 0)
    {
      perror("ptrace PEEKTEXT failed");
      return 1;
    }

    size_t remaining = size - bytes_read;
    size_t to_copy = remaining < sizeof(word) ? remaining : sizeof(word);
    memcpy(buffer + bytes_read, &word, to_copy);
    bytes_read += to_copy;
  }
  return 0;
}

/*
 * Register and memory dump helpers. These exist purely for diagnostics and
 * are invoked only when -debug is active; their call sites are guarded to match.
 */
void logProcessInfo(pid_t pid, unsigned long address, size_t payload_size)
{
  unsigned char *remote_buffer = malloc(payload_size);
  if (!remote_buffer)
  {
    fprintf(stderr, "Failed to allocate buffer for remote memory\n");
    return;
  }

  if (readRemoteMemory(pid, address, remote_buffer, payload_size) != 0)
  {
    fprintf(stderr, "Failed to read remote memory\n");
    free(remote_buffer);
    return;
  }

  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS INJECTION INFO                    ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
  printf("║ Target PID:        %-45d ║\n", pid);
  printf("║ Payload Address:   0x%-44lx ║\n", address);
  printf("║ Payload Size:      %-45zu bytes ║\n", payload_size);
  printf("╠════════════════════════════════════════════════════════════════╣\n");
  printf("║                         MEMORY DUMP                            ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");

  const size_t BYTES_PER_ROW = 16;

  for (size_t i = 0; i < payload_size; i += BYTES_PER_ROW)
  {
    printf("║ 0x%016lx │ ", address + i);

    for (size_t j = 0; j < BYTES_PER_ROW; j++)
    {
      if (i + j < payload_size)
      {
        printf("%02x ", remote_buffer[i + j]);
      }
      else
      {
        printf("   ");
      }
      if (j == 7)
        printf("  ");
    }

    printf("│ ");

    for (size_t j = 0; j < BYTES_PER_ROW; j++)
    {
      if (i + j < payload_size)
      {
        unsigned char c = remote_buffer[i + j];
        if (c >= 32 && c < 127)
        {
          printf("%c", c);
        }
        else
        {
          printf(".");
        }
      }
    }
    printf(" ║\n");
  }

  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
  free(remote_buffer);
}

void printAllRegisters(struct user_regs_struct *regs)
{
  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS REGISTERS                         ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
  printf("║ RAX: 0x%016lx  │  RBX: 0x%016lx ║\n", regs->rax, regs->rbx);
  printf("║ RCX: 0x%016lx  │  RDX: 0x%016lx ║\n", regs->rcx, regs->rdx);
  printf("║ RSI: 0x%016lx  │  RDI: 0x%016lx ║\n", regs->rsi, regs->rdi);
  printf("║ RBP: 0x%016lx  │  RSP: 0x%016lx ║\n", regs->rbp, regs->rsp);
  printf("║ R8:  0x%016lx  │  R9:  0x%016lx ║\n", regs->r8, regs->r9);
  printf("║ R10: 0x%016lx  │  R11: 0x%016lx ║\n", regs->r10, regs->r11);
  printf("║ R12: 0x%016lx  │  R13: 0x%016lx ║\n", regs->r12, regs->r13);
  printf("║ R14: 0x%016lx  │  R15: 0x%016lx ║\n", regs->r14, regs->r15);
  printf("║ RIP: 0x%016lx  │ RFLAGS: 0x%016lx ║\n", regs->rip, regs->eflags);
  printf("║ CS:  0x%04llx              │  SS:  0x%04llx             ║\n", regs->cs, regs->ss);
  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
}

void printRemoteStack(pid_t pid, unsigned long rsp, size_t num_bytes)
{
  unsigned char *stack_data = malloc(num_bytes);
  if (!stack_data)
  {
    fprintf(stderr, "Failed to allocate buffer for stack\n");
    return;
  }

  if (readRemoteMemory(pid, rsp, stack_data, num_bytes) != 0)
  {
    fprintf(stderr, "Failed to read remote stack\n");
    free(stack_data);
    return;
  }

  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                    PROCESS STACK (RSP AREA)                    ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");

  const size_t BYTES_PER_ROW = 16;
  for (size_t i = 0; i < num_bytes; i += BYTES_PER_ROW)
  {
    printf("║ 0x%016lx │ ", rsp + i);

    for (size_t j = 0; j < BYTES_PER_ROW; j++)
    {
      if (i + j < num_bytes)
      {
        printf("%02x ", stack_data[i + j]);
      }
      else
      {
        printf("   ");
      }
      if (j == 7)
        printf("  ");
    }

    printf("│ ");

    for (size_t j = 0; j < BYTES_PER_ROW; j++)
    {
      if (i + j < num_bytes)
      {
        unsigned char c = stack_data[i + j];
        if (c >= 32 && c < 127)
        {
          printf("%c", c);
        }
        else
        {
          printf(".");
        }
      }
    }
    printf(" ║\n");
  }

  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
  free(stack_data);
}

int detachFromProcess(InjectorContext *ctx)
{
  if (ptrace(PTRACE_DETACH, ctx->pid, NULL,
             (void *)(long)ctx->pending_signal) == -1)
  {
    perror("ptrace DETACH failed");
    return 1;
  }
  ctx->pending_signal = 0;
  ctx->attached = 0;
  return 0;
}

int getRegisters(pid_t pid, struct user_regs_struct *regs)
{
  if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace GETREGS failed");
    return 1;
  }
  return 0;
}

int setRegs(pid_t pid, struct user_regs_struct *regs)
{
  if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace SETREGS failed");
    return 1;
  }
  return 0;
}

int parsePid(pid_t *pid, char **argv)
{
  errno = 0;
  char *pid_end;
  long parsed_pid;

  parsed_pid = strtol(argv[2], &pid_end, 10);
  if (errno != 0 || *argv[2] == '\0' || *pid_end != '\0' ||
      parsed_pid <= 0 || parsed_pid > INT_MAX)
  {
    fprintf(stderr, "Error: Invalid PID: %s\n", argv[2]);
    return 1;
  }
  *pid = (pid_t)parsed_pid;
  return 0;
}

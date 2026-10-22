#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

#include "cpu_architecture.h"

/* arm64 implementations of the arch operations. The whole file is empty on
 * other targets; cpu_architecture.c dispatches here when built for arm64. */
#if defined(__aarch64__)

#include <elf.h>     /* NT_PRSTATUS */
#include <sys/uio.h> /* struct iovec */
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif

int getRegisters_arm64(pid_t pid, Regs *regs)
{
  /* arm64 has no PTRACE_GETREGS; GP registers come via the NT_PRSTATUS regset
   * through an iovec. */
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace GETREGSET failed");
    return 1;
  }
  return 0;
}

int setRegs_arm64(pid_t pid, Regs *regs)
{
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace SETREGSET failed");
    return 1;
  }
  return 0;
}

int cancelSyscallRestart_arm64(pid_t pid, Regs *regs)
{
  (void)regs;
  /* arm64 has no orig_rax; the equivalent is the NT_ARM_SYSTEM_CALL regset
   * (the syscall number to restart). Setting it to -1 cancels the restart.
   * This is a tracee-state write that takes effect immediately. */
  int nr = -1;
  struct iovec iov = {.iov_base = &nr, .iov_len = sizeof(nr)};
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &iov) == -1)
  {
    perror("ptrace SETREGSET(NT_ARM_SYSTEM_CALL) failed");
    return 1;
  }
  return 0;
}

void setupSyscall_arm64(Regs *regs, unsigned long insnAddr, long nr,
                        const unsigned long *args, int nargs)
{
  /* number in w8; args in x0..x5. */
  regs->regs[8] = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    regs->regs[i] = args[i];
  regs->pc = insnAddr; /* start on the `svc #0` instruction */
}

int setupRemoteCall_arm64(pid_t pid, Regs *regs, unsigned long func,
                          unsigned long returnAddr, const unsigned long *args,
                          int nargs)
{
  (void)pid;
  /* AAPCS64: align SP to 16; the return address goes in the link register
   * (x30), not on the stack. Args in x0..x7. */
  regs->sp &= ~(unsigned long long)0xF;
  regs->regs[30] = returnAddr;
  for (int i = 0; i < nargs && i < 8; i++)
    regs->regs[i] = args[i];
  regs->pc = func;
  return 0;
}

int atBreakpoint_arm64(pid_t pid, const Regs *regs)
{
  /* brk leaves PC pointing at the instruction; compare the 4-byte opcode. */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(unsigned long)regs->pc, NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned int)word == 0xD4200000u;
}

void printRegisters_arm64(const Regs *regs)
{
  for (int i = 0; i < 30; i += 2)
    printf("║ X%-2d: 0x%016llx  │  X%-2d: 0x%016llx ║\n",
           i, regs->regs[i], i + 1, regs->regs[i + 1]);
  printf("║ X30: 0x%016llx  │  SP:  0x%016llx ║\n", regs->regs[30], regs->sp);
  printf("║ PC:  0x%016llx  │  PSTATE: 0x%016llx ║\n", regs->pc, regs->pstate);
}

#endif /* __aarch64__ */

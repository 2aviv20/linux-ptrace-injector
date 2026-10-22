#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

#if defined(__aarch64__)
#include <elf.h>     /* NT_PRSTATUS */
#include <sys/uio.h> /* struct iovec */
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif
#endif

#include "cpu_architecture.h"
#include "injector_impl.h" /* writePayloadToProcess (x86-64 return-addr push) */

int getRegisters(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace GETREGS failed");
    return 1;
  }
  return 0;
#elif defined(__aarch64__)
  /* arm64 has no PTRACE_GETREGS; GP registers come via the NT_PRSTATUS regset
   * through an iovec. */
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace GETREGSET failed");
    return 1;
  }
  return 0;
#endif
}

int setRegs(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace SETREGS failed");
    return 1;
  }
  return 0;
#elif defined(__aarch64__)
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace SETREGSET failed");
    return 1;
  }
  return 0;
#endif
}

int cancelSyscallRestart(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  (void)pid;
  /* orig_rax = -1 tells the kernel the tracee is not mid-syscall, so it won't
   * rewind RIP to restart it. Applied by the caller's next setRegs. */
  regs->orig_rax = (unsigned long long)-1;
  return 0;
#elif defined(__aarch64__)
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
#endif
}

void setupSyscall(Regs *regs, unsigned long insnAddr, long nr,
                  const unsigned long *args, int nargs)
{
#if defined(__x86_64__)
  /* nr in rax; args in rdi, rsi, rdx, r10, r8, r9. */
  unsigned long long *slot[6] = {
      &regs->rdi, &regs->rsi, &regs->rdx, &regs->r10, &regs->r8, &regs->r9};
  regs->rax = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    *slot[i] = args[i];
  regs->rip = insnAddr; /* start on the `syscall` instruction */
#elif defined(__aarch64__)
  /* number in w8; args in x0..x5. */
  regs->regs[8] = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    regs->regs[i] = args[i];
  regs->pc = insnAddr; /* start on the `svc #0` instruction */
#endif
}

int setupRemoteCall(pid_t pid, Regs *regs, unsigned long func,
                    unsigned long returnAddr, const unsigned long *args,
                    int nargs)
{
#if defined(__x86_64__)
  /* System V: align SP to 16 then push the 8-byte return address (so entry
   * satisfies (RSP % 16) == 8 and dlopen's movaps doesn't fault). */
  regs->rsp &= ~(unsigned long long)0xF;
  regs->rsp -= sizeof(unsigned long long);
  unsigned long ret = returnAddr;
  if (writePayloadToProcess(pid, (const unsigned char *)&ret, sizeof(ret),
                            regs->rsp) != 0)
    return 1;

  /* call args: rdi, rsi, rdx, rcx, r8, r9. */
  unsigned long long *slot[6] = {
      &regs->rdi, &regs->rsi, &regs->rdx, &regs->rcx, &regs->r8, &regs->r9};
  for (int i = 0; i < nargs && i < 6; i++)
    *slot[i] = args[i];
  regs->rip = func;
  return 0;
#elif defined(__aarch64__)
  (void)pid;
  /* AAPCS64: align SP to 16; the return address goes in the link register
   * (x30), not on the stack. Args in x0..x7. */
  regs->sp &= ~(unsigned long long)0xF;
  regs->regs[30] = returnAddr;
  for (int i = 0; i < nargs && i < 8; i++)
    regs->regs[i] = args[i];
  regs->pc = func;
  return 0;
#endif
}

int atBreakpoint(pid_t pid, const Regs *regs)
{
#if defined(__x86_64__)
  /* int3 advances RIP past its single 0xCC byte, so the byte at RIP-1 is it.
   * (si_code is unreliable: single-stepping a `syscall` also yields a SIGTRAP
   * that is not TRAP_TRACE.) */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(regs->rip - 1), NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned char)word == 0xCC;
#elif defined(__aarch64__)
  /* brk leaves PC pointing at the instruction; compare the 4-byte opcode. */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(unsigned long)regs->pc, NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned int)word == 0xD4200000u;
#endif
}

void printRegisters(const Regs *regs)
{
  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS REGISTERS                         ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
#if defined(__x86_64__)
  printf("║ RAX: 0x%016llx  │  RBX: 0x%016llx ║\n", regs->rax, regs->rbx);
  printf("║ RCX: 0x%016llx  │  RDX: 0x%016llx ║\n", regs->rcx, regs->rdx);
  printf("║ RSI: 0x%016llx  │  RDI: 0x%016llx ║\n", regs->rsi, regs->rdi);
  printf("║ RBP: 0x%016llx  │  RSP: 0x%016llx ║\n", regs->rbp, regs->rsp);
  printf("║ R8:  0x%016llx  │  R9:  0x%016llx ║\n", regs->r8, regs->r9);
  printf("║ R10: 0x%016llx  │  R11: 0x%016llx ║\n", regs->r10, regs->r11);
  printf("║ R12: 0x%016llx  │  R13: 0x%016llx ║\n", regs->r12, regs->r13);
  printf("║ R14: 0x%016llx  │  R15: 0x%016llx ║\n", regs->r14, regs->r15);
  printf("║ RIP: 0x%016llx  │ RFLAGS: 0x%016llx ║\n", regs->rip, regs->eflags);
  printf("║ CS:  0x%04llx              │  SS:  0x%04llx             ║\n", regs->cs, regs->ss);
#elif defined(__aarch64__)
  for (int i = 0; i < 30; i += 2)
    printf("║ X%-2d: 0x%016llx  │  X%-2d: 0x%016llx ║\n",
           i, regs->regs[i], i + 1, regs->regs[i + 1]);
  printf("║ X30: 0x%016llx  │  SP:  0x%016llx ║\n", regs->regs[30], regs->sp);
  printf("║ PC:  0x%016llx  │  PSTATE: 0x%016llx ║\n", regs->pc, regs->pstate);
#endif
  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
}

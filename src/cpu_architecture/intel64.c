#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

#include "cpu_architecture.h"
#include "injector_impl.h" /* writePayloadToProcess (return-addr push) */

/* x86-64 implementations of the arch operations. The whole file is empty on
 * other targets; cpu_architecture.c dispatches here when built for x86-64. */
#if defined(__x86_64__)

int getRegisters_x64(pid_t pid, Regs *regs)
{
  if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace GETREGS failed");
    return 1;
  }
  return 0;
}

int setRegs_x64(pid_t pid, Regs *regs)
{
  if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace SETREGS failed");
    return 1;
  }
  return 0;
}

int cancelSyscallRestart_x64(pid_t pid, Regs *regs)
{
  (void)pid;
  /* orig_rax = -1 tells the kernel the tracee is not mid-syscall, so it won't
   * rewind RIP to restart it. Applied by the caller's next setRegs. */
  regs->orig_rax = (unsigned long long)-1;
  return 0;
}

void setupSyscall_x64(Regs *regs, unsigned long insnAddr, long nr,
                      const unsigned long *args, int nargs)
{
  /* nr in rax; args in rdi, rsi, rdx, r10, r8, r9. */
  unsigned long long *slot[6] = {
      &regs->rdi, &regs->rsi, &regs->rdx, &regs->r10, &regs->r8, &regs->r9};
  regs->rax = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    *slot[i] = args[i];
  regs->rip = insnAddr; /* start on the `syscall` instruction */
}

int setupRemoteCall_x64(pid_t pid, Regs *regs, unsigned long func,
                        unsigned long returnAddr, const unsigned long *args,
                        int nargs)
{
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
}

int atBreakpoint_x64(pid_t pid, const Regs *regs)
{
  /* int3 advances RIP past its single 0xCC byte, so the byte at RIP-1 is it.
   * (si_code is unreliable: single-stepping a `syscall` also yields a SIGTRAP
   * that is not TRAP_TRACE.) */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(regs->rip - 1), NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned char)word == 0xCC;
}

void printRegisters_x64(const Regs *regs)
{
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
}

#endif /* __x86_64__ */

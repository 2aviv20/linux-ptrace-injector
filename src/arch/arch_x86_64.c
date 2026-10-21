#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

#include "arch/arch.h"
#include "injector_impl.h" /* writePayloadToProcess */

int arch_get_regs(pid_t pid, arch_regs_t *regs)
{
  if (ptrace(PTRACE_GETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace GETREGS failed");
    return 1;
  }
  return 0;
}

int arch_set_regs(pid_t pid, arch_regs_t *regs)
{
  if (ptrace(PTRACE_SETREGS, pid, NULL, regs) == -1)
  {
    perror("ptrace SETREGS failed");
    return 1;
  }
  return 0;
}

int arch_suppress_syscall_restart(pid_t pid, arch_regs_t *regs)
{
  (void)pid;
  /*
   * The target is typically stopped inside a blocking syscall; orig_rax still
   * holds that syscall number, so on resume the kernel would rewind RIP by 2
   * and reload rax to "restart" it, clobbering the RIP we set. Setting
   * orig_rax to -1 tells the kernel the tracee is not mid-syscall, disabling
   * the restart. The value is applied by the caller's next arch_set_regs.
   */
  regs->orig_rax = (unsigned long long)-1;
  return 0;
}

void arch_setup_syscall(arch_regs_t *regs, unsigned long insn_addr,
                        long nr, const unsigned long *args, int nargs)
{
  /* Linux x86-64 syscall ABI: nr in rax; args in rdi, rsi, rdx, r10, r8, r9. */
  unsigned long long *slot[6] = {
      &regs->rdi, &regs->rsi, &regs->rdx, &regs->r10, &regs->r8, &regs->r9};

  regs->rax = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    *slot[i] = args[i];

  /* Execution must start exactly on a `syscall` instruction. */
  regs->rip = insn_addr;
}

int arch_setup_call(pid_t pid, arch_regs_t *regs, unsigned long func,
                    unsigned long return_addr, const unsigned long *args,
                    int nargs)
{
  /*
   * System V AMD64 ABI: on entry to a function (RSP % 16) == 8, i.e. the stack
   * is 16-byte aligned before the call pushes the 8-byte return address. The
   * target was stopped at an arbitrary point, so align down to 16 then push
   * the return address, or dlopen's SSE code (movaps) faults.
   */
  regs->rsp &= ~(unsigned long long)0xF;
  regs->rsp -= sizeof(unsigned long long);

  unsigned long ret = return_addr;
  if (writePayloadToProcess(pid, (const unsigned char *)&ret, sizeof(ret),
                            regs->rsp) != 0)
    return 1;

  /* System V call-argument order: rdi, rsi, rdx, rcx, r8, r9. */
  unsigned long long *slot[6] = {
      &regs->rdi, &regs->rsi, &regs->rdx, &regs->rcx, &regs->r8, &regs->r9};
  for (int i = 0; i < nargs && i < 6; i++)
    *slot[i] = args[i];

  regs->rip = func;
  return 0;
}

int arch_hit_breakpoint(pid_t pid, const arch_regs_t *regs)
{
  /*
   * int3 advances RIP past its single 0xCC byte, so after the trap RIP points
   * just past it. We can't rely on si_code (single-stepping a `syscall` also
   * yields a non-TRAP_TRACE SIGTRAP); read the byte at RIP-1 instead.
   */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(regs->rip - 1), NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned char)word == 0xCC;
}

void arch_print_registers(const arch_regs_t *regs)
{
  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS REGISTERS                         ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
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
  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
}

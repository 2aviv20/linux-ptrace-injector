#define _GNU_SOURCE

#include <elf.h> /* NT_PRSTATUS */
#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/uio.h> /* struct iovec */

#include "arch/arch.h"

/* Regset id for the syscall-number slot; present in recent <asm/ptrace.h>, so
 * provide the fixed value as a fallback. */
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif

/* brk #0, as a 32-bit little-endian instruction word. */
#define AARCH64_BRK_INSN 0xD4200000u

int arch_get_regs(pid_t pid, arch_regs_t *regs)
{
  /* AArch64 has no PTRACE_GETREGS; GP registers come via the NT_PRSTATUS
   * regset, passed through an iovec whose length the kernel updates. */
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace GETREGSET(NT_PRSTATUS) failed");
    return 1;
  }
  return 0;
}

int arch_set_regs(pid_t pid, arch_regs_t *regs)
{
  struct iovec iov = {.iov_base = regs, .iov_len = sizeof(*regs)};
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1)
  {
    perror("ptrace SETREGSET(NT_PRSTATUS) failed");
    return 1;
  }
  return 0;
}

int arch_suppress_syscall_restart(pid_t pid, arch_regs_t *regs)
{
  (void)regs;
  /*
   * AArch64 has no orig_rax. The equivalent is the NT_ARM_SYSTEM_CALL regset,
   * a single int holding the syscall number the kernel would restart. Setting
   * it to -1 marks the tracee as not mid-syscall, cancelling the restart. This
   * is a tracee-state write that takes effect immediately, independent of the
   * GP-register write.
   */
  int nr = -1;
  struct iovec iov = {.iov_base = &nr, .iov_len = sizeof(nr)};
  if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_ARM_SYSTEM_CALL, &iov) == -1)
  {
    perror("ptrace SETREGSET(NT_ARM_SYSTEM_CALL) failed");
    return 1;
  }
  return 0;
}

void arch_setup_syscall(arch_regs_t *regs, unsigned long insn_addr,
                        long nr, const unsigned long *args, int nargs)
{
  /* AArch64 Linux syscall ABI: number in w8; args in x0..x5. */
  regs->regs[8] = (unsigned long long)nr;
  for (int i = 0; i < nargs && i < 6; i++)
    regs->regs[i] = args[i];

  /* Execution must start exactly on an `svc #0` instruction. */
  regs->pc = insn_addr;
}

int arch_setup_call(pid_t pid, arch_regs_t *regs, unsigned long func,
                    unsigned long return_addr, const unsigned long *args,
                    int nargs)
{
  (void)pid;
  /*
   * AAPCS64: SP must be 16-byte aligned at a public interface. Unlike x86-64,
   * the return address is NOT pushed onto the stack: it goes in the link
   * register (x30), and the callee returns with `ret` (branch to x30). So
   * align SP, set x30 to the trap, and pass args in x0..x7.
   */
  regs->sp &= ~(unsigned long long)0xF;
  regs->regs[30] = return_addr; /* x30 = lr */

  for (int i = 0; i < nargs && i < 8; i++)
    regs->regs[i] = args[i];

  regs->pc = func;
  return 0;
}

int arch_hit_breakpoint(pid_t pid, const arch_regs_t *regs)
{
  /*
   * brk is a synchronous exception that leaves the PC pointing AT the brk
   * instruction (it is not advanced like x86 int3). Read the 4-byte word at
   * the PC and compare it to the brk #0 encoding.
   */
  errno = 0;
  long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(unsigned long)regs->pc, NULL);
  if (word == -1 && errno != 0)
    return 0;
  return (unsigned int)word == AARCH64_BRK_INSN;
}

void arch_print_registers(const arch_regs_t *regs)
{
  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS REGISTERS                         ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
  for (int i = 0; i < 30; i += 2)
    printf("║ X%-2d: 0x%016llx  │  X%-2d: 0x%016llx ║\n",
           i, regs->regs[i], i + 1, regs->regs[i + 1]);
  printf("║ X30: 0x%016llx  │  SP:  0x%016llx ║\n", regs->regs[30], regs->sp);
  printf("║ PC:  0x%016llx  │  PSTATE: 0x%016llx ║\n", regs->pc, regs->pstate);
  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
}

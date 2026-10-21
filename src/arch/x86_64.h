#ifndef ARCH_X86_64_H
#define ARCH_X86_64_H

#include <sys/user.h> /* struct user_regs_struct */

typedef struct user_regs_struct arch_regs_t;

#define ARCH_UNAME_MACHINE "x86_64"

/* int3 */
#define ARCH_BREAKPOINT_BYTES {0xCC}
#define ARCH_BREAKPOINT_LEN 1

/* syscall */
#define ARCH_SYSCALL_INSN_BYTES {0x0F, 0x05}
#define ARCH_SYSCALL_INSN_LEN 2

/* Two NOPs, prepended to a shellcode payload as a landing pad. */
#define ARCH_NOP_PREFIX_BYTES {0x90, 0x90}
#define ARCH_NOP_PREFIX_LEN 2

static inline unsigned long arch_get_ip(const arch_regs_t *r) { return r->rip; }
static inline void arch_set_ip(arch_regs_t *r, unsigned long v) { r->rip = v; }
static inline unsigned long arch_get_sp(const arch_regs_t *r) { return r->rsp; }
static inline void arch_set_sp(arch_regs_t *r, unsigned long v) { r->rsp = v; }

/* Linux returns a syscall/function result in RAX. */
static inline unsigned long arch_get_ret(const arch_regs_t *r) { return r->rax; }

/* int3 is one byte and the trap leaves RIP just past it. */
static inline unsigned long arch_expected_pc_after_breakpoint(unsigned long bp)
{
  return bp + 1;
}

/* System V call-argument order (for debug dumps). */
static inline unsigned long arch_get_arg(const arch_regs_t *r, int n)
{
  switch (n)
  {
  case 0:
    return r->rdi;
  case 1:
    return r->rsi;
  case 2:
    return r->rdx;
  case 3:
    return r->rcx;
  case 4:
    return r->r8;
  case 5:
    return r->r9;
  default:
    return 0;
  }
}

#endif

#ifndef ARCH_AARCH64_H
#define ARCH_AARCH64_H

#include <asm/ptrace.h> /* struct user_pt_regs: regs[31], sp, pc, pstate */

typedef struct user_pt_regs arch_regs_t;

#define ARCH_UNAME_MACHINE "aarch64"

/* brk #0 == 0xD4200000, stored little-endian. 4 bytes (fixed-width ISA). */
#define ARCH_BREAKPOINT_BYTES {0x00, 0x00, 0x20, 0xD4}
#define ARCH_BREAKPOINT_LEN 4

/* svc #0 == 0xD4000001, little-endian. */
#define ARCH_SYSCALL_INSN_BYTES {0x01, 0x00, 0x00, 0xD4}
#define ARCH_SYSCALL_INSN_LEN 4

/* nop == 0xD503201F, little-endian. One instruction landing pad. */
#define ARCH_NOP_PREFIX_BYTES {0x1F, 0x20, 0x03, 0xD5}
#define ARCH_NOP_PREFIX_LEN 4

static inline unsigned long arch_get_ip(const arch_regs_t *r) { return r->pc; }
static inline void arch_set_ip(arch_regs_t *r, unsigned long v) { r->pc = v; }
static inline unsigned long arch_get_sp(const arch_regs_t *r) { return r->sp; }
static inline void arch_set_sp(arch_regs_t *r, unsigned long v) { r->sp = v; }

/* AArch64 Linux returns a syscall/function result in x0. */
static inline unsigned long arch_get_ret(const arch_regs_t *r) { return r->regs[0]; }

/* brk is a fault-like trap: the PC is left pointing AT the breakpoint, not
 * past it, so the expected PC is the breakpoint address unchanged. */
static inline unsigned long arch_expected_pc_after_breakpoint(unsigned long bp)
{
  return bp;
}

/* AAPCS64 argument registers x0..x7 (for debug dumps). */
static inline unsigned long arch_get_arg(const arch_regs_t *r, int n)
{
  if (n >= 0 && n <= 7)
    return r->regs[n];
  return 0;
}

#endif

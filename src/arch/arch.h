#ifndef ARCH_H
#define ARCH_H

#include <sys/types.h> /* pid_t */

/*
 * Architecture abstraction layer.
 *
 * Injection is architecture-specific: the register layout, the software
 * breakpoint opcode, the syscall instruction, and the calling convention all
 * differ per CPU. Because this is local ptrace injection, the injector always
 * runs on the same CPU as its target, so exactly one architecture is compiled
 * in. This header selects the matching per-arch definitions and declares the
 * common interface the rest of the injector calls; the arch never leaks past
 * this boundary.
 *
 * To add an architecture: create <arch>.h (types, opcodes, inline register
 * accessors) and arch_<arch>.c (the ptrace-backed helpers below), add a branch
 * here, and teach the Makefile to compile the new .c.
 */
#if defined(__x86_64__)
#include "x86_64.h"
#elif defined(__aarch64__)
#include "aarch64.h"
#else
#error "unsupported target architecture: build for x86-64 or arm64 (aarch64)"
#endif

/*
 * Each per-arch header (x86_64.h / aarch64.h) must provide:
 *
 *   typedef <kernel reg struct> arch_regs_t;   register snapshot
 *   #define ARCH_UNAME_MACHINE "..."           uname(2) machine string
 *
 *   #define ARCH_BREAKPOINT_BYTES { ... }       software-breakpoint opcode
 *   #define ARCH_BREAKPOINT_LEN   N
 *   #define ARCH_SYSCALL_INSN_BYTES { ... }     syscall-entry instruction
 *   #define ARCH_SYSCALL_INSN_LEN N
 *   #define ARCH_NOP_PREFIX_BYTES { ... }       landing-pad NOP(s)
 *   #define ARCH_NOP_PREFIX_LEN   N
 *
 *   static inline unsigned long arch_get_ip (const arch_regs_t *);
 *   static inline void          arch_set_ip (arch_regs_t *, unsigned long);
 *   static inline unsigned long arch_get_sp (const arch_regs_t *);
 *   static inline void          arch_set_sp (arch_regs_t *, unsigned long);
 *   static inline unsigned long arch_get_ret(const arch_regs_t *);
 *   static inline unsigned long arch_get_arg(const arch_regs_t *, int n);
 *   static inline unsigned long arch_expected_pc_after_breakpoint(unsigned long bp);
 */

/* --- ptrace-backed helpers, implemented in arch_<arch>.c --- */

/* Read / write the tracee's general-purpose registers. Return 0 on success. */
int arch_get_regs(pid_t pid, arch_regs_t *regs);
int arch_set_regs(pid_t pid, arch_regs_t *regs);

/* Cancel the kernel's syscall-restart for a tracee stopped mid-syscall, so a
 * hijacked instruction pointer is honored on resume instead of being rewound.
 * x86-64 clears orig_rax in *regs (applied by the next arch_set_regs); arm64
 * writes NT_ARM_SYSTEM_CALL directly. Returns 0 on success. */
int arch_suppress_syscall_restart(pid_t pid, arch_regs_t *regs);

/* Configure *regs to invoke syscall `nr` with up to 6 args, entering at a
 * syscall instruction previously located at `insn_addr`. Register-only; apply
 * with arch_set_regs. */
void arch_setup_syscall(arch_regs_t *regs, unsigned long insn_addr,
                        long nr, const unsigned long *args, int nargs);

/* Configure *regs to call function `func` with up to 6 args so that it returns
 * to `return_addr` (where a breakpoint waits). Handles stack alignment and the
 * platform's return-address convention: a stack push on x86-64 (hence pid, to
 * write the tracee's stack) or the link register on arm64. Register setup is
 * left in *regs for the next arch_set_regs. Returns 0 on success. */
int arch_setup_call(pid_t pid, arch_regs_t *regs, unsigned long func,
                    unsigned long return_addr, const unsigned long *args,
                    int nargs);

/* Non-zero if the tracee is stopped at our software breakpoint, accounting for
 * whether the opcode advances the instruction pointer (x86-64 int3) or not
 * (arm64 brk). */
int arch_hit_breakpoint(pid_t pid, const arch_regs_t *regs);

/* Human-readable register dump (debug output). */
void arch_print_registers(const arch_regs_t *regs);

#endif

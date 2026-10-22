#ifndef ARCH_H
#define ARCH_H

#include <sys/types.h> /* pid_t */

/*
 * Per-CPU details for the injector, all in one place.
 *
 * Injection touches things that differ by CPU: the register layout, the
 * software-breakpoint and syscall opcodes, and the calling convention. This is
 * local ptrace injection, so the injector runs on the same CPU as its target
 * and exactly one architecture is compiled in. The block below selects the
 * types, opcodes, and uname string for that CPU; the small accessors and the
 * functions in cpu_architecture.c keep both architectures side by side under #if so each
 * operation can be read in one spot. Supported: x86-64 and arm64 (aarch64).
 */

#if defined(__x86_64__)

#include <sys/user.h>
typedef struct user_regs_struct Regs;

#define ARCH_NAME "x86_64"           /* uname(2) machine string */
#define BREAKPOINT_BYTES {0xCC}      /* int3 */
#define BREAKPOINT_LEN 1
#define SYSCALL_INSN_BYTES {0x0F, 0x05} /* syscall */
#define SYSCALL_INSN_LEN 2
/* Instruction alignment of the ISA. x86-64 uses variable-length, byte-granular
 * encoding, so 1. It governs both scanning for a syscall gadget and placing a
 * return breakpoint: each must land on a fetchable instruction boundary. */
#define INSTRUCTION_ALIGNMENT 1
#define NOP_PREFIX_BYTES {0x90, 0x90}   /* landing pad prepended to shellcode */
#define NOP_PREFIX_LEN 2

#elif defined(__aarch64__)

#include <asm/ptrace.h>
typedef struct user_pt_regs Regs;

#define ARCH_NAME "aarch64"
#define BREAKPOINT_BYTES {0x00, 0x00, 0x20, 0xD4} /* brk #0 == 0xD4200000 LE */
#define BREAKPOINT_LEN 4
#define SYSCALL_INSN_BYTES {0x01, 0x00, 0x00, 0xD4} /* svc #0 == 0xD4000001 LE */
#define SYSCALL_INSN_LEN 4
/* Instruction alignment of the ISA. arm64 instructions are fixed 4-byte words
 * and the PC must be 4-byte aligned, so byte-granular placement would fault. */
#define INSTRUCTION_ALIGNMENT 4
#define NOP_PREFIX_BYTES {0x1F, 0x20, 0x03, 0xD5}   /* nop == 0xD503201F LE */
#define NOP_PREFIX_LEN 4

#else
#error "unsupported architecture: build for x86-64 or arm64 (aarch64)"
#endif

/* Aligns an address to the next valid instruction boundary:
 * 1-byte alignment on x86-64, 4-byte alignment on AArch64.  */
static inline unsigned long alignUp(unsigned long value)
{
  return (value + INSTRUCTION_ALIGNMENT - 1) &
         ~((unsigned long)INSTRUCTION_ALIGNMENT - 1);
}

/* --- register field accessors (hide rip vs pc, rax vs x0, ...) --- */

static inline unsigned long getInstructionPointer(const Regs *r)
{
#if defined(__x86_64__)
  return r->rip;
#elif defined(__aarch64__)
  return r->pc;
#endif
}

static inline void setInstructionPointer(Regs *r, unsigned long v)
{
#if defined(__x86_64__)
  r->rip = v;
#elif defined(__aarch64__)
  r->pc = v;
#endif
}

static inline unsigned long getSp(const Regs *r)
{
#if defined(__x86_64__)
  return r->rsp;
#elif defined(__aarch64__)
  return r->sp;
#endif
}

/* Syscall / function result register (x86-64 rax, arm64 x0). */
static inline unsigned long getRet(const Regs *r)
{
#if defined(__x86_64__)
  return r->rax;
#elif defined(__aarch64__)
  return r->regs[0];
#endif
}

/* Nth call-argument register, for debug dumps. */
static inline unsigned long getArg(const Regs *r, int n)
{
#if defined(__x86_64__)
  switch (n)
  {
  case 0: return r->rdi;
  case 1: return r->rsi;
  case 2: return r->rdx;
  case 3: return r->rcx;
  case 4: return r->r8;
  case 5: return r->r9;
  default: return 0;
  }
#elif defined(__aarch64__)
  return (n >= 0 && n <= 7) ? r->regs[n] : 0;
#endif
}

/* Where the instruction pointer lands once our breakpoint has trapped: just
 * past it on x86-64 (int3 advances RIP), on it for arm64 (brk does not). */
static inline unsigned long expectedInstructionPointerAfterBreakpoint(unsigned long bp)
{
#if defined(__x86_64__)
  return bp + 1;
#elif defined(__aarch64__)
  return bp;
#endif
}

/* --- operations with real work, implemented in cpu_architecture.c --- */

/* Read / write the tracee's general-purpose registers. Return 0 on success. */
int getRegisters(pid_t pid, Regs *regs);
int setRegs(pid_t pid, Regs *regs);

/* Stop the kernel restarting the syscall the tracee was stopped in, so a
 * hijacked instruction pointer survives resume. Returns 0 on success. */
int cancelSyscallRestart(pid_t pid, Regs *regs);

/* Set *regs up to run syscall `nr` with up to 6 args, entering at a syscall
 * instruction located at `insnAddr`. Register-only; apply with setRegs. */
void setupSyscall(Regs *regs, unsigned long insnAddr, long nr,
                  const unsigned long *args, int nargs);

/* Set *regs up to call `func` with up to 6 args so it returns to `returnAddr`
 * (where a breakpoint waits). Handles stack alignment and the return-address
 * convention (pushed on x86-64, link register on arm64). Returns 0 on success. */
int setupRemoteCall(pid_t pid, Regs *regs, unsigned long func,
                    unsigned long returnAddr, const unsigned long *args,
                    int nargs);

/* Non-zero if the tracee is stopped at our software breakpoint. */
int atBreakpoint(pid_t pid, const Regs *regs);

/* Human-readable register dump (debug output). */
void printRegisters(const Regs *regs);

#endif

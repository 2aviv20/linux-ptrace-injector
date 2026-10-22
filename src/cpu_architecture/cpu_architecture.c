#include <stdio.h>

#include "cpu_architecture.h"

/*
 * Architecture dispatch layer. Each public operation forwards to the
 * implementation for the CPU being built for; the bodies live in intel64.c
 * (*_x64) and arm64.c (*_arm64). This is local ptrace injection, so exactly one
 * architecture is ever compiled in, and callers never see the #if.
 *
 * The per-arch helpers are private to this module, so they are declared right
 * here (only the matching set) rather than in a shared header.
 */
#if defined(__x86_64__)
int getRegisters_x64(pid_t pid, Regs *regs);
int setRegs_x64(pid_t pid, Regs *regs);
int cancelSyscallRestart_x64(pid_t pid, Regs *regs);
void setupSyscall_x64(Regs *regs, unsigned long insnAddr, long nr,
                      const unsigned long *args, int nargs);
int setupRemoteCall_x64(pid_t pid, Regs *regs, unsigned long func,
                        unsigned long returnAddr, const unsigned long *args,
                        int nargs);
int atBreakpoint_x64(pid_t pid, const Regs *regs);
void printRegisters_x64(const Regs *regs);
#elif defined(__aarch64__)
int getRegisters_arm64(pid_t pid, Regs *regs);
int setRegs_arm64(pid_t pid, Regs *regs);
int cancelSyscallRestart_arm64(pid_t pid, Regs *regs);
void setupSyscall_arm64(Regs *regs, unsigned long insnAddr, long nr,
                        const unsigned long *args, int nargs);
int setupRemoteCall_arm64(pid_t pid, Regs *regs, unsigned long func,
                          unsigned long returnAddr, const unsigned long *args,
                          int nargs);
int atBreakpoint_arm64(pid_t pid, const Regs *regs);
void printRegisters_arm64(const Regs *regs);
#endif

int getRegisters(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  return getRegisters_x64(pid, regs);
#elif defined(__aarch64__)
  return getRegisters_arm64(pid, regs);
#endif
}

int setRegs(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  return setRegs_x64(pid, regs);
#elif defined(__aarch64__)
  return setRegs_arm64(pid, regs);
#endif
}

int cancelSyscallRestart(pid_t pid, Regs *regs)
{
#if defined(__x86_64__)
  return cancelSyscallRestart_x64(pid, regs);
#elif defined(__aarch64__)
  return cancelSyscallRestart_arm64(pid, regs);
#endif
}

void setupSyscall(Regs *regs, unsigned long insnAddr, long nr,
                  const unsigned long *args, int nargs)
{
#if defined(__x86_64__)
  setupSyscall_x64(regs, insnAddr, nr, args, nargs);
#elif defined(__aarch64__)
  setupSyscall_arm64(regs, insnAddr, nr, args, nargs);
#endif
}

int setupRemoteCall(pid_t pid, Regs *regs, unsigned long func,
                    unsigned long returnAddr, const unsigned long *args,
                    int nargs)
{
#if defined(__x86_64__)
  return setupRemoteCall_x64(pid, regs, func, returnAddr, args, nargs);
#elif defined(__aarch64__)
  return setupRemoteCall_arm64(pid, regs, func, returnAddr, args, nargs);
#endif
}

int atBreakpoint(pid_t pid, const Regs *regs)
{
#if defined(__x86_64__)
  return atBreakpoint_x64(pid, regs);
#elif defined(__aarch64__)
  return atBreakpoint_arm64(pid, regs);
#endif
}

void printRegisters(const Regs *regs)
{
  printf("\n╔════════════════════════════════════════════════════════════════╗\n");
  printf("║                      PROCESS REGISTERS                         ║\n");
  printf("╠════════════════════════════════════════════════════════════════╣\n");
#if defined(__x86_64__)
  printRegisters_x64(regs);
#elif defined(__aarch64__)
  printRegisters_arm64(regs);
#endif
  printf("╚════════════════════════════════════════════════════════════════╝\n\n");
}

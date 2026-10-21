#ifndef INJECTOR_IMPL_H
#define INJECTOR_IMPL_H

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sys/uio.h>
#include <sys/types.h>
#include "arch/arch.h"
/*
 * Diagnostic output helper.
 *
 * Verbose progress messages and register/memory dumps are emitted only when
 * the runtime debug flag is enabled, which the `-debug` command-line option
 * sets (see main()). DEBUG_PRINT evaluates its arguments and prints only when
 * g_debug is non-zero; diagnostic calls whose work (allocation, remote reads)
 * should also be skipped are guarded with `if (g_debug)` at the call site.
 *
 * Errors (fprintf(stderr, ...), perror) and essential user-facing output do
 * not use this flag and remain available regardless of -debug.
 */
extern int g_debug;

#define DEBUG_PRINT(...)            \
  do                                \
  {                                 \
    if (g_debug)                    \
      printf(__VA_ARGS__);          \
  } while (0)

enum StopReason
{
  STOP_REASON_INTERRUPT,
  STOP_REASON_SIGNAL_DELIVERY,
  STOP_REASON_PTRACE_EVENT,
  STOP_REASON_EXITED,
  STOP_REASON_SIGNALED,
  STOP_REASON_UNKNOWN
};

typedef struct
{
  unsigned char *payload;

  pid_t pid;
  int attached;
  /* A signal-delivery stop awaiting a successful restart or detach. */
  int pending_signal;

  unsigned long remote_memory_address;
  size_t remote_memory_size;
  int remote_memory_allocated;
} InjectorContext;


/* Performs remote cleanup (munmap, detach) and frees the local payload.
 * Reports the REMOTE_MUNMAP and DETACH test stages for the resources that
 * actually exist. Returns 0 if all attempted cleanup succeeded, non-zero
 * otherwise, so callers can fold cleanup failure into the exit status. */
int destroyInjectorContext(InjectorContext *ctx);
int findSyscallInstruction(pid_t pid, unsigned long *syscall_addr);
int loadPayloadFile(const char *path, unsigned char **payload, size_t *payload_size);
/* syscall_addr must point at a `syscall` instruction in the target (obtained
 * via findSyscallInstruction); the mapping is executed through it. */
int remoteMmap(pid_t pid, unsigned long syscall_addr, size_t size, unsigned long *address);
int remoteMunmap(pid_t pid, unsigned long address, size_t size);
int processContinue(InjectorContext *ctx);
int singleStepPayload(pid_t pid, int max_steps);
int attachToProcess(InjectorContext *ctx, pid_t pid);
int writePayloadToProcess(pid_t pid, const unsigned char *payload, size_t payload_size, unsigned long address);
int readRemoteMemory(pid_t pid, unsigned long addr, unsigned char *buffer, size_t size);
void logProcessInfo(pid_t pid, unsigned long address, size_t payload_size);
void printRemoteStack(pid_t pid, unsigned long rsp, size_t num_bytes);
int detachFromProcess(InjectorContext *ctx);
/* Thin wrappers over the arch register I/O (arch_get_regs/arch_set_regs). */
int getRegisters(pid_t pid, arch_regs_t *regs);
int setRegs(pid_t pid, arch_regs_t *regs);
enum StopReason classifyAttachStop(int status, const siginfo_t *info);

#endif

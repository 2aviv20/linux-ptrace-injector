#ifndef INJECTOR_IMPL_H
#define INJECTOR_IMPL_H

#include <sys/types.h>
#include <sys/user.h>
#include <stdio.h>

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

  unsigned long remote_address;
  size_t remote_size;
  int remote_allocated;
} InjectorContext;


void destroyInjectorContext(InjectorContext *ctx);
int findSyscallInstruction(pid_t pid, unsigned long *syscall_addr);
int executeSyscall(pid_t pid, unsigned long syscall_addr);
int loadPayloadFile(const char *path, unsigned char **payload, size_t *payload_size);
int remoteMmap(pid_t pid, size_t size, unsigned long *address);
int remoteMunmap(pid_t pid, unsigned long address, size_t size);
int remoteMprotect(pid_t pid, unsigned long address, size_t size, int protection);
int processContinue(InjectorContext *ctx);
int singleStepPayload(pid_t pid, int max_steps);
int waitForProcessStop(pid_t pid);
int attachToProcess(InjectorContext *ctx, pid_t pid);
int writePayloadToProcess(pid_t pid, const unsigned char *payload, size_t payload_size, unsigned long address);
int readRemoteMemory(pid_t pid, unsigned long addr, unsigned char *buffer, size_t size);
void logProcessInfo(pid_t pid, unsigned long address, size_t payload_size);
void printAllRegisters(struct user_regs_struct *regs);
void printRemoteStack(pid_t pid, unsigned long rsp, size_t num_bytes);
int detachFromProcess(InjectorContext *ctx);
int getRegisters(pid_t pid, struct user_regs_struct *regs);
int setRegs(pid_t pid, struct user_regs_struct *regs);
int parsePid(pid_t *pid, char **argv);

#endif

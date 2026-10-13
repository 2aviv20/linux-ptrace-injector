#ifndef INJECTOR_IMPL_H
#define INJECTOR_IMPL_H

#include <sys/types.h>
#include <sys/user.h>

typedef struct
{
  unsigned char *payload;

  pid_t pid;
  int attached;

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
int processContinue(pid_t pid);
int singleStepPayload(pid_t pid, int max_steps);
int waitForProcessStop(pid_t pid);
int attachToProcess(pid_t pid);
int writePayloadToProcess(pid_t pid, const unsigned char *payload, size_t payload_size, unsigned long address);
int readRemoteMemory(pid_t pid, unsigned long addr, unsigned char *buffer, size_t size);
void logProcessInfo(pid_t pid, unsigned long address, size_t payload_size);
void printAllRegisters(struct user_regs_struct *regs);
void printRemoteStack(pid_t pid, unsigned long rsp, size_t num_bytes);
int detachFromProcess(pid_t pid);
int getRegisters(pid_t pid, struct user_regs_struct *regs);
int setRegs(pid_t pid, struct user_regs_struct *regs);
int parsePid(pid_t *pid, char **argv);

#endif

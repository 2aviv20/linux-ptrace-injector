#define _GNU_SOURCE
#include <assert.h>
#include <stdarg.h>
#include <poll.h>
#include "../injector_impl.c"

/* Link wrappers force the attach race without changing production code. */
long __real_ptrace(enum __ptrace_request request, ...);
pid_t __real_waitpid(pid_t pid, int *status, int options);
static int mock, fail_restart, fail_detach, synchronized_signal;
static int stops[8], next_stop, restart_count, detach_count, delivered_signal;
static int observed_usr1_stop, forwarded_usr1;

long __wrap_ptrace(enum __ptrace_request request, ...)
{
  va_list args;
  va_start(args, request);
  pid_t pid = va_arg(args, pid_t);
  void *addr = va_arg(args, void *);
  void *data = va_arg(args, void *);
  va_end(args);
  if (mock)
  {
    if (request == PTRACE_GETSIGINFO)
    {
      siginfo_t *info = data;
      memset(info, 0, sizeof(*info));
      info->si_code = SI_USER;
    }
    if (request == PTRACE_CONT || request == PTRACE_DETACH)
    {
      delivered_signal = (int)(long)data;
      if (request == PTRACE_CONT)
        restart_count++;
      else
        detach_count++;
      if ((request == PTRACE_CONT && fail_restart) ||
          (request == PTRACE_DETACH && fail_detach))
      {
        errno = EIO;
        return -1;
      }
    }
    return 0;
  }
  long result = __real_ptrace(request, pid, addr, data);
  if (request == PTRACE_CONT && result == 0 && (long)data == SIGUSR1)
    forwarded_usr1++;
  if (request == PTRACE_SEIZE && result == 0 && synchronized_signal)
  {
    assert(kill(pid, SIGUSR1) == 0);
    siginfo_t info;
    /* Wait for the delivery stop, leaving its status for attach's waitpid. */
    assert(waitid(P_PID, pid, &info, WSTOPPED | WNOWAIT) == 0);
    assert(info.si_code == CLD_TRAPPED && info.si_status == SIGUSR1);
  }
  return result;
}

pid_t __wrap_waitpid(pid_t pid, int *status, int options)
{
  if (!mock)
  {
    pid_t result = __real_waitpid(pid, status, options);
    if (result == pid && WIFSTOPPED(*status) &&
        WSTOPSIG(*status) == SIGUSR1 && ((unsigned int)*status >> 16) == 0)
      observed_usr1_stop++;
    return result;
  }
  assert(next_stop < 8);
  *status = stops[next_stop++];
  return pid;
}

static int stopped(int signal, unsigned int event)
{
  return 0x7f | (signal << 8) | (event << 16);
}

static void unit_tests(void)
{
  int interrupt = stopped(SIGTRAP, PTRACE_EVENT_STOP);
  siginfo_t info = { .si_code = SI_USER };
  assert(classifyAttachStop(interrupt, 0) == STOP_REASON_INTERRUPT);
  assert(classifyAttachStop(stopped(SIGSTOP, PTRACE_EVENT_STOP), &info) == STOP_REASON_PTRACE_EVENT);
  assert(classifyAttachStop(stopped(SIGTRAP, PTRACE_EVENT_EXEC), &info) == STOP_REASON_PTRACE_EVENT);
  assert(classifyAttachStop(stopped(SIGTRAP | 0x80, 0), &info) == STOP_REASON_UNKNOWN);
  assert(classifyAttachStop(stopped(SIGUSR1, 0), &info) == STOP_REASON_SIGNAL_DELIVERY);
  assert(classifyAttachStop(stopped(SIGTRAP, 0), &info) == STOP_REASON_SIGNAL_DELIVERY);
  info.si_code = TRAP_TRACE;
  assert(classifyAttachStop(stopped(SIGTRAP, 0), &info) == STOP_REASON_UNKNOWN);
  assert(classifyAttachStop(stopped(SIGSTOP, 0), 0) == STOP_REASON_UNKNOWN);
  assert(classifyAttachStop(0, &info) == STOP_REASON_EXITED);
  assert(classifyAttachStop(SIGKILL, &info) == STOP_REASON_SIGNALED);
  assert(classifyAttachStop(0xffff, &info) == STOP_REASON_UNKNOWN);

  mock = 1;
  InjectorContext ctx = {0};
  stops[0] = interrupt;
  assert(attachToProcess(&ctx, 123) == 0);
  assert(next_stop == 1 && restart_count == 0 && ctx.pending_signal == 0);
  assert(detachFromProcess(&ctx) == 0);
  assert(delivered_signal == 0);
  next_stop = detach_count = 0;
  stops[0] = stopped(SIGUSR1, 0);
  stops[1] = interrupt;
  assert(attachToProcess(&ctx, 123) == 0);
  assert(next_stop == 2 && restart_count == 1);
  assert(delivered_signal == SIGUSR1 && ctx.pending_signal == 0);
  /* A later safe resume must not deliver the already-consumed signal again. */
  fail_restart = 0;
  assert(processContinue(&ctx) == 0);
  assert(delivered_signal == 0);
  next_stop = restart_count = 0;
  stops[0] = stopped(SIGUSR1, 0);
  stops[1] = stopped(SIGUSR1, 0);
  stops[2] = interrupt;
  assert(attachToProcess(&ctx, 123) == 0);
  assert(next_stop == 3 && restart_count == 2 && ctx.pending_signal == 0);
  assert(detachFromProcess(&ctx) == 0);
  assert(delivered_signal == 0);
  assert(detachFromProcess(&ctx) == 0);
  assert(delivered_signal == 0 && !ctx.attached);

  next_stop = restart_count = detach_count = 0;
  fail_restart = 1;
  fputs("[expected test diagnostic] ", stderr);
  assert(attachToProcess(&ctx, 123) == 1);
  assert(ctx.pending_signal == SIGUSR1 && ctx.attached);
  fail_detach = 1;
  fputs("[expected test diagnostic] ", stderr);
  assert(detachFromProcess(&ctx) == 1);
  assert(ctx.pending_signal == SIGUSR1 && ctx.attached);
  fail_detach = 0;
  assert(detachFromProcess(&ctx) == 0);
  assert(delivered_signal == SIGUSR1 && ctx.pending_signal == 0);
  next_stop = 0;
  stops[0] = stopped(SIGSTOP, PTRACE_EVENT_STOP);
  restart_count = 0;
  fputs("[expected test diagnostic] ", stderr);
  assert(attachToProcess(&ctx, 123) == 1);
  assert(restart_count == 0 && ctx.pending_signal == 0);
  assert(detachFromProcess(&ctx) == 0);
  next_stop = 0;
  stops[0] = 0;
  fputs("[expected test diagnostic] ", stderr);
  assert(attachToProcess(&ctx, 123) == 1);
  assert(!ctx.attached && ctx.pending_signal == 0);
  next_stop = 0;
  stops[0] = SIGKILL;
  fputs("[expected test diagnostic] ", stderr);
  assert(attachToProcess(&ctx, 123) == 1);
  assert(!ctx.attached && ctx.pending_signal == 0);
  mock = 0;
}

static volatile sig_atomic_t signal_count;
static int report_fd;
static pid_t child_pid;

static void usr1_handler(int sig)
{
  (void)sig;
  int saved_errno = errno;
  signal_count++;
  char byte = 'H';
  if (write(report_fd, &byte, 1) != 1)
    _exit(2);
  errno = saved_errno;
}

static void timeout_handler(int sig)
{
  (void)sig;
  if (child_pid > 0)
    kill(child_pid, SIGKILL);
  _exit(124);
}

static char receive(int fd)
{
  struct pollfd pfd = { .fd = fd, .events = POLLIN };
  assert(poll(&pfd, 1, 5000) == 1);
  char byte;
  assert(read(fd, &byte, 1) == 1);
  return byte;
}

static void integration_test(void)
{
  int commands[2], reports[2];
  assert(pipe(commands) == 0 && pipe(reports) == 0);
  struct sigaction timeout = { .sa_handler = timeout_handler };
  sigemptyset(&timeout.sa_mask);
  assert(sigaction(SIGALRM, &timeout, NULL) == 0);
  alarm(15);
  child_pid = fork();
  assert(child_pid >= 0);
  if (child_pid == 0)
  {
    close(commands[1]);
    close(reports[0]);
    report_fd = reports[1];
    struct sigaction action = { .sa_handler = usr1_handler, .sa_flags = SA_RESTART };
    sigemptyset(&action.sa_mask);
    assert(sigaction(SIGUSR1, &action, NULL) == 0);
    assert(write(report_fd, "R", 1) == 1);
    char command;
    ssize_t result;
    do { result = read(commands[0], &command, 1); } while (result < 0 && errno == EINTR);
    assert(result == 1 && command == 'C');
    assert(write(report_fd, "C", 1) == 1);
    _exit(signal_count == 1 ? 0 : 3);
  }
  close(commands[0]);
  close(reports[1]);
  assert(receive(reports[0]) == 'R');
  synchronized_signal = 1;
  InjectorContext ctx = {0};
  assert(attachToProcess(&ctx, child_pid) == 0);
  assert(observed_usr1_stop == 1 && forwarded_usr1 == 1);
  assert(ctx.attached && ctx.pending_signal == 0);
  assert(detachFromProcess(&ctx) == 0);
  assert(receive(reports[0]) == 'H');
  assert(write(commands[1], "C", 1) == 1);
  /* A duplicate handler notification would appear instead of this ack. */
  assert(receive(reports[0]) == 'C');
  int status;
  assert(waitpid(child_pid, &status, 0) == child_pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  alarm(0);
  close(commands[1]);
  close(reports[0]);
}

int main(void)
{
  unit_tests();
  integration_test();
  puts("Attach unit and synchronized SIGUSR1 regression tests passed");
  return 0;
}

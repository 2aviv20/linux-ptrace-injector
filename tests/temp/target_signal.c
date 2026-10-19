/*
 * Signal-handling target.
 *
 * Installs a SIGUSR1 handler, then blocks on stdin. Used to verify that
 * signals delivered around the attach/detach window are preserved: a SIGUSR1
 * the harness sends must still reach the handler (not be swallowed by the
 * injector), and the count is reported on exit.
 *
 * Scenario: signal delivery during attachment. The handler uses only
 * async-signal-safe operations (a volatile counter + write()).
 *
 * The read loop retries on EINTR so a delivered signal does not end the
 * program early; it ends only on real input or EOF.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "harness.h"

static volatile sig_atomic_t g_sigusr1_count = 0;

static void on_sigusr1(int sig)
{
  (void)sig;
  g_sigusr1_count++;
  /* async-signal-safe: raw write, no stdio */
  const char msg[] = "GOT_SIGUSR1\n";
  (void)!write(STDOUT_FILENO, msg, sizeof(msg) - 1);
}

int main(void)
{
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_sigusr1;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART; /* let read() resume automatically after the handler */
  if (sigaction(SIGUSR1, &sa, NULL) != 0)
  {
    perror("sigaction");
    return 1;
  }

  announce_ready();

  char buf[128];
  ssize_t n;
  while ((n = read(STDIN_FILENO, buf, sizeof(buf))) < 0 && errno == EINTR)
    continue;

  printf("SIGCOUNT:%d\n", (int)g_sigusr1_count);
  printf("DONE\n");
  fflush(stdout);
  return 0;
}

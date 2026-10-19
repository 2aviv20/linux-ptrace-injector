/*
 * CPU-bound target (NOT blocked in a syscall).
 *
 * Spins in a userspace loop instead of sleeping in read(). When the harness
 * attaches, the thread is stopped mid-instruction rather than inside a
 * syscall, which exercises a different path than the blocked-in-read targets
 * (no syscall-restart to suppress). SIGTERM ends the loop cleanly so the
 * harness can stop it on demand with a timeout.
 *
 * Scenario: attach to a running (non-syscall) target; confirm it keeps
 * computing and exits cleanly after injection.
 */
#include <signal.h>
#include <stdio.h>
#include "harness.h"

static volatile sig_atomic_t g_stop = 0;

static void on_term(int sig)
{
  (void)sig;
  g_stop = 1;
}

int main(void)
{
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);

  announce_ready();

  /* Busy userspace work; volatile sink prevents the loop being optimized out. */
  volatile unsigned long sink = 0;
  unsigned long iterations = 0;
  while (!g_stop)
  {
    sink += (iterations * 2654435761UL) ^ (sink >> 3);
    iterations++;
  }

  printf("ITER:%lu\n", iterations);
  printf("DONE\n");
  fflush(stdout);
  return 0;
}

/*
 * Short-lived target that exits on its own.
 *
 * Prints READY, waits a configurable number of milliseconds, then exits with a
 * configurable status. Used to exercise the injector's handling of a target
 * that exits around the injection window: attach racing a dying process, and
 * the "target exited while executing payload/dlopen" paths.
 *
 * Usage: target_exit [sleep_ms] [exit_code]   (defaults: 200 ms, 0)
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "harness.h"

int main(int argc, char **argv)
{
  long sleep_ms = (argc > 1) ? strtol(argv[1], NULL, 10) : 200;
  int exit_code = (argc > 2) ? (int)strtol(argv[2], NULL, 10) : 0;
  if (sleep_ms < 0)
    sleep_ms = 0;

  announce_ready();

  struct timespec ts = {sleep_ms / 1000, (sleep_ms % 1000) * 1000000L};
  nanosleep(&ts, NULL);

  printf("EXIT:%d\n", exit_code);
  fflush(stdout);
  return exit_code;
}

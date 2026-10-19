/*
 * Shared helpers for injector test-target programs.
 *
 * Every target follows the same contract so a test harness can drive it
 * deterministically:
 *
 *   1. Print "PID:<pid>\n"   so the harness learns the PID to inject into.
 *   2. Print "READY\n"       and flush, immediately before entering a known
 *                            blocking/looping state. The harness waits for
 *                            this line (with a timeout) before attaching, so
 *                            injection always happens from a predictable state.
 *
 * Keeping the contract in one place means the targets stay as small and
 * readable as example.c.
 */
#ifndef INJECTOR_TEST_HARNESS_H
#define INJECTOR_TEST_HARNESS_H

#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

/* Announce the PID and the READY marker, flushing so the harness sees them
 * even though stdout may be a pipe (fully buffered). */
static inline void announce_ready(void)
{
  printf("PID:%ld\n", (long)getpid());
  printf("READY\n");
  fflush(stdout);
}

#endif /* INJECTOR_TEST_HARNESS_H */

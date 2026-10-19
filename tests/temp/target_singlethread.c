/*
 * Single-threaded target blocked in a read() syscall.
 *
 * Mirrors example.c but with the test contract (PID/READY markers). It blocks
 * on stdin, so when the harness attaches the thread is deterministically
 * stopped inside read() -- exactly the state the injector's syscall-restart
 * handling (orig_rax = -1) must cope with.
 *
 * Scenario: baseline successful injection, restored execution, continued
 * operation. After injection the harness sends a line; the target should read
 * it, print DONE, and exit 0 -- proving its original execution survived.
 */
#include <stdio.h>
#include <string.h>
#include "harness.h"

int main(void)
{
  char line[128];

  announce_ready();

  if (fgets(line, sizeof(line), stdin) == NULL)
  {
    printf("DONE:EOF\n");
    return 0;
  }

  line[strcspn(line, "\n")] = '\0';
  printf("DONE:%s\n", line);
  fflush(stdout);
  return 0;
}

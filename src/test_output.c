#include "test_output.h"

#include <stdio.h>

int g_test_output = 0;

void reportTestResult(const char *stage, enum TestResult result)
{
  if (!g_test_output)
    return;

  const char *text;
  switch (result)
  {
  case TEST_RESULT_PASS:
    text = "PASS";
    break;
  case TEST_RESULT_FAIL:
    text = "FAIL";
    break;
  case TEST_RESULT_SKIP:
    text = "SKIP";
    break;
  default:
    text = "FAIL";
    break;
  }

  /* Flush so these lines interleave predictably with stderr diagnostics and
   * reach the runner promptly even when stdout is a pipe. */
  printf("TEST:%s:%s\n", stage, text);
  fflush(stdout);
}

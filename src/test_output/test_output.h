#ifndef TEST_OUTPUT_H
#define TEST_OUTPUT_H

#include <stdio.h> /* fprintf, NULL -- used by the STEP macros below */

/*
 * Machine-readable stage reporting for an external test runner.
 *
 * Enabled by the --test-output CLI flag. When enabled, each instrumented stage
 * emits exactly one stable line on stdout:
 *
 *     TEST:<STAGE>:<RESULT>
 *
 * where RESULT is PASS, FAIL or SKIP. The format is intentionally fixed (no
 * addresses, timestamps or trailing text) so it can be parsed reliably. When
 * disabled (the default), nothing is printed and normal output is unchanged.
 */

/* Runtime flag, enabled by --test-output. Independent of g_debug. */
extern int g_test_output;

enum TestResult
{
  TEST_RESULT_PASS,
  TEST_RESULT_FAIL,
  TEST_RESULT_SKIP
};

/* Emit "TEST:<stage>:<PASS|FAIL|SKIP>" when g_test_output is set; otherwise a
 * no-op. Each stage should be reported at most once per run. */
void reportTestResult(const char *stage, enum TestResult result);

/*
 * Run one injection step and handle its reporting. For use *inside* a function
 * that has a `cleanup:` label (both injectors do); on failure the macro jumps
 * there. `expr` is the step's call, non-zero meaning failure. `msg` is a plain
 * error string printed to stderr on failure, or NULL for none.
 *
 *   STEP      - report FAIL + goto cleanup on failure; report PASS on success.
 *   STEP_FAIL - same failure handling, but reports no PASS (the PASS belongs to
 *               a later step sharing the same stage label, e.g. SET_REGISTERS).
 */
#define STEP(label, expr, msg)                              \
  do                                                        \
  {                                                         \
    if ((expr) != 0)                                        \
    {                                                       \
      reportTestResult((label), TEST_RESULT_FAIL);          \
      if ((msg) != NULL)                                    \
      {                                                     \
        fputs((msg), stderr);                               \
        fputc('\n', stderr);                                \
      }                                                     \
      goto cleanup;                                         \
    }                                                       \
    reportTestResult((label), TEST_RESULT_PASS);            \
  } while (0)

#define STEP_FAIL(label, expr, msg)                         \
  do                                                        \
  {                                                         \
    if ((expr) != 0)                                        \
    {                                                       \
      reportTestResult((label), TEST_RESULT_FAIL);          \
      if ((msg) != NULL)                                    \
      {                                                     \
        fputs((msg), stderr);                               \
        fputc('\n', stderr);                                \
      }                                                     \
      goto cleanup;                                         \
    }                                                       \
  } while (0)

#endif /* TEST_OUTPUT_H */

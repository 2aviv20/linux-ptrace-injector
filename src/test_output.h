#ifndef TEST_OUTPUT_H
#define TEST_OUTPUT_H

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

#endif /* TEST_OUTPUT_H */

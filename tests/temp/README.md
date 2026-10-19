# Tests

Run `make test` on Linux with GCC (or through WSL).

## Target programs (integration fixtures)

Controlled targets to inject into, in the spirit of `example.c`. Build them all
with `make test-targets` (each `tests/target_*.c` → `bin/<name>`).

Every target follows one contract (see `harness.h`): it prints `PID:<pid>` and
then `READY` (flushed) immediately before entering its known state, so a harness
can read the PID, wait for `READY` with a timeout, and attach from a predictable
point. Each exits `0` on clean completion.

| Program                 | State when attached        | Scenario it covers                                              |
| ----------------------- | -------------------------- | --------------------------------------------------------------- |
| `target_singlethread`   | blocked in `read()` stdin  | Baseline success; restored execution; continued operation.      |
| `target_multithread [n]`| main in `read()`, workers spinning | Attaching to a multithreaded process; other threads keep running and detach cleanly. |
| `target_signal`         | blocked in `read()` stdin  | Signal delivery preserved across attach (SIGUSR1 handler count). |
| `target_cpuloop`        | spinning in userspace      | Attach to a target **not** in a syscall; stop on SIGTERM.        |
| `target_exit [ms] [code]`| sleeps, then exits        | Target exiting around the injection window.                     |

Coordination notes for a harness: hold the target's stdin open (e.g. a FIFO) so
the blocked targets stay blocked during the injection window; feed a line to let
them finish. Use timeouts on every wait so a hang fails loudly instead of
stalling. Observable checks (not just exit code): the expected payload effect,
that the target continued and exited `0`, `SIGCOUNT` for signal preservation,
and per-thread `ITER[...]` counts for the multithreaded case.

## Unit test (`make test`)


The unit tests cover all six stop reasons, signal forwarding, pending-signal
retention after failed restart/detach, clearing after success, and successive
signal-delivery stops. Expected error messages come from the failure tests.

The integration test forks a target that installs a SIGUSR1 handler and reports
readiness through a pipe. A test-only ptrace linker wrapper sends SIGUSR1 after
the real PTRACE_SEIZE, then uses waitid(WSTOPPED | WNOWAIT) to confirm the
signal-delivery stop before allowing attachment to proceed. The production
waitpid must observe that stop and forward SIGUSR1 exactly once.

After detach, the handler reports its invocation through the pipe. The target
then acknowledges a command and exits successfully only if its handler count is
exactly one. Pipe reads have five-second poll deadlines, and a fifteen-second
alarm bounds the entire regression and kills the child on timeout. No sleeps
are used to reproduce the race.

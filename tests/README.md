Run `make test` on Linux with GCC (or through WSL).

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

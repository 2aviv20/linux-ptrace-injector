# Linux Ptrace Injector

**Linux process injection research in C — `ptrace` · x86-64 · AArch64 (experimental)**

![Linux Ptrace Injection workflow](images/Neon%20Linux%20Ptrace%20Injection%20Workflow.png)

A research project exploring how to execute code inside an **already-running Linux process** without modifying its executable on disk.

I implemented two injection paths:

- **Raw shellcode:** allocate memory in the target, write machine code, and execute it in a traced thread.
- **Shared object (`.so`):** construct a remote call to `dlopen()` so the target loads a library itself.

The main challenge is not writing bytes to another process. It is controlling execution: preserving register state, invoking remote syscalls, respecting CPU calling conventions, detecting completion, and recovering from failures.

> **Status:** x86-64 implementation with controlled test targets; AArch64 port is experimental. This is a research prototype, not a production-ready or universally safe injector.

## Technical Research

The research writeups focus on implementation decisions, failures encountered, architecture-specific behavior, and remaining limitations.

| Writeup | Focus |
|---|---|
| **[01 — Injecting and Executing Shellcode](research/01-shellcode-injection.md)** | Remote syscalls, memory writes, interrupted syscall handling, CPU registers, and breakpoint-based synchronization |
| **[02 — Calling `dlopen()` in a Remote Process](research/02-shared-object-injection.md)** | ASLR, libc symbol offsets, remote function calls, ABI compliance, and synthetic return addresses |
| **[03 — Porting from x86-64 to AArch64](research/03-porting-to-aarch64.md)** | Debugging misaligned instructions and breakpoints, cross-architecture payloads, and instruction-cache coherency |

### Selected engineering challenges

**Finding a syscall instruction in the target.** The injector scans executable mappings from `/proc/<pid>/maps` and reads candidate instructions with `PTRACE_PEEKTEXT`. This provides an entry point for invoking remote `mmap()` without resolving a remote libc allocation function.

**Redirecting a thread stopped in a syscall.** A blocked system call may be restarted when tracing resumes. The injector adjusts architecture-specific syscall state before redirecting execution.

**Building a remote call frame.** The shellcode and `dlopen()` paths prepare argument registers, an ABI-compatible stack, and a return destination. On x86-64 the return address is written onto the stack; on AArch64 the link register is used.

**Knowing when execution finished.** Instead of single-stepping through an entire payload, the injector resumes it with `PTRACE_CONT`. An independently planted software breakpoint receives control when the payload or `dlopen()` returns; the tracer checks the resulting instruction pointer.

**Porting to AArch64.** The port revealed invalid unaligned `svc` matches and a misaligned `dlopen()` return breakpoint. Instruction-cache coherency for remotely written executable code remains an open issue.

## Architecture

```text
                         CLI / input parsing
                                 |
                    +------------+------------+
                    |                         |
             Shellcode injector       Shared-object injector
                    |                         |
                    |                  Remote dlopen resolver
                    |                         |
                    +------------+------------+
                                 |
                            Injector core
                  ptrace · remote mmap/munmap
                     process_vm_writev
                                 |
                       CPU architecture layer
                        x86-64  |  AArch64
                                 |
                     Traced Linux target process
```

Both injection modes follow the same general workflow:

```text
Attach and stop target thread
           |
Save registers and locate a syscall instruction
           |
Allocate memory in target using remote mmap
           |
Write payload or .so pathname + return breakpoint
           |
Prepare remote call; handle syscall-restart state
           |
Resume with PTRACE_CONT
           |
Wait for SIGTRAP and verify the return breakpoint
           |
Attempt register restoration, munmap, and detach
```

The shared-object mode additionally resolves the remote `dlopen()` address using the local symbol's offset within its containing library and a corresponding target mapping. This requires compatible library layouts.

## Features

| Capability | Implementation |
|---|---|
| Shellcode execution | Raw architecture-compatible payload in remote executable memory |
| Shared-object loading | Remote `dlopen(path, RTLD_NOW)` |
| Process control | `PTRACE_SEIZE`, `PTRACE_INTERRUPT`, register reads/writes |
| Remote memory | `mmap`/`munmap` through target syscalls; `process_vm_writev` |
| Completion detection | `int3` on x86-64; `brk` on AArch64 |
| CPU abstraction | Separate x86-64 and AArch64 register/ABI implementations |
| Tests | Controlled targets for threads, fork, signals, libc variants, and expected failures |

## Build and Usage

### Requirements

- Linux on x86-64, or an AArch64 Linux environment for the experimental port
- GCC and GNU Make
- NASM for the x86-64 sample shellcode
- GNU assembler and `objcopy` for the AArch64 sample shellcode
- Python 3 for the integration-test runner
- Permission to trace the selected target (`ptrace` restrictions vary by environment)

Build the injector and sample payloads:

```bash
make all
```

Build the controlled test targets:

```bash
make test-build
```

### Quick demo (controlled target)

Run commands from the repository root. These steps describe the intended local test workflow; they have not been rerun as part of this README update.

In one terminal, start the test process:

```bash
./bin/target_single_thread
```

It prints its PID and waits for input. In a second terminal, inject the sample shellcode:

```bash
./bin/injector --shellcode ./bin/payload.bin <PID>
```

Or load the example shared object:

```bash
./bin/injector --shared-object ./bin/sharedObject.so <PID>
```

Replace `<PID>` with the PID printed by the test target. The sample payload and sample library attempt to read `./bin/flag.txt` relative to the **target process's working directory**.

Diagnostic output can be enabled with `-debug`:

```bash
./bin/injector --shellcode ./bin/payload.bin <PID> -debug
```

For additional options and troubleshooting:

- [Shellcode usage guide](doc/shellcode-usage.md)
- [Shared-object usage guide](doc/shared-object-usage.md)

## Testing and Validation

The test harness invokes the injector against controlled processes and checks stage results, exit status, and target liveness.

```bash
make test
```

The runner can also select a target and injection mode:

```bash
python3 tests/run_tests.py --target glibc-dynamic --mode shellcode
```

The suite includes targets for single/multithreaded processes, `fork()`, signals, glibc/musl configurations, and expected failure cases. Some libc combinations are **expected to reject shared-object injection** with the current remote symbol resolver; an expected injection failure can count as a successful test case.

**Verified scope:** During repository extraction, the x86-64 injector and test targets built on Ubuntu 22.04 under WSL. That build check did not establish a complete passing runtime integration suite. Earlier AArch64 development notes report remote `mmap()` passing on an Apple M1 Linux container; end-to-end AArch64 shellcode and `dlopen()` paths still require regression testing.

See [libc compatibility and expected outcomes](doc/libc-compatibility.md) for the compatibility matrix.

### Validation Results — Linux x86-64

The integration suite was executed using `make test`.

**Results: 20 of 22 tests passed, with 2 unexpected failures and 0 skipped tests.**

| Scenario | Shellcode | Shared Object |
|---|---|---|
| Single-threaded process | PASS | PASS |
| Multithreaded process | PASS | PASS |
| Forking process | PASS | PASS |
| Signal-handling process | PASS | PASS |
| glibc dynamic | PASS | PASS |
| glibc static | PASS | Expected FAIL |
| musl dynamic | PASS | Expected FAIL |
| musl static | PASS | Expected FAIL |
| Invalid payload | Expected FAIL | Expected FAIL |
| Signal stress | **FAIL** | **FAIL** |

The expected failures confirm that unsupported libc configurations and invalid payloads are rejected rather than reported as successful injections.

**Known failure — Signal Stress**

Both injection modes failed during `REMOTE_MMAP` against a signal-stress target. The injector encountered an unexpected tracee stop following the remote syscall attempt. The target remained alive in both cases.

This issue remains under investigation and highlights the limitations of the current signal-handling and remote-syscall synchronization mechanisms.

The suite exited with a non-zero status because these two failures were unexpected.

## Limitations

- The injector controls a selected thread; it does not coordinate every thread in a multithreaded target.
- Unexpected signals, payload faults, and partial failures are not fully recoverable.
- Register restoration does not undo arbitrary memory modifications or stack writes.
- The x86-64 synthetic return address overwrites bytes on the target's stack without independently restoring those bytes.
- Shared-object symbol resolution relies on compatible local/remote library layouts and is not portable to every libc or statically linked target.
- AArch64 execution remains experimental, particularly where instruction-cache maintenance is required.
- A successfully loaded shared object can remain mapped and produce side effects after the injector detaches.

## Repository Layout

```text
src/           Injector core, injection modes, symbol resolver, CPU-specific code
payloads/      x86-64 and AArch64 sample shellcode; example shared object
tests/         Controlled test programs and integration runner
research/      Technical writeups and AArch64 port findings
doc/           Usage guides, libc compatibility, ARM64 container setup
Makefile       Builds injector, payloads, and test targets
```

## Documentation

- [Shellcode usage](doc/shellcode-usage.md)
- [Shared-object usage](doc/shared-object-usage.md)
- [libc compatibility](doc/libc-compatibility.md)
- [AArch64 development container](doc/docker-environment.md)
- [Integration test harness](tests/run_tests.py)

## References

- [Linux `ptrace(2)`](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [Linux `process_vm_readv(2)` / `process_vm_writev(2)`](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
- [Linux `dlopen(3)`](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [Akamai — The Definitive Guide to Linux Process Injection](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection)

---

*For Linux internals research and authorized experimentation on controlled processes only.*

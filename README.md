# Linux Ptrace Injector

**Linux Process Injection Research — C · Linux Internals · ptrace · x86-64 · AArch64**

A research-oriented process injection tool written in C, exploring how to execute code inside an existing Linux process using the `ptrace` interface.

The project implements two injection techniques:

- **Shellcode Injection** — Execute raw machine code inside a running process.
- **Shared Object Injection** — Load a shared library (`.so`) by invoking `dlopen()` inside the target process.

The main research focus is understanding process execution, virtual memory, CPU registers, system calls, calling conventions, and execution-state restoration.

Originally developed for Linux x86-64, the project was later extended with experimental AArch64 support.

---

## Technical Research

Two technical writeups document the implementation, engineering challenges, and findings.

### 1. [Executing Shellcode in a Running Linux Process](research/01-shellcode-injection.md)

Explores how to redirect execution inside an existing Linux process.

**Research topics:**
- Process attachment and signal handling using `ptrace`
- Finding executable syscall instructions without relying on libc symbols
- Allocating and writing remote executable memory
- Manipulating CPU registers and handling interrupted syscalls
- Synchronizing execution using software breakpoints
- Restoring execution state after payload completion

### 2. [Calling dlopen in a Remote Linux Process](research/02-shared-object-injection.md)

Explores remote function invocation and dynamic library loading.

**Research topics:**
- Resolving remote symbols under ASLR
- Understanding ELF memory mappings and libc offsets
- Constructing architecture-specific remote function calls
- Stack alignment and CPU calling conventions
- Executing `dlopen()` in the target process
- Detecting function return using breakpoint-based synchronization

---

## Features

| Capability | Description |
|---|---|
| Shellcode Injection | Execute raw machine code in a running process |
| Shared Object Injection | Load shared libraries through a remote `dlopen()` call |
| Remote Memory Management | Execute remote `mmap()` / `munmap()` operations |
| Memory Writing | Write data into another process using `process_vm_writev()` |
| Register Manipulation | Read, modify, and restore CPU registers |
| Execution Synchronization | Detect completion using software breakpoints |
| Architecture Abstraction | Architecture-specific implementations for x86-64 and AArch64 |
| Integration Tests | Controlled target programs for testing different process configurations |

## Architecture

```text
                  Linux Ptrace Injector
                           |
                    CLI / Arguments
                           |
               +-----------+-----------+
               |                       |
        Shellcode Injector      Shared Object Injector
               |                       |
               |                Remote Symbol Resolver
               |                       |
               +-----------+-----------+
                           |
                     Injector Core
                  ptrace / mmap / I/O
                           |
                    Architecture Layer
                     /           \
                  x86-64        AArch64
                           |
                      Linux Kernel
                           |
                      Target Process
```

### Execution flow

Both injection techniques share the same underlying approach:

```text
Attach to Target
       |
       v
Save CPU Registers
       |
       v
Find Syscall Instruction
       |
       v
Remote Memory Allocation
       |
       v
Write Payload / Library Path
       |
       v
Prepare Remote Execution
       |
       v
Resume Target
       |
       v
Detect Return Breakpoint
       |
       v
Restore Registers
       |
       v
Cleanup and Detach
```

Execution-state restoration is best-effort. Unexpected failures, signals, or payload behavior may leave the target in an inconsistent state.

## Project Structure

```text
src/
├── main.c
├── cpu_architecture/
├── injector_impl/
├── shellcode_injector/
├── shared_object_injector/
├── remote_symbols/
├── input_from_user/
└── test_output/

payloads/       Example assembly payloads and shared library
tests/          Integration tests and controlled target programs
doc/            Implementation and architecture research notes
```

## Build

### Requirements

- Linux
- GCC and GNU Make
- NASM for x86-64 example payloads
- GNU assembler and `objcopy` for AArch64 payloads
- Python 3 for integration tests
- Appropriate `ptrace` permissions

Build the injector and example payloads:

```bash
make all
```

Build the test targets:

```bash
make test-build
```

Generated binaries are placed in `bin/`.

### Usage

Shellcode injection:

```bash
./bin/injector --shellcode ./bin/payload.bin <PID>
```

Shared object injection:

```bash
./bin/injector --shared-object ./bin/sharedObject.so <PID>
```

Enable additional diagnostic output:

```bash
./bin/injector --shellcode ./bin/payload.bin <PID> -debug
```

Use only controlled processes that you own or are explicitly authorized to test.

## Testing

The repository includes an integration-test harness with controlled target programs covering:

- Single-threaded and multithreaded processes
- Process creation through `fork()`
- Signal delivery and signal stress
- glibc dynamic and static linking
- musl compatibility scenarios
- Expected injection failures

Run the test suite:

```bash
make test
```

**Validation status:** The x86-64 injector and test targets were built successfully on Ubuntu 22.04 under WSL during repository extraction. A complete runtime integration-test pass was not verified as part of that migration.

The AArch64 implementation has undergone partial development testing, with additional runtime verification still required.

## Technical Challenges & Findings

Some of the most interesting engineering challenges encountered during development:

**Remote syscalls without libc dependencies**

Rather than invoking a remote libc allocation function, the injector locates executable syscall instructions inside the target's mapped memory and uses CPU register manipulation to execute remote system calls.

**Interrupted system calls**

A process stopped during a blocking syscall may restart that syscall when resumed. Redirecting execution therefore requires handling the architecture-specific syscall-restart state.

**Remote function calls and ABI compliance**

Calling `dlopen()` remotely requires preparing valid argument registers, stack alignment, and return control according to the target architecture's calling convention.

**Breakpoint-based synchronization**

Instead of assuming how long execution takes, the injector waits for a software breakpoint at an expected return address.

**AArch64 porting**

Porting the implementation exposed differences in instruction alignment, system-call conventions, register access, return addresses, and instruction-cache behavior.

Further details are documented in the technical writeups and [AArch64 porting notes](doc/arm64_port_writeup.md).

## Known Limitations

This is an experimental research tool, not a production-ready injection framework.

- Full process-wide thread coordination is not implemented.
- Some error paths do not guarantee complete execution-state restoration.
- Shared-object injection assumes compatible runtime-library layouts.
- Linux security policies may restrict tracing.
- AArch64 shellcode execution has an unresolved instruction-cache coherency limitation.
- The implementation does not automatically undo side effects caused by executed code or loaded libraries.

## Additional Documentation

- [Shellcode Implementation Notes](doc/README-shellcode.md)
- [Shared Object Implementation Notes](doc/README-shared-object.md)
- [AArch64 Porting Research](doc/arm64_port_writeup.md)
- [Shared Object Return Trap](doc/shared_object_return_trap.md)
- [glibc / musl Compatibility Notes](doc/test_glibc_musl_writeup.md)
- [Integration Tests](tests/run_tests.py)

## References

- [Linux ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [Linux process_vm_readv / process_vm_writev(2)](https://man7.org/linux/man-pages/man2/process_vm_readv.2.html)
- [Linux dlopen(3)](https://man7.org/linux/man-pages/man3/dlopen.3.html)
- [Akamai — The Definitive Guide to Linux Process Injection](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection)

---

*Developed for educational purposes, Linux internals research, and authorized security experimentation.*
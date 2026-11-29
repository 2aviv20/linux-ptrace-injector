# Linux ptrace injector

This C project investigates how a Linux tracer manages thread state, signals and architecture-specific registers. It includes two research paths: shellcode injection and shared-object injection. The project records what happens when those paths encounter different CPU architectures, libc implementations and thread states.

## Source and research notes

| Directory | Contents |
| --- | --- |
| `src/` | Command-line entry point, tracing implementation, CPU-specific code, symbol handling, and the two injection modes |
| `payloads/` | Sample assembly for x86-64 and AArch64, a sample shared library, and a plain-text test fixture |
| `tests/` | Python integration harness and six C target sources for thread, fork, signal and libc cases |
| `doc/` | Design notes, compatibility observations and ARM64 port history |

The [shellcode notes](doc/README-shellcode.md) and [shared-object notes](doc/README-shared-object.md) document the original designs. The [ARM64 port report](doc/arm64_port_writeup.md) distinguishes confirmed results from changes awaiting an on-device retest and records an instruction-cache limitation. The [libc report](doc/test_glibc_musl_writeup.md) records earlier compatibility observations. The [development notes](improvments.md) include proposed work.

## Build and validation

The root Makefile expects Linux, GCC and GNU Make. The x86-64 assembly source uses NASM. The AArch64 source uses GNU assembler and objcopy. Python 3 drives the integration harness. Optional musl targets require musl-gcc.

From the repository root, `make all` builds the project and `make test-build` builds the controlled target programs. Both write to `bin/`. The [container notes](doc/README-docker.md) describe the ARM64 development environment. Runtime integration tests require a dedicated, authorized tracing environment. The plain-text fixture in this extraction is synthetic. The sample opens it relative to the target process's working directory.

## Reference

The original project cites Akamai's [guide to Linux process injection](https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection).

## Migration build check

On x86-64 Ubuntu 22.04 under WSL, the default build and the controlled-target build both completed. The latter produced dynamic and static targets for glibc and musl. GCC reported warnings in the sample library and two target programs. ARM64 builds and runtime integration tests were outside this check.

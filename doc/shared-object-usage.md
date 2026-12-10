# libc Compatibility — Shellcode vs. Shared-Object Injection

This document describes the expected behavior of the Linux `ptrace` injector against targets built with **glibc** or **musl**, using either **dynamic** or **static** linking.

The goal is to identify which parts of the injector depend on the target's C library and dynamic loader, and to distinguish *expected compatibility* from *observed test results*.

> **Validation status:** The expectations below are defined in the repository's integration-test harness. They are **not** a record of a newly executed or fully verified test matrix. The extracted x86-64 project and test targets were built on Ubuntu 22.04 under WSL, but a complete runtime integration-test pass has not been established by that build check.

## 1. Why libc Matters

The project has two execution paths with different dependencies:

- **Shellcode injection:** The injector uses `ptrace` to redirect execution, locates a `syscall` instruction in the target, allocates memory through a remote system call, and executes architecture-compatible machine code. The sample payload invokes Linux system calls directly. It does not need to resolve the target's `dlopen()`.
- **Shared-object injection:** The injector additionally needs to find and call `dlopen()` **inside the target**. Its current resolver obtains the local `dlopen` address with `dlsym()`, identifies its containing library with `dladdr()`, computes an offset relative to that library's base, and applies the offset to the corresponding mapping in `/proc/<pid>/maps`.

The second method assumes the injector and target use **compatible copies of the same library**. Matching a path or filename does not guarantee that the symbol offsets match.

## 2. Expected Compatibility Matrix

| Target configuration | Shellcode injection | Shared-object injection | Reason |
|---|---|---|---|
| glibc, dynamically linked | Expected PASS | Expected PASS | A compatible dynamically mapped glibc library can provide the expected remote `dlopen` address. |
| glibc, statically linked | Expected PASS | Expected FAIL | The resolver generally cannot find the required separately mapped libc in the target. |
| musl, dynamically linked | Expected PASS | Expected FAIL | The current resolver uses the injector's local library and symbol offset, which generally do not match musl's implementation and layout. |
| musl, statically linked | Expected PASS | Expected FAIL | The required compatible dynamically mapped library is generally absent. |

**These are configured expectations, not observed PASS/FAIL results.** They are explicitly recorded under `TARGETS` in [`tests/run_tests.py`](../tests/run_tests.py).

The matrix is conditional: even the shellcode path requires compatible machine code, working ptrace permissions, a suitable executable syscall instruction, and successful execution-state handling. A dynamically linked glibc target is not guaranteed to succeed in every environment.

## 3. Building the Test Targets

All four variants use the same source:

[`tests/target_libc.c`](../tests/target_libc.c)

It prints its PID and then sleeps in a loop, providing a controlled process for injection tests.

From the repository root:

```bash
make all
make libc-targets
```

The current `Makefile` produces:

| Target | Output |
|---|---|
| glibc dynamic | `bin/target_glibc_dynamic` |
| glibc static | `bin/target_glibc_static` |
| musl dynamic | `bin/target_musl_dynamic` |
| musl static | `bin/target_musl_static` |

The build rules are equivalent to:

```bash
gcc -o bin/target_glibc_dynamic tests/target_libc.c
gcc -static -o bin/target_glibc_static tests/target_libc.c
musl-gcc -o bin/target_musl_dynamic tests/target_libc.c
musl-gcc -static -o bin/target_musl_static tests/target_libc.c
```

The actual `Makefile` adds project compiler flags. `musl-gcc` is optional: if unavailable, the musl targets are omitted from `make libc-targets` and `make test-build`. The integration runner reports a missing target as **SKIP**, not FAIL. A target that cannot start because its dynamic loader is missing can also be skipped.

## 4. What Each Configuration Tests

### Dynamically linked glibc

A dynamically linked glibc target normally maps a shared C library that can contain `dlopen()`.

The shared-object injector computes:

```text
local_symbol_offset = local_dlopen - local_library_base
remote_dlopen       = remote_library_base + local_symbol_offset
```

The resolver searches the target's `/proc/<pid>/maps` for the corresponding library, preferring an exact path match and otherwise considering a unique filename match.

**Expectation:** Both injection modes can succeed when the target uses a compatible library build and the remaining tracing conditions are satisfied.

### Statically linked glibc

A statically linked executable generally does not have a separate glibc shared-library mapping of the kind the current resolver expects.

The shellcode path does not directly depend on that mapping. The shared-object path, however, is expected to fail during remote symbol resolution.

**Expected failing stage:** `RESOLVE_DLOPEN`.

### Dynamically linked musl

A dynamically linked musl process uses a different libc and runtime linker from a typical glibc-based injector.

Although musl supports dynamic loading, that does not make the local glibc `dlopen` offset meaningful in a musl target. The current implementation does **not** resolve `dlopen` from the target's own ELF symbol tables.

**Expectation:** Shellcode injection may work; shared-object injection generally fails with the current resolver.

This is a limitation of the address-resolution strategy, not proof that shared-library injection into musl processes is inherently impossible.

### Statically linked musl

A statically linked musl process does not normally expose a compatible dynamically mapped libc for the current symbol-resolution method.

**Expectation:** Shellcode injection may work; shared-object injection is unsupported by the current approach.

## 5. Running the Integration Tests

Build and run the complete suite:

```bash
make test
```

Or, after building the injector and targets, select one configuration:

```bash
python3 tests/run_tests.py --target glibc-dynamic
python3 tests/run_tests.py --target glibc-static
python3 tests/run_tests.py --target musl-dynamic
python3 tests/run_tests.py --target musl-static
```

To test a single injection mode:

```bash
python3 tests/run_tests.py --target glibc-dynamic --mode shellcode
python3 tests/run_tests.py --target glibc-dynamic --mode shared-object
```

The runner starts a fresh target, invokes the injector with `--test-output`, parses `TEST:<STAGE>:<RESULT>` messages, checks the injector's exit status and target liveness, then cleans up the controlled process.

**Interpret the output carefully:**

- **Overall PASS:** The injector completed the test's required stages and exited successfully.
- **Overall FAIL:** An injection attempt failed or its checks were not satisfied.
- **SKIP:** The test could not run in the current environment.
- **Expected FAIL:** A failure is an *anticipated outcome* for that target/mode pair. If the observed result matches the expectation, the suite can count that case as a successful test of an unsupported configuration.

In other words, a suite-level success does **not** mean that shared-object injection succeeded against every libc variant.

The current runner checks process liveness and structured stages, but it does not independently prove that every intended effect of the sample payload or shared-library constructor occurred.

## 6. Recording Actual Results

Before publishing PASS/FAIL outcomes as measured findings, run the tests in a controlled Linux environment and capture their output.

| Target | Mode | Expected | Actual | Failure stage / evidence |
|---|---|---|---|---|
| glibc dynamic | Shellcode | PASS | Not verified | — |
| glibc dynamic | Shared object | PASS | Not verified | — |
| glibc static | Shellcode | PASS | Not verified | — |
| glibc static | Shared object | FAIL | Not verified | Likely `RESOLVE_DLOPEN` |
| musl dynamic | Shellcode | PASS | Not verified | — |
| musl dynamic | Shared object | FAIL | Not verified | Likely `RESOLVE_DLOPEN` |
| musl static | Shellcode | PASS | Not verified | — |
| musl static | Shared object | FAIL | Not verified | Likely `RESOLVE_DLOPEN` |

For reproducibility, record the kernel and architecture (`uname -a`), compiler versions, glibc/musl versions, ptrace configuration, exact test command, and the relevant stage output. Do not replace “Not verified” with “PASS” without an actual run.

## 7. Findings and Limitations

The central distinction is **runtime dependency**:

- Shellcode injection is comparatively independent of which libc the target uses, because it executes raw machine code and direct system calls.
- Shared-object injection depends on correctly resolving and invoking a function in the target's runtime environment. The current resolver is primarily suitable for processes using a compatible dynamically linked glibc library.

A future approach could inspect the target's own ELF mappings and dynamic symbols rather than assuming an offset from the injector's local library.

This is a compatibility study of an experimental research implementation, not a claim of universal support or a completed runtime validation matrix.

## Related Research

- [Shellcode Injection](../research/01-shellcode-injection.md)
- [Shared-Object Injection](../research/02-shared-object-injection.md)
- [AArch64 Porting](../research/03-porting-to-aarch64.md)
- [Integration Test Runner](../tests/run_tests.py)
- [Remote Symbol Resolver](../src/remote_symbols/remote_symbols.c)

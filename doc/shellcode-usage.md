# Shellcode Injection — Usage Guide

Inject a raw, architecture-matched machine-code payload into a running Linux process using `ptrace`. The injector prepares a function-like entry point, waits for the payload to return into a planted breakpoint, and attempts to restore the target's original register state.

> **Research tool.** Run only against processes you own or are authorized to test. This is not a production-safe injection or recovery mechanism.

For the design decisions, syscall-restart behavior, and execution-state research, see [Shellcode Injection Research](../research/01-shellcode-injection.md).

## Requirements

- Linux on x86-64; experimental support for AArch64.
- GCC, GNU Make, and Python 3 (for the test suite).
- NASM to assemble the x86-64 example payload; GNU `as` and `objcopy` for AArch64.
- Permission to trace the target under Linux's ptrace access checks, including any Yama, container, or other security restrictions.
- An architecture-compatible, position-independent payload that returns normally.

The injector and target must run on a compatible architecture. The sample payload is assembled for the architecture reported by `uname -m` during the build.

## Build

From the repository root:

```sh
make all
make test-build
```

`make all` builds the injector, example payload, example shared object, and sample data. `make test-build` builds the controlled target programs; it does **not** execute the tests.

| Artifact | Source | Purpose |
|---|---|---|
| `bin/injector` | `src/` and architecture modules | Injector CLI |
| `bin/payload.bin` | `payloads/payload_std_out_x86_64.asm` or `payloads/payload_std_out_arm64.s` | Architecture-specific example shellcode |
| `bin/target_single_thread` | `tests/target_single_thread.c` | Controlled test target that waits for input |
| `bin/flag.txt` | `payloads/flag.txt` | File read by the example payload |

To remove generated files, run `make clean`.

## Command-Line Usage

```text
./bin/injector --shellcode <payload_path> <pid> [rip_offset] [-debug] [--test-output]
```

- `--shellcode`: Selects raw shellcode injection; this is also the default mode if no mode flag is supplied.
- `<payload_path>`: Path to a flat machine-code binary.
- `<pid>`: Positive PID of the target process.
- `[rip_offset]`: Byte offset from the **start of the generated payload buffer**, including the prepended NOP prefix. Defaults to `0`.
- `-debug`: Enables additional register and memory diagnostics.
- `--test-output`: Emits machine-readable `TEST:<STAGE>:<RESULT>` lines for testing.

Alternatively, `./inject_shell.sh` prompts for a PID and runs the example payload with `--test-output` enabled.

## Controlled Demo

Build both the injector and its test target as shown above. Run the commands from the repository root, because the example payload opens `./bin/flag.txt` relative to the **target process's current working directory**.

Terminal 1:

```sh
./bin/target_single_thread
```

The target prints its PID and waits for a name to be entered.

Terminal 2, replacing `<PID>` with the value printed in Terminal 1:

```sh
./bin/injector --shellcode ./bin/payload.bin <PID>
```

**Expected behavior on a supported, permitted setup:** The injected payload attempts to open `./bin/flag.txt`, copy its contents to the target's standard output, close the file, and return. The injector then attempts to restore the saved registers, release its temporary mapping, and detach. You can enter a name in Terminal 1 to check whether the target continues.

These instructions describe the intended demonstration; a successful run has not been independently verified as part of this documentation update. Output and behavior depend on the target, permissions, architecture, and process state.

## Execution Overview

```text
Load payload and prepend architecture-specific NOP prefix
                          |
                          v
PTRACE_SEIZE / PTRACE_INTERRUPT; save target registers
                          |
                          v
Find a syscall instruction; use remote mmap to allocate memory
                          |
                          v
Write payload and a separate, aligned return breakpoint
                          |
                          v
Prepare a remote call frame with the breakpoint as return address
                          |
                          v
Suppress interrupted-syscall restart; set payload entry registers
                          |
                          v
PTRACE_CONT -- allow the payload to execute normally
                          |
                          v
Payload executes ret -> planted breakpoint -> SIGTRAP
                          |
                          v
Verify expected instruction pointer; restore registers
                          |
                          v
Attempt remote munmap and PTRACE_DETACH
```

**Important distinction:** `PTRACE_SINGLESTEP` is used when executing the remote memory-management syscall; the injector does **not** single-step through the entire shellcode payload. It uses `PTRACE_CONT` and a breakpoint-based return protocol instead.

### NOP Prefix and Entry Offset

`loadPayloadFile()` adds two `0x90` NOP bytes on x86-64, or one four-byte NOP instruction on AArch64. `rip_offset=0` starts at that prefix. If setting a custom offset, account for this prefix and the instruction-alignment requirements of the architecture. The current CLI does not fully validate arbitrary offsets.

### Return Protocol

The injector plants `int3` (x86-64) or `brk #0` (AArch64) **after** the payload in the temporary target mapping. `setupRemoteCall()` arranges for the payload's `ret` to transfer execution to that breakpoint: on x86-64 through a synthetic stack return address, and on AArch64 through the link register `x30`.

After `SIGTRAP`, the injector checks that the instruction pointer matches the architecture-specific address expected after its breakpoint. The sample payload returns with `ret` on both success and failure paths; it does **not** contain a terminating `int3` or `brk` instruction of its own.

## Writing a Compatible Payload

A custom payload should:

1. Be machine code for the target architecture and be suitable for execution at a dynamically allocated address.
2. Use a normal `ret` to reach the injector's planted return breakpoint. Do **not** rely on a terminal `int3` as the completion protocol.
3. Respect the calling convention sufficiently to preserve execution integrity, including stack balance and any callee-saved registers that matter to the resumed target.
4. Avoid unintended modifications to the target's memory, stack, file descriptors, or other persistent state. Register restoration does not reverse arbitrary side effects.
5. Account for the NOP prefix when supplying `rip_offset`.

For x86-64, a flat binary can be built with NASM:

```sh
nasm -f bin -o my_payload.bin my_payload.asm
./bin/injector --shellcode ./my_payload.bin <PID>
```

The included x86-64 example source is [`payloads/payload_std_out_x86_64.asm`](../payloads/payload_std_out_x86_64.asm). The AArch64 example is [`payloads/payload_std_out_arm64.s`](../payloads/payload_std_out_arm64.s).

## Testing

Run the existing integration-test harness with:

```sh
make test
```

This command cleans and rebuilds generated artifacts before executing `tests/run_tests.py`. It requires a compatible environment and sufficient tracing permissions. Having a test suite in the repository does not imply that every test passes on every kernel or architecture.

## Limitations and Troubleshooting

| Symptom | Possible cause or next check |
|---|---|
| `Failed to load payload file` | Check the payload path and read permissions. |
| `PTRACE_SEIZE` fails | Verify target ownership, ptrace restrictions, container configuration, and permissions. |
| Remote `mmap` fails | Check target state, syscall-instruction discovery, and tracing permissions. |
| Unexpected `SIGTRAP` address | The payload may not have returned to the planted breakpoint, or its call frame/stack was altered. |
| Target crashes or stops unexpectedly | Payload instructions, stack behavior, signals, or unsupported execution conditions may be responsible. |
| No sample file output | Verify the target's working directory, `./bin/flag.txt`, and the example payload's file-read path. |
| AArch64 payload fails intermittently | Instruction-cache coherency remains an open concern; see [AArch64 Porting Research](../research/03-porting-to-aarch64.md). |

The injector attaches to one thread, not every thread in a process. Cleanup and register restoration are best-effort: an error, unexpected signal, or payload side effect may leave the process in an inconsistent state. On x86-64, construction of the synthetic return frame also modifies bytes on the target stack that are not independently restored.

## Related Documentation

- [Shellcode Injection Research](../research/01-shellcode-injection.md)
- [Shared-Object Usage Guide](shared-object-usage.md)
- [AArch64 Porting Research](../research/03-porting-to-aarch64.md)
- [Integration Tests](../tests/run_tests.py)

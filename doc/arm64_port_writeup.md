# Porting the ptrace injector to arm64 (Apple M1 / AArch64 Linux)

The injector was originally x86-64 only. This write-up records what it took to make
the same ptrace-based injection work on arm64 (tested in a Debian container on an
Apple M1), the bugs hit along the way, and the differences between the two CPUs that
the code has to account for.

## Bugs found and fixed

### 1. Misaligned syscall gadget — shellcode & shared-object `REMOTE_MMAP`
`findSyscallInstruction` scanned executable memory **byte by byte** looking for the
syscall opcode. On x86-64 that is correct (variable-length instructions can start at
any byte). On arm64 it matched a stray `01 00 00 d4` (`svc #0`) byte pattern at a
**non-4-byte-aligned** address (observed `0x…d39`). Setting the program counter there
faults, because arm64 requires a 4-byte-aligned PC, so the single-step produced a fault
instead of a clean trap: *"Unexpected tracee state after mmap syscall."*

**Fix:** scan at the ISA's instruction alignment — `INSTRUCTION_ALIGNMENT` (1 on
x86-64, 4 on arm64) — starting from an aligned address and stepping by that amount.

### 2. Wrong-architecture payload — `EXECUTE_PAYLOAD`
`payload.bin` was x86-64 machine code (`mov eax, …`, `syscall`, `int3`). Run on the
arm64 CPU, those bytes are illegal instructions → SIGILL as soon as execution started.

**Fix:** wrote an AArch64 payload, `payloads/payload_std_out_arm64.s`:
- `svc #0` instead of `syscall`
- arm64 syscall numbers: `openat`=56, `read`=63, `write`=64, `close`=57
- arguments in `x0…`, syscall number in `x8`, result in `x0`
- ends with `brk #0` so the injector's `atBreakpoint()` detects completion

The x86 source was renamed to `payloads/payload_std_out_x86_64.asm`, and the Makefile
now assembles the **arch-matching** source based on `uname -m`:
- x86-64 → `nasm -f bin`
- arm64 → `as` + `objcopy -O binary --only-section=.text`

### 3. Misaligned dlopen return-trap — shared-object `REMOTE_DLOPEN`
The return breakpoint was placed immediately after the path string:
`trapAddress = remoteAddress + pathSize`. With a 31-byte path the trap landed at an
unaligned offset. `dlopen` ran fine and returned to that address (via the link
register `x30`), but fetching the `brk` there gave **SIGBUS / BUS_ADRALN**
(`signal=7, si_code=1`).

**Fix:** round the trap offset up to instruction alignment with `alignUp()`, and size
the remote mapping to include the aligned trap.

### 4. `realpath` used without `<stdlib.h>` (latent, any arch)
`shared_object_injector.c` called `realpath` without including `<stdlib.h>`, so it was
implicitly declared as returning `int` — which truncates the returned pointer on a
64-bit target.

**Fix:** added `#include <stdlib.h>` (and a cast to clear a `char*` vs `unsigned char*`
signedness warning).

### 5. Instruction-cache coherency — shellcode writes (OPEN — not yet fixed)
The payload is written with `process_vm_writev`, which does **not** perform
instruction-cache maintenance. arm64 has separate, non-coherent I/D caches, so freshly
written code can be invisible to the instruction fetcher (stale cache lines) → SIGILL,
intermittently. x86-64 keeps the I-cache coherent with stores automatically, which is
why the same code works there.

**Recommended fix (not applied):** write executable bytes via `PTRACE_POKETEXT`. ptrace
writes go through the kernel's `copy_to_user_page` path, which flushes the I-cache for
executable mappings on arm64 (this is how debuggers patch code); `process_vm_writev`
bypasses that path. This affects only the shellcode path — the shared-object path writes
just the path string (data) and jumps into libc's existing `dlopen`, so it is unaffected.

## CPU differences the arch layer abstracts

| Concern | x86-64 | arm64 (AArch64) |
|---|---|---|
| Register I/O | `PTRACE_GETREGS` / `SETREGS` | `GETREGSET` / `SETREGSET` + `NT_PRSTATUS` (`user_pt_regs`) |
| Cancel syscall restart | `orig_rax = -1` | `NT_ARM_SYSTEM_CALL = -1` |
| Syscall number reg | `rax` | `x8` |
| Syscall args | `rdi, rsi, rdx, r10, r8, r9` | `x0…x5` |
| Call return address | pushed on the stack | link register `x30` |
| Stack alignment | 16-byte (System V) | 16-byte (AAPCS64) |
| Syscall instruction | `syscall` (`0f 05`) | `svc #0` (`01 00 00 d4`) |
| Software breakpoint | `int3` (`cc`), advances PC | `brk #0` (`00 00 20 d4`), PC stays |
| Instruction alignment | 1 byte (variable length) | 4 bytes (fixed width) |

## Code structure

Per-CPU code lives in `src/cpu_architecture/`:
- `cpu_architecture.h` — types (`Regs` per arch), opcode/length/alignment macros,
  inline register accessors, `alignUp()`, and the public prototypes.
- `cpu_architecture.c` — dispatch layer: each public operation forwards (`#if`) to the
  matching `*_x64` / `*_arm64` body.
- `intel64.c` — x86-64 implementations (whole file under `#if defined(__x86_64__)`).
- `arm64.c` — arm64 implementations (whole file under `#if defined(__aarch64__)`).

The non-matching arch file compiles to an empty translation unit, so all three always
build safely on either host. The Makefile also selects the matching `payload.bin`
source by `uname -m`.

## Status

- **Confirmed on the M1:** `REMOTE_MMAP` passes (gadget alignment fix).
- **Fixed, pending on-device re-test:** shellcode `EXECUTE_PAYLOAD` (needs the arm64
  `payload.bin`) and shared-object `REMOTE_DLOPEN` (trap alignment fix).
- **Open:** the `PTRACE_POKETEXT` I-cache fix (bug 5) is recommended but not applied; the
  shellcode path may SIGILL intermittently until it is.

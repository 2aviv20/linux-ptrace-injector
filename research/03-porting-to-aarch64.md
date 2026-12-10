# Porting a Linux `ptrace` Injector from x86-64 to AArch64

*Linux Internals · C · `ptrace` · AArch64 · ABI · Remote Execution*

![Porting x86-64 to AArch64](../images/Porting%20x86-64%20to%20AArch64.png)

## 1. Research Goal

The injector originally supported Linux x86-64. I wanted to understand which parts of a `ptrace`-based injection mechanism were genuinely architecture-independent, and which depended on x86-64 instruction encoding, register conventions, or execution behavior.

I extended the project to AArch64 and investigated failures while working in an AArch64 Debian container on an Apple M1 host. This writeup separates **observed failures**, **implemented fixes**, and **paths that still require validation**. The presence of AArch64 source code is not a claim that both injection modes are fully supported.

The injector has two execution paths:

- **Shellcode injection:** write machine code into the target, then redirect execution to it.
- **Shared-object injection:** construct a remote call to `dlopen()` and synchronize on its return.

Both depend on a common tracing layer: register access, remote system calls, target memory operations, and software-breakpoint handling.

## 2. What Had to Change

On x86-64, the original implementation could find a `syscall` instruction by scanning executable memory byte-by-byte, manipulate registers through `PTRACE_GETREGS`, and build a call frame using the System V AMD64 ABI.

Those assumptions do not transfer directly to AArch64:

| Concern | x86-64 Linux | AArch64 Linux |
|---|---|---|
| General-purpose register access | `PTRACE_GETREGS` / `PTRACE_SETREGS` | `PTRACE_GETREGSET` / `PTRACE_SETREGSET` with `NT_PRSTATUS` |
| Syscall instruction | `syscall` (`0f 05`) | `svc #0` (`01 00 00 d4`, little-endian) |
| Instruction alignment | Variable-length instructions; byte-addressable starts | Fixed-width four-byte instructions; four-byte-aligned PC |
| Syscall number | `rax` | `x8` |
| First syscall arguments | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `x0`–`x5` |
| First function arguments | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` | `x0`–`x7` |
| Function return address | Stored on stack by `call` | Link register `x30` |
| Stack alignment | System V AMD64 calling convention | AAPCS64, 16-byte-aligned SP |
| Software breakpoint | `int3` (`cc`) | `brk #0` (`00 00 20 d4`, little-endian) |
| PC after breakpoint stop | Expected at breakpoint + 1 | Expected at breakpoint address |
| Cancel interrupted syscall restart | Set `orig_rax = -1` in saved state | `PTRACE_SETREGSET` with `NT_ARM_SYSTEM_CALL = -1` |

The code now separates these operations into `src/cpu_architecture/`, with architecture-specific implementations in `intel64.c` and `arm64.c`.

## 3. Failure 1 — A Misaligned `svc` Match

### Observation

The first remote `mmap()` attempt on AArch64 stopped unexpectedly rather than completing with the anticipated single-step trap:

```text
Unexpected tracee state after mmap syscall
```

The scanner had selected an address ending in `…d39`, which is not divisible by four.

### Root cause

The original `findSyscallInstruction()` searched mapped executable bytes for the opcode sequence representing a syscall. A byte-wise search is appropriate for looking for possible instruction starts on x86-64, but the same approach can identify an AArch64 `svc` byte pattern **inside** other instruction bytes.

An AArch64 instruction must begin at a four-byte-aligned address. Pointing the PC at an unaligned match does not execute a valid `svc` instruction.

### Implemented fix

The scanner now uses the architecture-specific `INSTRUCTION_ALIGNMENT` constant. It aligns the initial candidate address and advances by the required instruction width. In the current code, the relevant mechanism is:

```c
unsigned long first = alignUp(start);
for (unsigned long addr = first; addr + insn_len <= end;
     addr += INSTRUCTION_ALIGNMENT)
{
    /* Inspect candidate instruction bytes with PTRACE_PEEKTEXT. */
}
```

On x86-64 the alignment is one byte; on AArch64 it is four bytes.

### Validation and remaining limitations

The original development notes report that **`REMOTE_MMAP` passed on the M1 setup after this fix**. That is a narrower result than full end-to-end injection success.

Alignment eliminates invalid *unaligned* matches, but a matching opcode sequence alone does not prove that a selected instruction is safe to execute in every target. The scanner still has assumptions that warrant testing across kernels and mapped binaries.

## 4. Failure 2 — Executing x86-64 Payload Bytes on AArch64

### Observation

The original `payload.bin` contained x86-64 machine code. Running those bytes as AArch64 instructions resulted in an illegal-instruction failure (`SIGILL`).

### Root cause

Raw shellcode is architecture-specific. The injector could be compiled for AArch64 while the sample payload remained assembled for x86-64. The tracee then attempted to decode bytes from the wrong instruction set.

### Implemented fix

The project now has separate example assembly sources:

- `payloads/payload_std_out_x86_64.asm`
- `payloads/payload_std_out_arm64.s`

The root `Makefile` uses `uname -m` to choose the appropriate assembler and payload:

- x86-64: NASM produces a flat binary.
- AArch64: GNU `as` assembles the object, and `objcopy` extracts its `.text` section as a raw binary.

The AArch64 example uses Linux AArch64 syscall conventions: number in `x8`, arguments in `x0` onward, and `svc #0` to enter the kernel. Its sample calls include `openat` (56), `read` (63), `write` (64), and `close` (57).

**Important update to the original notes:** The current AArch64 sample does **not** end by executing `brk` itself. It finishes with `ret`. The injector creates a separate software-breakpoint return address, places it in `x30`, and expects the payload to return into that breakpoint. The same function-like return protocol is used by the current x86-64 shellcode path.

### Validation status

The architecture-matched payload and return-trap changes are implemented. According to the existing development notes, **end-to-end AArch64 shellcode execution still requires an on-device retest**. The unresolved instruction-cache issue discussed below is an additional obstacle to claiming reliable operation.

## 5. Failure 3 — Misaligned `dlopen()` Return Trap

### Observation

During shared-object injection, the target reached the remote `dlopen()` call but faulted when execution returned to the planted breakpoint. The original notes record:

```text
SIGBUS / BUS_ADRALN
signal=7, si_code=1
```

In the failing layout, the pathname occupied 31 bytes, so placing the trap immediately after it produced an unaligned instruction address.

### Root cause

The injector stores an absolute shared-library path and a return breakpoint in a temporary mapping. On AArch64, it builds the remote function call by putting the breakpoint address in the link register (`x30`). When `dlopen()` returns, the CPU attempts to fetch the `brk` instruction at that address.

An arbitrary pathname length does not guarantee four-byte instruction alignment.

### Implemented fix

The current shared-object injector aligns the breakpoint offset before computing the remote mapping size:

```c
size_t trapOffset = alignUp(pathSize);
size_t remoteSize = trapOffset + BREAKPOINT_LEN;
uintptr_t trapAddress = remoteAddress + trapOffset;
```

It then writes the architecture-specific breakpoint at `trapAddress` and uses that address as the synthetic return destination.

### Validation status

The alignment fix is present in the source. The original development notes identify **`REMOTE_DLOPEN` as pending an on-device regression test** after the fix. The previously observed `SIGBUS` is evidence of the original alignment defect, not proof that all related issues are resolved.

## 6. Failure 4 — A Missing Declaration for `realpath()`

### Observation and root cause

The shared-object injector previously called `realpath()` without including its declaration from `<stdlib.h>`. With an implicit or incorrect declaration, a pointer-returning function could be treated as returning `int`, which is especially dangerous on a 64-bit target.

### Implemented fix

The current source includes `<stdlib.h>` and resolves the supplied library path before attaching to the target. The resulting absolute pathname is passed to the remote `dlopen()` call.

This was not an AArch64-specific design problem, but working across architectures made the portability hazard more visible. Build warnings should be treated as correctness signals, particularly around function declarations and pointer types.

## 7. Open Problem — Instruction-Cache Coherency

This is **not a completed fix**.

The shellcode path currently writes executable bytes using `process_vm_writev()`. On AArch64, the instruction cache is not necessarily made coherent with data writes by that operation. The CPU may fetch stale instructions even though the memory-writing call reported success.

The earlier development notes identify this as a possible source of intermittent `SIGILL` during injected shellcode execution.

A proposed direction is to investigate a write mechanism with appropriate instruction-cache maintenance, such as carefully validated use of `PTRACE_POKETEXT`. The original notes propose this but **the current source does not implement it**. Whether a particular kernel path performs the required cache maintenance should be verified on the target kernel rather than assumed from the API name alone.

The shared-object path primarily writes a pathname and a breakpoint into temporary memory and executes the loader's existing code. That reduces its dependence on newly written arbitrary shellcode, but the planted `brk` is itself executable data and should also be covered by architecture-specific validation.

Until the cache behavior is tested and addressed, the AArch64 shellcode mode should be described as **experimental**.

## 8. Other Architecture-Specific Changes

### Register access and syscall restart

The AArch64 implementation reads and writes general-purpose registers through `PTRACE_GETREGSET` and `PTRACE_SETREGSET` with `NT_PRSTATUS`.

When redirecting execution from a thread stopped during a blocking syscall, x86-64 changes `orig_rax` in the prepared register state. The AArch64 path instead uses the `NT_ARM_SYSTEM_CALL` register set to suppress syscall restart. These are different kernel interfaces for a similar execution-control concern.

### Remote function calling convention

For x86-64, `setupRemoteCall_x64()` aligns the target stack and writes a synthetic return address onto it. For AArch64, `setupRemoteCall_arm64()` aligns SP, places the return address in `x30`, and loads function arguments into `x0`–`x7`.

### Breakpoint verification

The current injector resumes payload execution with `PTRACE_CONT`, rather than single-stepping through every instruction. When the target reports `SIGTRAP`, the tracer compares the PC with `expectedInstructionPointerAfterBreakpoint(trapAddress)`.

That helper accounts for the different expected PC values after x86-64 `int3` and AArch64 `brk`. It does not make unrelated signal and multithreaded execution cases fully supported.

## 9. Validation Matrix

The following records what the existing notes and current code establish. It is **not** a new runtime test report.

| Area | Current status | Evidence or caveat |
|---|---|---|
| Architecture-specific register and ABI code | Implemented | `src/cpu_architecture/` |
| Architecture-matched sample payload | Implemented | `Makefile`, `payloads/payload_std_out_arm64.s` |
| Aligned syscall scan / remote `mmap()` | Reported passing on M1 | Original development observation after alignment fix |
| Shellcode execution to return breakpoint | Fixes implemented; retest pending | New AArch64 payload uses `ret`; I-cache concern remains |
| Remote `dlopen()` return breakpoint | Fix implemented; retest pending | `alignUp(pathSize)` prevents the original unaligned trap placement |
| Instruction-cache coherency | Open | No implemented maintenance strategy established |
| Complete AArch64 integration suite | Not verified | Do not infer from compilation or partial stage results |

## 10. What This Port Taught Me

Porting low-level code is not simply changing register names and syscall numbers. Working directly with a process's execution state exposes assumptions about instruction alignment, calling conventions, signal and exception behavior, and the interaction between memory writes and instruction fetches.

The most useful part of this project was investigating failures at each boundary: an address that looked like a syscall but was not a valid instruction start; correct shellcode logic assembled for the wrong CPU; and a remote call that reached `dlopen()` but returned to an invalid breakpoint address.

Those failures shaped the architecture layer and clarified what still needs to be validated before the AArch64 port can be called reliable.

## References and Source Files

- [`src/cpu_architecture/cpu_architecture.h`](../src/cpu_architecture/cpu_architecture.h)
- [`src/cpu_architecture/arm64.c`](../src/cpu_architecture/arm64.c)
- [`src/cpu_architecture/intel64.c`](../src/cpu_architecture/intel64.c)
- [`src/injector_impl/injector_impl.c`](../src/injector_impl/injector_impl.c)
- [`src/shellcode_injector/shellcode_injector.c`](../src/shellcode_injector/shellcode_injector.c)
- [`src/shared_object_injector/shared_object_injector.c`](../src/shared_object_injector/shared_object_injector.c)
- [`payloads/payload_std_out_arm64.s`](../payloads/payload_std_out_arm64.s)
- [`Makefile`](../Makefile)

*Research conducted in controlled, authorized environments. No end-to-end AArch64 test results are claimed beyond those explicitly described above.*

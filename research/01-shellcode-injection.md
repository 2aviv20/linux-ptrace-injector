# Injecting and Executing Shellcode in a Running Linux Process

*Linux Internals · C · ptrace · Remote Memory · CPU Registers*

![Shellcode Injection: Linux ptrace diagram](../images/Shellcode%20Injection_%20Linux%20ptrace%20Diagram.png)

## 1. Introduction

How can we execute our own machine code inside a Linux process that is already running, without modifying its executable on disk?

I explored this question by developing a C-based injector using the Linux `ptrace` interface.

The objective was not simply to transfer bytes into another process. I wanted to understand how to take control of an existing thread, execute code within its address space, detect when execution completes, and return control to the original program.

This required working directly with CPU registers, process memory mappings, system calls, software breakpoints, and signal handling.

The project initially targeted Linux x86-64 and was later extended with experimental AArch64 support.

## 2. The Problem

Linux provides mechanisms such as `ptrace` for debugging and process inspection, but it does not provide a single API equivalent to "execute this arbitrary code inside that process."

To achieve this behavior, I needed to solve several problems:

1. Stop a running target process at a controllable point.
2. Preserve the thread's execution state.
3. Allocate executable memory inside its address space.
4. Write machine code into that memory.
5. Redirect the instruction pointer to the injected code.
6. Determine when the payload has finished.
7. Restore the original execution state and detach.

Each stage introduces failure conditions that must be considered independently.

## 3. Taking Control with ptrace

The implementation uses `PTRACE_SEIZE` to establish tracing without immediately stopping the target, followed by `PTRACE_INTERRUPT` to request a stop.

The tracer waits for the target using `waitpid()` and classifies the resulting stop.

This distinction matters because a stopped process is not necessarily stopped for the reason the tracer expected. A signal-delivery stop, an interrupt stop, and a ptrace event can require different handling.

Once the target reaches the expected stop, the injector reads and saves its CPU registers.

On x86-64, the implementation uses `PTRACE_GETREGS` and `PTRACE_SETREGS`. On AArch64, the architecture layer uses `PTRACE_GETREGSET` and `PTRACE_SETREGSET` with `NT_PRSTATUS`.

The saved registers are used to restore the interrupted thread’s register state after the expected payload return. This is not a snapshot of the entire process: stack contents, memory writes, and changes in other threads are outside that restoration.

## 4. Executing a Remote System Call

The next problem was allocating memory in a process that I could not directly call functions inside.

Rather than depending on a remote libc function, I chose to execute a system call through the target's own CPU context.

### Finding a syscall instruction

I implemented `findSyscallInstruction()` to inspect the target's memory mappings through:

`/proc/<pid>/maps`

The function identifies executable mappings and searches their contents using `PTRACE_PEEKTEXT`. The scanner uses architecture-specific instruction alignment, which became necessary during the AArch64 port.

It looks for the architecture-specific system-call instruction:

| Architecture | Instruction | Bytes |
|---|---|---|
| x86-64 | `syscall` | `0F 05` |
| AArch64 | `svc #0` | `01 00 00 D4` |

Once a matching location is found, the injector can set the target's instruction pointer to that address.

This reduces the dependency on resolving a specific libc symbol for remote memory allocation.

However, matching instruction bytes is not the same as proving that an address is a safe execution point in every possible process. The method has compatibility and correctness limitations.

### Invoking mmap

The injector prepares the registers for a Linux `mmap()` system call requesting anonymous memory with read, write, and execute permissions.

It then uses `PTRACE_SINGLESTEP` to execute the system-call instruction, waits for the resulting stop, and reads the syscall return value.

On success, the resulting address points to a new mapping in the target process.

On the normal successful path, the injector restores the original registers after inspecting the remote syscall result. Error paths have more limited recovery guarantees.

## 5. Writing and Executing the Payload

Once remote memory has been allocated, the injector prepares a payload buffer using `loadPayloadFile()`. It prepends an architecture-specific NOP sequence before the original shellcode:

- **x86-64:** two `0x90` bytes.
- **AArch64:** one four-byte NOP instruction.

The prefix originated in the investigation of execution redirection around interrupted system calls. It provides a predictable entry region, but it does **not** replace explicit handling of syscall-restart state (discussed in Section 6).

The injector copies the prepared payload to the remote mapping using `process_vm_writev()`. It also writes a separate architecture-specific software breakpoint after the payload, with padding where needed for instruction alignment.

```text
Remote allocation
+-----------------------------+
| NOP prefix                  |
+-----------------------------+
| Original shellcode bytes    |
+-----------------------------+
| Alignment padding (if any)  |
+-----------------------------+
| Return breakpoint           |
+-----------------------------+
```

The default entry offset is `0`, measured from the start of the prepared payload **including** the NOP prefix. The optional `rip_offset` selects another offset inside that buffer. Its validity and instruction alignment matter, especially on AArch64.

Rather than merely setting the instruction pointer, the implementation uses `setupRemoteCall()` to construct a function-like execution context:

- On **x86-64**, it adjusts the stack pointer, writes a synthetic return address onto the target stack, and points `RIP` at the payload entry.
- On **AArch64**, it sets the return destination in the link register (`x30`) and points `PC` at the entry.

The return address leads to the planted breakpoint. After preparing the architecture-specific syscall state, the injector resumes the target with `PTRACE_CONT`.

The distinction between **single-stepping one remote syscall** and **continuing execution of the payload** is important: the injector uses `PTRACE_SINGLESTEP` for its remote `mmap()`/`munmap()` mechanism, but it does not single-step every instruction of the shellcode.

**Implementation:** [`loadPayloadFile()`](../src/injector_impl/injector_impl.c) and [`shellCodeInjector()`](../src/shellcode_injector/shellcode_injector.c).

## 6. A Subtle Problem: Interrupted System Calls

One of the more interesting problems involved targets stopped while executing blocking system calls.

A target may be waiting inside a call such as `read()`. If the tracer changes the instruction pointer without handling syscall-restart state, the kernel may restart the interrupted syscall when execution resumes.

That behavior can interfere with the injected entry point.

On x86-64, the implementation addresses this by setting:

```c
regs->orig_rax = (unsigned long long)-1;
```

This prevents the kernel from treating the resumed register state as a syscall that should be restarted.

The AArch64 port uses a different mechanism involving the `NT_ARM_SYSTEM_CALL` register set.

This was an important lesson: changing the instruction pointer is not always sufficient to redirect execution. Kernel-maintained execution state can also influence what happens after resumption.

## 7. Detecting Completion: A Return Trap

A successful injected call needs a reliable way to hand control back to the tracer. Waiting for a fixed duration is not sufficient, and treating every `SIGTRAP` as successful completion would be incorrect.

The current implementation gives the payload a **return contract**: it is expected to behave like a function, respect the target architecture’s calling convention, and return normally. The payload does **not** have to contain its own terminating `int3` instruction.

Before execution, the injector places a separate software breakpoint at the synthetic return address:

- **x86-64:** `int3` (`0xCC`). The expected instruction pointer after the trap is `trapAddress + 1`.
- **AArch64:** `brk #0`. The expected program counter remains at `trapAddress`.

After `PTRACE_CONT`, the injector waits with `waitpid()`. If the target stops with `SIGTRAP`, it retrieves the registers and verifies that the instruction pointer matches the architecture-specific expected breakpoint location through `expectedInstructionPointerAfterBreakpoint()`.

Only that matching stop is treated as the expected payload return. The implementation reports other stops, process termination, or a mismatched instruction pointer as failures rather than claiming success.

On the normal completion path, the injector restores the saved registers, attempts to unmap its temporary allocation, and detaches. That does **not** undo arbitrary effects of the payload: register restoration cannot repair modified stack contents, memory changes, file I/O, or state changed in other threads. In particular, the x86-64 synthetic return-address write is a separate stack-memory modification.

There are also failure paths where complete recovery is not guaranteed. A payload that exits the process, corrupts the stack, loops indefinitely, or fails before returning may leave the target in an inconsistent state.

**Implementation:** [`shellcode_injector.c`](../src/shellcode_injector/shellcode_injector.c) and the [architecture layer](../src/cpu_architecture/cpu_architecture.h).

## 8. Porting to AArch64

Porting the implementation exposed assumptions that were invisible on x86-64.

The first problem involved instruction alignment.

x86-64 uses variable-length instructions, while AArch64 instructions are four bytes long and must be fetched from properly aligned addresses.

My original syscall scanner searched byte-by-byte. On AArch64, this could identify a matching byte sequence at an address that was not a valid instruction boundary.

The solution was to make instruction scanning architecture-aware and respect the required alignment.

Another issue involved the placement of the return breakpoint. The breakpoint address also needed to be aligned correctly on AArch64.

The port additionally exposed an unresolved instruction-cache coherency issue. Writing executable bytes through `process_vm_writev()` does not necessarily make the new instructions immediately visible to the CPU instruction fetch path on AArch64.

The port therefore remains experimental, with additional validation required.

These findings are covered in the dedicated [AArch64 Porting Research](03-porting-to-aarch64.md), with historical development details in the [original port notes](../doc/arm64_port_writeup.md).

## 9. Testing and Limitations

The project contains an integration-test harness designed to exercise both injection modes against controlled targets, including single-threaded, multithreaded, fork, signal-handling, and libc compatibility scenarios. The presence of a test case does not, by itself, establish a passing result.

Following repository extraction, the x86-64 injector and controlled targets were built successfully on Ubuntu 22.04 under WSL. A full runtime integration-test pass was not established by that migration check.

Important limitations include:

- No complete coordination of every thread in a multithreaded process.
- Incomplete recovery guarantees on all error paths.
- Restrictions imposed by Linux ptrace permissions and security policies.
- Experimental AArch64 execution support.
- Payloads can alter process memory or state that register restoration alone cannot undo.
- The current implementation does not prove process-wide safety for multithreaded targets, nor reliable recovery if the payload fails to return.
- The x86-64 call-frame setup writes a synthetic return address to the target stack; restoring registers does not restore those stack bytes.

## 10. What I Learned

The most important takeaway was that process injection is primarily an execution-state management problem, not merely a memory-writing problem.

The difficult parts were understanding how the kernel resumes a stopped thread, how CPU architecture affects register manipulation and calling conventions, and how to synchronize execution without confusing unrelated stops with successful completion.

The project gave me practical experience with Linux internals, CPU-level debugging, process memory, system calls, and architecture-specific behavior.

## References

- [Source code — Shellcode Injector](../src/shellcode_injector/shellcode_injector.c)
- [Source code — Injector Core](../src/injector_impl/injector_impl.c)
- [Implementation notes](../doc/README-shellcode.md)
- [AArch64 Porting Research](03-porting-to-aarch64.md)
- [Original AArch64 Porting Notes](../doc/arm64_port_writeup.md)
- [Linux ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

*This research was conducted for educational purposes and authorized systems-security experimentation.*
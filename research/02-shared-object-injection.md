# Calling dlopen in a Remote Linux Process Using ptrace

*Linux Internals · ELF · ASLR · libc · ABI · Remote Function Calls*

![Linux Shared-Object Injection diagram](../images/Linux%20Shared-Object%20Injection%20Diagram.png)

## 1. Introduction

After implementing raw shellcode injection, I wanted to explore a different approach: loading an entire shared library into a Linux process that was already running.

Rather than transferring executable machine code and directly invoking it, this approach takes advantage of an existing function in the target's runtime environment:

`dlopen()`

The challenge was to invoke that function from another process, pass it valid arguments, and recover control after it returned.

This required understanding shared-library mappings, address-space layout randomization (ASLR), CPU calling conventions, process memory manipulation, and execution synchronization.

## 2. The Problem

A normal Linux program can dynamically load a shared object using:

```c
void *handle = dlopen(path, RTLD_NOW);
```

But this call normally runs inside the process requesting the library.

The injector runs in a different address space. Calling `dlopen()` locally would load the library into the injector itself, not into the target process.

To load a library remotely, I needed to:

1. Locate the address of `dlopen()` in the target process.
2. Allocate memory for the library's pathname.
3. Construct a valid function call using the target's CPU registers and stack.
4. Resume the target at the address of `dlopen()`.
5. Detect when the function returned.
6. Retrieve the return value and restore the original execution state.

## 3. Resolving dlopen in the Target Process

The first problem was locating a callable function in another process.

Because of ASLR, I could not assume that the address of `dlopen()` in my injector would be identical to its address in the target.

I implemented a resolution method based on the symbol's offset within its containing shared library.

### Step 1: Find the local symbol

The injector resolves `dlopen()` locally using `dlsym()` and identifies the containing library using `dladdr()`.

### Step 2: Calculate the symbol offset

The symbol's offset is calculated relative to the local library's load base:

```text
symbol_offset = local_dlopen - local_library_base
```

### Step 3: Locate the remote library

The injector examines:

`/proc/<pid>/maps`

It searches for the corresponding library in the target mappings and uses the mapping with file offset zero as its candidate base address. It first attempts an exact pathname match, then a filename match when unambiguous. This is not a substitute for resolving symbols from the target ELF image.

### Step 4: Calculate the remote address

```text
remote_dlopen = remote_library_base + symbol_offset
```

This compensates for differences in the library load addresses, provided the local and remote libraries have compatible symbol layouts.

However, the technique assumes compatible library binaries and layouts. It does not guarantee correctness when the injector and target use different libc versions or implementations.

A more general implementation would need to resolve symbols using the target's own ELF metadata.

## 4. Allocating Memory in the Remote Process

The injector uses its existing remote system-call mechanism to invoke `mmap()` inside the target.

It allocates a region large enough to contain:

- The absolute pathname of the shared object.
- Alignment padding, when necessary.
- An architecture-specific software breakpoint.

The injector resolves the pathname before attaching, then writes the NUL-terminated path and breakpoint into remote memory using `process_vm_writev()`.

Conceptually:

```text
Remote memory mapping
+---------------------------+
| /absolute/path/module.so  |
| \0                        |
+---------------------------+
| Alignment padding         |
+---------------------------+
| Software breakpoint       |
+---------------------------+
```

The breakpoint will later serve as the return destination of the remote function call.

### Path Resolution Across Process Boundaries

A subtle issue with remote `dlopen()` calls is that the injector and target process may have different working directories.

A relative library path that exists from the injector's perspective may not resolve to the same file when interpreted inside the target process.

To avoid this ambiguity, the injector calls `realpath()` before attaching to the target.

This converts the supplied pathname to an absolute path and verifies that it exists from the injector's filesystem view.

The resolved pathname is then copied into the target's memory and passed to the remote `dlopen()` call.

This approach removes the dependency on the target's current working directory, although different filesystem namespaces or access permissions may still prevent the target from opening the same library.

## 5. Constructing the Remote Function Call

This was one of the central low-level challenges.

Calling a function requires more than assigning its address to the instruction pointer. The caller must also satisfy the architecture's calling convention.

For `dlopen()`, the injector needs to prepare two arguments:

```c
dlopen(library_path, RTLD_NOW);
```

### x86-64 System V ABI

On Linux x86-64, the first two integer or pointer arguments are passed through:

- `RDI` — pointer to the library pathname.
- `RSI` — value of `RTLD_NOW`.

The instruction pointer (`RIP`) is set to the resolved address of `dlopen()`.

The stack must also satisfy the ABI alignment requirements. At function entry, the stack pointer must have the correct alignment after accounting for the return address.

The x86-64 setup writes the chosen breakpoint address as a synthetic return address on the target stack. Stack alignment is discussed below.

### AArch64 ABI

On AArch64, the corresponding arguments use `x0` and `x1`.

The return address is stored in the link register, `x30`, rather than pushed onto the stack in the same manner as x86-64.

The architecture layer abstracts these differences through `setupRemoteCall()`. The AArch64 path remains experimental and requires further runtime validation.

### Why Stack Alignment Matters

When constructing a remote function call, setting the argument registers and instruction pointer is not sufficient.

On the x86-64 System V ABI, the stack must satisfy a specific alignment requirement at function entry.

The implementation aligns the target stack pointer to a 16-byte boundary, then reserves eight bytes for the synthetic return address.

The resulting stack pointer satisfies:

```text
RSP % 16 == 8
```

This reproduces the stack alignment expected immediately after an ordinary `call` instruction.

Incorrect alignment can cause failures inside library code that uses alignment-sensitive SIMD instructions, including instructions such as `movaps`.

This demonstrates that setting the instruction pointer is only part of constructing a valid remote call. The injector also writes eight bytes onto the target stack; restoring registers alone does **not** restore those original stack bytes. That remains a limitation of the current implementation.

## 6. Handling Interrupted System Calls

As in shellcode injection, the target may be stopped during a blocking syscall.

Simply modifying the instruction pointer to point at `dlopen()` is not sufficient if the kernel still considers the thread eligible for syscall restart.

On x86-64, the injector adjusts `orig_rax` before resuming execution.

AArch64 requires a different architecture-specific mechanism.

This detail is important because an otherwise correctly constructed function call can fail before reaching the intended function if the kernel resumes the original syscall instead.

## 7. Synchronizing on the Return from dlopen

After preparing the call frame, the injector resumes the process using `PTRACE_CONT`.

Inside the target, `dlopen()` attempts to load the requested shared object, perform the necessary dynamic linking, and invoke its initialization routines.

The injector needs to know when this operation has completed.

Rather than relying on timing assumptions, I used a software-breakpoint return trap.

The intended execution flow is:

```text
Injector
   |
   v
Save registers
   |
   v
Resolve remote dlopen
   |
   v
Allocate and write path
   |
   v
Prepare call arguments
   |
   v
Set PC = remote dlopen
   |
   v
PTRACE_CONT
   |
   v
Target executes dlopen()
   |
   v
dlopen returns
   |
   v
Software breakpoint
   |
   v
SIGTRAP
   |
   v
Inspect return value
   |
   v
Restore registers
   |
   v
Cleanup and detach
```

### The Return Trap Is Independent of the Shared Library

The breakpoint is **not** embedded in the `.so`. The injector places the breakpoint instruction in its own temporary executable mapping and makes that address the return destination of the remote `dlopen()` call. The library itself remains an ordinary shared object; any constructors execute as part of `dlopen()`.

On x86-64 the breakpoint address is pushed onto the target's stack. On AArch64 it is stored in the link register (`x30`). When `dlopen()` returns, control reaches the breakpoint and the tracer receives a `SIGTRAP` stop.

### How Completion Is Verified

The current code checks three conditions:

1. The target stopped with `SIGTRAP`.
2. The saved instruction pointer matches `expectedInstructionPointerAfterBreakpoint(trapAddress)`, accounting for `int3` advancing `RIP` by one byte on x86-64, while `brk` leaves `PC` at the breakpoint on AArch64.
3. The return-value register contains a non-zero `dlopen()` handle (`RAX` on x86-64; `x0` on AArch64).

This is more robust than accepting an arbitrary `SIGTRAP`, but it does not prove that all effects of a library constructor occurred as intended. Nor does the current return path implement a general signal-dispatch mechanism for unrelated stops. Unexpected stops cause the injection attempt to fail.

**Implementation:** `src/shared_object_injector/shared_object_injector.c` and `src/cpu_architecture/`.

## 8. Architecture-Specific Challenges

During the AArch64 port, the return trap exposed another alignment problem.

The initial design placed the breakpoint directly after the pathname.

A pathname can have an arbitrary byte length, which means the next address is not necessarily aligned to a four-byte boundary.

On AArch64, attempting to execute a breakpoint from an unaligned address can produce a fault.

The fix was to round the breakpoint offset up to the architecture's instruction alignment.

This issue did not appear in the same way on x86-64 because x86-64 does not require every instruction to start on a four-byte boundary.

The change is implemented, but the AArch64 remote-`dlopen()` execution path still requires an on-device regression test.

## 9. What Happens After dlopen Returns?

An important distinction is that returning from `dlopen()` does not automatically undo the library load.

The injector attempts to release its temporary pathname and breakpoint allocation, restore the saved registers, and detach.

On a successful load, the shared library normally remains mapped in the target; only the temporary mapping holding the pathname and return trap is released. Library constructors may also leave persistent side effects.

The current implementation does not provide a general rollback mechanism for those effects.

Likewise, restoring registers does not restore arbitrary stack or memory contents altered during execution. In particular, the x86-64 setup writes a synthetic return address into the target stack and does not independently restore the previous bytes at that address.

## 10. Compatibility and Limitations

### Libc Compatibility

The two injection mechanisms have different dependencies on the target's runtime environment.

Raw shellcode injection primarily relies on ptrace, remote system calls, and architecture-compatible machine code.

Shared-object injection additionally requires a usable dynamic-loading mechanism and a reliable way to locate `dlopen()` in the target process.

The current symbol resolver derives the remote address from the local symbol offset and a corresponding remote library mapping. This limits compatibility across libc implementations and binary layouts.

| Target configuration | Shellcode | Shared Object |
|---|---|---|
| glibc, dynamically linked | Expected to work | Expected to work with compatible library layouts |
| glibc, statically linked | Expected to work | Typically fails: no separate glibc mapping to resolve |
| musl, dynamically linked | Expected to work | Typically fails with the current glibc-oriented resolver |
| musl, statically linked | Expected to work | Typically fails: no suitable dynamic libc mapping |

These entries describe **expected outcomes**, based on the current design and the existing compatibility notes. They are not a verified matrix of successful runs against the extracted repository. Even shellcode mode requires a compatible architecture, permitted tracing, and a target where its executable-syscall scan succeeds.

Supporting additional runtime environments would require resolving symbols from the target's own executable and library mappings rather than relying on compatible local symbol offsets.

See [glibc and musl Compatibility Notes](../doc/test_glibc_musl_writeup.md) for the original investigation.

### Other Limitations

- The target must be able to access the shared-object path. Different mount namespaces or permissions may prevent this, despite a successful local `realpath()`.
- Attaching to a single thread does not provide full multithread coordination.
- Failure recovery does not guarantee complete restoration of target registers, memory, stack contents, or signal state.
- On x86-64, creating the synthetic call frame modifies the target stack; the original bytes at the return-address slot are not restored separately.
- AArch64 requires additional runtime regression testing.
- A successful `dlopen()` does not automatically unload the library, and the implementation does not call `dlclose()` remotely.

This is a research implementation, not a production-ready injection framework.

### Validation Status

The injector and controlled test targets were built on x86-64 Ubuntu 22.04 under WSL during repository extraction. That build check did not establish a complete runtime integration-test pass. The AArch64 `dlopen()` return-trap alignment fix is documented, but the full path still awaits an on-device retest.

## 11. What I Learned

This experiment demonstrated how a debugger-style interface can be used to construct a function call across process boundaries.

The most interesting parts were not the library-loading API itself, but the supporting mechanisms:

- Resolving symbols across independently randomized address spaces.
- Understanding ELF library mappings.
- Respecting CPU calling conventions.
- Constructing a valid remote call frame.
- Synchronizing execution through a breakpoint.
- Attempting to restore the original register state and understanding the limits of cleanup.

The project strengthened my understanding of Linux execution internals, dynamic linking, CPU architecture, and the boundary between process memory and execution control.

## References

- [Shared Object Injector implementation](../src/shared_object_injector/shared_object_injector.c)
- [Remote Symbol Resolution implementation](../src/remote_symbols/remote_symbols.c)
- [Original implementation notes](../doc/README-shared-object.md)
- [glibc and musl Compatibility Notes](../doc/test_glibc_musl_writeup.md)
- [Linux ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)
- [Linux dlopen(3)](https://man7.org/linux/man-pages/man3/dlopen.3.html)

*This research was conducted for educational purposes and authorized systems-security experimentation.*
# How shared-object injection knows `dlopen` finished

A common point of confusion: after the injector resumes the target with
`processContinue()` in `shared_object_injector.c`, how does it know when the remote
`dlopen` has finished — and why is there no `int3` / breakpoint anywhere in
`payloads/sharedObject.c`?

The short answer: **the breakpoint has nothing to do with the shared object.** The
injector plants its *own* breakpoint in the target's memory and tricks `dlopen` into
returning to it. The `.so` stays a normal, unmodified library.

## The setup (before `processContinue`)

### 1. A trap byte is written into the target — not into the `.so`
At `WRITE_TRAP` (`shared_object_injector.c`):

```c
unsigned char trap_insn[] = BREAKPOINT_BYTES;   // int3 (0xCC) on x86-64, brk #0 on arm64
writePayloadToProcess(pid, trap_insn, ..., trapAddress);
```

This writes a single software-breakpoint instruction into the remote `mmap`'d scratch
page, at `trapAddress` (just past the path string). This trap lives in the *target
process's* memory and is entirely separate from the shared object being loaded.

### 2. `dlopen` is told to "return" to that trap
At `PREPARE_REMOTE_CALL`:

```c
const unsigned long call_args[2] = {remotePathAddress, (unsigned long)RTLD_NOW};
setupRemoteCall(pid, &regs, dlopen_address, trapAddress, call_args, 2);
```

`setupRemoteCall` builds a fake call frame: it points the program counter at `dlopen`,
puts the arguments (`path`, `RTLD_NOW`) in the right registers, **and sets the return
address to `trapAddress`**. The return address is how a function knows where to go when
it finishes — pushed on the stack on x86-64, placed in the link register `x30` on arm64
(the two branches inside `setupRemoteCall`).

The target is now primed to run `dlopen(path, RTLD_NOW)`, and when `dlopen` executes its
normal `ret`, it jumps to `trapAddress`.

## What happens after `processContinue`

`processContinue` resumes the stopped target. Then:

1. The target runs `dlopen`, which maps the `.so`, resolves it, and runs its
   constructors — this is the shared object "running," but the injector is not watching
   for it directly.
2. `dlopen` finishes and does its `ret` → jumps to `trapAddress`.
3. At `trapAddress` sits the injector's planted breakpoint. Executing it **traps**: the
   kernel stops the target and delivers **SIGTRAP** to the tracer.
4. `waitpid` wakes up. **That SIGTRAP is the indication that `dlopen` finished.**

## Confirming it is the *right* stop

The injector does not trust the SIGTRAP blindly. It verifies three things:

- **It is a genuine signal-delivery SIGTRAP** (`stop == STOP_REASON_SIGNAL_DELIVERY &&
  stop_signal == SIGTRAP`) — not a syscall-stop or a ptrace-event stop.
- **The PC is exactly where the trap was planted:**

  ```c
  getInstructionPointer(&after_regs) != expectedInstructionPointerAfterBreakpoint(trapAddress)
  ```

  This is an architecture quirk: on x86-64 `int3` advances the instruction pointer, so
  the PC lands at `trapAddress + 1`; on arm64 `brk` leaves the PC *on* the instruction,
  so `trapAddress`. The helper returns the correct expected value per architecture.
- **`dlopen` returned a non-zero handle** (`getRet(&after_regs) == 0` means failure) —
  the return-value register (`rax` on x86-64, `x0` on arm64) holds the `void *` handle
  `dlopen` gave back.

## Why `sharedObject.c` has no breakpoint

It does not need one. The injector is not trapping on the shared object's code — it is
trapping on the **return of the `dlopen` call**. The `.so` is just a passive argument to
`dlopen`; its constructor runs during loading, but the injector only needs to know when
the *call it made* comes back. It guarantees that by making `dlopen` return into a trap
it controls.

## The general pattern

This is the standard "remote function call via ptrace" technique:

> Plant a breakpoint at a known address, set that address as the called function's
> return address, continue the target, and the function returning hits your breakpoint —
> which stops the target and hands control back to the tracer.

The same idea underlies the shellcode path, except there the injected code itself ends
in a trap (`int3` / `brk`) rather than relying on a function's return address.

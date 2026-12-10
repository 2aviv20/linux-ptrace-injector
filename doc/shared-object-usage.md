# Shared-Object (`.so`) Injection

Force a running Linux x86-64 process to `dlopen()` a shared library of your
choice, running its constructor inside the target, then cleanly return the
target to its original execution — all via `ptrace`.

> Educational / security-research tool. Only inject into processes you own or are
> explicitly authorized to test.

---

## Build

```sh
make
```

Relevant artifacts produced in `bin/`:

| Artifact              | Source                      | Purpose                                   |
| --------------------- | --------------------------- | ----------------------------------------- |
| `bin/injector`        | `src/*.c`                   | The injector CLI                          |
| `bin/sharedObject.so` | `payloads/sharedObject.c`   | Example library (reads a flag on load)    |
| `bin/example`         | `src/example.c`             | A test target that blocks on stdin        |
| `bin/flag.txt`        | `payloads/flag.txt`         | Data the example library reads            |

---

## Usage

```sh
./bin/injector --shared-object <library_path> <pid> [-debug]
```

- `--shared-object` — shared-object mode.
- `<library_path>` — path to the `.so` to load. It is resolved to an **absolute
  path** before injection (see "Path resolution" below), so a relative path is fine.
- `<pid>` — PID of the target process.
- `[-debug]` — verbose diagnostics.

> `rip_offset` is **not** used in this mode (it applies only to `--shellcode`).

Convenience wrapper that prompts for a PID:

```sh
./inject_so.sh
```

### Quick demo

```sh
# Terminal 1 — start the target (keep it in the project dir, see "Flag path" below)
./bin/example
# -> prints "Process PID: <PID>" and blocks at "Enter your name:"

# Terminal 2 — inject the example library
./bin/injector --shared-object ./bin/sharedObject.so <PID>
```

On success you'll see the resolved `dlopen` addresses and a non-NULL handle; the
example library's constructor prints `./bin/flag.txt` to the target's stdout,
and the target then resumes normally.

---

## How it works

```
resolve local dlopen (dlsym + dladdr)   ──►   realpath(.so) to absolute
        │                                              │
        ▼                                              ▼
attach (PTRACE_SEIZE)  ──►  save original registers
        │
        ▼
resolve REMOTE dlopen = remote libc base (/proc/<pid>/maps) + local dlopen offset
        │
        ▼
remote mmap region  ──►  write "<abs path>\0"  +  one int3 (0xCC) trap byte
        │
        ▼
build call frame:  align RSP to 16, push trap address as return address
RDI = path,  RSI = RTLD_NOW,  RIP = dlopen,  orig_rax = -1
        │
        ▼
PTRACE_CONT  ──►  dlopen loads the .so, constructor runs, dlopen returns
        │
        ▼
RET pops the trap address  ──►  int3 fires  ──►  SIGTRAP
        │
        ▼
read RAX (dlopen handle)  ──►  restore original registers  ──►  munmap + detach
```

Key details:

- **Symbol resolution.** The injector finds its *own* `dlopen` with
  `dlsym`/`dladdr`, computes the offset within libc, then adds that offset to the
  target's libc base (parsed from `/proc/<pid>/maps`, the file-offset-0 mapping).
  This assumes **both processes use the same libc build** (true on one machine).
- **Path resolution.** `dlopen()` resolves a relative path containing `/` against
  the *target's* CWD, not yours. The injector calls `realpath()` first so the
  library loads regardless of where the target is running. A missing file fails
  fast, before attaching.
- **16-byte stack alignment.** The System V AMD64 ABI requires `RSP % 16 == 8` at
  a function's entry. The target is stopped at an arbitrary point, so the
  injector aligns RSP down to 16 and then pushes the 8-byte return address. Skip
  this and glibc's SSE code (`movaps`) faults with SIGSEGV.
- **`orig_rax = -1`.** The target is usually blocked in a syscall (e.g. `read()`
  from `fgets`). Without this, the kernel restarts that syscall on resume —
  rewinding RIP by 2 and reloading `rax` — which clobbers the `dlopen` entry and
  crashes. Setting `orig_rax = -1` disables the restart.
- **Return trap.** A single `int3` byte sits just past the path string. It is
  pushed as `dlopen`'s return address, so when `dlopen` returns it traps back to
  the injector, which reads the handle from `RAX` and restores the target.

---

## Writing your own library

Any shared object works. To *do* something on load, use a constructor:

```c
#include <stdio.h>

__attribute__((constructor))
static void on_load(void)
{
    /* runs inside the target the moment dlopen() maps the library */
}
```

Build and inject:

```sh
gcc -fPIC -shared -o my_lib.so my_lib.c
./bin/injector --shared-object my_lib.so <PID>
```

The example `payloads/sharedObject.c` opens `./bin/flag.txt`, reads it, and
writes the contents to stdout from inside the target.

---

## Requirements & caveats

- **Linux x86-64** only.
- **Ptrace permission.** Run as root, or grant `CAP_SYS_PTRACE`, or set
  `/proc/sys/kernel/yama/ptrace_scope` to `0`.
- **Same libc assumption.** The target must load the same libc build as the
  injector (standard on a single host). A future version could parse the target's
  own dynamic symbol table instead.
- **Flag path is target-relative.** The example library opens `./bin/flag.txt`
  relative to the **target's** CWD. Start `example` from the project root, or the
  read fails (injection still succeeds — the library just reports the open error).

---

## Troubleshooting

| Symptom                                   | Likely cause                                                      |
| ----------------------------------------- | ----------------------------------------------------------------- |
| `Failed to resolve shared object path`    | The `.so` path doesn't exist (`realpath` failed).                 |
| `Failed to resolve remote dlopen`         | libc not found in the target's maps, or ambiguous mapping.        |
| `Remote dlopen returned NULL`             | Library not found at the resolved path, or its load failed.       |
| `SIGTRAP came from unexpected RIP`        | Call frame / return-trap mismatch.                                |
| Target crashes during `dlopen`            | Stack misalignment or syscall-restart (both handled — rebuild).   |
| `PTRACE_SEIZE` / attach errors            | Insufficient privileges or `ptrace_scope` restrictions.           |

See [`README-shellcode.md`](./README-shellcode.md) for injecting raw machine
code instead of a full library.

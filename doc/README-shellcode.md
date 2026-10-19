# Shellcode Injection

Inject and execute **raw shellcode** inside a running Linux x86-64 process using
`ptrace`, then cleanly return the target to its original execution.

> Educational / security-research tool. Only inject into processes you own or are
> explicitly authorized to test.

---

## Build

```sh
make
```

Relevant artifacts produced in `bin/`:

| Artifact            | Source                           | Purpose                              |
| ------------------- | -------------------------------- | ------------------------------------ |
| `bin/injector`      | `src/*.c`                        | The injector CLI                     |
| `bin/payload.bin`   | `payloads/payload_std_out.asm`   | Example raw shellcode (reads a flag) |
| `bin/example`       | `src/example.c`                  | A test target that blocks on stdin   |
| `bin/flag.txt`      | `payloads/flag.txt`              | Data the example payload reads       |

---

## Usage

```sh
./bin/injector --shellcode <payload_path> <pid> [rip_offset] [-debug]
```

- `--shellcode` — raw-shellcode mode (this is also the **default** when no mode flag is given).
- `<payload_path>` — a flat binary of machine code (e.g. assembled with `nasm -f bin`).
- `<pid>` — PID of the target process.
- `[rip_offset]` — byte offset into the payload to start executing at. **Default: `0`**.
- `[-debug]` — verbose diagnostics (register dumps, single-step trace).

Convenience wrapper that prompts for a PID:

```sh
./inject_shell.sh
```

### Quick demo

```sh
# Terminal 1 — start the target (keep it in the project dir, see "Flag path" below)
./bin/example
# -> prints "Process PID: <PID>" and blocks at "Enter your name:"

# Terminal 2 — inject the example payload
./bin/injector --shellcode ./bin/payload.bin <PID>
```

The payload prints the contents of `./bin/flag.txt` to the target's stdout, then
the target resumes normally (you can finish typing a name and it exits cleanly).

---

## How it works

```
load shellcode file  ──►  attach (PTRACE_SEIZE)  ──►  save original registers
        │                                                     │
        ▼                                                     ▼
 prepend 2 NOP bytes                               remote mmap (RWX) region
        │                                                     │
        ▼                                                     ▼
 write shellcode into the region  ──►  set RIP = region + rip_offset, orig_rax = -1
        │                                                     │
        ▼                                                     ▼
 single-step until the payload's terminating int3 (0xCC)
        │
        ▼
 restore original registers  ──►  munmap + detach  ──►  target continues normally
```

Key details:

- **2-NOP landing pad.** `loadPayloadFile()` prepends two `0x90` (NOP) bytes to the
  shellcode in memory. The default `rip_offset` of `0` starts on the first NOP;
  the NOPs fall through into the real entry. (The historical `rip_offset 2`
  jumped straight past them — both land in the same place.)
- **Executable memory.** The remote region is mapped `PROT_READ | PROT_WRITE | PROT_EXEC`
  so the shellcode can run in place.
- **`orig_rax = -1`.** The target is usually blocked in a syscall (e.g. `read()`
  from `fgets`). Without this, the kernel would try to *restart* that syscall on
  resume — rewinding RIP by 2 and reloading `rax` — corrupting the entry point.
  Setting `orig_rax = -1` tells the kernel "not in a syscall," so execution
  begins deterministically at `rip_offset`.
- **Clean termination.** The payload ends with `int3` (`0xCC`). The single-stepper
  detects it by checking the byte at `RIP-1` (not `si_code`, because stepping a
  `syscall` instruction also raises a non-`TRAP_TRACE` SIGTRAP). On detection it
  stops and the injector **restores the saved registers**, so the target resumes
  its original code instead of crashing. This is why there is no core dump.

---

## Writing your own payload

Requirements for a payload that returns control cleanly:

1. Position-independent machine code (`nasm -f bin`, `DEFAULT REL`, `ORG 0`).
2. End with an `int3` (`0xCC`) to signal completion to the injector.
3. Keep the stack balanced if you use it (the injector restores registers, but
   not arbitrary memory you scribble on).

The example `payloads/payload_std_out.asm` does: `open("./bin/flag.txt")` →
`read` → `write(stdout)` → `close` → `int3` (and a separate `int3` on the
failure path).

Assemble and inject:

```sh
nasm -f bin -o my_payload.bin my_payload.asm
./bin/injector --shellcode my_payload.bin <PID>
```

---

## Requirements & caveats

- **Linux x86-64** only.
- **Ptrace permission.** Run as root, or grant `CAP_SYS_PTRACE`, or set
  `/proc/sys/kernel/yama/ptrace_scope` to `0`.
- **Flag path is target-relative.** The example payload opens `./bin/flag.txt`
  relative to the **target's** current working directory. Start `example` from
  the project root, or the read fails (the injector still exits cleanly and the
  target survives — you just see no flag).
- **No core dump by design.** If injection fails mid-way the injector restores
  registers where possible; a failure after RIP is hijacked but before the
  terminating `int3` can still leave the target in an undefined state.

---

## Troubleshooting

| Symptom                                   | Likely cause                                                        |
| ----------------------------------------- | ------------------------------------------------------------------- |
| `Failed to open payload file`             | Wrong `payload_path`.                                               |
| Target segfaults after "Injection complete" | Payload didn't end in `int3`, or corrupted the stack.            |
| No flag printed, target survives          | Payload took its failure path (e.g. `open` failed — check the CWD). |
| `PTRACE_SEIZE` / attach errors            | Insufficient privileges or `ptrace_scope` restrictions.             |

See [`README-shared-object.md`](./README-shared-object.md) for loading a full
`.so` via `dlopen` instead of raw shellcode.

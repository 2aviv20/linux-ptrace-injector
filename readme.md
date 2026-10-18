# https://www.akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection


# make

# ./bin/example
# xxd -i bin/payload.bin > payload.h
# insert the PID

CLI modes:

```sh
./bin/injector --shellcode ./bin/payload.bin 1234 2 -debug
./bin/injector --shared-object ./library.so 1234
```

`--shellcode` is the default when no mode is specified. Mode flags are
mutually exclusive and may appear anywhere. Shared-object mode currently
returns an unsupported-mode error before loading a file or attaching to a
process; the shared-library injection backend is not implemented yet.

`main()` calls `inputFromUser()` to collect the mode, PID, path, RIP offset,
and debug flag in `InjectorOptions`, then dispatches to:

- `shellCodeInjector(pid, path, rip_offset, debug)`: owns payload loading,
  injection, and cleanup.
- `sharedObjectInjector(pid, path, debug)`: currently returns an unsupported
  error; no shared-object loading backend is implemented yet.

Argument parsing does not load files or attach to a target. `rip_offset` is
accepted only for shellcode mode.

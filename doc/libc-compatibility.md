## Libc Compatibility Tests

The injector was tested against four target variants built from the same source code:

- glibc dynamic
- glibc static
- musl dynamic
- musl static

The purpose of these tests is to verify which parts of the injector depend on the target's C library implementation and linking model.

### Test Matrix

| Target | Shellcode Injection | Shared Object Injection | Expected Reason |
|---|---|---|---|
| glibc dynamic | PASS | PASS | Dynamic glibc is mapped and `dlopen` can be resolved |
| glibc static | PASS | FAIL / unsupported | No normal dynamic `libc.so.6` mapping is available |
| musl dynamic | PASS | FAIL with current resolver | `dlopen` exists, but the current resolver assumes glibc |
| musl static | PASS | FAIL / unsupported | No dynamically loaded libc is available for resolving `dlopen` |

## glibc Dynamic

Built with:

```bash
gcc target_libc.c -o target_glibc_dynamic
```

This is the normal Linux case on systems such as Ubuntu.

The target loads glibc dynamically, so `/proc/<pid>/maps` contains a mapping for `libc.so.6`.

The shared-object injector can therefore:

```text
find remote libc
        ↓
resolve remote dlopen
        ↓
remote mmap
        ↓
write .so path
        ↓
call dlopen()
```

Expected result:

```text
Shellcode:      PASS
Shared Object:  PASS
```

## glibc Static

Built with:

```bash
gcc -static target_libc.c -o target_glibc_static
```

In a statically linked executable, the required glibc code is linked directly into the executable.

There is normally no separate `libc.so.6` mapping in the target.

The shellcode injector should still work because it mainly relies on `ptrace`, remote syscalls, and raw injected machine code.

The shared-object injector currently depends on finding a remote dynamic libc and resolving `dlopen`, so this case is expected to fail during symbol resolution.

Expected result:

```text
Shellcode:      PASS
Shared Object:  FAIL / unsupported
```

Typical failure stage:

```text
ATTACH           PASS
GET_REGISTERS    PASS
RESOLVE_DLOPEN   FAIL
```

## musl Dynamic

Built with:

```bash
musl-gcc target_libc.c -o target_musl_dynamic
```

musl is an alternative implementation of the C standard library commonly used by lightweight Linux distributions such as Alpine Linux.

A dynamically linked musl target still provides dynamic loading support, including `dlopen`.

However, the current injector resolves `dlopen` using assumptions based on glibc:

```text
local glibc dlopen offset
        +
remote glibc base
```

The binary layout and symbol offsets in musl are different, so the current resolver is not portable to musl.

Expected result with the current implementation:

```text
Shellcode:      PASS
Shared Object:  FAIL
```

This case could become supported in the future by resolving symbols directly from the target's actual mapped ELF libraries instead of assuming glibc.

## musl Static

Built with:

```bash
musl-gcc -static target_libc.c -o target_musl_static
```

This combines musl with static linking.

The libc implementation is included directly in the executable, so there is no separate dynamically mapped libc from which the injector can resolve `dlopen`.

Expected result:

```text
Shellcode:      PASS
Shared Object:  FAIL / unsupported
```

## Conclusion

These tests show an important difference between the two injection mechanisms.

Raw shellcode injection is mostly independent of the target's libc implementation:

```text
glibc / musl
dynamic / static
        ↓
shellcode injection should generally still work
```

Shared-object injection has stronger runtime dependencies:

```text
shared-object injection
        ↓
requires dynamic loader support
        ↓
requires reliable remote dlopen resolution
```

The current implementation is therefore primarily compatible with dynamically linked glibc targets.

Supporting dynamically linked musl targets would require improving the remote symbol resolver so it resolves `dlopen` from the target's actual ELF mappings instead of relying on local glibc offsets.
// payload_std_out_arm64.s — AArch64 port of payload_std_out_x86_64.asm
//
// Opens ./bin/flag.txt, reads it in a loop and writes the contents to stdout,
// then closes the file and returns to the caller with `ret` (branch to x30).
// The payload carries no breakpoint of its own: the injector plants a trap in
// the target and loads x30 with its address (via setupRemoteCall), so this
// `ret` lands on that trap and hands control back -- the same return-into-trap
// mechanism the shared-object (dlopen) path uses.
//
// Position-independent (ORG 0 equivalent): the path is reached PC-relative via
// adr, and no absolute relocations are used, so the raw .text bytes run at
// whatever address the injector mmaps them to.
//
// Linux/AArch64 syscall numbers: openat=56, read=63, write=64, close=57.
// Convention: number in x8, args in x0..x5, result in x0, enter with `svc #0`.

.text
.global _start
_start:
    // fd = openat(AT_FDCWD, path, O_RDONLY, 0)
    mov     x0, #-100           // AT_FDCWD (arm64 has no bare open(2))
    adr     x1, flag_path       // PC-relative address of the path string
    mov     x2, #0              // O_RDONLY
    mov     x3, #0              // mode (unused for O_RDONLY)
    mov     x8, #56             // openat
    svc     #0
    cmp     x0, #0
    b.lt    exit_failure        // negative return == -errno
    mov     x19, x0             // x19 = fd (kept across syscalls)

    sub     sp, sp, #4096       // 4096-byte read buffer on the stack

read_loop:
    // n = read(fd, buf, 4096)
    mov     x0, x19
    mov     x1, sp
    mov     x2, #4096
    mov     x8, #63             // read
    svc     #0
    cmp     x0, #0
    b.le    done                // 0 = EOF, <0 = error -> stop

    mov     x20, x0             // x20 = bytes left to write
    mov     x21, sp             // x21 = current buffer position
write_loop:
    // w = write(1, ptr, remaining)
    mov     x0, #1              // stdout
    mov     x1, x21
    mov     x2, x20
    mov     x8, #64             // write
    svc     #0
    cmp     x0, #0
    b.le    done                // write error -> stop
    add     x21, x21, x0        // ptr    += w
    subs    x20, x20, x0        // remaining -= w
    b.ne    write_loop          // keep writing until this chunk is drained
    b       read_loop           // then read the next chunk

done:
    add     sp, sp, #4096       // restore the stack we borrowed
    // close(fd)
    mov     x0, x19
    mov     x8, #57             // close
    svc     #0
    ret                         // return into the injector's planted trap (success)

exit_failure:
    ret                         // return into the injector's planted trap (failure)

flag_path:
    .asciz  "./bin/flag.txt"

; Linux x86-64, NASM syntax.
; Opens /flag.txt, copies its contents to stdout, then exits.

BITS 64
DEFAULT REL
ORG 0

_start:
    ; fd = open("/flag.txt", O_RDONLY, 0)
    mov     eax, 2                  ; SYS_open
    lea     rdi, [rel flag_path]
    xor     esi, esi                ; O_RDONLY
    xor     edx, edx
    syscall
    test    rax, rax
    js      .exit_failure
    mov     r12, rax                ; preserve the file descriptor

    sub     rsp, 4096               ; read buffer

.read:
    xor     eax, eax                ; SYS_read
    mov     rdi, r12
    mov     rsi, rsp
    mov     edx, 4096
    syscall
    test    rax, rax
    jle     .close

    ; Write all bytes returned by read(), handling partial writes.
    mov     rdx, rax
    mov     rsi, rsp
.write:
    mov     eax, 1                  ; SYS_write
    mov     edi, 1                  ; stdout
    syscall
    test    rax, rax
    jle     .close
    add     rsi, rax
    sub     rdx, rax
    jnz     .write
    jmp     .read

.close:
    mov     eax, 3                  ; SYS_close
    mov     rdi, r12
    syscall
    add     rsp, 4096

    xor     edi, edi                ; success status
    jmp     .exit

.exit_failure:
    mov     edi, 1

.exit:
    mov     eax, 60                 ; SYS_exit
    syscall

flag_path: db "/flag.txt", 0

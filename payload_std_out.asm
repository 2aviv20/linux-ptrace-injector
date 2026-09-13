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
    mov     r12, rax                ; preserve input fd

    ; open output file
    mov     eax, 2                  ; SYS_open
    lea     rdi, [rel out_flag_path]
    mov     esi, 0x601              ; O_WRONLY | O_CREAT | O_TRUNC
    mov     edx, 0644               ; mode
    syscall
    test    rax, rax
    js      .close_input
    mov     r13, rax                ; preserve output fd

    sub     rsp, 4096               ; read buffer

.read:
    xor     eax, eax                ; SYS_read
    mov     rdi, r12
    mov     rsi, rsp
    mov     edx, 4096
    syscall
    test    rax, rax
    jle     .close_output

    ; Write all bytes returned by read(), handling partial writes.
    mov     rdx, rax
    mov     rsi, rsp
.write:
    mov     eax, 1                  ; SYS_write
    mov     rdi, r13                ; output file fd
    syscall
    test    rax, rax
    jle     .close_output
    add     rsi, rax
    sub     rdx, rax
    jnz     .write
    jmp     .read

.close_output:
    add     rsp, 4096
    mov     eax, 3                  ; SYS_close
    mov     rdi, r13
    syscall

.close_input:
    mov     eax, 3                  ; SYS_close
    mov     rdi, r12
    syscall

    xor     edi, edi                ; success status
    jmp     .exit

.exit_failure:
    mov     edi, 1

.exit:
    mov     eax, 60                 ; SYS_exit
    syscall

flag_path: db "/flag.txt", 0
out_flag_path: db "/flag_out.txt", 0

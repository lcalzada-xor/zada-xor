bits 64
default rel

section .data
    nombre_k32: db 'k',0,'e',0,'r',0,'n',0,'e',0,'l',0,'3',0,'2',0,'.',0,'d',0,'l',0,'l',0
    comando:    db "cmd /c whoami", 0

section .text
    global main

main:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    and rsp, -16
    sub rsp, 32

    mov rax, [gs:0x60]
    mov rax, [rax + 0x18]
    lea r14, [rax + 0x10]

.siguiente_mod:
    mov r14, [r14]
    mov rbx, [r14 + 0x30]
    test rbx, rbx
    jz .fin
    mov r15, [r14 + 0x60]
    test r15, r15
    jz .siguiente_mod
    movzx ecx, word [r14 + 0x58]
    test ecx, ecx
    jz .siguiente_mod
    shr ecx, 1
    lea rsi, [nombre_k32]
    mov rdi, r15
    repe cmpsw
    jnz .siguiente_mod

    mov edx, [rbx + 0x3C]
    add rdx, rbx
    mov edx, [rdx + 0x88]
    add rdx, rbx

    mov esi, [rdx + 0x20]
    add rsi, rbx
    mov rcx, -1

.buscar_wexec:
    inc rcx
    lodsd
    add rax, rbx
    cmp dword [rax], 0x456E6957
    jnz .buscar_wexec
    cmp dword [rax + 4], 0x00636578
    jnz .buscar_wexec

    mov esi, [rdx + 0x24]
    add rsi, rbx
    mov cx, [rsi + rcx * 2]

    mov esi, [rdx + 0x1C]
    add rsi, rbx
    mov edx, [rsi + rcx * 4]
    add rdx, rbx
    mov r13, rdx

    lea rcx, [comando]
    mov edx, 1
    call r13

.fin:
    lea rsp, [rbp - 40]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    xor eax, eax
    ret
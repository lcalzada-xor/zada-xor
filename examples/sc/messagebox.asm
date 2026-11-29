bits 64
default rel

section .data
    libuser db "user32.dll", 0
    func    db "MessageBoxA", 0
    titulo  db "Aviso", 0
    mensaje db "PoolParty", 0

section .text
    global main

main:
    mov rax, [gs:0x60]
    mov rax, [rax + 0x18]
    mov rax, [rax + 0x20]
    mov rax, [rax]
    mov rax, [rax]
    mov rbx, [rax + 0x20]

    mov edx, [rbx + 0x3C]
    add rdx, rbx
    mov edx, [rdx + 0x88]
    add rdx, rbx

    mov esi, [rdx + 0x20]
    add rsi, rbx
    mov rcx, -1

.buscar_gpa:
    inc rcx
    lodsd
    add rax, rbx
    cmp dword [rax], 0x50746547
    jnz .buscar_gpa
    cmp dword [rax + 4], 0x41636F72
    jnz .buscar_gpa
    cmp dword [rax + 8], 0x65726464
    jnz .buscar_gpa

    mov esi, [rdx + 0x24]
    add rsi, rbx
    mov cx, [rsi + rcx * 2]

    mov esi, [rdx + 0x1C]
    add rsi, rbx
    mov edx, [rsi + rcx * 4]
    add rdx, rbx
    mov r12, rdx

    mov edx, [rbx + 0x3C]
    add rdx, rbx
    mov edx, [rdx + 0x88]
    add rdx, rbx

    mov esi, [rdx + 0x20]
    add rsi, rbx
    mov rcx, -1

.buscar_lla:
    inc rcx
    lodsd
    add rax, rbx
    cmp dword [rax], 0x64616F4C
    jnz .buscar_lla
    cmp dword [rax + 4], 0x7262694C
    jnz .buscar_lla
    cmp dword [rax + 8], 0x41797261
    jnz .buscar_lla

    mov esi, [rdx + 0x24]
    add rsi, rbx
    mov cx, [rsi + rcx * 2]

    mov esi, [rdx + 0x1C]
    add rsi, rbx
    mov edx, [rsi + rcx * 4]
    add rdx, rbx
    mov r13, rdx

    sub rsp, 40

    lea rcx, [libuser]
    call r13
    mov rcx, rax

    lea rdx, [func]
    call r12

    xor rcx, rcx
    lea rdx, [mensaje]
    lea r8, [titulo]
    xor r9, r9
    call rax

    add rsp, 40

    xor eax, eax
    ret
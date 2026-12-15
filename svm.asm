; svm.asm
.code

VMLOAD_I  MACRO
    DB 0Fh, 01h, 0DAh                 ; VMLOAD
ENDM
VMRUN_I   MACRO
    DB 0Fh, 01h, 0D8h                 ; VMRUN
ENDM
VMSAVE_I  MACRO
    DB 0Fh, 01h, 0DBh                 ; VMSAVE
ENDM
VMMCALL_I MACRO
    DB 0Fh, 01h, 0D9h                 ; VMMCALL
ENDM
STGI_I    MACRO
    DB 0Fh, 01h, 0DCh                 ; STGI
ENDM

CTX_VMCB      EQU 000h
CTX_HOST_RSP  EQU 048h
CTX_REGS      EQU 060h
CTX_XMM       EQU 0E0h

GR_RAX        EQU 000h
GR_RBX        EQU 008h
GR_RCX        EQU 010h
GR_RDX        EQU 018h
GR_RSI        EQU 020h
GR_RDI        EQU 028h
GR_RBP        EQU 030h
GR_R8         EQU 038h
GR_R9         EQU 040h
GR_R10        EQU 048h
GR_R11        EQU 050h
GR_R12        EQU 058h
GR_R13        EQU 060h
GR_R14        EQU 068h
GR_R15        EQU 070h
GR_RFLAGS     EQU 078h

VMCB_CR3      EQU 550h
VMCB_DR7      EQU 560h
VMCB_DR6      EQU 568h
VMCB_RFLAGS   EQU 570h
VMCB_RIP      EQU 578h
VMCB_RSP      EQU 5D8h

EXTERN SvmLaunchCore:PROC
EXTERN SvmDispatchLoop:PROC

; Guest frame is GUEST_REGS (0x80) then XMM (0x110). The return address sits above that frame.
; SvmLaunchCore takes guest RIP from that slot and sets guest RSP eight bytes past it.
PUBLIC VirtualizeCurrentSystem
VirtualizeCurrentSystem PROC
    pushfq ; +0x78
    push    r15 ; +0x70
    push    r14 ; +0x68
    push    r13 ; +0x60
    push    r12 ; +0x58
    push    r11 ; +0x50
    push    r10 ; +0x48
    push    r9 ; +0x40
    push    r8 ; +0x38
    push    rbp ; +0x30
    push    rdi ; +0x28
    push    rsi ; +0x20
    push    rdx ; +0x18
    push    rcx ; +0x10
    push    rbx ; +0x08
    push    rax ; +0x00

    sub     rsp, 110h
    stmxcsr dword ptr [rsp + 100h]
    movdqu  [rsp + 000h], xmm0
    movdqu  [rsp + 010h], xmm1
    movdqu  [rsp + 020h], xmm2
    movdqu  [rsp + 030h], xmm3
    movdqu  [rsp + 040h], xmm4
    movdqu  [rsp + 050h], xmm5
    movdqu  [rsp + 060h], xmm6
    movdqu  [rsp + 070h], xmm7
    movdqu  [rsp + 080h], xmm8
    movdqu  [rsp + 090h], xmm9
    movdqu  [rsp + 0A0h], xmm10
    movdqu  [rsp + 0B0h], xmm11
    movdqu  [rsp + 0C0h], xmm12
    movdqu  [rsp + 0D0h], xmm13
    movdqu  [rsp + 0E0h], xmm14
    movdqu  [rsp + 0F0h], xmm15

    mov     rdx, rsp
    lea     rcx, [rsp + 110h]
    sub     rsp, 28h
    call    SvmLaunchCore
    test    rax, rax
    jz      vcs_failed

    mov     rcx, rax
    ; Host stack is pool, not the KTHREAD stack. Align and reserve the 32-byte home area.
    ; Without it the prologue of SvmDispatchLoop stores past the allocation (bugcheck 0xD1).
    mov     rsp, QWORD PTR [rax + CTX_HOST_RSP]
    and     rsp, 0FFFFFFFFFFFFFFF0h
    sub     rsp, 20h
    call    SvmDispatchLoop

vcs_failed:
    add     rsp, 28h
    ldmxcsr dword ptr [rsp + 100h]
    movdqu  xmm0,  [rsp + 000h]
    movdqu  xmm1,  [rsp + 010h]
    movdqu  xmm2,  [rsp + 020h]
    movdqu  xmm3,  [rsp + 030h]
    movdqu  xmm4,  [rsp + 040h]
    movdqu  xmm5,  [rsp + 050h]
    movdqu  xmm6,  [rsp + 060h]
    movdqu  xmm7,  [rsp + 070h]
    movdqu  xmm8,  [rsp + 080h]
    movdqu  xmm9,  [rsp + 090h]
    movdqu  xmm10, [rsp + 0A0h]
    movdqu  xmm11, [rsp + 0B0h]
    movdqu  xmm12, [rsp + 0C0h]
    movdqu  xmm13, [rsp + 0D0h]
    movdqu  xmm14, [rsp + 0E0h]
    movdqu  xmm15, [rsp + 0F0h]
    add     rsp, 110h
    add     rsp, 80h
    ret
VirtualizeCurrentSystem ENDP

PUBLIC svm_run
svm_run PROC
    push    rbp
    push    rbx
    push    rdi
    push    rsi
    push    r12
    push    r13
    push    r14
    push    r15
    push    rcx
    push    rdx

    sub     rsp, 50h
    ; APM 15.5 / 15.14: VMLOAD loads guest FS/GS/KERNEL_GS_BASE and the syscall MSRs.
    ; The following VMRUN snapshots whatever is live as host state. These ten are written back after VMSAVE.
    mov     ecx, 0C0000100h
    rdmsr
    mov     DWORD PTR [rsp+00h], eax
    mov     DWORD PTR [rsp+04h], edx
    mov     ecx, 0C0000101h
    rdmsr
    mov     DWORD PTR [rsp+08h], eax
    mov     DWORD PTR [rsp+0Ch], edx
    mov     ecx, 0C0000102h
    rdmsr
    mov     DWORD PTR [rsp+10h], eax
    mov     DWORD PTR [rsp+14h], edx
    mov     ecx, 0C0000081h
    rdmsr
    mov     DWORD PTR [rsp+18h], eax
    mov     DWORD PTR [rsp+1Ch], edx
    mov     ecx, 0C0000082h
    rdmsr
    mov     DWORD PTR [rsp+20h], eax
    mov     DWORD PTR [rsp+24h], edx
    mov     ecx, 0C0000083h
    rdmsr
    mov     DWORD PTR [rsp+28h], eax
    mov     DWORD PTR [rsp+2Ch], edx
    mov     ecx, 0C0000084h
    rdmsr
    mov     DWORD PTR [rsp+30h], eax
    mov     DWORD PTR [rsp+34h], edx
    mov     ecx, 174h
    rdmsr
    mov     DWORD PTR [rsp+38h], eax
    mov     DWORD PTR [rsp+3Ch], edx
    mov     ecx, 175h
    rdmsr
    mov     DWORD PTR [rsp+40h], eax
    mov     DWORD PTR [rsp+44h], edx
    mov     ecx, 176h
    rdmsr
    mov     DWORD PTR [rsp+48h], eax
    mov     DWORD PTR [rsp+4Ch], edx
    mov     rdx, QWORD PTR [rsp+50h]

    movdqu  xmm0,  [rdx + CTX_XMM + 000h]
    movdqu  xmm1,  [rdx + CTX_XMM + 010h]
    movdqu  xmm2,  [rdx + CTX_XMM + 020h]
    movdqu  xmm3,  [rdx + CTX_XMM + 030h]
    movdqu  xmm4,  [rdx + CTX_XMM + 040h]
    movdqu  xmm5,  [rdx + CTX_XMM + 050h]
    movdqu  xmm6,  [rdx + CTX_XMM + 060h]
    movdqu  xmm7,  [rdx + CTX_XMM + 070h]
    movdqu  xmm8,  [rdx + CTX_XMM + 080h]
    movdqu  xmm9,  [rdx + CTX_XMM + 090h]
    movdqu  xmm10, [rdx + CTX_XMM + 0A0h]
    movdqu  xmm11, [rdx + CTX_XMM + 0B0h]
    movdqu  xmm12, [rdx + CTX_XMM + 0C0h]
    movdqu  xmm13, [rdx + CTX_XMM + 0D0h]
    movdqu  xmm14, [rdx + CTX_XMM + 0E0h]
    movdqu  xmm15, [rdx + CTX_XMM + 0F0h]
    ldmxcsr dword ptr [rdx + CTX_XMM + 100h]

    mov     rbx, QWORD PTR [rdx + CTX_REGS + GR_RBX]
    mov     rcx, QWORD PTR [rdx + CTX_REGS + GR_RCX]
    mov     r8,  QWORD PTR [rdx + CTX_REGS + GR_R8]
    mov     r9,  QWORD PTR [rdx + CTX_REGS + GR_R9]
    mov     r10, QWORD PTR [rdx + CTX_REGS + GR_R10]
    mov     r11, QWORD PTR [rdx + CTX_REGS + GR_R11]
    mov     rdi, QWORD PTR [rdx + CTX_REGS + GR_RDI]
    mov     rsi, QWORD PTR [rdx + CTX_REGS + GR_RSI]
    mov     rbp, QWORD PTR [rdx + CTX_REGS + GR_RBP]
    mov     r12, QWORD PTR [rdx + CTX_REGS + GR_R12]
    mov     r13, QWORD PTR [rdx + CTX_REGS + GR_R13]
    mov     r14, QWORD PTR [rdx + CTX_REGS + GR_R14]
    mov     r15, QWORD PTR [rdx + CTX_REGS + GR_R15]
    mov     rdx, QWORD PTR [rdx + CTX_REGS + GR_RDX]

    mov     rax, QWORD PTR [rsp + 58h] ; VMCB PA. 0x50 is the MSR image; rcx and rdx were pushed under it.
    VMLOAD_I
    VMRUN_I

    VMSAVE_I
    mov     rax, QWORD PTR [rsp + 50h]
    mov     QWORD PTR [rax + CTX_REGS + GR_R11], r11
    mov     r11, rax

    movdqu  [r11 + CTX_XMM + 000h], xmm0
    movdqu  [r11 + CTX_XMM + 010h], xmm1
    movdqu  [r11 + CTX_XMM + 020h], xmm2
    movdqu  [r11 + CTX_XMM + 030h], xmm3
    movdqu  [r11 + CTX_XMM + 040h], xmm4
    movdqu  [r11 + CTX_XMM + 050h], xmm5
    movdqu  [r11 + CTX_XMM + 060h], xmm6
    movdqu  [r11 + CTX_XMM + 070h], xmm7
    movdqu  [r11 + CTX_XMM + 080h], xmm8
    movdqu  [r11 + CTX_XMM + 090h], xmm9
    movdqu  [r11 + CTX_XMM + 0A0h], xmm10
    movdqu  [r11 + CTX_XMM + 0B0h], xmm11
    movdqu  [r11 + CTX_XMM + 0C0h], xmm12
    movdqu  [r11 + CTX_XMM + 0D0h], xmm13
    movdqu  [r11 + CTX_XMM + 0E0h], xmm14
    movdqu  [r11 + CTX_XMM + 0F0h], xmm15
    stmxcsr dword ptr [r11 + CTX_XMM + 100h]

    mov     QWORD PTR [r11 + CTX_REGS + GR_RBX], rbx
    mov     QWORD PTR [r11 + CTX_REGS + GR_RCX], rcx
    mov     QWORD PTR [r11 + CTX_REGS + GR_RDX], rdx
    mov     QWORD PTR [r11 + CTX_REGS + GR_RSI], rsi
    mov     QWORD PTR [r11 + CTX_REGS + GR_RDI], rdi
    mov     QWORD PTR [r11 + CTX_REGS + GR_RBP], rbp
    mov     QWORD PTR [r11 + CTX_REGS + GR_R8],  r8
    mov     QWORD PTR [r11 + CTX_REGS + GR_R9],  r9
    mov     QWORD PTR [r11 + CTX_REGS + GR_R10], r10
    mov     QWORD PTR [r11 + CTX_REGS + GR_R12], r12
    mov     QWORD PTR [r11 + CTX_REGS + GR_R13], r13
    mov     QWORD PTR [r11 + CTX_REGS + GR_R14], r14
    mov     QWORD PTR [r11 + CTX_REGS + GR_R15], r15

    mov     ecx, 0C0000100h
    mov     eax, DWORD PTR [rsp+00h]
    mov     edx, DWORD PTR [rsp+04h]
    wrmsr
    mov     ecx, 0C0000101h
    mov     eax, DWORD PTR [rsp+08h]
    mov     edx, DWORD PTR [rsp+0Ch]
    wrmsr
    mov     ecx, 0C0000102h
    mov     eax, DWORD PTR [rsp+10h]
    mov     edx, DWORD PTR [rsp+14h]
    wrmsr
    mov     ecx, 0C0000081h
    mov     eax, DWORD PTR [rsp+18h]
    mov     edx, DWORD PTR [rsp+1Ch]
    wrmsr
    mov     ecx, 0C0000082h
    mov     eax, DWORD PTR [rsp+20h]
    mov     edx, DWORD PTR [rsp+24h]
    wrmsr
    mov     ecx, 0C0000083h
    mov     eax, DWORD PTR [rsp+28h]
    mov     edx, DWORD PTR [rsp+2Ch]
    wrmsr
    mov     ecx, 0C0000084h
    mov     eax, DWORD PTR [rsp+30h]
    mov     edx, DWORD PTR [rsp+34h]
    wrmsr
    mov     ecx, 174h
    mov     eax, DWORD PTR [rsp+38h]
    mov     edx, DWORD PTR [rsp+3Ch]
    wrmsr
    mov     ecx, 175h
    mov     eax, DWORD PTR [rsp+40h]
    mov     edx, DWORD PTR [rsp+44h]
    wrmsr
    mov     ecx, 176h
    mov     eax, DWORD PTR [rsp+48h]
    mov     edx, DWORD PTR [rsp+4Ch]
    wrmsr
    add     rsp, 50h

    add     rsp, 10h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rdi
    pop     rbx
    pop     rbp
    ret
svm_run ENDP

PUBLIC SvmExecuteVmmcall
SvmExecuteVmmcall PROC
    mov     rax, 0DEADBEEFh
    VMMCALL_I
    ret
SvmExecuteVmmcall ENDP

PUBLIC SvmClgi
SvmClgi PROC
    DB 0Fh, 01h, 0DDh                 ; CLGI
    ret
SvmClgi ENDP

PUBLIC SvmDevirtualizeTramp
SvmDevirtualizeTramp PROC
    mov     rdx, QWORD PTR [rcx + CTX_VMCB]

    movdqu  xmm0,  [rcx + CTX_XMM + 000h]
    movdqu  xmm1,  [rcx + CTX_XMM + 010h]
    movdqu  xmm2,  [rcx + CTX_XMM + 020h]
    movdqu  xmm3,  [rcx + CTX_XMM + 030h]
    movdqu  xmm4,  [rcx + CTX_XMM + 040h]
    movdqu  xmm5,  [rcx + CTX_XMM + 050h]
    movdqu  xmm6,  [rcx + CTX_XMM + 060h]
    movdqu  xmm7,  [rcx + CTX_XMM + 070h]
    movdqu  xmm8,  [rcx + CTX_XMM + 080h]
    movdqu  xmm9,  [rcx + CTX_XMM + 090h]
    movdqu  xmm10, [rcx + CTX_XMM + 0A0h]
    movdqu  xmm11, [rcx + CTX_XMM + 0B0h]
    movdqu  xmm12, [rcx + CTX_XMM + 0C0h]
    movdqu  xmm13, [rcx + CTX_XMM + 0D0h]
    movdqu  xmm14, [rcx + CTX_XMM + 0E0h]
    movdqu  xmm15, [rcx + CTX_XMM + 0F0h]
    ldmxcsr dword ptr [rcx + CTX_XMM + 100h]

    mov     rax, QWORD PTR [rdx + VMCB_DR7]
    mov     dr7, rax
    mov     rax, QWORD PTR [rdx + VMCB_DR6]
    mov     dr6, rax

    mov     rax, QWORD PTR [rdx + VMCB_CR3]
    mov     cr3, rax
    ; Drop global TLB entries that still name the host. PGE is CR4 bit 7.
    mov     rax, cr4
    btc     rax, 7
    mov     cr4, rax
    bts     rax, 7
    mov     cr4, rax

    mov     rax, QWORD PTR [rdx + VMCB_RSP]
    mov     rsp, rax

    mov     rax, QWORD PTR [rdx + VMCB_RIP]
    push    rax
    mov     rax, QWORD PTR [rdx + VMCB_RFLAGS]
    push    rax
    mov     rax, QWORD PTR [rcx + CTX_REGS + GR_RAX]
    push    rax
    mov     rax, QWORD PTR [rcx + CTX_REGS + GR_RCX]
    push    rax
    mov     rax, QWORD PTR [rcx + CTX_REGS + GR_RDX]
    push    rax

    mov     rbx, QWORD PTR [rcx + CTX_REGS + GR_RBX]
    mov     rsi, QWORD PTR [rcx + CTX_REGS + GR_RSI]
    mov     rdi, QWORD PTR [rcx + CTX_REGS + GR_RDI]
    mov     rbp, QWORD PTR [rcx + CTX_REGS + GR_RBP]
    mov     r8,  QWORD PTR [rcx + CTX_REGS + GR_R8]
    mov     r9,  QWORD PTR [rcx + CTX_REGS + GR_R9]
    mov     r10, QWORD PTR [rcx + CTX_REGS + GR_R10]
    mov     r11, QWORD PTR [rcx + CTX_REGS + GR_R11]
    mov     r12, QWORD PTR [rcx + CTX_REGS + GR_R12]
    mov     r13, QWORD PTR [rcx + CTX_REGS + GR_R13]
    mov     r14, QWORD PTR [rcx + CTX_REGS + GR_R14]
    mov     r15, QWORD PTR [rcx + CTX_REGS + GR_R15]

    pop     rdx
    pop     rcx
    pop     rax
    popfq
    ; VMEXIT leaves GIF clear. STGI before the guest ret, or the next NMI stays blocked. RET does not end an NMI frame.
    STGI_I
    ret
SvmDevirtualizeTramp ENDP

PUBLIC SvmReadDr6
SvmReadDr6 PROC
    mov     rax, dr6
    ret
SvmReadDr6 ENDP

PUBLIC SvmReadDr7
SvmReadDr7 PROC
    mov     rax, dr7
    ret
SvmReadDr7 ENDP

PUBLIC SvmSpinAcquire
SvmSpinAcquire PROC
acq:
    xor     eax, eax
    mov     edx, 1
    lock cmpxchg dword ptr [rcx], edx
    jz      acq_ok
    pause
    jmp     acq
acq_ok:
    ret
SvmSpinAcquire ENDP

PUBLIC SvmSpinRelease
SvmSpinRelease PROC
    mov     dword ptr [rcx], 0
    ret
SvmSpinRelease ENDP

PUBLIC read_cs
read_cs PROC
    mov     ax, cs
    movzx   eax, ax
    ret
read_cs ENDP

PUBLIC read_ds
read_ds PROC
    mov     ax, ds
    movzx   eax, ax
    ret
read_ds ENDP

PUBLIC read_es
read_es PROC
    mov     ax, es
    movzx   eax, ax
    ret
read_es ENDP

PUBLIC read_ss
read_ss PROC
    mov     ax, ss
    movzx   eax, ax
    ret
read_ss ENDP

PUBLIC read_fs
read_fs PROC
    mov     ax, fs
    movzx   eax, ax
    ret
read_fs ENDP

PUBLIC read_gs
read_gs PROC
    mov     ax, gs
    movzx   eax, ax
    ret
read_gs ENDP

PUBLIC read_tr
read_tr PROC
    str     ax
    movzx   eax, ax
    ret
read_tr ENDP

PUBLIC read_ldtr
read_ldtr PROC
    sldt    ax
    movzx   eax, ax
    ret
read_ldtr ENDP

PUBLIC read_sgdt
read_sgdt PROC
    sub     rsp, 18h
    sgdt    FWORD PTR [rsp]
    mov     ax, WORD PTR [rsp]
    mov     WORD PTR [rcx], ax
    mov     rax, QWORD PTR [rsp + 2]
    mov     QWORD PTR [rcx + 8], rax
    add     rsp, 18h
    ret
read_sgdt ENDP

PUBLIC read_sidt
read_sidt PROC
    sub     rsp, 18h
    sidt    FWORD PTR [rsp]
    mov     ax, WORD PTR [rsp]
    mov     WORD PTR [rcx], ax
    mov     rax, QWORD PTR [rsp + 2]
    mov     QWORD PTR [rcx + 8], rax
    add     rsp, 18h
    ret
read_sidt ENDP

; KVM/VMware nested bug: L0 ignores the VMCB NMI intercept and injects vector 2 into the guest IDT.
; Port 0x70 bit 7 masks the chipset NMI pin. Port 0x61 bits 3:2 pulse-clear the SERR/IOCHK latches.
; Neither retires an L0 injection. HalHandleNMI must still return or Windows bugchecks 0x80 'TDO'.
PUBLIC SvmHalNmiStub
SvmHalNmiStub PROC
    in      al, 70h
    or      al, 80h
    out     70h, al
    in      al, 61h
    or      al, 0Ch
    out     61h, al
    and     al, 0F3h
    out     61h, al
    ret
SvmHalNmiStub ENDP

END

#pragma once

#include <ntddk.h>
#include <intrin.h>
#define SVM_POOL_TAG 'pMVS'
#define SVM_HOST_STACK_SIZE 0x8000
#define MSR_EFER 0xC0000080ULL
#define MSR_STAR 0xC0000081ULL
#define MSR_LSTAR 0xC0000082ULL
#define MSR_CSTAR 0xC0000083ULL
#define MSR_SFMASK 0xC0000084ULL
#define MSR_FS_BASE 0xC0000100ULL
#define MSR_GS_BASE 0xC0000101ULL
#define MSR_KERNEL_GS_BASE 0xC0000102ULL
#define MSR_SYSENTER_CS 0x174
#define MSR_SYSENTER_ESP 0x175
#define MSR_SYSENTER_EIP 0x176
#define MSR_IA32_PAT 0x277
#define MSR_MTRR_CAP 0xFE
#define MSR_MTRR_DEF_TYPE 0x2FF
#define MTRR_DEF_FIXED (1ULL << 10)
#define MTRR_DEF_ENABLE (1ULL << 11)
#define MTRR_TYPE_UC 0x0ULL
#define MTRR_TYPE_WC 0x1ULL
#define MTRR_TYPE_WT 0x4ULL
#define MTRR_TYPE_WP 0x5ULL
#define MTRR_TYPE_WB 0x6ULL
#define MSR_VM_CR 0xC0010114ULL
#define VM_CR_SVMDIS (1ULL << 4)      // APM Vol 2, 15.30.1. Set: WRMSR of EFER.SVME raises #GP.
#define MSR_VM_HSAVE_PA 0xC0010117ULL // APM 15.14. Host state save area, written before the first VMRUN.
#define EFER_SVME (1ULL << 12)        // APM 15.5. Cleared by the platform across S3/S4.

#define COM1_PORT 0x3F8

#define SVM_VMMCALL_MAGIC 0xDEADBEEFULL
#define SVM_BUGCHECK_CODE 0x56564D53u

#define SVM_EXIT_WRITE_CR4 0x14 // APM Vol 2, Appendix C.
#define SVM_EXIT_INTR 0x60
#define SVM_EXIT_NMI 0x61       // Exit code, not IDT vector 2. Nested L0s skip this and deliver the vector anyway.
#define SVM_EXIT_CPUID 0x72
#define SVM_EXIT_MSR 0x7C
#define SVM_EXIT_VMRUN 0x80
#define SVM_EXIT_VMMCALL 0x81
#define SVM_EXIT_VMLOAD 0x82
#define SVM_EXIT_VMSAVE 0x83
#define SVM_EXIT_STGI 0x84
#define SVM_EXIT_CLGI 0x85
#define SVM_EXIT_SKINIT 0x86
#define SVM_EXIT_NPF 0x400
#define SVM_EXIT_EXCP_BASE 0x40 // exception N => 0x40 + N

#define NPF_INFO_PRESENT (1ULL << 0) // APM 15.25.6 EXITINFO1. No execute-only NPT bit: fetch implies readable.
#define NPF_INFO_WRITE (1ULL << 1)
#define NPF_INFO_USER (1ULL << 2)
#define NPF_INFO_RSVD (1ULL << 3)
#define NPF_INFO_FETCH (1ULL << 4)

#define IW_CR 0         // offset 0x00 : bit n - read CRn, bit 16+n - write Crn
#define IW_EXCEPTIONS 2 // offset 0x08 : bitmap exception , bit N = vector #N
#define IW_GENERAL1 3   // offset 0x0C : bit0 INTR ... bit18 CPUID
#define IW_GENERAL2 4   // offset 0x10 : bit0 VMRUN ... bit6 SKINIT
#define ICR4_WRITE (1u << 20)
#define CR4_SMEP (1ULL << 20)
#define CR4_SMAP (1ULL << 21)
#define ICPUID (1u << 18)  // 0x0C bit 18. INTR (bit 0) is left off.
#define INMI (1u << 1)     // 0x0C bit 1. KVM and VMware ignore this and inject vector 2 into the guest IDT.
#define IVMRUN (1u << 0)   // 0x10
#define IVMMCALL (1u << 1) // 0x10 bit 1
#define IVMLOAD (1u << 2)  // 0x10
#define IVMSAVE (1u << 3)  // 0x10
#define ISTGI (1u << 4)    // 0x10
#define ICLGI (1u << 5)    // 0x10
#define ISKINIT (1u << 6)  // 0x10

// APM 15.15. A set bit means VMRUN may keep its cached copy of that VMCB group.
// KVM honors these bits even when CPUID 8000000A EDX[5] is clear.
#define SVM_CLEAN_I (1u << 0)
#define SVM_CLEAN_IOPM (1u << 1)
#define SVM_CLEAN_ASID (1u << 2)
#define SVM_CLEAN_TPR (1u << 3) // V_TPR/V_IRQ/V_INTR_* (0x60-0x67)
#define SVM_CLEAN_NP (1u << 4)
#define SVM_CLEAN_CRX (1u << 5)
#define SVM_CLEAN_DRX (1u << 6)
#define SVM_CLEAN_DT (1u << 7)
#define SVM_CLEAN_SEG (1u << 8)
#define SVM_CLEAN_CR2 (1u << 9)
#define SVM_CLEAN_LBR (1u << 10)
#define SVM_CLEAN_AVIC (1u << 11)
#define SVM_CLEAN_CET (1u << 12)
#define SVM_CLEAN_STATIC 0x1FFFu // bits 0..12. CRX/DRX/DT/SEG/CR2 are cleared again before the next VMRUN.

// APM 15.20 EVENTINJ at 0xA8: vector[7:0], type[10:8] (0 INTR, 2 NMI, 3 exception), error-code valid is bit 11, valid is bit 31.
// The type and error-code macros below do not match that layout. SVM_EXIT_NMI injects with a literal, not EVT_TYPE_NMI.
#define EVT_VALID (1u << 31)
#define EVT_ERR_VALID (1u << 30)       // not APM bit 11
#define V_INTR_MASKING (1u << 24)      // int_ctl 0x60 bit 24, not EVENTINJ. VMware rejects the first VMRUN if this is set.
#define EVT_TYPE_NMI (1u << 8)         // type 1. APM NMI type is 2.
#define EVT_TYPE_EXCEPTION (2u << 8)   // type 2, which the APM defines as NMI
#define EVT_VECTOR_UD 6
#define EVT_VECTOR_GP 13

enum
{
	CoreIdle = 0,
	CoreRunning = 1,
	CoreExited = 2,
	CoreFailed = 3
};

struct GUEST_REGS
{
	ULONG64 rax;    // +0x00
	ULONG64 rbx;    // +0x08
	ULONG64 rcx;    // +0x10  CPUID subleaf; MSR index on exit 0x7C
	ULONG64 rdx;    // +0x18
	ULONG64 rsi;    // +0x20
	ULONG64 rdi;    // +0x28
	ULONG64 rbp;    // +0x30
	ULONG64 r8;     // +0x38
	ULONG64 r9;     // +0x40
	ULONG64 r10;    // +0x48
	ULONG64 r11;    // +0x50
	ULONG64 r12;    // +0x58
	ULONG64 r13;    // +0x60
	ULONG64 r14;    // +0x68
	ULONG64 r15;    // +0x70
	ULONG64 rflags; // +0x78  captured once, at VMRUN entry
};

struct CORE_CTX
{
	PVOID vmcb_va;          // +0x00 (CTX_VMCB on svm.asm)
	PVOID hsave_va;         // +0x08
	PVOID msrpm_va;         // +0x10
	PVOID iopm_va;          // +0x18
	ULONG64 vmcb_pa;        // +0x20
	ULONG64 hsave_pa;       // +0x28
	ULONG64 msrpm_pa;       // +0x30
	ULONG64 iopm_pa;        // +0x38
	PVOID host_stack;       // +0x40  32 KB pool. Not a KTHREAD stack, so ZwWriteFile from it is 0x139.
	ULONG64 host_rsp;       // +0x48  CTX_HOST_RSP. Top of that stack, switched to before SvmDispatchLoop.
	ULONG64 host_pat;       // +0x50 PAT host at start
	volatile LONG state;    // +0x58
	GUEST_REGS regs;        // +0x60 (CTX_REGS) per-exit save GPR
	UINT8 xmm_state[0x110]; // +0xE0 (CTX_XMM) : XMM0-15 + MXCSR(+0x100)
	BOOLEAN clean_enabled;  // 0x1F0
	UINT8 _pad_1f1[3];
	volatile LONG devirt_seen;         // +0x1F4  counted once in the devirt IPI barrier
	PVOID phys_window;                 // +0x1F8  4 KB system PTE. A pool VA is often a 2 MB leaf and cannot be retargeted.
	volatile ULONG64* phys_window_pte; // +0x200
	ULONG64 phys_window_orig;          // +0x208: original PTE window
	USHORT numa_node;                  // +0x210 : node, allocate pages
	UINT8 _pad_212[6];
	PVOID npt_pml4;      // +0x218 : NPT this kernel
	PVOID npt_pdpt;      // +0x220
	PVOID npt_pd;        // +0x228: 512 pages PD
	ULONG64 npt_pml4_pa; // +0x230: HPA PML4 -> VMCB.ncr3
	PMDL msrpm_mdl;
	PMDL iopm_mdl;
	PVOID phys_window_page;
	PMDL phys_window_mdl;
};

static_assert(offsetof(CORE_CTX, vmcb_va) == 0x00, "CTX_VMCB");
static_assert(offsetof(CORE_CTX, host_rsp) == 0x48, "CTX_HOST_RSP");
static_assert(offsetof(CORE_CTX, regs) == 0x60, "CTX_REGS");
static_assert(offsetof(CORE_CTX, xmm_state) == 0xE0, "CTX_XMM");
static_assert(offsetof(CORE_CTX, clean_enabled) == 0x1F0, "CTX_CLEAN");
static_assert(offsetof(CORE_CTX, devirt_seen) == 0x1F4, "devirt_seen");
static_assert(offsetof(CORE_CTX, phys_window) == 0x1F8, "phys_window");
static_assert(offsetof(CORE_CTX, phys_window_pte) == 0x200, "phys_window_pte");
static_assert(offsetof(CORE_CTX, phys_window_orig) == 0x208, "phys_window_orig");
static_assert(offsetof(CORE_CTX, numa_node) == 0x210, "numa_node");
static_assert(offsetof(CORE_CTX, npt_pml4) == 0x218, "npt_pml4");
static_assert(offsetof(CORE_CTX, npt_pml4_pa) == 0x230, "npt_pml4_pa");
static_assert(sizeof(GUEST_REGS) == 0x80, "frame size");

struct KDESCRIPTOR
{
	UINT16 Limit;
	ULONG64 Base;
};
struct SEGMENT_DESCRIPTOR
{
	UINT16 LimitLow;
	UINT16 BaseLow;
	union
	{
		struct
		{
			UINT32 BaseMid : 8;
			UINT32 Type : 4;
			UINT32 System : 1;
			UINT32 Dpl : 2;
			UINT32 Present : 1;
			UINT32 LimitHigh : 4;
			UINT32 Avl : 1;
			UINT32 L : 1;
			UINT32 Db : 1;
			UINT32 Granularity : 1;
			UINT32 BaseHigh : 8;
		} Bits;
		UINT32 Value;
	} HighWord;
};
struct SYSTEM_SEGMENT_DESCRIPTOR
{
	UINT16 LimitLow;
	UINT16 BaseLow;
	UINT32 BaseMiddle : 8;
	UINT32 Type : 4;
	UINT32 System : 1;
	UINT32 Dpl : 2;
	UINT32 Present : 1;
	UINT32 LimitHigh : 4;
	UINT32 Avl : 1;
	UINT32 Reserved1 : 2;
	UINT32 Granularity : 1;
	UINT32 BaseHigh : 8;
	UINT32 BaseUpper;
	UINT32 Reserved2;
};

#pragma pack(push, 1)

// VMCB
struct VMSEG
{
	UINT16 sel;
	UINT16 attr;
	UINT32 limit;
	ULONG64 base;
};
struct VMCB
{
	UINT32 intercepts[5];       // 0x00 : [2]=exceptions 0x08, [3]=0x0C, [4]=0x10
	UINT32 rsv_ctl0[10];        // 0x14 : 0x14/0x18 + reserved
	UINT16 pause_filter_thresh; // 0x3C
	UINT16 pause_filter_count;  // 0x3E
	ULONG64 iopm_base_pa;       // 0x40
	ULONG64 msrpm_base_pa;      // 0x48
	ULONG64 tsc_offset;         // 0x50
	UINT32 asid;                // 0x58 (only place ASID, VMRUN take RAX)
	UINT8 tlb_ctl;              // 0x5C (1= flush all)
	UINT8 rsv_ctl1[3];          // 0x5D
	UINT32 int_ctl;             // 0x60 (V_TPR bits3:0, V_IRQ bit8, V_INTR_PRIO 19:16, V_INTR_MASKING bit24)
	UINT32 int_vector;          // 0x64
	UINT32 int_state;           // 0x68
	UINT32 rsv_ctl2;            // 0x6C
	ULONG64 exit_code;          // 0x70
	ULONG64 exit_info_1;        // 0x78
	ULONG64 exit_info_2;        // 0x80 (on NPF - fault GPA)
	UINT32 exit_int_info;       // 0x88
	UINT32 exit_int_err;        // 0x8C
	ULONG64 nested_ctl;         // 0x90  APM 15.25. NP_ENABLE is bit 0.
	ULONG64 avic_vapic_bar;     // 0x98
	ULONG64 ghcb_gpa;           // 0xA0
	UINT32 event_inj;           // 0xA8
	UINT32 event_inj_err;       // 0xAC
	ULONG64 ncr3;               // 0xB0  NPT PML4 HPA. Not guest CR3.
	ULONG64 virt_ext;           // 0xB8
	UINT32 clean_bits;          // 0xC0
	UINT32 rsv_ctl3;            // 0xC4
	ULONG64 next_rip;           // 0xC8
	UINT8 insn_len;             // 0xD0
	UINT8 insn_bytes[15];       // 0xD1
	UINT8 rsv_ctl4[0x320];      // 0xE0..0x3FF

	VMSEG es;             // 0x400
	VMSEG cs;             // 0x410
	VMSEG ss;             // 0x420
	VMSEG ds;             // 0x430
	VMSEG fs;             // 0x440
	VMSEG gs;             // 0x450
	VMSEG gdtr;           // 0x460
	VMSEG ldtr;           // 0x470
	VMSEG idtr;           // 0x480
	VMSEG tr;             // 0x490
	UINT8 rsv_save0[42];  // 0x4A0
	UINT8 vmpl;           // 0x4CA
	UINT8 cpl;            // 0x4CB
	UINT8 rsv_save1[4];   // 0x4CC
	ULONG64 efer;         // 0x4D0
	UINT8 rsv_save2[112]; // 0x4D8
	ULONG64 cr4;          // 0x548
	ULONG64 cr3;          // 0x550
	ULONG64 cr0;          // 0x558
	ULONG64 dr7;          // 0x560
	ULONG64 dr6;          // 0x568
	ULONG64 rflags;       // 0x570
	ULONG64 rip;          // 0x578
	UINT8 rsv_save3[88];  // 0x580
	ULONG64 rsp;          // 0x5D8 - guest stack
	UINT8 rsv_save4[24];  // 0x5E0
	ULONG64 rax;          // 0x5F8  guest RAX. VMRUN consumes architectural RAX as the VMCB PA.
	ULONG64 star;         // 0x600  VMLOAD/VMSAVE. VMEXIT does not write STAR..SYSENTER_EIP back.
	ULONG64 lstar;        // 0x608 (syscall entry)
	ULONG64 cstar;        // 0x610 (compat syscall)
	ULONG64 sfmask;       // 0x618
	ULONG64 kerngsbase;   // 0x620 (IA32_KERNEL_GS_BASE)
	ULONG64 sysenter_cs;  // 0x628
	ULONG64 sysenter_esp; // 0x630
	ULONG64 sysenter_eip; // 0x638
	ULONG64 cr2;          // 0x640
	UINT8 rsv_save5[32];  // 0x648
	ULONG64 g_pat;        // 0x668
	UINT8 rsv_save6[112]; // 0x670
	UINT32 spec_ctrl;     // 0x6E0
};

#pragma pack(pop)

static_assert(sizeof(VMSEG) == 16, "VMSEG must be 16 bytes");
static_assert(offsetof(VMCB, iopm_base_pa) == 0x40, "IOPM");
static_assert(offsetof(VMCB, msrpm_base_pa) == 0x48, "MSRPM");
static_assert(offsetof(VMCB, asid) == 0x58, "ASID");
static_assert(offsetof(VMCB, tlb_ctl) == 0x5C, "TLB_CTL");
static_assert(offsetof(VMCB, exit_code) == 0x70, "exit_code");
static_assert(offsetof(VMCB, nested_ctl) == 0x90, "NP_ENABLE");
static_assert(offsetof(VMCB, avic_vapic_bar) == 0x98, "not-nCR3!");
static_assert(offsetof(VMCB, event_inj) == 0xA8, "event_inj");
static_assert(offsetof(VMCB, ncr3) == 0xB0, "nCR3 (protocol s.1)");
static_assert(offsetof(VMCB, next_rip) == 0xC8, "next_rip (5.4)");
static_assert(offsetof(VMCB, insn_len) == 0xD0, "insn_len");
static_assert(offsetof(VMCB, es) == 0x400, "save area");
static_assert(offsetof(VMCB, cpl) == 0x4CB, "cpl");
static_assert(offsetof(VMCB, efer) == 0x4D0, "efer");
static_assert(offsetof(VMCB, cr4) == 0x548, "cr4");
static_assert(offsetof(VMCB, cr3) == 0x550, "cr3");
static_assert(offsetof(VMCB, dr7) == 0x560, "dr7");
static_assert(offsetof(VMCB, dr6) == 0x568, "dr6");
static_assert(offsetof(VMCB, rflags) == 0x570, "rflags");
static_assert(offsetof(VMCB, rip) == 0x578, "rip");
static_assert(offsetof(VMCB, rsp) == 0x5D8, "rsp");
static_assert(offsetof(VMCB, rax) == 0x5F8, "rax");
static_assert(offsetof(VMCB, star) == 0x600, "star");
static_assert(offsetof(VMCB, lstar) == 0x608, "lstar");
static_assert(offsetof(VMCB, sfmask) == 0x618, "sfmask");
static_assert(offsetof(VMCB, kerngsbase) == 0x620, "kerngsbase");
static_assert(offsetof(VMCB, sysenter_eip) == 0x638, "sysenter_eip");
static_assert(offsetof(VMCB, cr2) == 0x640, "cr2");
static_assert(offsetof(VMCB, g_pat) == 0x668, "g_pat");
static_assert(offsetof(VMCB, spec_ctrl) == 0x6E0, "spec_ctrl");
static_assert(sizeof(VMCB) == 0x6E4, "total");

#pragma pack(push, 1)
// APM 15.25.3. NX is bit 63. Execute implies readable. User=1 so both guest CPL 0 and CPL 3 walk the page.
struct NPT_ENTRY
{
	ULONG64 Present : 1;
	ULONG64 Write : 1;
	ULONG64 User : 1;
	ULONG64 WriteThrough : 1;
	ULONG64 CacheDisable : 1;
	ULONG64 Accessed : 1;
	ULONG64 Reserved : 1;
	ULONG64 LargePage : 1;
	ULONG64 Ignored1 : 4;
	ULONG64 PageFrameNumber : 40;
	ULONG64 Ignored2 : 11;
	ULONG64 ExecuteDisable : 1;
};
struct NPT_PDE_2MB
{
	ULONG64 Present : 1;
	ULONG64 Write : 1;
	ULONG64 User : 1;
	ULONG64 WriteThrough : 1;
	ULONG64 CacheDisable : 1;
	ULONG64 Accessed : 1;
	ULONG64 Dirty : 1;
	ULONG64 LargePage : 1;
	ULONG64 Global : 1;
	ULONG64 Ignored1 : 3;
	ULONG64 PAT : 1; // bit 12
	ULONG64 Reserved : 8;
	ULONG64 PageFrameNumber : 31;
	ULONG64 Ignored2 : 11;
	ULONG64 ExecuteDisable : 1;
};
struct NPT_PTE_4K
{
	ULONG64 Present : 1;
	ULONG64 Write : 1;
	ULONG64 User : 1;
	ULONG64 WriteThrough : 1;
	ULONG64 CacheDisable : 1;
	ULONG64 Accessed : 1;
	ULONG64 Dirty : 1;
	ULONG64 Pat : 1; // bit 7
	ULONG64 Global : 1;
	ULONG64 Ignored1 : 3;
	ULONG64 PageFrameNumber : 40;
	ULONG64 Ignored2 : 11;
	ULONG64 ExecuteDisable : 1;
};

#pragma pack(pop)

extern "C" void VirtualizeCurrentSystem();
extern "C" void svm_run(unsigned __int64 vmcb_pa, CORE_CTX* ctx);
extern "C" void SvmExecuteVmmcall();
extern "C" void SvmClgi();
extern "C" __declspec(noreturn) void SvmDevirtualizeTramp(CORE_CTX* ctx);
extern "C" unsigned __int64 SvmReadDr6();
extern "C" unsigned __int64 SvmReadDr7();
extern "C" void SvmSpinAcquire(volatile LONG* lock);
extern "C" void SvmSpinRelease(volatile LONG* lock);

extern "C" UINT16 read_cs();
extern "C" UINT16 read_ds();
extern "C" UINT16 read_es();
extern "C" UINT16 read_ss();
extern "C" UINT16 read_fs();
extern "C" UINT16 read_gs();
extern "C" UINT16 read_tr();
extern "C" UINT16 read_ldtr();
extern "C" void read_sgdt(PVOID descriptor);
extern "C" void read_sidt(PVOID descriptor);
extern "C" void SvmHalNmiStub(void);

extern "C" CORE_CTX* SvmLaunchCore(GUEST_REGS* guest_frame, PVOID guest_xmm);
extern "C" void SvmDispatchLoop(CORE_CTX* ctx);

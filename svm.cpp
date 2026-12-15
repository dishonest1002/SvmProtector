#include "svm.h"
#include <ntimage.h>

extern "C" PVOID RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage);

static CORE_CTX* g_Cores = nullptr;
static BOOLEAN g_Virtualized = FALSE;
static BOOLEAN g_Sleeping = FALSE;
static volatile LONG g_SleepSaveRequest = 0;

struct SVM_SLEEP_MSR
{
	ULONG64 efer;
	ULONG64 hsave;
	ULONG64 pat;
	ULONG64 star;
	ULONG64 lstar;
	ULONG64 cstar;
	ULONG64 sfmask;
	ULONG64 fs;
	ULONG64 gs;
	ULONG64 kgs;
	ULONG64 sysenter_cs;
	ULONG64 sysenter_esp;
	ULONG64 sysenter_eip;
};

struct SVM_SLEEP_IMAGE
{
	UCHAR vmcb[PAGE_SIZE];
	SVM_SLEEP_MSR msr;
};

static SVM_SLEEP_IMAGE* g_SleepImage = NULL;
static PCALLBACK_OBJECT g_PowerCallback = NULL;
static PVOID g_PowerCookie = NULL;
static LONG g_LaunchFailures = 0;

#define SVM_MAX_GROUPS 64
static ULONG g_GroupBase[SVM_MAX_GROUPS];
static ULONG g_TotalCores = 0;

static PVOID g_PtPages[8192];
static ULONG64 g_PtRegion[8192];
static ULONG g_PtCore[8192];
static ULONG g_PtPageCount = 0;

struct NPT_RANGE
{
	ULONG64 pa;
	ULONG64 len;
};
#define SVM_MAX_HID_RANGES 16384
static NPT_RANGE g_HidRanges[SVM_MAX_HID_RANGES];
static ULONG g_HideRangeCount = 0;

static volatile BOOLEAN g_UartPresent = FALSE;
static volatile LONG g_UartLock = 0;
static volatile LONG g_NptLock = 0;
static volatile LONG g_LogLock = 0;
static HANDLE g_LogHandle = NULL;
static BOOLEAN g_LogFlushOk = TRUE;
static char* g_LogRing = NULL;
static ULONG g_LogHead = 0;
static ULONG g_LogTail = 0;
#define SVM_LOG_CAP 65536u

static volatile LONG g_DevirtCores = 0;
static volatile LONG g_DevirtArmed = 0;
static BOOLEAN g_DecodeAssists = FALSE;
static BOOLEAN g_VmcbClean = FALSE;
static BOOLEAN g_OuterHv = FALSE;
static UCHAR g_HalNmiBytes[5];
static ULONG64 g_HalNmiPa = 0;
static BOOLEAN g_HalNmiPatched = FALSE;

struct MTRR_VAR
{
	ULONG64 base;
	ULONG64 mask;
	UCHAR type;
	BOOLEAN valid;
};
static BOOLEAN g_MtrrEnabled = FALSE;
static BOOLEAN g_MtrrFixed = FALSE;
static UCHAR g_MtrrDefault = (UCHAR)MTRR_TYPE_WB;
static ULONG g_MtrrVarCount = 0;
static MTRR_VAR g_MtrrVar[16];
static ULONG64 g_MtrrFix64k = 0;
static ULONG64 g_MtrrFix16k[2];
static ULONG64 g_MtrrFix4k[8];
static BOOLEAN g_Nrips = FALSE;
static volatile LONG g_NpfLogs = 0;

static void SvmLogPushByte(char c)
{
	ULONG next = (g_LogHead + 1u) % SVM_LOG_CAP;
	if (next == g_LogTail)
		return;
	g_LogRing[g_LogHead] = c;
	g_LogHead = next;
}

static void SvmLogEnqueue(const char* s)
{
	if (!g_LogRing || !s)
		return;
	while (*s)
	{
		if (*s == '\n')
			SvmLogPushByte('\r');
		SvmLogPushByte(*s++);
	}
}

static void SvmLogFlush(void)
{
	char tmp[512];
	if (!g_LogHandle || !g_LogRing || KeGetCurrentIrql() != PASSIVE_LEVEL)
		return;
	for (;;)
	{
		ULONG n = 0;
		KIRQL old;
		KeRaiseIrql(DISPATCH_LEVEL, &old);
		SvmSpinAcquire(&g_LogLock);
		while (n < sizeof(tmp) && g_LogTail != g_LogHead)
		{
			tmp[n++] = g_LogRing[g_LogTail];
			g_LogTail = (g_LogTail + 1u) % SVM_LOG_CAP;
		}
		SvmSpinRelease(&g_LogLock);
		KeLowerIrql(old);
		if (n == 0)
			break;
		IO_STATUS_BLOCK io;
		ZwWriteFile(g_LogHandle, NULL, NULL, NULL, &io, tmp, n, NULL, NULL);
	}
}

static void SvmLog(const char* s)
{
	KIRQL old;
	BOOLEAN raised = FALSE;
	if (!s)
		return;
	old = KeGetCurrentIrql();
	if (old < DISPATCH_LEVEL)
	{
		KeRaiseIrql(DISPATCH_LEVEL, &old);
		raised = TRUE;
	}
	SvmSpinAcquire(&g_LogLock);
	SvmLogEnqueue(s);
	SvmSpinRelease(&g_LogLock);
	if (raised)
		KeLowerIrql(old);

	// ZwWriteFile checks RSP against the current KTHREAD. The host stack is pool, so a flush from a VM-exit is 0x139.
	if (g_LogFlushOk && KeGetCurrentIrql() == PASSIVE_LEVEL)
		SvmLogFlush();
}

static NTSTATUS SvmLogOpen(PCWSTR path)
{
	UNICODE_STRING name;
	OBJECT_ATTRIBUTES oa;
	IO_STATUS_BLOCK io;
	RtlInitUnicodeString(&name, path);
	InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
	return ZwCreateFile(&g_LogHandle, GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL,
	                    FILE_ATTRIBUTE_NORMAL,
	                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
	                    FILE_OVERWRITE_IF,
	                    FILE_SYNCHRONOUS_IO_NONALERT | FILE_WRITE_THROUGH,
	                    NULL, 0);
}

static void SvmLogInit(void)
{
	g_LogRing = (char*)ExAllocatePool2(POOL_FLAG_NON_PAGED, SVM_LOG_CAP, SVM_POOL_TAG);
	if (!g_LogRing)
		return;
	g_LogHead = 0;
	g_LogTail = 0;
	// \SystemRoot is the object-manager symlink to the Windows directory. No drive letter.
	if (!NT_SUCCESS(SvmLogOpen(L"\\SystemRoot\\SvmProtector.log")))
		g_LogHandle = NULL;
	SvmLog("SvmProtector log\n");
}

static void SvmLogClose(void)
{
	SvmLogFlush();
	if (g_LogHandle)
	{
		ZwClose(g_LogHandle);
		g_LogHandle = NULL;
	}
}

static void UartInit()
{
	__outbyte(COM1_PORT + 1, 0x00);
	__outbyte(COM1_PORT + 3, 0x80);
	__outbyte(COM1_PORT + 0, 0x01);
	__outbyte(COM1_PORT + 1, 0x00);
	__outbyte(COM1_PORT + 3, 0x03);
	__outbyte(COM1_PORT + 2, 0xC7);
	__outbyte(COM1_PORT + 4, 0x0B);
	__outbyte(COM1_PORT + 7, 0x5A);
	g_UartPresent = (__inbyte(COM1_PORT + 7) == 0x5A);
}

static void UartWriteCharRaw(char c)
{
	for (LONG i = 0; i < 100000; ++i)
	{
		if (__inbyte(COM1_PORT + 5) & 0x20)
		{
			__outbyte(COM1_PORT + 0, (unsigned char)c);
			return;
		}
		YieldProcessor();
	}
}

static void UartPrint(const char* s)
{
	SvmLog(s);
	if (!g_UartPresent)
		return;
	SvmSpinAcquire(&g_UartLock);
	while (*s)
	{
		if (*s == '\n')
			UartWriteCharRaw('\r');
		UartWriteCharRaw(*s++);
	}
	SvmSpinRelease(&g_UartLock);
}

static void UartPutHex64Raw(unsigned long long v)
{
	static const char h[] = "0123456789ABCDEF";
	for (int i = 15; i >= 0; --i)
		UartWriteCharRaw(h[(v >> (i * 4)) & 0xF]);
}

static void UartPutHex64(unsigned long long v)
{
	char hex[17];
	static const char h[] = "0123456789ABCDEF";
	int i;
	for (i = 15; i >= 0; --i)
		hex[15 - i] = h[(v >> (i * 4)) & 0xF];
	hex[16] = 0;
	SvmLog(hex);
	if (!g_UartPresent)
		return;
	SvmSpinAcquire(&g_UartLock);
	UartPutHex64Raw(v);
	SvmSpinRelease(&g_UartLock);
}

static ULONG SvmCoreIndex()
{
	PROCESSOR_NUMBER pn;
	KeGetCurrentProcessorNumberEx(&pn);
	return g_GroupBase[pn.Group] + pn.Number;
};

static PVOID SvmAllocPage(void)
{
	return ExAllocatePool2(POOL_FLAG_NON_PAGED, PAGE_SIZE, SVM_POOL_TAG);
}

static VOID SvmFreePage(PVOID page)
{
	if (page)
		ExFreePoolWithTag(page, SVM_POOL_TAG);
}

static PVOID SvmAllocContigMdl(SIZE_T bytes, PMDL* mdlOut)
{
	PHYSICAL_ADDRESS low = {0}, high, skip = {0};
	high.QuadPart = -1;
	*mdlOut = NULL;
	PMDL mdl = MmAllocatePagesForMdlEx(
	    low, high, skip, bytes, MmCached,
	    MM_ALLOCATE_FULLY_REQUIRED | MM_ALLOCATE_REQUIRE_CONTIGUOUS_CHUNKS);
	if (!mdl)
		return NULL;
	if (MmGetMdlByteCount(mdl) < bytes)
	{
		MmFreePagesFromMdl(mdl);
		ExFreePool(mdl);
		return NULL;
	}
	PVOID va = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
	if (!va)
	{
		MmFreePagesFromMdl(mdl);
		ExFreePool(mdl);
		return NULL;
	}
	*mdlOut = mdl;
	return va;
}

static VOID SvmFreeContigMdl(PVOID va, PMDL mdl)
{
	if (!mdl)
		return;
	if (va)
		MmUnmapLockedPages(va, mdl);
	MmFreePagesFromMdl(mdl);
	ExFreePool(mdl);
}

static VOID SvmFailReason(PUNICODE_STRING key, PCWSTR text)
{
	WCHAR path[300];
	ULONG chars;
	if (!key || !key->Buffer || key->Length >= sizeof(path) || (key->Length & 1))
		return;
	chars = key->Length / sizeof(WCHAR);
	RtlCopyMemory(path, key->Buffer, key->Length);
	path[chars] = 0;
	RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE, path, L"FailReason",
	                      REG_SZ, (PVOID)text, (ULONG)((wcslen(text) + 1) * sizeof(WCHAR)));
}

static NTSTATUS SvmValidatePlatform(PUNICODE_STRING key)
{
	int c[4];

	__cpuid(c, 0x80000000);
	if ((UINT32)c[0] < 0x8000000A)
	{
		UartPrint("[-] CPUID: not extended list SVM\n");
		SvmFailReason(key, L"CPUID has no leaf 8000000A. Not AMD SVM.");
		return STATUS_NOT_SUPPORTED;
	}

	__cpuid(c, 0x80000001);
	// APM Appendix E. SVM is Fn8000_0001_ECX[2]. EDX[12] is MTRR. SKINIT is ECX[12].
	if (!(c[2] & (1 << 2)))
	{
		UartPrint("[-] SVM not supported/disabled\n");
		SvmFailReason(key, L"CPUID SVM bit is clear. Enable nested AMD SVM on the VM.");
		return STATUS_NOT_SUPPORTED;
	}
	UartPrint(c[2] & (1 << 12) ? "[i] SKINIT support: yes\n"
	                           : "[i] SKINIT support: NO (the interception will remain, treking)\n");

	__cpuid(c, 0x8000000A);
	if (!(c[3] & 1))
	{
		UartPrint("[-] NPT not supported\n");
		SvmFailReason(key, L"NPT bit is clear. Nested SVM has no nested paging.");
		return STATUS_NOT_SUPPORTED;
	}
	g_VmcbClean = (c[3] & (1 << 5)) != 0; // 8000000A EDX: NPT[0], NRIP[3], VMCB clean[5], decode assists[7].
	UartPrint(g_VmcbClean ? "[i] VMCB state caching: yes\n"
	                      : "[i] VMCB state caching: no, clean bits left 0\n");
	g_DecodeAssists = (c[3] & (1 << 7)) != 0;
	g_Nrips = (c[3] & (1 << 3)) != 0;
	UartPrint(g_DecodeAssists ? "[i] Decode assists: yes\n"
	                          : "[i] Decode assists: no\n");
	UartPrint(g_Nrips ? "[i] NRIP save: yes\n" : "[i] NRIP save: no\n");

	UINT64 mtrr = __readmsr(MSR_MTRR_DEF_TYPE);
	if ((mtrr & MTRR_DEF_ENABLE) == 0)
		UartPrint("[i] MTRR disabled, NPT memory type left to PAT\n");
	else if ((mtrr & 0xFF) != MTRR_TYPE_WB)
		UartPrint("[i] MTRR default is not WB, NPT stays WB\n");

	UINT64 vmcr = __readmsr(MSR_VM_CR);
	if (vmcr & VM_CR_SVMDIS)
	{
		UartPrint("[-] VM_CR.SVMDIS, EFER.SVME would fault\n");
		SvmFailReason(key, L"VM_CR.SVMDIS is set. EFER.SVME would bugcheck.");
		return STATUS_NOT_SUPPORTED;
	}
	__cpuid(c, 1);
	// CPUID.1 ECX[31]. An L0 is still in front of this VMCB.
	if (c[2] & (1u << 31))
	{
		g_OuterHv = TRUE;
		UartPrint("[i] outer hypervisor present, SVMDIS clear\n");
	}
	return STATUS_SUCCESS;
}

static BOOLEAN SvmValidateCoreCrState()
{
	if (!(__readcr0() & (1ULL << 0)))
		return FALSE;
	if (!(__readcr0() & (1ULL << 31)))
		return FALSE;
	if (!(__readcr4() & (1ULL << 5)))
		return FALSE;
	if (__readcr3() == 0)
		return FALSE;
	return TRUE;
}

static BOOLEAN SvmVerifyOffsets()
{
	return offsetof(VMCB, ncr3) == 0xB0 && offsetof(VMCB, rsp) == 0x5D8 && offsetof(VMCB, rax) == 0x5F8 && offsetof(VMCB, g_pat) == 0x668 && offsetof(VMCB, next_rip) == 0xC8 && offsetof(CORE_CTX, regs) == 0x60 && sizeof(VMCB) <= 0x1000;
}

static BOOLEAN SvmVerifyRangesDisjoint()
{
	for (ULONG i = 0; i < g_HideRangeCount; ++i)
	{
		for (ULONG j = i + 1; j < g_HideRangeCount; ++j)
		{
			ULONG64 a1 = g_HidRanges[i].pa, a2 = a1 + g_HidRanges[i].len;
			ULONG64 b1 = g_HidRanges[j].pa, b2 = b1 + g_HidRanges[j].len;
			if (a1 < b2 && b1 < a2)
			{
				UartPrint("[-] hypervisor range overlop\n");
				return FALSE;
			}
		}
	}
	return TRUE;
}

static UINT16 GetSegmentAccessRights(UINT16 Selector, ULONG64 GdtBase)
{
	if (Selector == 0)
		return 0;
	SEGMENT_DESCRIPTOR* Desc =
	    (SEGMENT_DESCRIPTOR*)(GdtBase + (Selector & ~7));
	UINT16 Attr = 0;
	Attr |= Desc->HighWord.Bits.Type;
	Attr |= (Desc->HighWord.Bits.System << 4);
	Attr |= (Desc->HighWord.Bits.Dpl << 5);
	Attr |= (Desc->HighWord.Bits.Present << 7);
	Attr |= (Desc->HighWord.Bits.Avl << 8);
	Attr |= (Desc->HighWord.Bits.L << 9);
	Attr |= (Desc->HighWord.Bits.Db << 10);
	Attr |= (Desc->HighWord.Bits.Granularity << 11);
	return Attr;
}

static void SetupGuestSegment(PVOID GdtBase, UINT16 Selector, VMSEG* Segment)
{
	Segment->sel = Selector;
	Segment->base = 0;
	Segment->limit = __segmentlimit(Selector);
	Segment->attr = GetSegmentAccessRights(Selector, (ULONG64)GdtBase);
}

static void SetupSystemSegment(PVOID GdtBase, UINT16 Selector, VMSEG* Segment)
{
	if (Selector == 0)
		return;
	SYSTEM_SEGMENT_DESCRIPTOR* Desc =
	    (SYSTEM_SEGMENT_DESCRIPTOR*)((ULONG64)GdtBase + (Selector & ~7));
	ULONG64 base = Desc->BaseLow;
	base |= ((ULONG64)Desc->BaseMiddle << 16);
	base |= ((ULONG64)Desc->BaseHigh << 24);
	base |= ((ULONG64)Desc->BaseUpper << 32);
	UINT32 limit = Desc->LimitLow | (Desc->LimitHigh << 16);
	if (Desc->Granularity)
		limit = (limit << 12) | 0xFFF;
	UINT16 attr = 0;
	attr |= Desc->Type;
	attr |= (Desc->System << 4);
	attr |= (Desc->Dpl << 5);
	attr |= (Desc->Present << 7);
	attr |= (Desc->Avl << 8);
	attr |= (Desc->Granularity << 11);
	Segment->sel = Selector;
	Segment->base = base;
	Segment->limit = limit;
	Segment->attr = attr;
}

// APM 15.11. Two bits per MSR: even read, odd write. Ranges 0000, C0000000, C0010000 at bit offsets 0, 0x4000, 0x8000.
static void MsrpmSetIntercept(PVOID msrpm, UINT32 msr, BOOLEAN rd, BOOLEAN wr)
{
	ULONG64 bit;
	if (msr < 0x2000)
		bit = (ULONG64)msr * 2;
	else if (msr >= 0xC0000000 && msr < 0xC0002000)
		bit = 0x4000 + (ULONG64)(msr - 0xC0000000) * 2;
	else if (msr >= 0xC0010000 && msr < 0xC0012000)
		bit = 0x8000 + (ULONG64)(msr - 0xC0010000) * 2;
	else
		return;
	PUCHAR p = (PUCHAR)msrpm + (bit / 8);
	if (rd)
		*p |= (UCHAR)(1u << (bit % 8));
	if (wr)
		*p |= (UCHAR)(2u << (bit % 8));
}

static VOID NptRegisterHidden(UINT64 pa, UINT64 len)
{
	if (g_HideRangeCount >= SVM_MAX_HID_RANGES)
		return;
	g_HidRanges[g_HideRangeCount].pa = pa;
	g_HidRanges[g_HideRangeCount].len = len;
	++g_HideRangeCount;
}

static VOID NptRegisterHiddenVaPages(PVOID va, SIZE_T len)
{
	ULONG64 runPa = 0;
	ULONG64 runLen = 0;
	for (SIZE_T off = 0; off < len; off += 0x1000)
	{
		ULONG64 pa = MmGetPhysicalAddress((PUCHAR)va + off).QuadPart;
		if (runLen != 0 && pa == runPa + runLen)
		{
			runLen += 0x1000;
			continue;
		}
		if (runLen != 0)
			NptRegisterHidden(runPa, runLen);
		runPa = pa;
		runLen = 0x1000;
	}
	if (runLen != 0)
		NptRegisterHidden(runPa, runLen);
}

static VOID SvmReadMtrr(void)
{
	ULONG64 def = __readmsr(MSR_MTRR_DEF_TYPE);
	ULONG i;
	g_MtrrEnabled = (def & MTRR_DEF_ENABLE) != 0;
	g_MtrrFixed = g_MtrrEnabled && (def & MTRR_DEF_FIXED) != 0;
	g_MtrrDefault = (UCHAR)(def & 0xFF);
	g_MtrrVarCount = 0;
	if (!g_MtrrEnabled)
		return;
	g_MtrrVarCount = (ULONG)(__readmsr(MSR_MTRR_CAP) & 0xFF);
	if (g_MtrrVarCount > RTL_NUMBER_OF(g_MtrrVar))
		g_MtrrVarCount = RTL_NUMBER_OF(g_MtrrVar);
	for (i = 0; i < g_MtrrVarCount; ++i)
	{
		ULONG64 base = __readmsr(0x200 + i * 2);
		ULONG64 mask = __readmsr(0x201 + i * 2);
		g_MtrrVar[i].base = base & 0x000FFFFFFFFFF000ULL;
		g_MtrrVar[i].mask = mask & 0x000FFFFFFFFFF000ULL;
		g_MtrrVar[i].type = (UCHAR)(base & 0xFF);
		g_MtrrVar[i].valid = (mask & (1ULL << 11)) != 0;
	}
	if (g_MtrrFixed)
	{
		g_MtrrFix64k = __readmsr(0x250);
		g_MtrrFix16k[0] = __readmsr(0x258);
		g_MtrrFix16k[1] = __readmsr(0x259);
		for (i = 0; i < 8; ++i)
			g_MtrrFix4k[i] = __readmsr(0x268 + i);
	}
	{
		ULONG valid = 0;
		for (i = 0; i < g_MtrrVarCount; ++i)
			if (g_MtrrVar[i].valid)
				++valid;
		if (valid == 0 && !g_MtrrFixed)
			g_MtrrEnabled = FALSE;
	}
}

// One PML4[0], 512 GB of 2 MB identity. Guest CR3 is never nCR3. MTRR is not painted; leaves stay WB.
static NTSTATUS NptBuildIdentity(CORE_CTX* ctx)
{
	if (!ctx->npt_pml4 || !ctx->npt_pdpt || !ctx->npt_pd)
		return STATUS_INSUFFICIENT_RESOURCES;
	NPT_ENTRY* pml4 = (NPT_ENTRY*)ctx->npt_pml4;
	NPT_ENTRY* pdpt = (NPT_ENTRY*)ctx->npt_pdpt;
	NPT_PDE_2MB* pd = (NPT_PDE_2MB*)ctx->npt_pd;
	ULONG64 pdpt_pa = MmGetPhysicalAddress(ctx->npt_pdpt).QuadPart;
	pml4[0].Present = 1;
	pml4[0].Write = 1;
	pml4[0].User = 1;
	pml4[0].PageFrameNumber = pdpt_pa >> 12;
	for (ULONG i = 0; i < 512; ++i)
	{
		ULONG64 pageVa = (ULONG64)ctx->npt_pd + ((ULONG64)i << 12);
		pdpt[i].Present = 1;
		pdpt[i].Write = 1;
		pdpt[i].User = 1;
		pdpt[i].PageFrameNumber = MmGetPhysicalAddress((PVOID)pageVa).QuadPart >> 12;
	}
	for (ULONG64 i = 0; i < 262144; ++i)
	{
		pd[i].Present = 1;
		pd[i].Write = 1;
		pd[i].User = 1;
		pd[i].LargePage = 1;
		pd[i].PageFrameNumber = i;
	}
	ctx->npt_pml4_pa = MmGetPhysicalAddress(ctx->npt_pml4).QuadPart;
	return STATUS_SUCCESS;
}

static NPT_PTE_4K* SvmFindPt(ULONG core, ULONG64 region)
{
	for (ULONG i = 0; i < g_PtPageCount; ++i)
	{
		if (g_PtCore[i] == core && g_PtRegion[i] == region)
			return (NPT_PTE_4K*)g_PtPages[i];
	}
	return NULL;
}

static NPT_PTE_4K* NptDemoteRegion(CORE_CTX* ctx, ULONG core, ULONG64 region)
{
	NPT_PTE_4K* result = nullptr;
	SvmSpinAcquire(&g_NptLock);
	{
		NPT_PDE_2MB* pde = &((NPT_PDE_2MB*)ctx->npt_pd)[region];
		if (pde->LargePage == 0)
		{
			result = SvmFindPt(core, region);
		}
		else
		{
			PVOID pt = SvmAllocPage();
			if (pt && g_PtPageCount < RTL_NUMBER_OF(g_PtPages))
			{
				RtlSecureZeroMemory(pt, 0x1000);
				NPT_PTE_4K* ptes = (NPT_PTE_4K*)pt;
				ULONG64 regionBase = region << 21;
				for (ULONG j = 0; j < 512; ++j)
				{
					ptes[j].Present = 1;
					ptes[j].Write = 1;
					ptes[j].User = 1;
					ptes[j].PageFrameNumber = (regionBase + ((ULONG64)j << 12)) >> 12;
				}
				ULONG64 pt_pa = MmGetPhysicalAddress(pt).QuadPart;
				NptRegisterHidden(pt_pa, 0x1000);
				*(PULONG64)pde = 0;
				NPT_ENTRY* e = (NPT_ENTRY*)pde;
				e->Present = 1;
				e->Write = 1;
				e->User = 1;
				e->PageFrameNumber = pt_pa >> 12;
				g_PtPages[g_PtPageCount] = pt;
				g_PtRegion[g_PtPageCount] = region;
				g_PtCore[g_PtPageCount] = core;
				g_PtPageCount++;
				result = ptes;
			}
			if (!result && pt)
				SvmFreePage(pt);
		}
	}
	SvmSpinRelease(&g_NptLock);
	return result;
}

static NTSTATUS NptApplyHiddenRanges(PUNICODE_STRING key)
{
	for (ULONG i = 0; i < g_HideRangeCount; i++)
	{
		ULONG64 s = g_HidRanges[i].pa & ~0xFFFULL;
		ULONG64 e = g_HidRanges[i].pa + g_HidRanges[i].len;
		for (ULONG64 p = s; p < e; p += 0x1000)
		{
			ULONG64 region = p >> 21;
			if (region >= 262144)
			{
				UartPrint("[! hidden page above 512 gb, skipped\n]");
				continue;
			}

			for (ULONG c = 0; c < g_TotalCores; ++c)
			{
				NPT_PTE_4K* pt = NptDemoteRegion(&g_Cores[c], c, region);
				if (!pt)
				{
					NPT_PDE_2MB* pde = &((NPT_PDE_2MB*)g_Cores[c].npt_pd)[region];
					if (pde->LargePage == 0)
						SvmFailReason(key, L"NPT demote lost the page-table address.");
					else if (g_PtPageCount >= RTL_NUMBER_OF(g_PtPages))
						SvmFailReason(key, L"NPT demote table is full.");
					else
						SvmFailReason(key, L"NPT demote page allocation failed.");
					return STATUS_INSUFFICIENT_RESOURCES;
				}
				pt[(p >> 12) & 0x1FF].Present = 0; // Guest read #NPFs and is decoded to 0. A write is dropped.
			}
		}
	}
	return STATUS_SUCCESS;
}

#define SVM_MAX_SHIELD 4096
struct SVM_SHIELD
{
	ULONG64 gpa;
	ULONG64 shadowPfn;
	PVOID shadow;
};
static SVM_SHIELD g_Shield[SVM_MAX_SHIELD];
static ULONG g_ShieldCount = 0;
static volatile LONG g_ShieldTlb = 0;
static LONG g_SeenTlb[64];

static BOOLEAN SvmRangeHidden(ULONG64 pa)
{
	pa &= ~0xFFFULL;
	for (ULONG i = 0; i < g_HideRangeCount; ++i)
	{
		ULONG64 s = g_HidRanges[i].pa & ~0xFFFULL;
		ULONG64 e = g_HidRanges[i].pa + g_HidRanges[i].len;
		if (pa >= s && pa < e)
			return TRUE;
	}
	return FALSE;
}

static SVM_SHIELD* SvmFindShield(ULONG64 gpa)
{
	ULONG64 page = gpa & ~0xFFFULL;
	for (ULONG i = 0; i < g_ShieldCount; ++i)
		if (g_Shield[i].gpa == page)
			return &g_Shield[i];
	return NULL;
}

// Execute view: original PFN, R/X (Write=0, NX=0). Data view: shadow PFN, R/W/NX.
// AMD NPT has no execute-only bit, so a data read of the execute view sees the clean page.
// PatchGuard and hotpatch stores #NPF onto the shadow. A fetch from the shadow flips the leaf back.
// Every core's leaf is updated here. Other cores take tlb_ctl=1 on their next exit.
static VOID SvmShieldWritePte(SVM_SHIELD* s, BOOLEAN execute)
{
	ULONG64 region = s->gpa >> 21;
	ULONG idx = (ULONG)((s->gpa >> 12) & 0x1FF);
	SvmSpinAcquire(&g_NptLock);
	for (ULONG c = 0; c < g_TotalCores; ++c)
	{
		NPT_PTE_4K* pt = SvmFindPt(c, region);
		if (!pt)
			continue;
		NPT_PTE_4K* e = &pt[idx];
		e->Present = 1;
		e->User = 1;
		e->WriteThrough = 0;
		e->CacheDisable = 0;
		e->Pat = 0;
		e->Dirty = 0;
		e->Accessed = 0;
		if (execute)
		{
			e->Write = 0;
			e->ExecuteDisable = 0;
			e->PageFrameNumber = s->gpa >> 12;
		}
		else
		{
			e->Write = 1;
			e->ExecuteDisable = 1;
			e->PageFrameNumber = s->shadowPfn;
		}
	}
	SvmSpinRelease(&g_NptLock);
	InterlockedIncrement(&g_ShieldTlb);
}

static BOOLEAN SvmShieldOne(ULONG64 va)
{
	ULONG64 pageVa = va & ~0xFFFULL;
	PHYSICAL_ADDRESS pa = MmGetPhysicalAddress((PVOID)pageVa);
	ULONG64 gpa = (ULONG64)pa.QuadPart & ~0xFFFULL;
	PVOID shadow;
	ULONG64 region;
	if (gpa == 0 || (gpa >> 21) >= 262144)
		return FALSE;
	if (SvmRangeHidden(gpa) || SvmFindShield(gpa))
		return TRUE;
	if (g_ShieldCount >= SVM_MAX_SHIELD)
		return FALSE;
	shadow = SvmAllocPage();
	if (!shadow)
		return FALSE;
	RtlCopyMemory(shadow, (PVOID)pageVa, PAGE_SIZE);
	region = gpa >> 21;
	for (ULONG c = 0; c < g_TotalCores; ++c)
	{
		if (!NptDemoteRegion(&g_Cores[c], c, region))
		{
			SvmFreePage(shadow);
			return FALSE;
		}
	}
	g_Shield[g_ShieldCount].gpa = gpa;
	g_Shield[g_ShieldCount].shadow = shadow;
	g_Shield[g_ShieldCount].shadowPfn = (ULONG64)MmGetPhysicalAddress(shadow).QuadPart >> 12;
	SvmShieldWritePte(&g_Shield[g_ShieldCount], TRUE);
	g_ShieldCount++;
	return TRUE;
}

static VOID SvmShieldSpan(ULONG64 start, ULONG64 bytes)
{
	ULONG64 end = start + bytes;
	ULONG64 p;
	start &= ~0xFFFULL;
	for (p = start; p < end; p += 0x1000)
	{
		if (!SvmShieldOne(p))
		{
			UartPrint("[-] shield page failed\n");
			return;
		}
	}
}

// ntoskrnl .text plus the first page of KiServiceTable. One shadow page per GPA, installed as the execute view.
static VOID SvmBuildShield(void)
{
	PVOID image = NULL;
	IMAGE_DOS_HEADER* dos;
	IMAGE_NT_HEADERS64* nt;
	IMAGE_SECTION_HEADER* sec;
	UNICODE_STRING name;
	PVOID ssdt;
	RtlPcToFileHeader((PVOID)KeBugCheckEx, &image);
	if (!image)
		return;
	dos = (IMAGE_DOS_HEADER*)image;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE)
		return;
	nt = (IMAGE_NT_HEADERS64*)((PUCHAR)image + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE)
		return;
	sec = IMAGE_FIRST_SECTION(nt);
	for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i)
	{
		if (RtlCompareMemory(sec[i].Name, ".text", 5) != 5)
			continue;
		SvmShieldSpan((ULONG64)image + sec[i].VirtualAddress, sec[i].Misc.VirtualSize);
		break;
	}
	RtlInitUnicodeString(&name, L"KeServiceDescriptorTable");
	ssdt = MmGetSystemRoutineAddress(&name);
	if (ssdt)
	{
		ULONG64 table = *(ULONG64*)ssdt;
		if (table != 0)
			SvmShieldOne(table);
	}
	UartPrint("[i] shield pages ");
	UartPutHex64(g_ShieldCount);
	UartPrint("\n");
}

static BOOLEAN SvmHandleShieldNpf(CORE_CTX* ctx, VMCB* v)
{
	SVM_SHIELD* s = SvmFindShield(v->exit_info_2);
	ULONG cpu;
	if (!s)
		return FALSE;
	SvmShieldWritePte(s, (v->exit_info_1 & NPF_INFO_FETCH) != 0); // Same RIP on the next VMRUN. Do not advance.
	cpu = (ULONG)(ctx - g_Cores);
	if (cpu < 64)
		g_SeenTlb[cpu] = g_ShieldTlb;
	v->tlb_ctl = 1;
	return TRUE;
}

static VOID SvmInjectEvent(VMCB* v, UINT32 vector, BOOLEAN withErrorCode)
{
	if (withErrorCode)
		v->event_inj_err = 0;
	v->event_inj = EVT_VALID | EVT_TYPE_EXCEPTION | vector | (withErrorCode ? EVT_ERR_VALID : 0);
}

// Leaf 1 ECX[31] advertises a hypervisor. Leaf 80000001 ECX[2] hides SVM. Leaf 8000000A is zeroed.
static VOID SvmHandleCpuid(CORE_CTX* ctx)
{
	int c[4];
	UINT32 leaf = (UINT32)ctx->regs.rax;
	__cpuidex(c, (int)leaf, (int)(UINT32)ctx->regs.rcx);
	if (leaf == 1)
	{
		c[2] |= (1u << 31);
	}
	else if (leaf == 0x80000001)
	{
		c[2] &= ~(1 << 2);
	}
	else if (leaf == 0x8000000A)
	{
		c[0] = c[1] = c[2] = c[3] = 0;
	}
	ctx->regs.rax = (UINT32)c[0];
	ctx->regs.rbx = (UINT32)c[1];
	ctx->regs.rcx = (UINT32)c[2];
	ctx->regs.rdx = (UINT32)c[3];
}

// APM 15.5 / 15.25. VMRUN exits -1 if ASID is 0, nCR3 is misaligned or has MBZ bits, NP_ENABLE is clear,
// guest EFER.SVME is clear, or CR0.PE/PG or CR4.PAE is off. Each G_PAT byte must be a legal memory type.
static BOOLEAN SvmValidateNptContract(VMCB* v)
{
	if ((v->nested_ctl & 1) == 0)
	{
		UartPrint("[-] NP_ENABLE not set\n");
		return FALSE;
	}
	if (v->ncr3 == 0 || (v->ncr3 & 0xFFF) != 0 || (v->ncr3 >> 52) != 0)
	{
		UartPrint("[-] nCR3 invalid (MBZ/alogment)\n");
		return FALSE;
	}
	if (v->asid == 0)
	{
		UartPrint("[-] ASID 0\n");
		return FALSE;
	}
	static const UINT8 okPat[6] = {0x00, 0x01, 0x04, 0x05, 0x06, 0x07};
	for (UINT32 i = 0; i < 8; ++i)
	{
		UINT8 f = (UINT8)(v->g_pat >> (i * 8));
		BOOLEAN found = FALSE;
		for (UINT32 k = 0; k < 6; ++k)
			if (f == okPat[k])
			{
				found = TRUE;
				break;
			}
		if (!found)
		{
			UartPrint("[-] G_PAT bad memory-type encoding\n");
			return FALSE;
		}
	}

	if ((v->efer & EFER_SVME) == 0)
	{
		UartPrint("[-] guest EFER.SVME=0\n");
		return FALSE;
	}
	if ((v->cr0 & ((1ULL << 0) | (1ULL << 31))) != ((1ULL << 0) | (1ULL << 31)))
	{
		UartPrint("[-] guest CR0.PE/PG off\n");
		return FALSE;
	}
	if ((v->cr4 & (1ULL << 5)) == 0)
	{
		UartPrint("[-] guest CR4.PAE off\n");
		return FALSE;
	}
	return TRUE;
}

#define SVM_NOREG 0xFFu

struct SVM_PFX
{
	BOOLEAN rexW;
	BOOLEAN hasRex;
	BOOLEAN op66;
	BOOLEAN addr32;
	BOOLEAN f2;
	BOOLEAN f3;
	UINT32 rex;
};

struct SVM_MODRM
{
	UINT32 mod;
	UINT32 reg;
	UINT32 rm;
	BOOLEAN mem;
};

struct SVM_INSN
{
	UINT32 length;
	UINT32 zeroReg;
	UINT32 zeroSize;
	BOOLEAN zeroHigh;
	BOOLEAN zeroXmm;
	BOOLEAN zeroRdx;
	BOOLEAN mem;
};

static VOID SvmInsnClear(SVM_INSN* d)
{
	d->length = 0;
	d->zeroReg = SVM_NOREG;
	d->zeroSize = 0;
	d->zeroHigh = FALSE;
	d->zeroXmm = FALSE;
	d->zeroRdx = FALSE;
	d->mem = FALSE;
}

static UINT32 SvmOpsz(const SVM_PFX* p)
{
	if (p->rexW)
		return 8;
	if (p->op66)
		return 2;
	return 4;
}

static UINT32 SvmIz(const SVM_PFX* p)
{
	if (p->op66 && !p->rexW)
		return 2;
	return 4;
}

static VOID SvmMarkRax(SVM_INSN* d, UINT32 size)
{
	d->zeroXmm = FALSE;
	d->zeroHigh = FALSE;
	d->zeroReg = 0;
	d->zeroSize = size;
}

static BOOLEAN SvmEatImm(UINT32 n, UINT32* i, UINT32 bytes)
{
	if (*i + bytes > n)
		return FALSE;
	*i += bytes;
	return TRUE;
}

static BOOLEAN SvmEatModRm(const UINT8* b, UINT32 n, UINT32* i, SVM_MODRM* m)
{
	if (*i >= n)
		return FALSE;
	UINT8 modrm = b[(*i)++];
	m->mod = modrm >> 6;
	m->reg = (modrm >> 3) & 7;
	m->rm = modrm & 7;
	m->mem = (m->mod != 3);
	if (m->mem && m->rm == 4)
	{
		if (*i >= n)
			return FALSE;
		UINT8 sib = b[(*i)++];
		UINT32 base = sib & 7;
		if (m->mod == 0 && base == 5)
			return SvmEatImm(n, i, 4);
		if (m->mod == 1)
			return SvmEatImm(n, i, 1);
		if (m->mod == 2)
			return SvmEatImm(n, i, 4);
		return TRUE;
	}
	if (m->mod == 1)
		return SvmEatImm(n, i, 1);
	if (m->mod == 2)
		return SvmEatImm(n, i, 4);
	if (m->mod == 0 && m->rm == 5)
		return SvmEatImm(n, i, 4);
	return TRUE;
}

static VOID SvmMarkGprR(SVM_INSN* d, const SVM_PFX* p, UINT32 reg3, UINT32 size)
{
	d->zeroXmm = FALSE;
	d->zeroHigh = FALSE;
	if (size == 1 && !p->hasRex && reg3 >= 4)
	{
		d->zeroHigh = TRUE;
		d->zeroReg = reg3 - 4;
		d->zeroSize = 1;
		return;
	}
	d->zeroReg = reg3 | ((p->rex & 0x4) ? 8u : 0u);
	d->zeroSize = size;
}

static VOID SvmMarkGprB(SVM_INSN* d, const SVM_PFX* p, UINT32 rm3, UINT32 size)
{
	d->zeroXmm = FALSE;
	d->zeroHigh = FALSE;
	d->zeroReg = rm3 | ((p->rex & 0x1) ? 8u : 0u);
	d->zeroSize = size;
}

static VOID SvmMarkXmm(SVM_INSN* d, UINT32 reg3, BOOLEAN rexR, UINT32 size)
{
	d->zeroXmm = TRUE;
	d->zeroHigh = FALSE;
	d->zeroReg = reg3 | (rexR ? 8u : 0u);
	d->zeroSize = size;
}

static int SvmOfKind(UINT8 op)
{
	switch (op)
	{
	case 0x05:
	case 0x06:
	case 0x07:
	case 0x08:
	case 0x09:
	case 0x0B:
	case 0x0E:
	case 0x30:
	case 0x31:
	case 0x32:
	case 0x33:
	case 0x34:
	case 0x35:
	case 0x37:
	case 0x77:
	case 0xA0:
	case 0xA1:
	case 0xA2:
	case 0xA8:
	case 0xA9:
	case 0xAA:
		return 0;
	case 0xC8:
	case 0xC9:
	case 0xCA:
	case 0xCB:
	case 0xCC:
	case 0xCD:
	case 0xCE:
	case 0xCF:
		return 0;
	case 0x80:
	case 0x81:
	case 0x82:
	case 0x83:
	case 0x84:
	case 0x85:
	case 0x86:
	case 0x87:
	case 0x88:
	case 0x89:
	case 0x8A:
	case 0x8B:
	case 0x8C:
	case 0x8D:
	case 0x8E:
	case 0x8F:
		return 3;
	case 0x70:
	case 0x71:
	case 0x72:
	case 0x73:
	case 0xA4:
	case 0xAC:
	case 0xBA:
	case 0xC2:
	case 0xC4:
	case 0xC5:
	case 0xC6:
		return 2;
	case 0x04:
	case 0x0A:
	case 0x0C:
	case 0x0F:
	case 0x24:
	case 0x25:
	case 0x26:
	case 0x27:
	case 0x36:
	case 0x39:
	case 0x3B:
	case 0x3C:
	case 0x3D:
	case 0x3E:
	case 0x3F:
	case 0xA6:
	case 0xA7:
	case 0xFF:
		return -1;
	default:
		return 1;
	}
}

static BOOLEAN SvmDecode0F(const UINT8* b, UINT32 n, UINT32* i, UINT8 op2, const SVM_PFX* p, SVM_INSN* d)
{
	if (op2 == 0x38)
	{
		if (*i >= n)
			return FALSE;
		UINT8 op3 = b[(*i)++];
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		if (m.mem && op3 == 0xF0 && !p->f2)
			SvmMarkGprR(d, p, m.reg, SvmOpsz(p));
		return TRUE;
	}
	if (op2 == 0x3A)
	{
		if (*i >= n)
			return FALSE;
		(*i)++;
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, 1))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	int kind = SvmOfKind(op2);
	if (kind < 0)
		return FALSE;
	if (kind == 0)
	{
		d->mem = FALSE;
		return SvmEatImm(n, i, 4);
	}
	if (kind == 3)
	{
		d->mem = FALSE;
		return SvmEatImm(n, i, 4);
	}

	SVM_MODRM m;
	if (!SvmEatModRm(b, n, i, &m))
		return FALSE;
	if (kind == 2 && !SvmEatImm(n, i, 1))
		return FALSE;
	d->mem = m.mem;
	if (!m.mem)
		return TRUE;

	UINT32 opsz = SvmOpsz(p);
	BOOLEAN rexR = (p->rex & 0x4) != 0;
	if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF ||
	    op2 == 0xBC || op2 == 0xBD || op2 == 0xAF ||
	    (op2 == 0xB8 && p->f3))
	{
		SvmMarkGprR(d, p, m.reg, opsz);
		return TRUE;
	}

	if (op2 == 0x10 || op2 == 0x28 || op2 == 0x6F || op2 == 0x6E || op2 == 0x7E)
	{
		UINT32 width = 16;
		BOOLEAN load = FALSE;
		if (op2 == 0x10)
		{
			load = TRUE;
			if (p->f3)
				width = 4;
			else if (p->f2)
				width = 8;
		}
		else if (op2 == 0x28)
		{
			load = TRUE;
		}
		else if (op2 == 0x6F)
		{
			load = p->f3 || p->op66;
		}
		else if (op2 == 0x6E)
		{
			load = p->op66 && !p->f3 && !p->f2;
			width = 16;
		}
		else if (op2 == 0x7E)
		{
			load = p->f3;
			width = 16;
		}
		if (load)
			SvmMarkXmm(d, m.reg, rexR, width);
	}
	return TRUE;
}

static BOOLEAN SvmDecodeVex(const UINT8* b, UINT32 n, UINT32* i, SVM_INSN* d)
{
	if (*i >= n)
		return FALSE;
	UINT8 vex0 = b[(*i)++];
	UINT32 map = 1;
	BOOLEAN rexR = FALSE;
	UINT32 pp = 0;
	if (vex0 == 0xC5)
	{
		if (*i >= n)
			return FALSE;
		UINT8 v1 = b[(*i)++];
		rexR = (v1 & 0x80) == 0;
		pp = v1 & 3;
	}
	else if (vex0 == 0xC4)
	{
		if (*i + 1 >= n)
			return FALSE;
		UINT8 v1 = b[(*i)++];
		UINT8 v2 = b[(*i)++];
		rexR = (v1 & 0x80) == 0;
		map = v1 & 0x1F;
		pp = v2 & 3;
		if (map != 1 && map != 2 && map != 3)
			return FALSE;
	}
	else
	{
		return FALSE;
	}
	if (*i >= n)
		return FALSE;
	UINT8 op = b[(*i)++];
	SVM_MODRM m;
	if (map == 3)
	{
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, 1))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	if (map == 2)
	{
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	int kind = SvmOfKind(op);
	if (kind < 0)
		return FALSE;
	if (kind == 0)
	{
		d->mem = FALSE;
		return TRUE;
	}
	if (kind == 3)
	{
		d->mem = FALSE;
		return SvmEatImm(n, i, 4);
	}
	if (!SvmEatModRm(b, n, i, &m))
		return FALSE;
	if (kind == 2 && !SvmEatImm(n, i, 1))
		return FALSE;
	d->mem = m.mem;
	if (!m.mem)
		return TRUE;
	UINT32 width = 16;
	BOOLEAN load = FALSE;
	if (op == 0x10)
	{
		load = TRUE;
		if (pp == 2)
			width = 4;
		else if (pp == 3)
			width = 8;
	}
	else if (op == 0x28)
	{
		load = TRUE;
	}
	else if (op == 0x6F)
	{
		load = (pp == 1 || pp == 2);
	}
	else if (op == 0x6E)
	{
		load = (pp == 1);
	}
	else if (op == 0x7E)
	{
		load = (pp == 2);
	}
	if (load)
		SvmMarkXmm(d, m.reg, rexR, width);
	return TRUE;
}

static BOOLEAN SvmDecodeOpcode(const UINT8* b, UINT32 n, UINT32* i, const SVM_PFX* p, SVM_INSN* d)
{
	if (*i >= n)
		return FALSE;
	UINT8 op = b[(*i)++];
	if (op == 0x0F)
	{
		if (*i >= n)
			return FALSE;
		UINT8 op2 = b[(*i)++];
		return SvmDecode0F(b, n, i, op2, p, d);
	}
	if (op == 0xC4 || op == 0xC5)
	{
		if (p->hasRex)
			return FALSE;
		(*i)--;
		return SvmDecodeVex(b, n, i, d);
	}
	if (op == 0x62)
		return FALSE;

	UINT32 opsz = SvmOpsz(p);
	UINT32 moff = p->addr32 ? 4u : 8u;

	if (op <= 0x3D && (op & 7) <= 5 && (op & 7) != 4 && (op & 7) != 6 && (op & 7) != 7)
	{
		UINT32 col = op & 7;
		UINT32 row = op >> 3;
		if (col <= 3)
		{
			SVM_MODRM m;
			if (!SvmEatModRm(b, n, i, &m))
				return FALSE;
			d->mem = m.mem;
			if (m.mem && (col == 2 || col == 3) && row != 7)
			{
				SvmMarkGprR(d, p, m.reg, col == 2 ? 1u : opsz);
			}
			return TRUE;
		}
		d->mem = FALSE;
		return SvmEatImm(n, i, SvmIz(p));
	}
	if (op <= 0x3C && (op & 7) == 4)
	{
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	}

	switch (op)
	{
	case 0x50:
	case 0x51:
	case 0x52:
	case 0x53:
	case 0x54:
	case 0x55:
	case 0x56:
	case 0x57:
		d->mem = TRUE;
		return TRUE;
	case 0x58:
	case 0x59:
	case 0x5A:
	case 0x5B:
	case 0x5C:
	case 0x5D:
	case 0x5E:
	case 0x5F:
		d->mem = TRUE;
		SvmMarkGprB(d, p, op & 7, p->op66 ? 2u : 8u);
		return TRUE;
	case 0x63:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		if (m.mem)
			SvmMarkGprR(d, p, m.reg, p->rexW ? 8u : 4u);
		return TRUE;
	}
	case 0x68:
		d->mem = TRUE;
		return SvmEatImm(n, i, p->op66 ? 2u : 4u);
	case 0x69:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, SvmIz(p)))
			return FALSE;
		d->mem = m.mem;
		if (m.mem)
			SvmMarkGprR(d, p, m.reg, opsz);
		return TRUE;
	}
	case 0x6A:
		d->mem = TRUE;
		return SvmEatImm(n, i, 1);
	case 0x6B:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, 1))
			return FALSE;
		d->mem = m.mem;
		if (m.mem)
			SvmMarkGprR(d, p, m.reg, opsz);
		return TRUE;
	}
	case 0x6C:
	case 0x6D:
	case 0x6E:
	case 0x6F:
		d->mem = TRUE;
		return TRUE;
	case 0x70:
	case 0x71:
	case 0x72:
	case 0x73:
	case 0x74:
	case 0x75:
	case 0x76:
	case 0x77:
	case 0x78:
	case 0x79:
	case 0x7A:
	case 0x7B:
	case 0x7C:
	case 0x7D:
	case 0x7E:
	case 0x7F:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0x80:
	case 0x83:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, 1))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0x81:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, SvmIz(p)))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0x84:
	case 0x85:
	case 0x86:
	case 0x87:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0x88:
	case 0x89:
	case 0x8A:
	case 0x8B:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		if (m.mem && (op == 0x8A || op == 0x8B))
			SvmMarkGprR(d, p, m.reg, op == 0x8A ? 1u : opsz);
		return TRUE;
	}
	case 0x8C:
	case 0x8D:
	case 0x8E:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = (op != 0x8D) && m.mem;
		return TRUE;
	}
	case 0x8F:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (m.reg != 0)
			return FALSE;
		d->mem = TRUE;
		if (m.mod == 3)
			SvmMarkGprB(d, p, m.rm, p->op66 ? 2u : 8u);
		return TRUE;
	}
	case 0x90:
	case 0x91:
	case 0x92:
	case 0x93:
	case 0x94:
	case 0x95:
	case 0x96:
	case 0x97:
	case 0x98:
	case 0x99:
	case 0x9B:
	case 0x9E:
	case 0x9F:
		d->mem = FALSE;
		return TRUE;
	case 0x9C:
	case 0x9D:
		d->mem = TRUE;
		return TRUE;
	case 0xA0:
		d->mem = TRUE;
		if (!SvmEatImm(n, i, moff))
			return FALSE;
		SvmMarkRax(d, 1);
		return TRUE;
	case 0xA1:
		d->mem = TRUE;
		if (!SvmEatImm(n, i, moff))
			return FALSE;
		SvmMarkRax(d, opsz);
		return TRUE;
	case 0xA2:
	case 0xA3:
		d->mem = TRUE;
		return SvmEatImm(n, i, moff);
	case 0xA4:
	case 0xA5:
	case 0xA6:
	case 0xA7:
	case 0xAA:
	case 0xAB:
	case 0xAE:
	case 0xAF:
		d->mem = TRUE;
		return TRUE;
	case 0xA8:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xA9:
		d->mem = FALSE;
		return SvmEatImm(n, i, SvmIz(p));
	case 0xAC:
		d->mem = TRUE;
		SvmMarkRax(d, 1);
		return TRUE;
	case 0xAD:
		d->mem = TRUE;
		SvmMarkRax(d, opsz);
		return TRUE;
	case 0xB0:
	case 0xB1:
	case 0xB2:
	case 0xB3:
	case 0xB4:
	case 0xB5:
	case 0xB6:
	case 0xB7:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xB8:
	case 0xB9:
	case 0xBA:
	case 0xBB:
	case 0xBC:
	case 0xBD:
	case 0xBE:
	case 0xBF:
	{
		UINT32 imm = p->rexW ? 8u : (p->op66 ? 2u : 4u);
		d->mem = FALSE;
		return SvmEatImm(n, i, imm);
	}
	case 0xC0:
	case 0xC1:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (!SvmEatImm(n, i, 1))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0xC2:
		d->mem = TRUE;
		return SvmEatImm(n, i, 2);
	case 0xC3:
		d->mem = TRUE;
		return TRUE;
	case 0xC6:
	case 0xC7:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		UINT32 imm = (op == 0xC6) ? 1u : SvmIz(p);
		if (!SvmEatImm(n, i, imm))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0xC8:
		d->mem = TRUE;
		return SvmEatImm(n, i, 3);
	case 0xC9:
		d->mem = TRUE;
		return TRUE;
	case 0xCA:
		d->mem = TRUE;
		return SvmEatImm(n, i, 2);
	case 0xCB:
	case 0xCC:
		d->mem = (op == 0xCB);
		return TRUE;
	case 0xCD:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xCF:
		d->mem = TRUE;
		return TRUE;
	case 0xD0:
	case 0xD1:
	case 0xD2:
	case 0xD3:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0xD7:
		d->mem = TRUE;
		SvmMarkRax(d, 1);
		return TRUE;
	case 0xD8:
	case 0xD9:
	case 0xDA:
	case 0xDB:
	case 0xDC:
	case 0xDD:
	case 0xDE:
	case 0xDF:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0xE0:
	case 0xE1:
	case 0xE2:
	case 0xE3:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xE4:
	case 0xE5:
	case 0xE6:
	case 0xE7:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xE8:
	case 0xE9:
		d->mem = (op == 0xE8);
		return SvmEatImm(n, i, 4);
	case 0xEB:
		d->mem = FALSE;
		return SvmEatImm(n, i, 1);
	case 0xEC:
	case 0xED:
	case 0xEE:
	case 0xEF:
		d->mem = FALSE;
		return TRUE;
	case 0xF4:
	case 0xF5:
	case 0xF8:
	case 0xF9:
	case 0xFA:
	case 0xFB:
	case 0xFC:
	case 0xFD:
		d->mem = FALSE;
		return TRUE;
	case 0xF1:
		d->mem = FALSE;
		return TRUE;
	case 0xF6:
	case 0xF7:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (m.reg == 0)
		{
			UINT32 imm = (op == 0xF6) ? 1u : SvmIz(p);
			if (!SvmEatImm(n, i, imm))
				return FALSE;
		}
		d->mem = m.mem;
		if (m.mem && m.reg >= 4)
		{
			if (op == 0xF6)
			{
				SvmMarkRax(d, 2);
			}
			else
			{
				SvmMarkRax(d, opsz);
				d->zeroRdx = TRUE;
			}
		}
		return TRUE;
	}
	case 0xFE:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		d->mem = m.mem;
		return TRUE;
	}
	case 0xFF:
	{
		SVM_MODRM m;
		if (!SvmEatModRm(b, n, i, &m))
			return FALSE;
		if (m.reg == 7)
			return FALSE;
		if (m.reg == 2 || m.reg == 3 || m.reg == 6)
			d->mem = TRUE;
		else
			d->mem = m.mem;
		return TRUE;
	}
	default:
		return FALSE;
	}
}

static BOOLEAN SvmDecodeInsn(const UINT8* b, UINT32 n, SVM_INSN* d)
{
	SvmInsnClear(d);
	if (n == 0 || n > 15)
		return FALSE;

	SVM_PFX p = {};
	UINT32 i = 0;
	UINT32 npref = 0;
	while (i < n && npref < 14)
	{
		UINT8 c = b[i];
		if (c == 0xF0)
		{
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c == 0xF2)
		{
			p.f2 = TRUE;
			p.f3 = FALSE;
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c == 0xF3)
		{
			p.f3 = TRUE;
			p.f2 = FALSE;
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65)
		{
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c == 0x66)
		{
			p.op66 = TRUE;
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c == 0x67)
		{
			p.addr32 = TRUE;
			p.hasRex = FALSE;
			p.rex = 0;
			p.rexW = FALSE;
			i++;
			npref++;
			continue;
		}
		if (c >= 0x40 && c <= 0x4F)
		{
			p.rex = c;
			p.hasRex = TRUE;
			p.rexW = (c & 0x8) != 0;
			i++;
			npref++;
			continue;
		}
		break;
	}

	if (!SvmDecodeOpcode(b, n, &i, &p, d))
		return FALSE;
	if (!d->mem || i == 0 || i > 15)
		return FALSE;
	d->length = i;
	return TRUE;
}
static BOOLEAN SvmExpectDec(const UINT8* b, UINT32 n, UINT32 len,
                            UINT32 zreg, UINT32 zsize, BOOLEAN high, BOOLEAN xmm)
{
	SVM_INSN d;
	if (!SvmDecodeInsn(b, n, &d))
		return FALSE;
	if (d.length != len)
		return FALSE;
	if (zreg == SVM_NOREG)
		return d.zeroReg == SVM_NOREG && !d.zeroXmm && !d.zeroRdx;
	return d.zeroReg == zreg && d.zeroSize == zsize &&
	       d.zeroHigh == high && d.zeroXmm == xmm;
}

static BOOLEAN SvmDecodeMovCr(const UINT8* b, UINT32 n, UINT32 crIndex,
                              UINT32* length, UINT32* srcGpr, BOOLEAN* fromMem);

static BOOLEAN SvmDecoderSelfTest()
{
	static const UINT8 movRax[] = {0x48, 0x8B, 0x01};
	static const UINT8 movEax[] = {0x8B, 0x01};
	static const UINT8 stEax[] = {0x89, 0x01};
	static const UINT8 ldAl[] = {0x8A, 0x00};
	static const UINT8 ldAh[] = {0x8A, 0x20};
	static const UINT8 movR8d[] = {0x44, 0x8B, 0x01};
	static const UINT8 movR8dR9[] = {0x45, 0x8B, 0x01};
	static const UINT8 sib[] = {0x48, 0x8B, 0x04, 0x8B};
	static const UINT8 sibDisp[] = {0x48, 0x8B, 0x44, 0xCB, 0x10};
	static const UINT8 ripRel[] = {0x48, 0x8B, 0x05, 0x78, 0x56, 0x34, 0x12};
	static const UINT8 movzx[] = {0x0F, 0xB6, 0x00};
	static const UINT8 movzx64[] = {0x48, 0x0F, 0xB6, 0x00};
	static const UINT8 movzx16[] = {0x66, 0x0F, 0xB6, 0x00};
	static const UINT8 moffsEax[] = {0xA1, 0, 0, 0, 0, 0, 0, 0, 0};
	static const UINT8 moffsRax[] = {0x48, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0};
	static const UINT8 rexBMoffs[] = {0x41, 0xA1, 0, 0, 0, 0, 0, 0, 0, 0};
	static const UINT8 moffs67[] = {0x67, 0xA1, 0, 0, 0, 0};
	static const UINT8 vmovdqu[] = {0xC5, 0xFE, 0x6F, 0x00};
	static const UINT8 movdqu[] = {0xF3, 0x0F, 0x6F, 0x00};
	static const UINT8 stRsp[] = {0x89, 0x04, 0x24};
	static const UINT8 addImm[] = {0x48, 0x83, 0x00, 0x00};
	static const UINT8 addRax[] = {0x48, 0x03, 0x00};
	static const UINT8 cmpRax[] = {0x48, 0x3B, 0x00};
	static const UINT8 popRax[] = {0x58};
	static const UINT8 popAx[] = {0x66, 0x58};
	static const UINT8 popR8[] = {0x41, 0x58};
	static const UINT8 stImm8[] = {0xC6, 0x00, 0x00};
	static const UINT8 stImm64[] = {0x48, 0xC7, 0x00, 0, 0, 0, 0};
	static const UINT8 movzxW[] = {0x0F, 0xB7, 0x00};
	static const UINT8 disp8[] = {0x8B, 0x40, 0x10};
	static const UINT8 disp32[] = {0x8B, 0x80, 0, 0, 0, 1};
	static const UINT8 movss[] = {0xF3, 0x0F, 0x10, 0x00};
	static const UINT8 movsb[] = {0xA4};
	static const UINT8 callRel[] = {0xE8, 0, 0, 0, 0};
	static const UINT8 callInd[] = {0xFF, 0x10};
	static const UINT8 sibDisp32[] = {0x8B, 0x0C, 0x8D, 0, 0, 0, 0};
	static const UINT8 regOnly[] = {0x8B, 0xC3};
	static const UINT8 padded[] = {0x48, 0x8B, 0x01, 0x90, 0x90, 0x90};

	if (!SvmExpectDec(movRax, 3, 3, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movEax, 2, 2, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(stEax, 2, 2, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(ldAl, 2, 2, 0, 1, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(ldAh, 2, 2, 0, 1, TRUE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movR8d, 3, 3, 8, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movR8dR9, 3, 3, 8, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(sib, 4, 4, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(sibDisp, 5, 5, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(ripRel, 7, 7, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movzx, 3, 3, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movzx64, 4, 4, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movzx16, 4, 4, 0, 2, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(moffsEax, 9, 9, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(moffsRax, 10, 10, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(rexBMoffs, 10, 10, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(moffs67, 6, 6, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(vmovdqu, 4, 4, 0, 16, FALSE, TRUE))
		return FALSE;
	if (!SvmExpectDec(movdqu, 4, 4, 0, 16, FALSE, TRUE))
		return FALSE;
	if (!SvmExpectDec(stRsp, 3, 3, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(addImm, 4, 4, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(addRax, 3, 3, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(cmpRax, 3, 3, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(popRax, 1, 1, 0, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(popAx, 2, 2, 0, 2, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(popR8, 2, 2, 8, 8, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(stImm8, 3, 3, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(stImm64, 7, 7, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movzxW, 3, 3, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(disp8, 3, 3, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(disp32, 6, 6, 0, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(movss, 4, 4, 0, 4, FALSE, TRUE))
		return FALSE;
	if (!SvmExpectDec(movsb, 1, 1, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(callRel, 5, 5, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(callInd, 2, 2, SVM_NOREG, 0, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(sibDisp32, 7, 7, 1, 4, FALSE, FALSE))
		return FALSE;
	if (!SvmExpectDec(padded, 6, 3, 0, 8, FALSE, FALSE))
		return FALSE;
	{

		const UINT8 movCr4Rax[] = {0x0F, 0x22, 0xE0};
		const UINT8 movCr4Rcx[] = {0x0F, 0x22, 0xE1};
		BOOLEAN mem = FALSE;
		UINT32 reg = 0, len = 0;
		if (!SvmDecodeMovCr(movCr4Rax, 3, 4, &len, &reg, &mem) || mem || reg != 0 || len != 3)
			return FALSE;
		if (!SvmDecodeMovCr(movCr4Rcx, 3, 4, &len, &reg, &mem) || mem || reg != 1 || len != 3)
			return FALSE;
	}

	SVM_INSN junk;
	if (SvmDecodeInsn(regOnly, 2, &junk))
		return FALSE;
	return TRUE;
}

static VOID SvmZeroGpr(CORE_CTX* ctx, UINT32 reg, UINT32 size, BOOLEAN highByte)
{
	if (reg > 15)
		return;
	ULONG64* g = &ctx->regs.rax;
	if (highByte)
	{
		g[reg] &= ~0xFF00ULL;
		return;
	}
	if (size == 1)
		g[reg] &= ~0xFFULL;
	else if (size == 2)
		g[reg] &= ~0xFFFFULL;
	else
		g[reg] = 0;
}

// Instruction bytes are guest physical. The window must be a 4 KB system PTE: a 2 MB pool leaf cannot be retargeted.
static BOOLEAN SvmInitPhysWindow(CORE_CTX* ctx)
{
	PVOID page = SvmAllocPage();
	if (!page)
		return FALSE;
	RtlSecureZeroMemory(page, 0x1000);

	PMDL mdl = IoAllocateMdl(page, PAGE_SIZE, FALSE, FALSE, NULL);
	PVOID mapped = NULL;
	if (mdl)
	{
		MmBuildMdlForNonPagedPool(mdl);
		mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached,
		                                      NULL, FALSE, NormalPagePriority);
		if (!mapped)
		{
			IoFreeMdl(mdl);
			mdl = NULL;
		}
	}
	ULONG64 va = (ULONG64)(mapped ? mapped : page);
	BOOLEAN la57 = (__readcr4() & (1ULL << 12)) != 0;
	UINT32 levels = la57 ? 5u : 4u;
	const UINT32 sh4[4] = {39, 30, 21, 12};
	const UINT32 sh5[5] = {48, 39, 30, 21, 12};
	const UINT32* sh = la57 ? sh5 : sh4;
	ULONG64 tablePa = __readcr3() & 0x000FFFFFFFFFF000ULL;
	for (UINT32 level = 0; level < levels; ++level)
	{
		UINT32 idx = (UINT32)((va >> sh[level]) & 0x1FF);
		PHYSICAL_ADDRESS spa;
		spa.QuadPart = (LONGLONG)(tablePa + (ULONG64)idx * 8);
		volatile ULONG64* slot = (volatile ULONG64*)MmGetVirtualForPhysical(spa);
		if (!slot)
			break;
		ULONG64 pte = *slot;
		if ((pte & 1ULL) == 0)
			break;
		BOOLEAN canLarge = (sh[level] == 30 || sh[level] == 21);
		if (canLarge && (pte & (1ULL << 7)))
			break;
		if (level + 1 == levels)
		{
			ctx->phys_window = (PVOID)va;
			ctx->phys_window_page = page;
			ctx->phys_window_mdl = mdl;
			ctx->phys_window_pte = slot;
			ctx->phys_window_orig = pte;
			return TRUE;
		}
		tablePa = pte & 0x000FFFFFFFFFF000ULL;
	}
	if (mapped && mdl)
		MmUnmapLockedPages(mapped, mdl);
	if (mdl)
		IoFreeMdl(mdl);
	RtlSecureZeroMemory(page, 0x1000);
	SvmFreePage(page);
	return FALSE;
}

static BOOLEAN SvmReadPhys(CORE_CTX* ctx, ULONG64 pa, PVOID dst, SIZE_T len)
{
	if (!ctx->phys_window || !ctx->phys_window_pte)
		return FALSE;
	PUCHAR out = (PUCHAR)dst;
	while (len)
	{
		ULONG64 page = pa & ~0xFFFULL;
		ULONG off = (ULONG)(pa & 0xFFF);
		SIZE_T n = 0x1000 - off;
		if (n > len)
			n = len;
		ULONG64 live = *ctx->phys_window_pte;
		ULONG64 pte = (ctx->phys_window_orig & ~0x000FFFFFFFFFF000ULL) | page;
		pte = (pte & ~0xE00ULL) | (live & 0xE00ULL); // Keep AVL bits 11:9. The original PFN is restored after the copy.
		pte |= (1ULL << 0) | (1ULL << 5);
		*ctx->phys_window_pte = pte;
		_mm_mfence();
		__invlpg(ctx->phys_window);
		__try
		{
			RtlCopyMemory(out, (PUCHAR)ctx->phys_window + off, n);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ULONG64 now = *ctx->phys_window_pte;
			*ctx->phys_window_pte = (ctx->phys_window_orig & ~0xE00ULL) | (now & 0xE00ULL);
			_mm_mfence();
			__invlpg(ctx->phys_window);
			return FALSE;
		}
		pa += n;
		out += n;
		len -= n;
	}
	{
		ULONG64 live = *ctx->phys_window_pte;
		*ctx->phys_window_pte = (ctx->phys_window_orig & ~0xE00ULL) | (live & 0xE00ULL);
	}
	_mm_mfence();
	__invlpg(ctx->phys_window);
	return TRUE;
}

static BOOLEAN SvmWritePhys(CORE_CTX* ctx, ULONG64 pa, const VOID* src, SIZE_T len)
{
	if (!ctx->phys_window || !ctx->phys_window_pte)
		return FALSE;
	const UCHAR* in = (const UCHAR*)src;
	while (len)
	{
		ULONG64 page = pa & ~0xFFFULL;
		ULONG off = (ULONG)(pa & 0xFFF);
		SIZE_T n = 0x1000 - off;
		if (n > len)
			n = len;
		ULONG64 live = *ctx->phys_window_pte;
		ULONG64 pte = (ctx->phys_window_orig & ~0x000FFFFFFFFFF000ULL) | page;
		pte = (pte & ~0xE00ULL) | (live & 0xE00ULL);
		pte |= (1ULL << 0) | (1ULL << 1) | (1ULL << 5) | (1ULL << 6);
		*ctx->phys_window_pte = pte;
		_mm_mfence();
		__invlpg(ctx->phys_window);
		__try
		{
			RtlCopyMemory((PUCHAR)ctx->phys_window + off, in, n);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ULONG64 now = *ctx->phys_window_pte;
			*ctx->phys_window_pte = (ctx->phys_window_orig & ~0xE00ULL) | (now & 0xE00ULL);
			_mm_mfence();
			__invlpg(ctx->phys_window);
			return FALSE;
		}
		pa += n;
		in += n;
		len -= n;
	}
	{
		ULONG64 live = *ctx->phys_window_pte;
		*ctx->phys_window_pte = (ctx->phys_window_orig & ~0xE00ULL) | (live & 0xE00ULL);
	}
	_mm_mfence();
	__invlpg(ctx->phys_window);
	return TRUE;
}

static BOOLEAN SvmGvaToPa(CORE_CTX* ctx, ULONG64 cr3, ULONG64 cr4, ULONG64 gva, ULONG64* pa)
{
	BOOLEAN la57 = (cr4 & (1ULL << 12)) != 0;
	UINT32 signShift = la57 ? 56u : 47u;
	ULONG64 top = gva >> signShift;
	ULONG64 allOne = la57 ? 0xFFULL : 0x1FFFFULL;
	if (top != 0 && top != allOne)
		return FALSE;

	const UINT32 sh4[4] = {39, 30, 21, 12};
	const UINT32 sh5[5] = {48, 39, 30, 21, 12};
	const UINT32* sh = la57 ? sh5 : sh4;
	UINT32 levels = la57 ? 5u : 4u;

	ULONG64 table = cr3 & 0x000FFFFFFFFFF000ULL;
	for (UINT32 level = 0; level < levels; ++level)
	{
		ULONG64 entry = 0;
		ULONG64 slot = table + ((gva >> sh[level]) & 0x1FF) * 8;
		if (!SvmReadPhys(ctx, slot, &entry, sizeof(entry)))
			return FALSE;
		if ((entry & 1ULL) == 0)
			return FALSE;
		ULONG64 next = entry & 0x000FFFFFFFFFF000ULL;
		if ((sh[level] == 30 || sh[level] == 21) && (entry & (1ULL << 7)))
		{
			ULONG64 mask = (1ULL << sh[level]) - 1;
			*pa = (next & ~mask) | (gva & mask);
			return TRUE;
		}
		if (level + 1 == levels)
		{
			*pa = next | (gva & 0xFFF);
			return TRUE;
		}
		table = next;
	}
	return FALSE;
}

static BOOLEAN SvmReadGuestInsn(CORE_CTX* ctx, VMCB* v, UINT8* dst, UINT32* got)
{
	*got = 0;
	for (UINT32 n = 0; n < 15; ++n)
	{
		ULONG64 pa = 0;
		if (!SvmGvaToPa(ctx, v->cr3, v->cr4, v->rip + n, &pa))
			break;
		if (!SvmReadPhys(ctx, pa, dst + n, 1))
			break;
		*got = n + 1;
	}
	return *got != 0;
}

static BOOLEAN SvmDecodeFaultInsn(CORE_CTX* ctx, VMCB* v, SVM_INSN* dec)
{
	UINT8 buf[15];
	if (g_DecodeAssists && v->insn_len >= 1 && v->insn_len <= 15)
	{
		RtlCopyMemory(buf, v->insn_bytes, v->insn_len);
		if (SvmDecodeInsn(buf, v->insn_len, dec))
			return TRUE;
	}
	UINT32 got = 0;
	if (!SvmReadGuestInsn(ctx, v, buf, &got))
		return FALSE;
	return SvmDecodeInsn(buf, got, dec);
}

static VOID SvmNpfFail(CORE_CTX* ctx, VMCB* v)
{
	UartPrint("[!] NPF gpa =0x");
	UartPutHex64(v->exit_info_2);
	UartPrint("info1=0x");
	UartPutHex64(v->exit_info_1);
	UartPrint("\n");
	KeBugCheckEx(SVM_BUGCHECK_CODE, SVM_EXIT_NPF, v->exit_info_1, v->exit_info_2, ctx->vmcb_pa);
}

// Shield first. Fetch installs the execute view, any other access installs the shadow, and the faulting RIP is retried.
// A not-present hypervisor GPA is not a shield page: a data read is decoded to zero, a write is skipped. Fetch, reserved, or a present leaf bugchecks.
static VOID SvmHandleNpf(CORE_CTX* ctx, VMCB* v)
{
	UINT64 info = v->exit_info_1;
	BOOLEAN write = (info & NPF_INFO_WRITE) != 0;
	BOOLEAN fetch = (info & NPF_INFO_FETCH) != 0;
	BOOLEAN present = (info & NPF_INFO_PRESENT) != 0;
	BOOLEAN rsvd = (info & NPF_INFO_RSVD) != 0;
	if (SvmHandleShieldNpf(ctx, v))
		return;
	if (fetch || present || rsvd || (v->cs.attr & (1u << 9)) == 0)
	{
		SvmNpfFail(ctx, v);
		return;
	}
	SVM_INSN dec;
	if (!SvmDecodeFaultInsn(ctx, v, &dec))
	{
		SvmNpfFail(ctx, v);
		return;
	}
	if (!write && dec.zeroReg != SVM_NOREG)
	{
		if (dec.zeroXmm)
		{
			UINT32 nz = dec.zeroSize > 16 ? 16 : dec.zeroSize;
			if (dec.zeroReg < 16 && nz != 0)
				RtlZeroMemory(ctx->xmm_state + (SIZE_T)dec.zeroReg * 16, nz);
		}
		else
		{
			SvmZeroGpr(ctx, dec.zeroReg, dec.zeroSize, dec.zeroHigh);
			if (dec.zeroRdx)
				SvmZeroGpr(ctx, 2, dec.zeroSize, FALSE);
		}
	}
	v->next_rip = v->rip + dec.length;
	v->rip = v->next_rip;
	if (InterlockedIncrement(&g_NpfLogs) <= 8)
	{
		UartPrint(write ? "[i] NPF write ignored\n" : "[i] NPF read -> 0\n");
	}
}

// S3/S4 and unload share this path. CLGI, clear EFER.SVME, zero VM_HSAVE_PA (APM 15.5).
// Sleep keeps the HalHandleNMI patch and does not free NPT. Unload restores the five-byte prologue.
static VOID SvmPrepareDevirtualize(CORE_CTX* ctx)
{
	if (!g_SleepSaveRequest && g_HalNmiPatched && ctx->phys_window)
	{
		if (SvmWritePhys(ctx, g_HalNmiPa, g_HalNmiBytes, sizeof(g_HalNmiBytes)))
			g_HalNmiPatched = FALSE;
	}
	ctx->state = CoreExited;
	SvmClgi();
	__writemsr((unsigned long)MSR_IA32_PAT, ctx->host_pat);
	ULONG64 efer = __readmsr((unsigned long)MSR_EFER);
	__writemsr((unsigned long)MSR_EFER, efer & ~EFER_SVME);
	__writemsr((unsigned long)MSR_VM_HSAVE_PA, 0);
	UartPrint("[+] core devirtualized\n");
}

static BOOLEAN SvmDecodeMovCr(const UINT8* b, UINT32 n, UINT32 crIndex, UINT32* length,
                              UINT32* srcGpr, BOOLEAN* fromMem)
{
	UINT32 i = 0;
	UINT32 rex = 0;
	UINT32 npref = 0;
	while (i < n && npref < 14)
	{
		UINT8 c = b[i];
		if (c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x66 || c == 0x67 ||
		    c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65)
		{
			rex = 0;
			i++;
			npref++;
			continue;
		}
		if (c >= 0x40 && c <= 0x4F)
		{
			rex = c;
			i++;
			npref++;
			continue;
		}
		break;
	}
	if (i + 2 > n || b[i] != 0x0F || b[i + 1] != 0x22)
		return FALSE;
	i += 2;

	SVM_MODRM m;
	if (!SvmEatModRm(b, n, &i, &m))
		return FALSE;
	if ((m.reg | ((rex & 0x4) ? 8u : 0u)) != crIndex)
		return FALSE;

	*fromMem = m.mem;
	*srcGpr = m.rm | ((rex & 0x1) ? 8u : 0u);
	*length = i;
	return TRUE;
}

// EXITINFO1 bit 63 means the GPR index is in bits 3:0. That nibble is RAX for mov cr4,rax and is wrong for the following mov cr4,rcx.
// Decode 0F 22 /4 from guest bytes first. A source with bits above 24 that were not already set in CR4 is not a CR4 value.
static VOID SvmHandleCr4Write(CORE_CTX* ctx, VMCB* v)
{
	static volatile LONG blocks = 0;
	if (v->cpl != 0)
	{
		SvmInjectEvent(v, EVT_VECTOR_GP, TRUE);
		return;
	}
	UINT32 gpr = 0;
	UINT32 insnLen = 0;
	BOOLEAN haveGpr = FALSE;
	{
		UINT8 buf[15];
		UINT32 got = 0;
		BOOLEAN fromMem = FALSE;
		UINT32 src = 0;
		UINT32 len = 0;
		BOOLEAN fetched = FALSE;
		if (g_DecodeAssists && v->insn_len >= 1 && v->insn_len <= 15)
		{
			RtlCopyMemory(buf, v->insn_bytes, v->insn_len);
			got = v->insn_len;
			fetched = TRUE;
		}
		else
		{
			fetched = SvmReadGuestInsn(ctx, v, buf, &got);
		}
		if (fetched && SvmDecodeMovCr(buf, got, 4, &len, &src, &fromMem) && !fromMem)
		{
			gpr = src;
			insnLen = len;
			haveGpr = TRUE;
		}
	}
	if (!haveGpr && (v->exit_info_1 & (1ULL << 63)) != 0)
	{
		gpr = (UINT32)(v->exit_info_1 & 0xF);
		haveGpr = TRUE;
	}
	if (!haveGpr)
	{
		UartPrint("[!] CR4 write : cannot decode\n");
		KeBugCheckEx(SVM_BUGCHECK_CODE, SVM_EXIT_WRITE_CR4, v->exit_info_1, v->next_rip, 0);
	}
	if (gpr > 15)
	{
		KeBugCheckEx(SVM_BUGCHECK_CODE, SVM_EXIT_WRITE_CR4, gpr, v->rip, 0);
	}

	ULONG64 neu = (&ctx->regs.rax)[gpr];
	ULONG64 keep = v->cr4 & (CR4_SMEP | CR4_SMAP);
	if (keep != 0 && (neu & keep) != keep)
	{
		if (InterlockedIncrement(&blocks) <= 4)
			UartPrint("[!] CR4 write blocked : SMEP/SMAP must stay on\n");
		SvmInjectEvent(v, EVT_VECTOR_GP, TRUE);
		return;
	}

	if ((neu & ~((1ULL << 25) - 1) & ~v->cr4) != 0)
	{
		SvmInjectEvent(v, EVT_VECTOR_GP, TRUE);
		return;
	}
	v->cr4 = neu;
	v->clean_bits &= ~SVM_CLEAN_CRX;
	v->tlb_ctl = 1;
	if (g_Nrips && v->next_rip > v->rip)
	{
		v->rip = v->next_rip;
	}
	else if (insnLen != 0)
	{
		v->rip += insnLen;
	}
	else
	{
		UartPrint("[!] CR4 write : no next rip\n");
		KeBugCheckEx(SVM_BUGCHECK_CODE, SVM_EXIT_WRITE_CR4, v->exit_info_1, v->rip, 0);
	}
}

static VOID SvmCaptureSleep(CORE_CTX* ctx, VMCB* v);

extern "C" void SvmDispatchLoop(CORE_CTX* ctx)
{
	VMCB* v = (VMCB*)ctx->vmcb_va;
	for (;;)
	{
		v->rax = ctx->regs.rax; // RAX lives at VMCB+0x5F8. The other GPRs are saved by svm_run into CORE_CTX.
		v->insn_len = 0;
		{
			ULONG cpu = (ULONG)(ctx - g_Cores);
			LONG gen = g_ShieldTlb;
			if (cpu < 64 && g_SeenTlb[cpu] != gen)
			{
				v->tlb_ctl = 1;
				g_SeenTlb[cpu] = gen;
			}
		}
		svm_run(ctx->vmcb_pa, ctx);
		v->tlb_ctl = 0;
		ctx->regs.rax = v->rax;

		if (__readmsr((unsigned long)MSR_VM_HSAVE_PA) != ctx->hsave_pa ||
		    (__readmsr((unsigned long)MSR_EFER) & EFER_SVME) == 0)
		{
			UartPrint("[!] host state tampered (HSAVE/EFER)\n");
			KeBugCheckEx(SVM_BUGCHECK_CODE, 0x53564853,
			             ctx->hsave_pa,
			             __readmsr((unsigned long)MSR_VM_HSAVE_PA), 0);
		}

		// APM 15.15. CPUID-absent cache still means write 0: KVM honors a stale CRX clean bit and drops a later guest mov cr3.
		// When the cache exists, CR/DR/DT/SEG/CR2 stay dirty. The guest changes them with no exit.
		if (!g_VmcbClean)
		{
			v->clean_bits = 0;
		}
		else
		{
			if (!ctx->clean_enabled)
			{
				ctx->clean_enabled = TRUE;
				v->clean_bits = SVM_CLEAN_STATIC;
			}
			v->clean_bits &= ~(SVM_CLEAN_CRX | SVM_CLEAN_DRX | SVM_CLEAN_DT |
			                   SVM_CLEAN_SEG | SVM_CLEAN_CR2);
		}

		switch ((UINT32)v->exit_code)
		{
		case SVM_EXIT_CPUID:
			SvmHandleCpuid(ctx);
			if (g_Nrips && v->next_rip > v->rip)
				v->rip = v->next_rip;
			else
				v->rip += 2;
			break;

		case SVM_EXIT_MSR:
		{
			UINT32 msr = (UINT32)ctx->regs.rcx;
			BOOLEAN write = (v->exit_info_1 & 1) != 0;

			if (msr == (UINT32)MSR_VM_HSAVE_PA)
			{
				if (!write)
				{
					ctx->regs.rax = 0;
					ctx->regs.rdx = 0;
				}
			}
			else
			{
				KeBugCheckEx(SVM_BUGCHECK_CODE, SVM_EXIT_MSR, msr, v->exit_info_1, 0);
			}
			v->rip = v->next_rip;
			break;
		}

		case SVM_EXIT_VMMCALL:
			if (ctx->regs.rax == SVM_VMMCALL_MAGIC)
			{
				v->rip = v->next_rip;
				if (g_SleepSaveRequest)
					SvmCaptureSleep(ctx, v);
				SvmPrepareDevirtualize(ctx);
				SvmDevirtualizeTramp(ctx);
			}
			SvmInjectEvent(v, EVT_VECTOR_UD, FALSE);
			break;

		case SVM_EXIT_VMRUN:
		case SVM_EXIT_VMLOAD:
		case SVM_EXIT_VMSAVE:
		case SVM_EXIT_STGI:
		case SVM_EXIT_CLGI:
		case SVM_EXIT_SKINIT:
			SvmInjectEvent(v, EVT_VECTOR_GP, TRUE);
			break;

		case SVM_EXIT_WRITE_CR4:
			SvmHandleCr4Write(ctx, v);
			break;

		case SVM_EXIT_INTR:
			break;

		case SVM_EXIT_NMI:
		{
			// KVM/VMware nested bug: L0 ignores the VMCB NMI intercept and injects vector 2 into the guest IDT.
			// This case runs only when an L0 actually exits 0x61. Port 0x61 bits 7:6 are SERR/IOCHK.
			// Empty status is the watchdog, not a chipset NMI. Reinject with APM type 2. Do not advance RIP.
			static volatile LONG nmiDrops = 0;
			UCHAR status = __inbyte(0x61);
			if ((status & 0xC0) != 0)
			{
				v->event_inj = (1u << 31) | (2u << 8) | 2; // valid | type=NMI | vector 2. Not EVT_TYPE_NMI.
			}
			else if (InterlockedIncrement(&nmiDrops) == 8)
			{
				UartPrint("[i] empty NMI dropped\n");
			}
			break;
		}

		case SVM_EXIT_NPF:
			SvmHandleNpf(ctx, v);
			break;

		default:
			UartPrint("[!] unhandled exit 0x");
			UartPutHex64(v->exit_code);
			UartPrint(" info1=0x");
			UartPutHex64(v->exit_info_1);
			UartPrint(" info2=0x");
			UartPutHex64(v->exit_info_2);
			UartPrint("\n");
			KeBugCheckEx(SVM_BUGCHECK_CODE, (UINT64)(UINT32)v->exit_code,
			             v->exit_info_1, v->exit_info_2, 0);
		}
	}
}

extern "C" CORE_CTX* SvmLaunchCore(GUEST_REGS* frame, PVOID guest_xmm)
{
	CORE_CTX* ctx = &g_Cores[SvmCoreIndex()];
	VMCB* v = (VMCB*)ctx->vmcb_va;
	if (!SvmVerifyOffsets())
	{
		ctx->state = CoreFailed;
		return nullptr;
	}
	RtlCopyMemory(&ctx->regs, frame, sizeof(GUEST_REGS));
	RtlCopyMemory(ctx->xmm_state, guest_xmm, sizeof(ctx->xmm_state));
	ctx->host_pat = __readmsr((unsigned long)MSR_IA32_PAT);
	__writemsr((unsigned long)MSR_VM_HSAVE_PA, ctx->hsave_pa); // APM 15.14, then EFER.SVME, before the first VMRUN.
	ULONG64 efer = __readmsr((unsigned long)MSR_EFER);
	__writemsr((unsigned long)MSR_EFER, efer | EFER_SVME);
	if ((__readmsr((unsigned long)MSR_EFER) & EFER_SVME) == 0)
	{
		__writemsr((unsigned long)MSR_VM_HSAVE_PA, 0);
		ctx->state = CoreFailed;
		return nullptr;
	}
	v->iopm_base_pa = ctx->iopm_pa;
	v->msrpm_base_pa = ctx->msrpm_pa;

	// CR4-write intercept is off under an L0. VMware rejects the CR3-write bit, and KVM's mov cr4 pair must not exit between the two stores.
	v->intercepts[IW_CR] = g_OuterHv ? 0 : ICR4_WRITE;
	v->intercepts[IW_GENERAL1] = ICPUID | INMI;
	v->intercepts[IW_GENERAL2] = IVMRUN | IVMMCALL | IVMLOAD | IVMSAVE | ISTGI | ICLGI | ISKINIT;
	v->asid = 1;
	v->tlb_ctl = 1;
	v->nested_ctl = 1;
	v->ncr3 = ctx->npt_pml4_pa;
	v->clean_bits = 0;
	v->rax = frame->rax;
	v->rflags = frame->rflags;
	v->rip = ((PULONG64)frame)[16];                                 // Return slot above GUEST_REGS.
	v->rsp = (ULONG64)frame + sizeof(GUEST_REGS) + sizeof(ULONG64); // Eight bytes past that slot. On the slot, the later ret pops it twice.
	v->cr0 = __readcr0();
	v->cr3 = __readcr3();
	v->cr4 = __readcr4();
	v->efer = __readmsr((unsigned long)MSR_EFER);
	v->g_pat = __readmsr((unsigned long)MSR_IA32_PAT);
	v->dr6 = SvmReadDr6();
	v->dr7 = SvmReadDr7();
	v->cr2 = __readcr2();

	v->star = __readmsr((unsigned long)MSR_STAR);
	v->lstar = __readmsr((unsigned long)MSR_LSTAR);
	v->cstar = __readmsr((unsigned long)MSR_CSTAR);
	v->sfmask = __readmsr((unsigned long)MSR_SFMASK);
	v->kerngsbase = __readmsr((unsigned long)MSR_KERNEL_GS_BASE);
	v->sysenter_cs = __readmsr(MSR_SYSENTER_CS);
	v->sysenter_esp = __readmsr(MSR_SYSENTER_ESP);
	v->sysenter_eip = __readmsr(MSR_SYSENTER_EIP);

	KDESCRIPTOR Gdt = {0}, Idt = {0};
	read_sgdt(&Gdt);
	read_sidt(&Idt);
	v->gdtr.base = Gdt.Base;
	v->gdtr.limit = Gdt.Limit;
	v->idtr.base = Idt.Base;
	v->idtr.limit = Idt.Limit;

	SetupGuestSegment((PVOID)Gdt.Base, read_cs(), &v->cs);
	SetupGuestSegment((PVOID)Gdt.Base, read_ss(), &v->ss);
	SetupGuestSegment((PVOID)Gdt.Base, read_fs(), &v->fs);
	SetupGuestSegment((PVOID)Gdt.Base, read_gs(), &v->gs);
	SetupGuestSegment((PVOID)Gdt.Base, read_es(), &v->es);
	SetupGuestSegment((PVOID)Gdt.Base, read_ds(), &v->ds);
	SetupSystemSegment((PVOID)Gdt.Base, read_tr(), &v->tr);
	SetupSystemSegment((PVOID)Gdt.Base, read_ldtr(), &v->ldtr);

	v->fs.base = __readmsr((unsigned long)MSR_FS_BASE);
	v->gs.base = __readmsr((unsigned long)MSR_GS_BASE);

	if (!SvmValidateNptContract(v))
	{
		ctx->state = CoreFailed;
		return nullptr;
	}

	ctx->state = CoreRunning;
	UartPrint("[+] core virtualized\n");
	return ctx;
}

typedef ULONG_PTR (*SVM_IPI_FN)(ULONG_PTR);
static VOID SvmBroadcastPerGroup(SVM_IPI_FN fn)
{
	GROUP_AFFINITY first = {0};
	BOOLEAN savedFirst = FALSE;
	USHORT groups = KeQueryActiveGroupCount();

	for (USHORT g = 0; g < groups && g < SVM_MAX_GROUPS; ++g)
	{
		GROUP_AFFINITY ga = {0};
		ga.Group = g;
		ULONG count = KeQueryActiveProcessorCountEx(g);
		if (count == 0)
			continue;
		ga.Mask = (count >= 64) ? ~0ULL : ((1ULL << count) - 1);

		GROUP_AFFINITY prev = {0};
		KeSetSystemGroupAffinityThread(&ga, &prev);
		if (!savedFirst)
		{
			first = prev;
			savedFirst = TRUE;
		}
		KeIpiGenericCall((PKIPI_BROADCAST_WORKER)fn, 0);
	}
	if (savedFirst)
		KeRevertToUserGroupAffinityThread(&first);
}

static ULONG_PTR DpcVirtualizeCore(ULONG_PTR Argument)
{
	UNREFERENCED_PARAMETER(Argument);
	CORE_CTX* ctx = &g_Cores[SvmCoreIndex()];
	if (ctx->state != CoreIdle)
		return 0;

	VirtualizeCurrentSystem();
	if (ctx->state != CoreRunning)
		InterlockedIncrement(&g_LaunchFailures);
	return 0;
}

static ULONG_PTR DpcDevirtualizeCore(ULONG_PTR Argument)
{
	UNREFERENCED_PARAMETER(Argument);
	CORE_CTX* ctx = &g_Cores[SvmCoreIndex()];
	if (ctx->state == CoreRunning)
		SvmExecuteVmmcall();
	if (InterlockedCompareExchange(&ctx->devirt_seen, 1, 0) == 0)
		InterlockedIncrement(&g_DevirtCores);
	return 0;
}

static VOID SvmDevirtualizeAll()
{
	InterlockedExchange(&g_DevirtCores, 0);
	for (ULONG i = 0; i < g_TotalCores; ++i)
		InterlockedExchange(&g_Cores[i].devirt_seen, 0);
	InterlockedExchange(&g_DevirtArmed, 1);
	SvmBroadcastPerGroup(DpcDevirtualizeCore);
	g_Virtualized = FALSE;
}

static VOID SvmWaitDevirt(void)
{
	if (g_TotalCores == 0)
		return;
	while ((ULONG)InterlockedCompareExchange(&g_DevirtCores, 0, 0) != g_TotalCores)
		YieldProcessor();
}

// S3/S4 sleep: save the VMCB and host MSRs into non-paged pool before EFER.SVME is cleared.
// The pre-sleep RIP is the VMMCALL inside the suspend IPI. Resume does not restore it.
static VOID SvmCaptureSleep(CORE_CTX* ctx, VMCB* v)
{
	ULONG cpu = (ULONG)(ctx - g_Cores);
	SVM_SLEEP_IMAGE* img;
	if (!g_SleepImage || cpu >= g_TotalCores || !v)
		return;
	img = &g_SleepImage[cpu];
	RtlCopyMemory(img->vmcb, v, PAGE_SIZE);
	img->msr.efer = __readmsr((unsigned long)MSR_EFER);
	img->msr.hsave = __readmsr((unsigned long)MSR_VM_HSAVE_PA);
	img->msr.pat = __readmsr((unsigned long)MSR_IA32_PAT);
	img->msr.star = __readmsr((unsigned long)MSR_STAR);
	img->msr.lstar = __readmsr((unsigned long)MSR_LSTAR);
	img->msr.cstar = __readmsr((unsigned long)MSR_CSTAR);
	img->msr.sfmask = __readmsr((unsigned long)MSR_SFMASK);
	img->msr.fs = __readmsr((unsigned long)MSR_FS_BASE);
	img->msr.gs = __readmsr((unsigned long)MSR_GS_BASE);
	img->msr.kgs = __readmsr((unsigned long)MSR_KERNEL_GS_BASE);
	img->msr.sysenter_cs = __readmsr(MSR_SYSENTER_CS);
	img->msr.sysenter_esp = __readmsr(MSR_SYSENTER_ESP);
	img->msr.sysenter_eip = __readmsr(MSR_SYSENTER_EIP);
}

static ULONG_PTR DpcResumeCore(ULONG_PTR Argument)
{
	ULONG cpu;
	CORE_CTX* ctx;
	UNREFERENCED_PARAMETER(Argument);
	cpu = SvmCoreIndex();
	ctx = &g_Cores[cpu];
	if (ctx->state == CoreRunning)
		return 0;

	if (g_SleepImage && ctx->vmcb_va)
		RtlCopyMemory(ctx->vmcb_va, g_SleepImage[cpu].vmcb, PAGE_SIZE); // VMRUN from the CPU inside this callback, not from the saved RIP.
	ctx->state = CoreIdle;
	VirtualizeCurrentSystem();
	if (ctx->state != CoreRunning)
		InterlockedIncrement(&g_LaunchFailures);
	return 0;
}

static VOID SvmSleep(void)
{
	if (!g_Virtualized || !g_Cores)
		return;
	g_Sleeping = TRUE;
	InterlockedExchange(&g_SleepSaveRequest, 1);
	g_LogFlushOk = FALSE;
	SvmDevirtualizeAll();
	SvmWaitDevirt();
	InterlockedExchange(&g_SleepSaveRequest, 0);
	g_LogFlushOk = TRUE;
	UartPrint("[i] sleep: VMCB saved, SVME off\n");
}

static VOID SvmResume(void)
{
	if (!g_Sleeping || !g_Cores)
		return;
	g_LaunchFailures = 0;
	g_LogFlushOk = FALSE;
	SvmBroadcastPerGroup(DpcResumeCore);
	g_LogFlushOk = TRUE;
	if (g_LaunchFailures != 0)
	{
		UartPrint("[-] resume: a core failed, SVM stays off\n");
		SvmDevirtualizeAll();
		SvmWaitDevirt();
		g_Virtualized = FALSE;
		g_Sleeping = FALSE;
		return;
	}
	g_Virtualized = TRUE;
	g_Sleeping = FALSE;
	UartPrint("[i] resume: SVME on, VMRUN\n");
}

// \Callback\PowerState, PO_CB_SYSTEM_STATE_LOCK. Argument2 == 0 is suspend. PowerRegisterSuspendResumeNotification is not a kernel export.
static VOID SvmPowerCallback(PVOID Context, PVOID Argument1, PVOID Argument2)
{
	UNREFERENCED_PARAMETER(Context);
	if ((ULONG)(ULONG_PTR)Argument1 != PO_CB_SYSTEM_STATE_LOCK)
		return;
	if (KeGetCurrentIrql() != PASSIVE_LEVEL)
		return;
	g_LogFlushOk = TRUE;
	if ((ULONG_PTR)Argument2 == 0)
		SvmSleep();
	else
		SvmResume();
	SvmLogFlush();
	g_LogFlushOk = FALSE;
}

static VOID SvmRegisterPower(void)
{
	UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Callback\\PowerState");
	OBJECT_ATTRIBUTES oa;
	NTSTATUS st;
	InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
	st = ExCreateCallback(&g_PowerCallback, &oa, FALSE, TRUE);
	if (!NT_SUCCESS(st))
	{
		UartPrint("[-] power callback open failed\n");
		return;
	}
	g_PowerCookie = ExRegisterCallback(g_PowerCallback, SvmPowerCallback, NULL);
	if (!g_PowerCookie)
	{
		ObDereferenceObject(g_PowerCallback);
		g_PowerCallback = NULL;
		UartPrint("[-] power callback register failed\n");
		return;
	}
	UartPrint("[i] power callback armed\n");
}

static VOID SvmUnregisterPower(void)
{
	if (g_PowerCookie)
	{
		ExUnregisterCallback(g_PowerCookie);
		g_PowerCookie = NULL;
	}
	if (g_PowerCallback)
	{
		ObDereferenceObject(g_PowerCallback);
		g_PowerCallback = NULL;
	}
}

static VOID SvmFreeAll()
{
	if (InterlockedCompareExchange(&g_DevirtArmed, 1, 1) == 1 && g_TotalCores != 0)
	{
		ULONG have = (ULONG)InterlockedCompareExchange(&g_DevirtCores, 0, 0);
		if (have != g_TotalCores)
		{
			UartPrint("[!] wait devirt cores=0x");
			UartPutHex64(have);
			UartPrint("total=0x");
			UartPutHex64(g_TotalCores);
			UartPrint("\n");
		}
		while ((ULONG)InterlockedCompareExchange(&g_DevirtCores, 0, 0) != g_TotalCores)
			YieldProcessor();
	}

	if (g_Cores)
	{
		ULONG cores = g_TotalCores;
		for (ULONG i = 0; i < cores; ++i)
		{

			if (g_Cores[i].vmcb_va)
			{
				RtlSecureZeroMemory(g_Cores[i].vmcb_va, 0x1000);
				SvmFreePage(g_Cores[i].vmcb_va);
			}
			if (g_Cores[i].hsave_va)
			{
				RtlSecureZeroMemory(g_Cores[i].hsave_va, 0x1000);
				SvmFreePage(g_Cores[i].hsave_va);
			}
			if (g_Cores[i].msrpm_va)
				RtlSecureZeroMemory(g_Cores[i].msrpm_va, 0x2000);
			SvmFreeContigMdl(g_Cores[i].msrpm_va, g_Cores[i].msrpm_mdl);
			if (g_Cores[i].iopm_va)
				RtlSecureZeroMemory(g_Cores[i].iopm_va, 0x4000);
			SvmFreeContigMdl(g_Cores[i].iopm_va, g_Cores[i].iopm_mdl);
			if (g_Cores[i].phys_window)
			{
				if (g_Cores[i].phys_window_pte)
					*g_Cores[i].phys_window_pte = g_Cores[i].phys_window_orig;
				RtlSecureZeroMemory(g_Cores[i].phys_window, 0x1000);
				if (g_Cores[i].phys_window_mdl &&
				    g_Cores[i].phys_window != g_Cores[i].phys_window_page)
					MmUnmapLockedPages(g_Cores[i].phys_window, g_Cores[i].phys_window_mdl);
				if (g_Cores[i].phys_window_mdl)
					IoFreeMdl(g_Cores[i].phys_window_mdl);
				SvmFreePage(g_Cores[i].phys_window_page ? g_Cores[i].phys_window_page : g_Cores[i].phys_window);
				g_Cores[i].phys_window = NULL;
				g_Cores[i].phys_window_page = NULL;
				g_Cores[i].phys_window_mdl = NULL;
			}
			if (g_Cores[i].npt_pml4)
			{
				RtlSecureZeroMemory(g_Cores[i].npt_pml4, 0x1000);
				SvmFreePage(g_Cores[i].npt_pml4);
			}
			if (g_Cores[i].npt_pdpt)
			{
				RtlSecureZeroMemory(g_Cores[i].npt_pdpt, 0x1000);
				SvmFreePage(g_Cores[i].npt_pdpt);
			}
			if (g_Cores[i].npt_pd)
			{
				RtlSecureZeroMemory(g_Cores[i].npt_pd, 512 * 0x1000);
				ExFreePoolWithTag(g_Cores[i].npt_pd, SVM_POOL_TAG);
			}
			if (g_Cores[i].host_stack)
			{
				RtlSecureZeroMemory(g_Cores[i].host_stack, SVM_HOST_STACK_SIZE);
				ExFreePoolWithTag(g_Cores[i].host_stack, SVM_POOL_TAG);
			}
		}
		RtlSecureZeroMemory(g_Cores, sizeof(CORE_CTX) * cores);
		ExFreePoolWithTag(g_Cores, SVM_POOL_TAG);
		g_Cores = nullptr;
	}
	for (ULONG i = 0; i < g_PtPageCount; ++i)
	{
		RtlSecureZeroMemory(g_PtPages[i], 0x1000);
		SvmFreePage(g_PtPages[i]);
	}
	for (ULONG s = 0; s < g_ShieldCount; ++s)
	{
		if (g_Shield[s].shadow)
			SvmFreePage(g_Shield[s].shadow);
		g_Shield[s].shadow = NULL;
	}
	g_ShieldCount = 0;
	g_PtPageCount = 0;
	g_HideRangeCount = 0;
	if (g_SleepImage)
	{
		RtlSecureZeroMemory(g_SleepImage, sizeof(SVM_SLEEP_IMAGE) * g_TotalCores);
		ExFreePoolWithTag(g_SleepImage, SVM_POOL_TAG);
		g_SleepImage = NULL;
	}
	g_TotalCores = 0;
	g_LaunchFailures = 0;
	InterlockedExchange(&g_DevirtArmed, 0);
	InterlockedExchange(&g_DevirtCores, 0);
}

extern "C" VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
	UNREFERENCED_PARAMETER(DriverObject);
	g_LogFlushOk = TRUE;
	UartPrint("[*] SvmProtector : unload requested\n");
	SvmUnregisterPower();
	if (g_Virtualized)
		SvmDevirtualizeAll();
	SvmFreeAll();
	UartPrint("[*] SvmProtector : unloaded clean\n");
	SvmLogClose();
}
struct SVM_CORE_ALLOC
{
	NTSTATUS status;
	PCWSTR failName;
};

static BOOLEAN SvmTakePage(PVOID* slot, PCWSTR name, SVM_CORE_ALLOC* job)
{
	PVOID p = SvmAllocPage();
	if (!p)
	{
		job->failName = name;
		job->status = STATUS_INSUFFICIENT_RESOURCES;
		return FALSE;
	}
	RtlSecureZeroMemory(p, PAGE_SIZE);
	*slot = p;
	return TRUE;
}

static NTSTATUS SvmAllocOneCore(ULONG idx, SVM_CORE_ALLOC* job)
{
	CORE_CTX* ctx;
	job->status = STATUS_SUCCESS;
	job->failName = NULL;
	if (idx >= g_TotalCores || !g_Cores)
	{
		job->failName = L"Core index is out of range.";
		job->status = STATUS_UNSUCCESSFUL;
		return job->status;
	}
	ctx = &g_Cores[idx];
	ctx->numa_node = KeGetCurrentNodeNumber();
	ctx->npt_pd = ExAllocatePool2(POOL_FLAG_NON_PAGED, 512 * 0x1000, SVM_POOL_TAG);
	if (!ctx->npt_pd)
	{
		job->failName = L"NPT page directory allocation failed.";
		job->status = STATUS_INSUFFICIENT_RESOURCES;
		return job->status;
	}
	RtlSecureZeroMemory(ctx->npt_pd, 512 * 0x1000);
	if (!SvmTakePage(&ctx->vmcb_va, L"VMCB page allocation failed.", job) ||
	    !SvmTakePage(&ctx->hsave_va, L"HSAVE page allocation failed.", job) ||
	    !SvmTakePage(&ctx->npt_pml4, L"NPT PML4 allocation failed.", job) ||
	    !SvmTakePage(&ctx->npt_pdpt, L"NPT PDPT allocation failed.", job))
		return job->status;
	ctx->msrpm_va = SvmAllocContigMdl(0x2000, &ctx->msrpm_mdl);
	if (!ctx->msrpm_va)
	{
		job->failName = L"MSRPM 8KB contiguous allocation failed.";
		job->status = STATUS_INSUFFICIENT_RESOURCES;
		return job->status;
	}
	RtlSecureZeroMemory(ctx->msrpm_va, 0x2000);
	ctx->iopm_va = SvmAllocContigMdl(0x4000, &ctx->iopm_mdl);
	if (!ctx->iopm_va)
	{
		job->failName = L"IOPM 16KB contiguous allocation failed.";
		job->status = STATUS_INSUFFICIENT_RESOURCES;
		return job->status;
	}
	RtlSecureZeroMemory(ctx->iopm_va, 0x4000);
	ctx->host_stack = ExAllocatePool2(POOL_FLAG_NON_PAGED, SVM_HOST_STACK_SIZE, SVM_POOL_TAG);
	if (!ctx->host_stack)
	{
		job->failName = L"Host stack allocation failed.";
		job->status = STATUS_INSUFFICIENT_RESOURCES;
		return job->status;
	}
	RtlSecureZeroMemory(ctx->host_stack, SVM_HOST_STACK_SIZE);
	ctx->vmcb_pa = MmGetPhysicalAddress(ctx->vmcb_va).QuadPart;
	ctx->hsave_pa = MmGetPhysicalAddress(ctx->hsave_va).QuadPart;
	ctx->msrpm_pa = MmGetPhysicalAddress(ctx->msrpm_va).QuadPart;
	ctx->iopm_pa = MmGetPhysicalAddress(ctx->iopm_va).QuadPart;
	ctx->npt_pml4_pa = MmGetPhysicalAddress(ctx->npt_pml4).QuadPart;
	ctx->host_rsp = (ULONG64)ctx->host_stack + SVM_HOST_STACK_SIZE;
	SvmInitPhysWindow(ctx);
	return STATUS_SUCCESS;
}

static NTSTATUS SvmAllocAllCores(PUNICODE_STRING key)
{
	for (ULONG i = 0; i < g_TotalCores; ++i)
	{
		SVM_CORE_ALLOC job;
		NTSTATUS st = SvmAllocOneCore(i, &job);
		if (!NT_SUCCESS(st))
		{
			SvmFailReason(key, job.failName ? job.failName : L"Per-core allocation failed.");
			return st;
		}
	}
	return STATUS_SUCCESS;
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
	SvmLogInit();
	UartInit();
	UartPrint("\n[+] SvmProtector loading\n");
	if (!SvmDecoderSelfTest())
	{
		UartPrint("[-] insn decoder self-test failed\n");
		SvmFailReason(RegistryPath, L"Instruction decoder self-test failed.");
		return STATUS_UNSUCCESSFUL;
	}
	DriverObject->DriverUnload = DriverUnload;
	if (!SvmVerifyOffsets())
	{
		SvmFailReason(RegistryPath, L"VMCB offset check failed.");
		return STATUS_UNSUCCESSFUL;
	}
	{
		NTSTATUS plat = SvmValidatePlatform(RegistryPath);
		if (!NT_SUCCESS(plat))
			return plat;
	}
	if (!SvmValidateCoreCrState())
	{
		SvmFailReason(RegistryPath, L"Guest CR0/CR3/CR4 is not a long-mode kernel.");
		return STATUS_UNSUCCESSFUL;
	}

	USHORT groups = KeQueryActiveGroupCount();
	ULONG total = 0;
	for (USHORT g = 0; g < groups && g < SVM_MAX_GROUPS; ++g)
	{
		g_GroupBase[g] = total;
		total += KeQueryActiveProcessorCountEx(g);
	}
	g_TotalCores = total;
	if (total == 0)
		return STATUS_UNSUCCESSFUL;

	UartPrint("[i] cores: ");
	UartPutHex64(total);
	UartPrint("\n");
	g_Cores = (CORE_CTX*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
	                                     sizeof(CORE_CTX) * total, SVM_POOL_TAG);
	if (!g_Cores)
	{
		SvmFailReason(RegistryPath, L"CORE_CTX array allocation failed.");
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	RtlSecureZeroMemory(g_Cores, sizeof(CORE_CTX) * total);
	SvmReadMtrr();
	NTSTATUS st = SvmAllocAllCores(RegistryPath);
	if (!NT_SUCCESS(st))
	{
		SvmFreeAll();
		return st;
	}

	for (ULONG i = 0; i < total; ++i)
	{
		CORE_CTX* ctx = &g_Cores[i];
		MsrpmSetIntercept(ctx->msrpm_va, (UINT32)MSR_VM_HSAVE_PA, TRUE, TRUE);
		NptRegisterHidden(ctx->vmcb_pa, 0x1000);
		NptRegisterHidden(ctx->hsave_pa, 0x1000);
		NptRegisterHidden(ctx->msrpm_pa, 0x2000);
		NptRegisterHidden(ctx->iopm_pa, 0x4000);
		NptRegisterHiddenVaPages(ctx->host_stack, SVM_HOST_STACK_SIZE);
		NptRegisterHidden(ctx->npt_pml4_pa, 0x1000);
		NptRegisterHidden(MmGetPhysicalAddress(ctx->npt_pdpt).QuadPart, 0x1000);
		NptRegisterHiddenVaPages(ctx->npt_pd, 512 * 0x1000);
		if (ctx->phys_window)
			NptRegisterHidden(MmGetPhysicalAddress(ctx->phys_window).QuadPart, 0x1000);
		st = NptBuildIdentity(ctx);
		if (!NT_SUCCESS(st))
		{
			SvmFreeAll();
			return st;
		}
		UartPrint("[i] core ");
		UartPutHex64(i);
		UartPrint(" node ");
		UartPutHex64(ctx->numa_node);
		UartPrint(" vmcb ");
		UartPutHex64(ctx->vmcb_pa);
		UartPrint(" ncr3 ");
		UartPutHex64(ctx->npt_pml4_pa);
		UartPrint("\n");
	}
	if (g_Cores[0].phys_window == nullptr)
		UartPrint("[i] phys window unavailable, NPF uses decode-assist bytes\n");

	g_SleepImage = (SVM_SLEEP_IMAGE*)ExAllocatePool2(POOL_FLAG_NON_PAGED,
	                                                 sizeof(SVM_SLEEP_IMAGE) * g_TotalCores, SVM_POOL_TAG);
	if (g_SleepImage)
	{
		RtlSecureZeroMemory(g_SleepImage, sizeof(SVM_SLEEP_IMAGE) * g_TotalCores);
		NptRegisterHiddenVaPages(g_SleepImage, sizeof(SVM_SLEEP_IMAGE) * g_TotalCores);
	}
	else
	{
		UartPrint("[-] sleep image allocation failed\n");
	}

	if (!SvmVerifyRangesDisjoint())
	{
		SvmFreeAll();
		return STATUS_UNSUCCESSFUL;
	}

	st = NptApplyHiddenRanges(RegistryPath);
	if (!NT_SUCCESS(st))
	{
		SvmFreeAll();
		return st;
	}
	UartPrint("[i] NPT ready, hiding hypervisor pages\n");
	SvmBuildShield();
	// KVM/VMware nested bug: L0 ignores the VMCB NMI intercept and injects vector 2 into the guest IDT, past port 0x61.
	// Port 0x70 bit 7 masks the chipset pin. It does not retire that injection. On bare metal this mask is unnecessary.
	if (g_OuterHv)
	{
		UCHAR cmos = __inbyte(0x70);
		__outbyte(0x70, cmos | 0x80);
		UartPrint("[i] chipset NMI masked\n");
		UartPrint("[i] CR4 intercept off\n");
	}
	// Same nested bug. HalHandleNMI reads port 0x61 and bugchecks 0x80 'TDO' when bits 7:6 are clear.
	// The stub pulses those latches and returns. Bare metal must run the real HalHandleNMI. Sleep does not unpatch this.
	if (g_OuterHv && g_Cores && g_Cores[0].phys_window)
	{
		UNICODE_STRING name;
		PVOID fn;
		LONGLONG rel64;
		LONG rel;
		UCHAR jmp[5];
		RtlInitUnicodeString(&name, L"HalHandleNMI");
		fn = MmGetSystemRoutineAddress(&name);
		if (fn)
		{
			ULONG64 pa = MmGetPhysicalAddress(fn).QuadPart;
			rel64 = (LONGLONG)SvmHalNmiStub - ((LONGLONG)fn + 5);
			if (rel64 > 2147483647LL || rel64 < -2147483647LL - 1)
			{
				UartPrint("[i] HalHandleNMI jmp out of range\n");
			}
			else if (SvmReadPhys(&g_Cores[0], pa, g_HalNmiBytes, sizeof(g_HalNmiBytes)) &&
			         g_HalNmiBytes[0] != 0xE9)
			{
				rel = (LONG)rel64;
				jmp[0] = 0xE9;
				RtlCopyMemory(jmp + 1, &rel, sizeof(rel));
				if (SvmWritePhys(&g_Cores[0], pa, jmp, sizeof(jmp)))
				{
					g_HalNmiPa = pa;
					g_HalNmiPatched = TRUE;
					UartPrint("[i] HalHandleNMI returns\n");
				}
			}
		}
		if (!g_HalNmiPatched)
			UartPrint("[i] HalHandleNMI not patched\n");
	}
	SvmLogFlush();
	g_LogFlushOk = FALSE; // IPI and every later VM-exit run off the KTHREAD stack.
	SvmBroadcastPerGroup(DpcVirtualizeCore);
	g_LogFlushOk = TRUE;
	if (g_LaunchFailures != 0)
	{
		UartPrint("[-] launch failures, rolling back\n");
		SvmDevirtualizeAll();
		SvmFreeAll();
		return STATUS_UNSUCCESSFUL;
	}
	g_Virtualized = TRUE;
	UartPrint("[+] SvmProtector V3 active\n");
	SvmRegisterPower();
	g_LogFlushOk = FALSE;
	return STATUS_SUCCESS;
}

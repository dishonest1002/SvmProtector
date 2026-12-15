# Nested SVM Postmortem: VMware and KVM

Snapshot 2026-10-30. Guest on both: Windows 10 19041 x64. Our NPT is identity, 2 MB pages, one tree per logical processor, root only in `nCR3`. L0 already has its own NPT; ours is active only across `VMRUN`.

The file log flushes only on the thread stack while `g_LogFlushOk` is set. After `V3 active` the flag drops. Later exits enqueue into a non-paged ring and never hit disk. A log that stops on `V3 active` is not, by itself, a crash.

`VMLOAD_I` / `VMRUN_I` / `VMSAVE_I` are opcode macros. `ml64` has no SVM mnemonics. They are not part of the nested workarounds.

## Hosts

- **VMware:** 4 vCPU. Enlightenments `0x3120`. `CPUID` `0x8000_000A` advertised VMCB clean bits, decode assists, and NRIP.
- **KVM/QEMU:** 1 vCPU. Enlightenments `0x170`. NPT and NRIP present. VMCB clean bits and decode assists absent. KVM still honors `clean_bits` when the CPUID bit is clear.

Service `SvmProtector`. Two consecutive `RUNNING` lines are `sc start` followed by `sc query`. Win32 exit `0` means `DriverEntry` returned.

## Launch defects (bare-metal applicable)

These bugs fail on bare metal the same way and were fixed permanently in the main tree.

- **SVM detect.** Leaf `0x8000_0001`: the SVM bit is `ECX[2]`, not `EDX`. `EDX[12]` is MTRR. The old check logged `SKINIT yes` and `sc start` returned 50. The hide path clears the same `ECX[2]`, and leaf `0x8000_000A` is zeroed.
- **Guest `RSP`.** Launch `RIP` is the return slot above the frame (`frame[16]`). `RSP` must sit 8 bytes past that slot. Leaving `RSP` on the slot makes the later `ret` pop the same return address twice, resuming the kernel at IPI IRQL with a misaligned stack (`IRQL_NOT_LESS_OR_EQUAL`).
- **`GS` after `VMLOAD`.** `VMLOAD` loads guest `FS`/`GS`/`KERNEL_GS_BASE` and the syscall / `SYSENTER` MSRs into the live processor registers. Because `VMRUN` does not save or restore those MSRs in `VM_HSAVE_PA` (AMD64 APM Vol. 2 §15.5.1–15.5.2), the host kernel reads `KPCR` through the guest `GS` on exit and walks pool off a non-canonical pointer (`ExFreeHeapPool+0x208`, `mov rdx, [rbx+28h]`; observed `rbx`: `945275186899f6fc`, `b5a72c0955973c47`). Ten host MSRs are saved and restored around the `VMLOAD`/`VMRUN`/`VMSAVE` sequence: `FS`, `GS`, `KERNEL_GS_BASE`, `STAR`, `LSTAR`, `CSTAR`, `SFMASK`, and `SYSENTER` `CS`/`ESP`/`EIP`.
- **32-byte x64 home area.** Setting `host_rsp = host_stack + 0x8000` points one byte past the allocated block. Calling `SvmDispatchLoop` without `sub rsp, 20h` lets the compiler prologue spill `[rsp+8]..[rsp+20h]` off the end of the stack. On a page-aligned block this causes bugcheck `0xD1` at IRQL `0xE` (`SvmDispatchLoop+3`, `mov [rax+8], rbx`, `rax == rsp`); on a mapped neighbor it corrupts an adjacent NPT leaf or pool header.

```text
[Thread Stack]  VirtualizeCurrentSystem
                  └─ sub rsp, 28h; call SvmLaunchCore       (standard x64 call frame on KTHREAD stack)
                       ├─ captures 0x80 GPR + 0x110 XMM
                       ├─ Guest RIP = [rsp] (caller), Guest RSP = rsp + 8
                       └─ VMLOAD -> VMRUN                    (enters guest mode at caller)
                                      │
                                  (#VMEXIT)
                                      ▼
[Host Stack]    host_stack + 0x8000
                  └─ and rsp, -16 -> sub rsp, 20h            (reserves mandatory 32-byte x64 shadow space)
                       └─ call SvmDispatchLoop               (never returns; teardown jumps to SvmDevirtualizeTramp)
```

- **Log flush off the host stack.** `ZwWriteFile` validates `RSP` against the active `KTHREAD` stack bounds. The 32 KB non-paged host stack sits outside those bounds, and `CR8` can already be `0` if the interrupted guest was at `PASSIVE_LEVEL`, triggering `0x139` (`FAST_FAIL_INCORRECT_STACK` / `MISSING_GSFRAME`) inside `SvmLogFlush`. The ring buffer is always populated, while disk flush executes only when `g_LogFlushOk` is set at `PASSIVE_LEVEL` on the thread stack (before the IPI and once immediately after).
- **Page backing.** `VMCB`, `HSAVE`, PML4, PDPT, and the phys window are single non-paged pages. `MSRPM` (8 KB) and `IOPM` (16 KB) require contiguous physical spans and are backed via MDL (`MmAllocateContiguousNodeMemory` returns Win32 1450 on these VMs even for 4 KB). The PD uses 512 pool pages rather than a single 2 MB allocation. NPT remains WB without PWT/PCD/PAT overrides.

## VMware L0 defects

Firmware behaviors that violate AMD64 APM Vol. 2. Runs reach `V3 active` before hitting one of these faults:

- NMI never triggers `#VMEXIT` `0x61`. The `VMCB` NMI intercept bit is ignored, and vector 2 is injected straight into the Windows IDT.
- `VMRUN` rejects architectural fields allowed by the APM with exit `-1` (`0xFFFFFFFFFFFFFFFF`, bugcheck argument `ffffffff`, exit info fields zero): `CR3`-write intercept, `V_INTR_MASKING`, and rewriting IDT gate 2 before the first `VMRUN`.
- `mov cr3, cr3` (Windows 10 19041 with PCID, `KiFlushCurrentTbWorker`) does not flush VMware's nested TLB.
- Splitting the first 2 MB of NPT into 4 KB pages causes VMware to report the guest `CR3` page not present (GPA `0x1ADF80`, `EXITINFO1` `0x200000006` — write, user, bit 33 guest page-table walk, present bit clear) despite a valid present identity leaf (`0x1AD007`).
- The watchdog NMI is not routed through `LINT1` or port `0x70` bit 7; masking xAPIC offset `0x360` bit 16 and the chipset NMI line has no effect.

### Bugcheck `0x80`, parameter `'TDO'`

Occurs after `V3 active`. Stack: `KeBalanceSetManager` → `MiAgeWorkingSet` → `KeFlushTb` → `KiIpiSendRequestEx`. The sender spins on `PRCB+0x2D80` while target processors are already inside `KiIpiInterrupt`. `HalHandleNMI` reads port `0x61` with bits 6 and 7 clear and no WHEA record — this is VMware's watchdog NMI firing on a stalled IPI, not `SERR` or `IOCHK`. `HvlNotifyLongSpinWait` on this VM calls a stub (`mov eax, 2; ret`), so the spin does not yield.

Mitigation attempts tested on VMware:

- `V_INTR_MASKING`: first `VMRUN` fails with exit `-1`.
- Clear `CR0.WP`: `#GP` (`0xC0000096`).
- Rewrite IDT gate 2 before `VMRUN`: exit `-1`.
- Mask `LINT1` and port `0x70` bit 7: logged cleanly, `0x80` unchanged.
- Rewrite gate 2 after `VMRUN` to `iretq` (`SvmIgnoreNmi`): stops `0x80`, but the next dump is `0x139` because bugcheck freeze NMIs are swallowed and secondary CPUs return with empty stacks.
- Patch first byte of `HalHandleNMI` to `0xC3`: stops `0x80`, guest survives for tens of seconds before heap corruption.
- `jmp` stub issuing `vmmcall` `0xDEADBEE0` to set `tlb_ctl = 1`: NMI exit never returns to the guest; `sc start` either prints `RUNNING` twice and freezes or hangs before the first `RUNNING` with no bugcheck screen.

On 19041 with PCID, TLB flushes execute `mov rax, cr3; mov cr3, rax` rather than toggling `CR4.PGE`. Because intercept bit 19 (`CR3` write) causes `VMRUN` to fail with exit `-1` even with an empty handler, there is no architectural hook on this VMware build to observe the `CR3` reload and set `tlb_ctl = 1`.

### Memory corruption root-cause isolation

Two separate bugs initially manifested at the same instruction (`ExFreeHeapPool+0x208` via `dxgmms2!operator delete` in `dwm`, `csrss`, `WmiPrvSE`, and `ShellExperienceHost`):

1. **Unrestored host `GS`:** Fixed permanently by saving/restoring the ten host MSRs around `VMLOAD`/`VMRUN`.
2. **Host-stack shadow space overrun:** Observed `#NPF` `0x100000005` (present, user, read) on GPA `0x54202BA0`, where the first 32 bytes of an NPT leaf were overwritten with host stack spill data (`0x6D8`, `0`, `3`, pointer to core array). Fixed permanently by reserving the `0x20`-byte home area on the host stack.

Additionally, VMware's MTRR reported default type `UC` with two variable ranges (128 GB `WB` at `0` and 1 GB `UC` at `0xC0000000`). Splitting `UC`-over-`WB` regions fragmented 513 regions (`0x201`), including region 0, triggering VMware's 4 KB low-2 MB `CR3` walk bug. Removing MTRR-driven splits and keeping NPT `WB` resolved that failure.

### VMware summary

Hypervisor launch succeeds, but continuing past `V3 active` requires either intercepting `mov cr3, cr3` to flush the outer TLB or receiving NMI as `#VMEXIT` `0x61`. This VMware build supports neither.

## KVM/QEMU L0 defects

Half of the VMware issues did not reproduce on KVM: `CR4` writes exit cleanly, `VMRUN` accepts all configured `VMCB` fields, and 4 KB splits do not trigger false not-present `#NPF`s on valid `CR3` leaves.

However, KVM honors `VMCB` `clean_bits` even when `CPUID` `0x8000_000A` reports VMCB state caching absent, and decode assists are absent (`insn_bytes` empty) while NRIP is present.

All KVM runs below used 1 vCPU and reached `V3 active`.

- **`SVMV` in `SvmHandleCr4Write`.** Exit `0x14`, `EXITINFO1 = 0x8000000000000000`, `nRIP` on `mov cr4, rcx`. The instruction stream in `KiFlushCurrentTbWorker` is `btc rax, 7` → `mov cr4, rax` → `mov cr4, rcx`. Bit 63 of `EXITINFO1` encodes the GPR index in bits 3:0 (`0` = `RAX`), matching the first instruction rather than the second, while the phys window initially failed to map because its pool page sat beneath a 2 MB kernel leaf (`phys window unavailable`).
  - **Fix:** Allocate the phys window via a 4 KB system PTE (`MDL`), decode `0F 22 E0` (`RAX`) and `0F 22 E1` (`RCX`) directly from guest instruction bytes (verified at load in `SvmDecoderSelfTest`), use `EXITINFO1[3:0]` only as a fallback, and inject `#GP(0)` if the source value attempts to set reserved bits above bit 24.
- **`0x80` with corrupted memory.** Captured GPRs were non-canonical and `PsLoadedModuleList.Flink` pointed into PFN-database-shaped memory (`0x30`-byte stride). After the first exit, the dispatcher wrote `clean_bits = 0x1FFF`; when the guest executed `mov cr3` without exiting, hardware updated `VMCB` `CR3` on `#VMEXIT`, but KVM cached the stale launch-time `CR3` due to the `CRX` clean bit.
  - **Fix:** Force `clean_bits = 0` on every exit whenever `CPUID` reports VMCB caching absent (`VMCB state caching: no, clean bits left 0`), and keep guest-mutable groups (CR, DR, GDT/IDT, segments, `CR2`) dirty even when caching is advertised.
- **`0x80` on intact memory.** Parameter `'TDO'`, arg2 `0`. Call stack: `NtReadFile` → system-cache teardown → `KeFlushTb` → `KiIpiSendRequestEx` → `KiFlushCurrentTbWorker`. The NMI frame `RIP` landed on `mov cr4, rcx` right after `mov cr4, rax` was emulated. In the dumped `VMCB`, intercept offset `0x0C` was `0x00040002` (`CPUID` and `NMI` enabled) and the last exit code was `0x72`, proving KVM bypassed the NMI intercept and injected vector 2 straight into the guest IDT.
- **Freeze with no bugcheck screen.** Stubbing `HalHandleNMI` with `ret` suppresses `0x80`, but when `KiProcessNMI` executes `IRET`, NMI blocking clears while KVM's injected vector 2 remains pending, causing an immediate NMI re-entry storm before `KeBugCheckEx` can render the bugcheck screen. Pulsing port `0x61` bits 2/3, masking port `0x70` bit 7, or masking `LINT1` does not retire an L0-injected vector 2, and re-injecting via `EVENTINJ` reproduces `0x80` because port `0x61` has no `IOCHK`/`SERR` bits set.

## Tree hygiene and `NESTED_WORKAROUNDS`

The clean main tree retains only architecturally valid bare-metal logic:

- Save/restore of the ten host MSRs around `VMLOAD` / `VMRUN` / `VMSAVE`.
- Host stack 16-byte alignment (`and rsp, -16`) and 32-byte x64 shadow space (`sub rsp, 20h`) prior to `SvmDispatchLoop`.
- Guest `RSP` offset 8 bytes past the return slot (`frame[16]`).
- Thread-stack-only disk log flushing (`g_LogFlushOk`).
- SVM capability hiding (`CPUID` `0x8000_0001` `ECX[2]` cleared, `0x8000_000A` zeroed), `WB` NPT, MDL-backed `MSRPM`/`IOPM`, and system-PTE phys window.
- Guest byte decoding for `mov cr4, rax` / `mov cr4, rcx` and `clean_bits` enforcement.
- 4 KB `.text` / `KiServiceTable` NPT shield (`Execute` R/X vs `Data` shadow R/W `NX` flipping on `#NPF`) and `\Callback\PowerState` S3/S4 suspend/resume re-capture (unexercised on nested hosts due to L0 NMI crashes).

All nested-specific bypasses are isolated behind `#ifdef NESTED_WORKAROUNDS` (disabled by default) so the primary build never patches `ntoskrnl` (`HalHandleNMI`) or weakens `CR4` intercepts, avoiding PatchGuard (`0x109`) violations on bare metal:

- Disabling `CR4`-write intercepts when an outer hypervisor is detected (`CPUID` `0x1:ECX[31]`).
- Patching `HalHandleNMI` to `SvmHalNmiStub` (pulsing port `0x61` bits 2/3 and returning) and masking port `0x70` bit 7 before `VMRUN`.

## Conclusion

Both nested hypervisors fail the same AMD SVM architectural requirement: with the `VMCB` NMI intercept enabled, neither VMware nor KVM delivers `#VMEXIT` `0x61`. Instead, both inject vector 2 directly into the Windows IDT, trapping the guest between bugcheck `0x80` (`'TDO'`) and an unacknowledgeable NMI `IRET` storm. On bare-metal AMD silicon, physical NMIs trigger `#VMEXIT` `0x61` prior to IDT delivery, allowing the host VMM to inspect port `0x61` and either resume execution or inject a genuine hardware NMI via `EVENTINJ`.
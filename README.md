# SvmProtector

A lightweight, late-launched thin hypervisor for AMD SVM. It virtualizes a live Windows x64 kernel in place: each logical processor enters guest mode under its own `VMCB`, and the exit dispatcher runs on a private host stack in the same address space.

Layout follows AMD64 APM Vol. 2 (Rev. 3.45). `VMCB` field offsets are checked with `static_assert` against that manual.

Nested runs on VMware and KVM stop at the same hardware lie: both L0s ignore the NMI intercept and push vector 2 straight into the guest IDT. For the dump-level postmortem, see [NESTED_SVM.md](NESTED_SVM.md).

## NPT shield

`.text` of `ntoskrnl` and the `KiServiceTable` page are split per 4 KB.

- Execute view: original frame, present, readable, not writable, `NX` clear. This is the page the guest fetches.
- Data view: a full shadow copy, present, writable, `NX` set. PatchGuard, hotpatch, and in-place `.text` stores land here.

AMD NPT has no execute-only bit. A data read while the execute view is installed sees the clean page. A write raises `#NPF` (`EXITINFO1` present+write). The handler flips the leaf PTE to the shadow view and retries the instruction (note: under a shared `nCR3`, flipping a global leaf exposes a brief multi-core execution window compared to per-core `nCR3` trees). An instruction fetch from the shadow raises `#NPF` with the fetch bit (`I/D`), and the leaf flips back to the original. No `#GP`. The guest `CR3` is never the NPT root; `nCR3` is.

Hypervisor pages (`VMCB`, `HSAVE`, `MSRPM`, `IOPM`, host stack, NPT nodes, phys window, sleep image) are identity-demoted and marked not present. On `#NPF`, an integrated length disassembler (LDE) decodes the faulting memory instruction so guest reads of those GPAs resolve to zero and advance `RIP`, while guest writes are dropped.

## Power management

S3/S4 drops `EFER.SVME` under the guest. Sleeping while `VMRUN` is active is not viable.

The kernel object `\Callback\PowerState` (`PO_CB_SYSTEM_STATE_LOCK`) is the passive hook. `PowerRegisterSuspendResumeNotification` is not a kernel export. `PoRegisterPowerSettingCallback` is not used. Modern Standby often never fires this callback.

- Suspend: snapshot each core's `VMCB` and the critical MSRs (`EFER`, `VM_HSAVE_PA`, `IA32_PAT`, `STAR`/`LSTAR`/`CSTAR`/`SFMASK`, `FS`/`GS`/`KERNEL_GS_BASE`, `SYSENTER`) into non-paged pool. `VMMCALL` `0xDEADBEEF`, then `CLGI`, clear `EFER.SVME`, and zero `VM_HSAVE_PA`. NPT and the snapshot stay allocated.
- Resume: copy the snapshot back onto the `VMCB` page, set `EFER.SVME`, and re-capture each core inside the resume callback via `SvmLaunchCore` using the current CPU's live `RSP` and return address (not the dead pre-sleep `VMMCALL` frame). `VMRUN` immediately returns guest execution to the caller of `SvmLaunchCore` inside the power callback so the kernel unwinds normally; a core that fails to re-enter leaves SVM off without bugchecking.

## On-the-fly capture

No boot loader. `DriverEntry` validates SVM (`CPUID` `0x8000_0001` `ECX[2]`), NPT (`0x8000_000A` `EDX[0]`), and `VM_CR.SVMDIS`, builds per-core state, then `KeIpiGenericCall` runs `VirtualizeCurrentSystem` on every logical processor.

```text
[Thread Stack]  VirtualizeCurrentSystem
                  └─ sub rsp, 28h; call SvmLaunchCore
                       ├─ saves 0x80 GPR + 0x110 XMM; sets Guest RIP = [rsp] (caller), Guest RSP = rsp + 8
                       └─ VMLOAD -> VMRUN (enters guest mode at caller; thread stack unwinds normally)
                                      │
                                  (#VMEXIT)
                                      ▼
[Host Stack]    host_stack + 0x8000 -> and rsp, -16 -> sub rsp, 20h (x64 home area)
                  └─ SvmDispatchLoop (never returns; teardown jumps to SvmDevirtualizeTramp -> STGI -> ret)
```

Teardown is `SvmDevirtualizeTramp`: restore guest GPRs, reload `CR3`, toggle `CR4.PGE`, `STGI`, and `ret` to the guest `RIP`. `VMEXIT` leaves `GIF` clear. `STGI` is mandatory before that `ret`.

`VMLOAD` immediately before `VMRUN` loads guest `FS`/`GS`/`KERNEL_GS_BASE` and the syscall MSRs from the `VMCB`. Because `VMRUN` saves host state to `VM_HSAVE_PA` without preserving `FS`/`GS`/`KERNEL_GS_BASE` or syscall MSRs (APM Vol. 2 §15.5.1–15.5.2), `VMLOAD` overwrites the live host registers. Ten host MSRs are saved and restored around the `VMLOAD`/`VMRUN`/`VMSAVE` sequence. Skip that and the host kernel walks `KPCR` through a guest `GS`, faulting at `ExFreeHeapPool+0x208`.

## `#VMEXIT` dispatch

| Exit Code | Intercept / Event | AMD APM Vol. 2 Reference | Handler Action |
| :--- | :--- | :--- | :--- |
| `0x014` | `VMEXIT_CR4_WRITE` | §15.8.1, §15.7.1, Table B-1, Table C-1 | Injects `#GP(0)` if `CPL != 0`; decodes source GPR, enforces pinned `CR4` bits, advances `RIP = nRIP`. |
| `0x061` | `VMEXIT_NMI` | §15.13.2, Table B-1, Table C-1 | Intercept enabled in `VMCB`; intended to trap physical NMI cleanly (bypassed by VMware/KVM L0 bug). |
| `0x072` | `VMEXIT_CPUID` | §15.9, §15.7.1, Table B-1, Table C-1 | Sets `0x1:ECX[31]` (hypervisor present), clears `0x8000_0001:ECX[2]` (`SVM` bit), zeroes `0x8000_000A`, advances `RIP = nRIP`. |
| `0x07C` | `VMEXIT_MSR` | §15.11, §15.30.4, §15.7.1, Table C-1 | MSRPM traps `VM_HSAVE_PA` (`C001_0117h`); `RDMSR` returns `0`, `WRMSR` is dropped, advances `RIP = nRIP`. |
| `0x080`, `0x082`–`0x086` | `VMRUN`, `VMLOAD`, `VMSAVE`, `STGI`, `CLGI`, `SKINIT` | §15.5, §15.9, §15.17, §15.20, Table C-1 | Denies nested SVM execution by injecting `#GP(0)` via `EVENTINJ` (`RIP` unchanged). |
| `0x081` | `VMEXIT_VMMCALL` | §15.9, §15.18, §15.20, Table C-1 | `RAX == 0xDEADBEEF` triggers per-core teardown (`SvmDevirtualizeTramp`); any other `VMMCALL` injects `#UD` (`RIP` unchanged). |
| `0x400` | `VMEXIT_NPF` | §15.25.5–15.25.6, Table B-1, Table C-1 | Flips protected `.text` / `KiServiceTable` leaf PTEs between `Execute` and `Data` views; emulates hidden (`P = 0`) HV page reads as `0` via LDE and drops writes. |

## Nested virtualization

VMware and the KVM build tested here both violate AMD APM Vol. 2 on NMI handling. Even with the `VMCB` NMI intercept bit set, neither L0 converts a pending NMI into `#VMEXIT` `0x61`; instead, both inject vector 2 directly into the guest IDT, bypassing the port `0x61` latch and `HalHandleNMI`'s `IOCHK`/`SERR` checks. Masking `LINT1` or port `0x70` bit 7 has no effect on an exception injected directly by L0.

Because nested runs terminate on this L0 NMI routing bug, the codebase separates into two verification tiers:

- **Verified in runtime (VMware / KVM nested guests):** `DriverEntry` capability checks (`CPUID` `0x8000_0001` `ECX[2]`, NPT, `VM_CR.SVMDIS`), per-core `KeIpiGenericCall` capture, `0x80` GPR + `0x110` XMM frame setup, `VMLOAD` / `VMRUN` / `VMSAVE` entry-exit loop with 10-MSR host preservation, `#VMEXIT` dispatch (`CPUID`, `MSR`, `CR4`, `VMMCALL`), identity-demoted `P = 0` hypervisor page hiding with LDE zero-read emulation on `#NPF`, and clean `SvmDevirtualizeTramp` teardown (`STGI` + `ret`).
- **Implemented against AMD APM Vol. 2 (untested in runtime):** The 4 KB NPT shield (`Execute` / `Data` shadow view flipping on `#NPF`) and the `\Callback\PowerState` S3/S4 suspend-resume path. Neither L0 ever delivers exit `0x61`, so nested crashes do not exercise those code paths; they require bare-metal AMD hardware to validate.

For detailed dump-level analysis of nested L0 routing bugs, see [NESTED_SVM.md](NESTED_SVM.md).

## Build

Visual Studio 2022, WDK, `Hypervisor.sln`, Release | x64. Output: `x64/Release/Hypervisor.sys`.

- Default build (`NESTED_WORKAROUNDS` undefined): clean bare-metal target with zero `ntoskrnl` code patches and full `CR4` intercept enforcement.
- Nested debug build (`#define NESTED_WORKAROUNDS`): isolates L0 NMI routing workarounds (disabling `CR4` write intercepts under an outer hypervisor and stubbing `HalHandleNMI`) so the main tree stays PatchGuard-clean.

`Hypervisor/svm.asm` is CP1251, no BOM. First byte is `3B`. A UTF-8 BOM makes `ml64` fail with `A2044`.

The guest has no compiler. `launch.bat` installs the test cert and starts kernel service `SvmProtector`. `stop.bat` requests unload. `DriverEntry` returns only after every core has executed `VMRUN`.

```text
C:\>sc start SvmProtector

SERVICE_NAME: SvmProtector
        TYPE               : 1  KERNEL_DRIVER
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
        PID                : 0
        FLAGS              :

C:\>sc query SvmProtector

SERVICE_NAME: SvmProtector
        TYPE               : 1  KERNEL_DRIVER
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        SERVICE_EXIT_CODE  : 0  (0x0)
        CHECKPOINT         : 0x0
        WAIT_HINT          : 0x0
```
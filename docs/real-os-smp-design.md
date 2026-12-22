# Design A: SMP in real-OS mode

Status: **draft**, revised after the 2026-12-22 review. Part of
[real-os-swap-design.md](real-os-swap-design.md), which holds the shared
terms, decisions and threat model. This part covers phase P1 and audit
item HV-04: one installed OS, booted through the real firmware, runs on
every CPU under the hypervisor. There is no swap in this part.

## 1. Goal and exit criterion

Today real-OS mode (`chainload_under_hv`, the Blue-Pill path) refuses to
start on more than one CPU. Design A lifts that limit.

Exit criterion for P1: Windows 11 and one Linux distribution, each booted
through the board firmware under the hypervisor, use all 16 threads of
the B650 target (and 4 vCPUs in QEMU for Linux). Each survives a
30-minute CPU and IPI stress run with no hypervisor error, and the
preemption source (§4.4) fires on schedule throughout.

Out of scope here: memory partitioning between slots, the runtime
services broker, device reset and the swap itself (Design B).

## 2. Decisions this part depends on

| Decision | Effect here |
|---|---|
| D4: SMP first | This part is phase P1 and comes before any swap work. |
| D6: IOMMU per slot, virtual later (review K3) | Until the virtual IOMMU exists, the OS gets an ACPI table set without IVRS and never sees the IOMMU (§4.6). |
| D7: preemption through a reserved counter (review K4) | §4.4. |
| D5: no nested SVM (pending) | P1 checks how Windows behaves when VBS is enabled (§4.7). |

## 3. Starting point in the code

Already present and reused:

- `SmpCoordinator` and `CpuRecord` (`smp.rs`): per-CPU state machine
  with `WaitForSipi`, `Running` and `Frozen`, plus the per-CPU
  `tlb_flush_pending` flag.
- `decode_lapic_icr` and `init_ap_real_mode_vmcb` (`smp.rs`), unit-tested.
- `PerCpuPages` and `detect_logical_cpus` (`svm.rs`); AP AMD-V bring-up
  through `EFI_MP_SERVICES_PROTOCOL`, verified on the B650
  (`smp_aps_svm_enabled=15/15`).
- `Msrpm::allow_real_os_msrs` for the real-OS MSR policy, and the
  LINUX-mode NMI watchdog built on `PERF_CTR0` and LVTPC.

To be extended:

- `decode_lapic_icr` decodes only Fixed, INIT and Startup. It needs NMI,
  lowest priority, SMI and ExtINT, the destination shorthands, and
  logical destination mode.
- `host_env` holds one GDT, TSS and IDT. It becomes per CPU.

Not used in real-OS mode: the `Frozen` state, `freeze_all_for_swap` and
`resume_all_for_slot`. Under the swap model in Design B no guest CPU
context survives a swap, so they stay for the DEMO and LINUX modes only.

## 4. Design

### 4.1 Per-CPU host state

Every logical CPU gets its own host stack, GDT, TSS with IST stacks, IDT,
HSAVE page and one VMCB. They live in hypervisor memory, which is
retyped as reserved in every memory map given to the OS and is never
mapped in the OS's nested page tables (NPT). `MAX_SMP_CPUS` (32) covers
the target. A machine with more logical CPUs is refused at start-up,
and BareSwap boots the OS without the hypervisor.

### 4.2 AP capture

**Invariant:** before the OS sends its first INIT to an AP, that AP is in
host mode: SVM is on, per-CPU host state is loaded, and the AP waits on
its per-CPU mailbox. `INTERCEPT_INIT` is set in every guest VMCB, so a
physical INIT always lands in the hypervisor.

**Method:** before chainloading the OS loader, the hypervisor runs a
routine on each AP through `EFI_MP_SERVICES_PROTOCOL`. The routine enables
SVM, loads the host state and parks the AP in the host loop. The AP never
returns to the firmware.

**Risk:** at `ExitBootServices` the firmware may send INIT to its APs to
park them. A parked AP that receives a physical INIT in host mode is
reset, unless `VM_CR.R_INIT` turns INIT into an event the hypervisor can
handle. Spike A-S1 (§7) settles this on the B650.

**Fallback:** capture the APs after `ExitBootServices` instead. The
hypervisor hooks `ExitBootServices`, lets the firmware park its APs,
then starts them itself with INIT and SIPI into its own trampoline,
before the OS's first instruction after `ExitBootServices` runs.

### 4.3 LAPIC mode and IPIs

**Mode at handover:** the OS gets the LAPIC in x2APIC mode. In x2APIC mode
only `WRMSR 0x830` (ICR) needs a trap; EOI, TPR and timer accesses go
straight to the hardware. If the firmware left the CPUs in xAPIC mode,
the hypervisor switches every CPU to x2APIC before the handover. The
MADT keeps whatever the firmware built.

**Fallback (xAPIC):** an OS that switches back to xAPIC, or refuses
x2APIC without interrupt remapping, runs with the LAPIC MMIO page
write-protected in its NPT. Every write to that page then traps,
including EOI. That works, but costs much more. Spike A-S2 checks which
mode Windows 11 keeps when the IOMMU is hidden (§4.6).

**IPI policy (default deny):**

| ICR delivery mode | Action |
|---|---|
| Fixed, lowest priority | Replayed on the physical ICR, same vector and destination |
| NMI | Replayed |
| INIT to an AP | AP marked waiting; if it is in guest mode, it is kicked out |
| Startup (SIPI) to a waiting AP | The AP builds a real-mode VMCB (`CS.base = vector << 12`, `IP = 0`) and enters the guest |
| INIT to the BSP | Treated as a platform reset request |
| SMI, ExtINT, reserved | Dropped and logged |

Destination shorthands ("all excluding self") are expanded by the
hypervisor into the CPUs of the running OS.

**Cost:** every IPI traps. Windows sends many for TLB shootdowns. P1
measures the overhead under load (open question A-Q1). AMD x2AVIC on
Zen 4 is the planned fix if needed, and does not change this design.

### 4.4 Preemption source

AMD-V has no preemption timer. A guest that hangs with interrupts
disabled and never exits would also stop the watchdog, rollback and
pending NPT TLB flushes. So the hypervisor keeps a source of forced exits:

- One core performance counter on the BSP is reserved. It counts
  guest-only cycles. On overflow it raises an NMI through LVTPC, and
  `INTERCEPT_NMI` turns that NMI into a `#VMEXIT`.
- The OS sees one counter fewer: the CPUID performance-counter leaf is
  adjusted, and MSR access to the reserved `PERF_CTL` and `PERF_CTR`
  pair is intercepted.
- Writes to LVTPC (x2APIC MSR `0x834`) are intercepted. Delivery stays
  NMI. NMIs caused by the OS's own counters are reflected into the OS,
  using the logic the LINUX mode already has.
- APs have no periodic source. When the hypervisor needs them (rollback,
  a swap barrier, a pending NPT flush), the BSP sends them an NMI IPI.

The LINUX demo keeps its existing sources. Spike A-S3 checks that
Windows and common profilers (ETW, AMD uProf) cope with one counter fewer
and do not break the LVTPC rule.

### 4.5 NPT changes and TLB flushes

NPT, MSRPM, IOPM and the PCI filter stay per OS and are shared by all of
its CPUs. After the hypervisor changes the NPT, it calls
`request_tlb_flush_all`, sends an NMI IPI to every CPU in guest mode,
and each CPU flushes its guest TLB (`TLB_CONTROL`) on the next `VMRUN`.

### 4.6 IOMMU while there is no virtual IOMMU

Until the virtual IOMMU lands (Design C), the hypervisor owns the
physical AMD-Vi units and hides them:

- the OS gets a copy of the ACPI tables without IVRS (the XSDT is
  rebuilt in hypervisor-owned reserved memory);
- the IOMMU's PCI function is hidden by `PcieFilter`, and its MMIO is
  not mapped in the NPT;
- the hypervisor programs the device table itself: every device gets
  the OS's I/O page table. The IVHD per-device settings and the IVMD
  unity ranges are honoured. Device SMI, NMI, INIT and ExtINT messages
  are blocked, and fixed interrupts pass unmapped. The exact DTE
  encodings are checked against the AMD IOMMU specification in host
  tests, not in this document.

What the OS loses: Windows Kernel DMA Protection, and IOMMU groups and
VFIO in Linux. Design B lists this in its non-guarantees.

### 4.7 VBS and HVCI (D5 check)

The hypervisor hides SVM from guests (HV-03), so Windows cannot start
Hyper-V and boots without VBS. P1 records what Windows does in each of
these cases:

- VBS enabled normally;
- VBS set to "Mandatory";
- VBS set with UEFI lock.

If Windows refuses to boot in any of them, the installer must detect
that configuration and refuse, pointing to the `BootNext` plain-boot
path. That path gives a Windows session with VBS, but without BareSwap.

## 5. Failure handling

| Failure | Action |
|---|---|
| More logical CPUs than `MAX_SMP_CPUS` | Boot without the hypervisor (Boot Guard fallback) |
| An AP does not reach the host loop | Boot without the hypervisor |
| SIPI for an AP that is not waiting | Ignored and logged, as hardware does |
| SMI, ExtINT or reserved IPI | Dropped and logged |
| Preemption NMI stops arriving | Hypervisor log entry; Design B treats the slot as hung |
| `SHUTDOWN` or an unknown exit on any CPU | Platform reset (existing HV-12 behaviour) |

## 6. Testing

- **Host tests:**
  - the extended ICR decoder over every delivery mode, shorthand and
    destination mode;
  - the IPI policy table;
  - the LVTPC write filter;
  - the CPUID counter adjustment;
  - the INIT/SIPI state machine with several APs;
  - the ACPI table rebuild without IVRS;
  - DTE encodings.
- **QEMU** (`-smp 4`, nested SVM under KVM): Linux through OVMF in
  real-OS mode, with and without `-device amd-iommu`. TCG is too slow
  for Windows, and QEMU does not cover Windows behaviour here.
- **B650:** Windows 11 and Linux on all 16 threads, using non-destructive
  USB runs per [hardware-bringup.md](hardware-bringup.md). `BOOT.LOG`
  records AP capture, LAPIC mode, the preemption NMI rate and IPI counts.

## 7. Spikes and open questions

| ID | Question | Fallback |
|---|---|---|
| A-S1 | Does AP capture through MP services survive the firmware's `ExitBootServices` on the B650? Does `VM_CR.R_INIT` work there? | Capture after `ExitBootServices` (§4.2) |
| A-S2 | Does Windows 11 keep x2APIC with IVRS hidden, given that all APIC IDs are below 255? | xAPIC with a write-protected LAPIC page |
| A-S3 | Do Windows or common profilers reprogram LVTPC or the counter set in a way that breaks §4.4? | Use another counter, or document the profiler limitation |
| A-Q1 | IPI trap overhead under Windows load | x2AVIC |
| A-Q2 | Windows behaviour with VBS Mandatory or UEFI lock (§4.7) | Installer refuses that configuration |

## 8. Alternatives considered

- **HPET channel as the preemption source:** the OS uses the HPET page
  too, so the whole page would have to be trapped. That costs more and
  breaks more easily than a reserved counter.
- **No preemption in v1:** a hang with interrupts off would only end
  with a hardware reset. That breaks the specification's rule that
  rollback works even when the target OS crashes in early boot.
- **x2AVIC from the start:** removes most IPI traps, but it adds a
  second interrupt path to debug before the basic one works. Kept as an
  optimisation for later.
- **Hand the OS the LAPIC in xAPIC mode:** every EOI would trap. Kept
  only as the fallback.

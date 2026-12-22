# Design: swapping two installed operating systems

Status: **draft, revised after review** (2026-12-22). The review settled
decisions D1-D7 below. This covers the main Stage 4 goal in
[roadmap.md](roadmap.md): Windows and Linux, both installed on the same
PC, both booted through UEFI, swapped under the BareSwap hypervisor
without a full reboot.

The work is split into three designs:

- **Design A: SMP in real-OS mode** (phase P1, HV-04), in
  [real-os-smp-design.md](real-os-smp-design.md).
- **Design B: the swap path** (phases P2-P4), in this document, §5-§10.
- **Design C: deferred hardening**, listed in §11 and written after P4,
  when there is hardware data to design against.

Product intent is in [specification.md](specification.md), today's
mechanics in [architecture.md](architecture.md), and boot safety in
[safety-and-logging.md](safety-and-logging.md).

## 1. Goal

One power-on, two installed systems, one running at a time:

- Windows boots through the real firmware from its own boot manager, as
  today. Two things change: BareSwap is the first boot entry, and
  Windows runs without VBS (D5).
- Linux boots through a real UEFI boot path, its own boot loader
  included, with working EFI variables.
- The user presses Swap. The running OS enters S3 sleep. The hypervisor
  keeps its RAM, then resumes or cold-boots the other OS.
- While an OS runs, it uses every CPU core and every device.
- The running OS, even with a compromised kernel, cannot read or change
  the frozen OS's memory or CPU state (the full list is in §4).

A resume swap must be faster than rebooting into the other OS on the
same machine. The initial target is under 15 s from pressing Swap to a
working desktop. It is revisited after the GPU spike (§10, B-S1) and
measured in P4.

**Non-goals:**

- running both systems at the same time;
- more than two slots;
- Intel VT-x;
- two systems using one GPU at the same moment;
- Windows in slot 2;
- the Windows+Windows and Linux+Linux combinations;
- nested virtualization;
- whole-machine sleep in v1 (§6.4);
- platforms that only offer Modern Standby (S0ix);
- using hibernation (S4) as the swap mechanism.

## 2. Terms

- **Slot:** one installed OS and the RAM reserved for it. Slot 1 is
  Windows, started by the real firmware. Slot 2 is Linux, started by
  the slot 2 firmware (§6.3).
- **Running, frozen, cold:** a running slot owns the CPUs and devices. A
  frozen slot has entered S3, and its RAM is kept but mapped nowhere. A
  cold slot has no OS state.
- **Real-OS mode:** the hypervisor starts the installed OS's own boot
  loader under itself (`chainload_under_hv`, the Blue-Pill path), instead
  of loading a kernel directly as the DEMO and LINUX modes do. Older
  docs call it "REAL mode".
- **Slot reset:** slot 2 is cold-booted again while slot 1 stays frozen.
  **Platform reset:** the whole machine restarts through the firmware.
- **Agent:** the BareSwap service inside each OS. It talks to the
  hypervisor through the mailbox hypercalls.
- **Boot Guard:** BareSwap's boot-failure counter in NVRAM
  ([safety-and-logging.md §3.1](safety-and-logging.md)). This is not
  Intel or AMD platform Boot Guard.
- **Decision Dn:** a decision in §3. PCI power states are always written
  "device state D3hot" to avoid confusion with decision D3.
- **HV-xx, NEW-xx:** audit item IDs, listed in [roadmap.md](roadmap.md)
  under Stage 4.

## 3. Decisions

| # | Decision | Main consequence |
|---|---|---|
| D1 | Linux boots through a real UEFI boot path: GRUB, systemd-boot, UKI and shim work (review K1) | Slot 2 gets its own UEFI firmware, built from edk2 UefiPayloadPkg, running inside the slot 2 guest (§6.3). |
| D2 | All devices are shared, both GPUs included (review K2) | Every device changes owner on every swap and is reset in between (§6.5). GPU reset is on the critical path. Pinning is the per-device fallback. |
| D3 | Protect against a compromised OS, scoped for v1 (review K5) | The v1 guarantees and non-guarantees are listed in §4. Everything else goes to Design C. |
| D4 | SMP comes first | Phase P1 is Design A, with no swap. |
| D5 | *Pending the P1 check:* no nested SVM in v1 | Windows runs without VBS, HVCI, Credential Guard, WSL2 and Windows Sandbox while BareSwap is active. The `BootNext` plain-boot path still gives a Windows session with VBS, without BareSwap. |
| D6 | Each slot gets a virtual IOMMU (review K3); until then the IOMMU is hidden | Interim rule in §6.6. The virtual IOMMU is Design C. |
| D7 | Preemption through a reserved performance counter on the BSP (review K4) | Rollback works on a hung slot (Design A §4.4). |

## 4. Threat model

The attacker controls the kernel of the running slot. The other slot is
frozen in RAM.

**v1 guarantees.** These are claimed only after the P4 exit criterion,
including the hostile probes. The running slot cannot:

- read or write the frozen slot's RAM, by CPU or by DMA (NPT and IOMMU
  page tables);
- read the frozen slot's CPU state: registers, MSRs, FPU and vector
  state (§6.4);
- read or write hypervisor memory, or the firmware's runtime code and
  data;
- make a device raise an SMI, NMI, INIT or ExtINT message;
- send an SMI, INIT or ExtINT IPI (Design A §4.3);
- write variables in the broker's protected set (§6.2).

The attack surface left to the running slot:

- the hypercalls `HEARTBEAT`, `REQUEST_SWAP`, `QUERY_STATUS`, `LOG` and
  `READ_LOG`, plus the new runtime-services and boot-stage calls (§6.9);
- `FREEZE`, `THAW` and `ROLLBACK` stay DEMO-only and are refused in
  real-OS mode;
- the trapped ports and MSRs;
- the brokered runtime services.

**v1 non-guarantees.** These are stated in the installer and in the
tray app:

- **Boot-chain integrity across reboots.** The ESP holds the BareSwap
  binary, `config.json`, the slot 2 firmware and both boot chains, and
  Secure Boot is off. A compromised slot can replace any of them, and
  the change takes effect at the next platform reset. Any dual boot
  without Secure Boot has the same weakness. The agent warns when these
  files change.
- **Disk contents.** Both slots share the one NVMe drive. A compromised
  slot can write or erase the other slot's partitions. Full-disk
  encryption (BitLocker, LUKS) keeps the data confidential, but does not
  protect its integrity or availability. The frozen slot's keys stay in
  RAM that the running slot cannot reach.
- **SMM.** The board's SMI handlers can be asked to read memory on the
  attacker's behalf. BareSwap does not filter SMI triggers in v1.
- **ACPI NVS.** It is shared between the slots, firmware and SMM, and is
  a residual channel.
- **Availability.** The running slot can crash, power off or reset the
  machine, and the frozen slot then loses its unsaved state.
- **Video memory**, if spike B-S2 shows it cannot be scrubbed.
- **Windows Kernel DMA Protection, and IOMMU use by Linux**, until the
  virtual IOMMU lands (D6). Also VBS and HVCI (D5).

## 5. Overview

### 5.1 Boot sequence

```text
power on
  -> UEFI firmware
  -> BareSwap (EFI app, first BootOrder entry; Boot Guard check)
       - reserve slot 2 RAM and hypervisor memory with AllocatePages
       - load the slot 2 firmware image into hypervisor memory
       - snapshot platform state: PCI config space, MTRRs, PAT,
         per-CPU MSRs, IOAPIC, HPET
       - build per-slot ACPI table copies without IVRS
       - program the IOMMU with slot 1's I/O page table
       - install the runtime services stub table (section 6.2)
       - capture the APs (Design A section 4.2)
  -> chainload Windows Boot Manager under the hypervisor (slot 1)
  -> Windows runs on all cores
```

Slot 1's NPT and IOMMU restrictions apply from the first instruction of
the Windows Boot Manager. From that point the firmware's own boot
services code also runs as a guest. Slot 2 stays cold until the first
swap to it.

### 5.2 Slot states

```text
 slot 1:   Running <------ swap ------> Frozen
              |                            |
              +--- reset/power-off --------+--> platform reset

 slot 2:   Cold --- first swap ---> Running <--- swap ---> Frozen
            ^                          |                     |
            +-- slot reset / rollback -+                     |
            +-------------- platform reset ------------------+
```

- Slot 1 starts Running. It can only be cold-booted by a platform reset,
  because only the real firmware can start Windows.
- Slot 2 can be cold-booted at any time through the slot 2 firmware.
- After a rollback (§6.8) the failed slot 2 becomes Cold. If slot 1
  fails during a resume, the result is a platform reset.

### 5.3 One swap, step by step

1. The agent in the running slot A asks for a swap (`REQUEST_SWAP`). It
   runs the pre-swap hooks: sync, the ESP made read-only or unmounted,
   removable media unmounted, conflict checks. Then it starts normal S3
   sleep.
2. A's kernel saves its own state, puts its devices into D3hot, parks
   its APs, writes its waking vector into FACS, and writes
   `SLP_TYP=S3 | SLP_EN` to `PM1a_CNT` (and `PM1b_CNT` if present).
3. The hypervisor intercepts the write. It brings every AP into the host
   with INIT or an NMI kick.
4. The hypervisor records A's waking vector. It resets every device,
   restores the firmware-time PCI snapshot and the non-PCI state
   (§6.5), switches the IOMMU to B's I/O page table, and zeroes the iGPU
   frame-buffer carve-out.
5. If B is frozen, the BSP enters B at B's waking vector in real mode,
   exactly as firmware does on S3 resume, with all CPU state initialised
   (§6.4). If B is cold, the slot 2 firmware boots it.
6. B starts its own APs with INIT and SIPI (Design A §4.3).
7. The watchdog waits for B's boot stages and agent heartbeat. If they
   do not arrive in time, it rolls back (§6.8).

The key property: in S3 the operating system saves and restores its own
CPU and device state, and expects the hardware to have lost power. The
hypervisor never has to understand a device driver. It only makes the
hardware look freshly powered on.

**Swap to a cold slot 1** (Windows is not in RAM, for example after a
platform reset that started slot 2 on purpose): this needs a platform
reset. The agent warns that slot 2's unsaved state will be lost, then
asks for a platform reset with `BootNext` set to BareSwap.

## 6. Design B components

### 6.1 Memory partition

- Each slot's RAM comes from the per-OS RAM quota that already exists
  ([specification.md §3.2](specification.md), the quota settings in
  [safety-and-logging.md §4](safety-and-logging.md)). Each slot also
  gets a share below 4 GiB for devices limited to 32-bit DMA and for
  the slot 2 firmware.
- Slot 2's RAM and hypervisor memory are reserved through `AllocatePages`
  before the chainload, so the firmware never allocates there. They are
  also retyped as reserved in every `GetMemoryMap` result for slot 1,
  reusing `efi_memmap::reserve_range_in_memory_map`.
- Both slots are identity-mapped (guest physical = host physical),
  except the low 1 MiB. Each slot gets a private copy of the low 1 MiB
  through NPT, as the LINUX demo already does (NEW-01). The real-mode
  trampolines and S3 wake-up code of both systems live there.
- Slot 2's memory map comes from the same firmware map, with slot 1 RAM
  and hypervisor memory removed. `e820::normalize_regions` is extended
  for that.
- ACPI tables are per-slot read-only copies. ACPI NVS is mapped
  read-write in both slots and shared (§4).
- A slot access to the other slot's RAM or to hypervisor memory is never
  mapped in. It stops the slot and is logged with the guest RIP. During
  a swap this leads to rollback, otherwise to the reset policy. Accesses
  to MMIO holes are allowed, as today (HV-02).

### 6.2 Runtime services broker

After `ExitBootServices` both systems want EFI runtime services:
variables, time, reset, capsules. Real firmware cannot serve two
operating systems: `SetVirtualAddressMap` can be called only once, and
it relocates the firmware code in place. So neither OS calls the real
runtime services:

- The hypervisor never calls `SetVirtualAddressMap` on the real
  firmware. The firmware stays in physical mode, which the UEFI spec
  allows, and only the hypervisor calls it.
- Slot 1 gets a stub runtime services table. Before the chainload, the
  hypervisor allocates `EfiRuntimeServicesCode` pages for it, points the
  system table's `RuntimeServices` field at it and fixes the CRC. Each
  stub is a `VMMCALL` and a return. A `SetVirtualAddressMap` call on the
  stub table only records the mapping. Slot 2 gets the same through its
  firmware's variable, time and reset drivers (§6.3).
- **Call context (invariant):**
  - global interrupt flag set (GIF=1), so SMM-backed variable writes can
    take their SMI;
  - interrupts masked;
  - one global lock;
  - a dedicated hypervisor stack of at least 64 KiB;
  - the real runtime regions mapped in the host page tables only.
- Every argument is copied into hypervisor memory first, by walking the
  guest page tables (`npt::translate_guest_va_4level`, extended for
  5-level paging), with size limits. This avoids races with other vCPUs
  between check and use. Results are copied back.
- **Protected set:** the Secure Boot variables (`PK`, `KEK`, `db`,
  `dbx`) and BareSwap's own variables are protected.
  `BareSwapBootState` is the exception: it stays writable, but each
  write is checked for structure, CRC and allowed field changes, so the
  agent's boot confirmation (`--confirm-boot`) keeps working.
  `BootOrder`, `Boot####` and `BootNext` stay writable, because Windows
  Update writes them; the agent reports drift.
- `ResetSystem` goes to the reset policy (§6.7). Capsule updates are
  refused while the other slot is frozen. `SetTime` passes through; the
  agent advises Linux to keep the RTC in local time, or Windows to use
  `RealTimeIsUniversal`, so the clocks agree.
- The real runtime code and data regions are unmapped in both slots.
  Configuration tables that point into runtime data (ESRT, memory
  attributes) get read-only copies.

### 6.3 Slot 2 firmware (UEFI boot path)

Slot 2 runs its own UEFI firmware as a guest: edk2 UefiPayloadPkg, a
DXE-only payload that expects already-initialised hardware. It starts
GRUB, systemd-boot, UKI or shim like any firmware would.

- **Handoff.** For each cold boot the hypervisor copies a pristine
  payload image from hypervisor memory into slot 2 RAM. It builds the
  Universal Payload hand-off blocks:
  - slot 2's memory map;
  - slot 2's ACPI copy;
  - SMBIOS;
  - the serial port;
  - the PCI root bridges, flagged "use existing resources", so the
    payload keeps the firmware-time BARs.

  Then it enters the payload in 64-bit mode. Slot 2 can corrupt only its
  own copy of the payload.
- **Platform drivers.** Variables, time and reset go to the broker
  through `VMMCALL` (a small BareSwap DXE driver), so slot 2 sees the
  real NVRAM.
- **Boot target.** `config.json` names slot 2's loader path on the ESP,
  for example `\EFI\fedora\shimx64.efi`. The payload's boot manager
  starts that path through its own NVMe, USB and FAT drivers. The
  platform `BootOrder` is not used for slot 2, because it belongs to
  slot 1's firmware. Distribution updates keep working unchanged: the
  distribution maintains its own loader and kernels.
- **Secure Boot.** It is reported off (`SecureBoot=0`) in v1, because
  nothing verifies slot 2's chain (§4). Verification through the payload
  is Design C.
- **Display.** The payload's PCI bus driver runs the GPU's UEFI option
  ROM after the reset, which gives a boot frame buffer when the card
  POSTs (spike B-S1). Serial and `BOOT.LOG` are the fallback console.
- **Slot 2 reboot** becomes a slot reset: devices are reset and the
  payload is entered again, while slot 1 stays frozen.
- **Build.** edk2 is C and NASM, built outside the Rust workspace at a
  pinned revision, in a separate CI job. It ships as
  `\EFI\BARESWAP\slot2fw.fd` with its hash pinned, like OVMF in the
  QEMU tests. Licence: BSD-2-Clause-Patent.

### 6.4 Fake S3

**Sleep interception.** `PM1a_CNT` and `PM1b_CNT` are trapped through
the IOPM. A write with `SLP_EN` and the S3 `SLP_TYP` starts a swap if
the agent asked for one. Any other S3 request becomes a **swap to
self**: the full swap pipeline runs with the same slot as target, so
the OS wakes at once with freshly reset devices. Whole-machine sleep
under the hypervisor is not in v1 (Design C). The tray explains that
Sleep only wakes again. S4 and S5 requests go to the reset policy
(§6.7).

**AP barrier.** At sleep time the OS has already parked its APs. The
hypervisor sends each AP an INIT, which exits to the host, as on real
S3, where every AP comes back waiting for SIPI.

**CPU state (invariant).** Each CPU has one VMCB. On every entry into a
slot it is rebuilt from scratch:

- a fresh VMCB in real mode at the waking vector (BSP) or waiting for
  SIPI (AP);
- `XRSTOR` from the init state for all components in `XCR0` and `XSS`;
- every MSR that the real-OS MSRPM passes through to hardware is
  restored from the **firmware-time per-CPU snapshot**, not from
  architectural reset values, so AGESA errata settings survive;
- the list is derived from `Msrpm::allow_real_os_msrs` in code, not kept
  in this document;
- MTRRs and PAT come from the same snapshot;
- IBPB runs on every swap, as it does today.

No guest CPU state survives a swap, so there is no per-slot VMCB to
protect. The phase that delivers this is P3.

**LAPIC.** APs get a real INIT. On the BSP the hypervisor disables the
LAPIC through `SVR`, acknowledges anything pending, masks every LVT
entry and enables it again, so no interrupt crosses the swap. The
reserved preemption counter is set up again (Design A §4.4).

**Waking vector and FACS.** The hypervisor reads A's waking vector at
sleep time and keeps it per slot. FACS itself stays shared, so the ACPI
global lock keeps working with the firmware. Both target systems use the
real-mode waking vector. A 64-bit waking vector is refused and logged.

### 6.5 Device handoff (all devices shared)

Every PCI function has one owner at a time: the running slot.

**Inventory and reset method.** At start-up the hypervisor builds a
table of every function and its reset method, in order of preference:

1. Function level reset (FLR), when the device has the capability.
2. PM reset (device state D3hot, then D0), when `No_Soft_Reset` is clear.
3. Secondary bus reset on the parent bridge. It resets every function
   below that bridge, so those functions form one reset group and
   always change owner together.
4. None. The device cannot change owner safely. It is pinned to one
   slot and hidden from the other, using the existing per-slot
   isolation: `gpu_pcie`, `nvme_pcie`, `PcieFilter`, `BarTrapTable`,
   and the HV-06, HV-07 and HV-19 denial. The tray shows pinned devices.

A host-side probe in the agent reports this table before installation,
so the user knows in advance.

**Order on swap:**

1. Clear bus mastering.
2. Reset each group.
3. Wait until the device answers config reads.
4. Restore the firmware-time PCI snapshot (BARs, bus numbers, bridge
   windows).
5. Switch the IOMMU device table.

Resetting before the IOMMU switch matters: a device still holding
pointers into the old slot, such as an NVMe host memory buffer, would
otherwise hit IOMMU faults.

**GPUs (critical path).** The RX 6900 XT (Navi 21) and the Raphael iGPU
change owner on every swap.

- After the reset, the next OS's driver re-initialises the card as
  after real S3, where the card also loses power. The slot 2 firmware
  runs its option ROM first (§6.3).
- Navi 21 usually does not advertise FLR. Spike B-S1 decides the method:
  - secondary bus reset of the whole card (GPU and HDMI audio functions);
  - BACO;
  - pinning, if neither works.
- If a GPU is pinned, each OS drives its display through its own card,
  which needs a second cable or a second monitor.

**Frame buffers.** The iGPU carve-out in system RAM is zeroed on every
swap. Discrete VRAM is zeroed through the BAR when Resizable BAR exposes
all of it and the memory controller accepts it after reset. Spike B-S2
measures whether that works and how long 16 GB takes. If it does not
work, VRAM moves to the non-guarantees (§4).

**Storage and file systems.** The NVMe controller is reset like any
device, and the OS's S3 resume path re-initialises it anyway. File
systems are the agent's job:

- the ESP must be read-only or unmounted;
- removable media must be unmounted;
- a partition mounted read-write by both systems blocks the swap
  (existing check).

**Platform state outside PCI.** One action per block:

| Block | Action on swap |
|---|---|
| IOAPIC | All redirection entries masked, then restored from the firmware-time snapshot |
| Legacy PIC (8259) | Masked and reinitialised |
| HPET | Comparators disabled; configuration restored from the snapshot |
| PM1 and GPE registers | Status bits cleared; enable bits restored from the snapshot |
| FCH GPIO and IOMUX, embedded controller | Left alone: shared with AML and SMM (open question B-Q3) |
| ACPI global lock | Must be free at swap time; a swap with the lock held is refused |
| RTC and CMOS | Shared, left alone |
| TPM | Owned by slot 1. Slot 2 gets an ACPI copy without the TPM2 table, and the TPM interface MMIO is unmapped in slot 2 |

### 6.6 DMA and interrupt isolation in v1

Until the virtual IOMMU lands (D6, Design C), the hypervisor owns the
physical AMD-Vi units, and both slots get ACPI copies without IVRS. The
IOMMU PCI function and its MMIO are hidden, as Design A §4.6 describes
for slot 1.

- **DMA.** Every device table entry points at the running slot's I/O
  page table, which mirrors the slot's NPT. `switch_devtab_to_slot`
  with `INVALIDATE_IOMMU_ALL` and a confirmed `COMPLETION_WAIT` already
  does this on every swap (HV-05). The frozen slot's RAM and hypervisor
  memory are never in any I/O page table. IVMD unity ranges, such as the
  PSP and USB ranges, are mapped in both slots' tables.
- **Device interrupts.** Slots never run at the same time, and every
  device is reset before it changes owner. So a fixed interrupt that
  arrives while slot B runs comes from a device that B owns. What stays
  dangerous is the interrupt class: every DTE enables interrupt control
  (`IV=1`), blocks SMI, NMI, INIT, ExtINT and LINT messages, and passes
  fixed interrupts unmapped. IVHD per-device settings are honoured.
- **CPU-originated interrupts.** IPIs are filtered as in Design A §4.3.
  The `SMI_CMD` port is not filtered in v1 (SMM is a non-guarantee, §4).
- **Platforms without an IOMMU.** The swap is refused.

### 6.7 Reset, power-off, S4 and S5

| Request | Other slot | Action |
|---|---|---|
| Reset from slot 2 | slot 1 frozen | Slot reset: slot 2 cold-boots again |
| Power-off (S5) or S4 from slot 2 | slot 1 frozen | Slot 2 becomes Cold; slot 1 resumes |
| Reset, S5 or S4 from slot 1 | slot 2 frozen | Platform reset or power-off; slot 2's state is lost. The agent warns first when the user starts it |
| Same, started by the kernel or by Windows Update (no warning possible) | slot 2 frozen | Same action. Logged; the tray shows the reason after the next boot (open question Q6) |
| Any reset, S5 or S4 | other slot cold | Plain reset or power-off |

Hibernation is blocked by the safety matrix, so S4 is treated as
power-off. The intercepted paths are `ResetSystem`, port `0xCF9`, the
FADT reset register, and `PM1_CNT`.

### 6.8 Watchdog, boot stages and rollback

- The watchdog runs on the preemption source from Design A. A hung slot
  with interrupts off still reaches the hypervisor.
- **Resume deadline:** 15 s by default, 5-60 s configurable
  (existing setting).
- **Cold boot of slot 2 is staged,** because a LUKS passphrase prompt
  can wait for the user indefinitely:
  1. the slot 2 firmware reports "firmware ready" (deadline 30 s);
  2. the agent's initramfs hook reports "kernel up" before any
     passphrase prompt (deadline 120 s);
  3. the agent heartbeat follows, with no deadline while the passphrase
     prompt is open.

  Each stage has its own configurable deadline.
- **Rollback.** On a timeout, or when the hypervisor detects a crash of
  slot B (triple fault, `SHUTDOWN` exit):
  - the BSP brings every CPU out of B with NMI kicks;
  - devices are reset;
  - A resumes from its waking vector;
  - B becomes Cold.
- If both slots fail, or a failure happens before any slot sent a
  heartbeat, the result is a platform reset. Boot Guard counts the
  failure and, after `max_failures` failures in a row (default 2), boots
  the original OS without the hypervisor.

### 6.9 Agent, app, config and protocol changes

- **Protocol:**
  - new hypercalls for runtime-services calls and boot-stage reports;
  - `FREEZE`, `THAW` and `ROLLBACK` are refused in real-OS mode;
  - the docs for `bareswap-protocol` are updated with the new hypercalls.
- **Config:**
  - slot 2 loader path;
  - cold-boot stage deadlines;
  - per-device pin overrides;
  - the RAM quota below 4 GiB.
- **Agent:**
  - device inventory probe and its report;
  - pre-swap unmount of removable media;
  - initramfs boot-stage hook;
  - ESP change warnings;
  - RTC advice;
  - Windows VBS notice (D5);
  - BitLocker PCR notice (Q5);
  - reset-reason report after a platform reset.
- **App:** pinned devices shown; Sleep explained as "swap to self";
  "Swap to Windows" from a slot 2 that was started cold warns about the
  platform reset.

## 7. Failure handling summary

| Failure | Action |
|---|---|
| Device has no reset method | Pinned to one slot; shown in the tray |
| Device does not come back after reset | Rollback to the previous slot; device marked pinned |
| IOMMU flush not confirmed | Swap refused; on a timeout mid-swap, platform reset |
| Slot 2 firmware does not report ready | Rollback (§6.8) |
| No heartbeat from the target slot | Rollback |
| Access to the other slot's RAM or hypervisor memory | Slot stopped, logged with the guest RIP; rollback or reset policy |
| Runtime services call with bad arguments | `EFI_INVALID_PARAMETER`; nothing reaches the firmware |
| Write to a protected variable | `EFI_WRITE_PROTECTED`; logged |
| ACPI global lock held at swap time | Swap refused |
| 64-bit waking vector | Swap refused; logged |

## 8. Testing

**Pure logic, host tests:**

- the swap orchestrator as a state machine over a hardware trait with a
  fake implementation, including rollback and the swap to self;
- slot 2 memory map builder;
- Universal Payload hand-off block builder;
- runtime services argument marshalling over fake guest page tables;
- protected-set policy and `BareSwapBootState` write validation;
- reset method and reset group selection;
- PCI snapshot restore plan;
- reset-policy table;
- boot-stage deadlines.

**QEMU** (nested SVM under KVM, `-cpu host`):

- Linux as slot 2 through the slot 2 firmware;
- a Linux slot 1 for swap round trips;
- `-device amd-iommu` for device table switching and hostile DMA probes
  (a guest programs a device to DMA into the other slot).

TCG is too slow for Windows.

**Hardware (B650, Ryzen 7 7700X):**

- Windows as slot 1;
- spikes B-S1 and B-S2;
- the device inventory probe before any swap;
- hostile interrupt probes that QEMU cannot model (device SMI and NMI
  messages);
- non-destructive USB runs first, as in
  [hardware-bringup.md](hardware-bringup.md).

## 9. Phases

| Phase | Scope | Exit criterion |
|---|---|---|
| P1 | Design A | See [real-os-smp-design.md §1](real-os-smp-design.md) |
| P2 | Memory partition (§6.1), runtime services broker (§6.2) | Windows runs on its quota only. `bcdedit` and firmware variable reads and writes work through the broker, and `--confirm-boot` works. Protected variable writes and accesses to slot 2 memory are refused |
| P3a | Spikes B-S1 and B-S2 on the B650 | Reset method chosen for every device, or the device pinned; VRAM decision recorded in §4 |
| P3 | Slot 2 firmware (§6.3), one-way swap (§6.4 sleep side and CPU state, §6.5), interim DMA and interrupt isolation (§6.6) | From Windows, a swap freezes Windows and cold-boots Linux through its own boot loader. Linux has working `efivarfs` |
| P4 | Round trip, reset policy, staged watchdog and rollback (§6.4 resume, §6.7, §6.8), agent changes (§6.9) | 500 swaps in a row in both directions, with GPU, NVMe, USB and network working afterwards. The rollback drill passes. Swap time measured against the §1 target. The v1 hostile probes are blocked in QEMU and on the B650 |

Each component lands in exactly one phase. No release claims the §4
guarantees before P4 is done.

## 10. Open questions and spikes

| ID | Question | Fallback |
|---|---|---|
| B-S1 | Which reset works for the RX 6900 XT and the Raphael iGPU on the B650? Does the slot 2 firmware POST the card through its option ROM? Does the Windows driver resume after an actual reset? | Pin the GPU (§6.5) |
| B-S2 | Can 16 GB of VRAM be zeroed after reset, and how long does it take? | VRAM becomes a non-guarantee |
| B-Q1 | Does UefiPayloadPkg drive the shared NVMe and xHCI after a reset, and how long does it take to reach the boot loader? | Degraded slot 2 boot: kernel and initrd loaded by the hypervisor's existing loader with `boot_params.efi_info`, without a boot loader menu |
| B-Q2 | Does the board's SMM-backed `SetVariable` work from the broker context (GIF=1) on the B650? | Variables become read-only for slot 2; protected writes go through slot 1 |
| B-Q3 | Does leaving FCH GPIO and the EC alone across swaps cause trouble on the B650? | Refuse the swap and report the affected block |
| B-Q4 | Does Windows accept the stub runtime services table? | Keep the real table pointer, make the runtime code non-executable in slot 1's NPT, and broker each call from the resulting fault |
| Q5 | BitLocker with TPM: BareSwap in the boot path changes PCR 4 with Secure Boot off, so the first boot asks for the recovery key and BitLocker must be resealed | The install flow says so; no technical fallback |
| Q6 | A Windows restart (for example from Windows Update) is a platform reset and loses a frozen slot 2 | The agent warns when it can; otherwise a stated limitation |

The IPI cost, AP capture, x2APIC and preemption questions are in
Design A §7.

## 11. Design C: deferred hardening

Written after P4. Each item has a reason to wait.

- **Virtual IOMMU per slot (D6).** Each slot sees an emulated AMD-Vi
  with its own IVRS view, registers, command buffer, device table, I/O
  page tables and interrupt remapping table. That restores Kernel DMA
  Protection and VFIO. The translation model is to be chosen:
  - shadow I/O page tables synchronised on the guest's invalidation
    commands;
  - AMD-Vi nested translation (needs `EFR.GTSup`);
  - hardware vIOMMU acceleration, if Zen 4 desktop parts have it.

  First step: read the EFR and EFR2 feature bits on the B650.
- **Secure Boot for slot 2 and TPM measurement**, closing the boot-chain
  non-guarantee: a signed BareSwap, `db` and `dbx` checks through the
  payload, and a TPM policy for both slots.
- **SMM policy:** an `SMI_CMD` allow-list measured on the board, and the
  WSMT check.
- **Config-write filtering** for platform functions, through the
  existing `PcieFilter` write decoding.
- **Per-slot ACPI NVS.**
- **Whole-machine S3** with the hypervisor resident.
- **Hibernation of the frozen slot before a platform reset** (Q6).
- **Faster swaps:** parallel resets and VRAM scrubbing on the APs, if P4
  misses the swap-time target.
- **x2AVIC**, if the IPI cost in P1 is too high.
- **NVMe mediation with per-partition filtering**, closing the disk
  non-guarantee on a shared drive.

## 12. Alternatives considered

- **Slot 2 boot path (D1).**
  - *Kernel loaded by the hypervisor with `boot_params.efi_info`*:
    cheapest, and the loader exists (`linux_boot::BootParams::build`).
    But it offers no boot loader, UKI or shim. Rejected by D1, kept as
    the degraded fallback (B-Q1).
  - *A self-written mini-UEFI*: it would cover only the kernel's EFI
    stub, and BareSwap alone would maintain it. UefiPayloadPkg is
    maintained upstream and runs real boot loaders.
  - *Running slot 2's boot chain before Windows' `ExitBootServices`*:
    it depends on the board firmware's allocator and goes stale after
    the first device reset.
- **Device ownership (D2).** *GPU and NVMe pinned by default*: this
  removes GPU reset from the critical path and needs no VRAM scrubbing,
  but needs two display cables. Rejected by D2; kept as the per-device
  fallback.
- **IOMMU (D6).** *Hidden IOMMU only*: much cheaper, but Windows loses
  Kernel DMA Protection for good. It is the interim state, not the end
  state.
- **Runtime services.** *Slot 1 keeps the real runtime services and
  slot 2 gets emulated variables*: this breaks D1, because Linux would
  not see the real NVRAM.
- **ACPI NVS saved and restored per slot**: closes a small channel while
  the disk stays open, and risks drift between NVS and SMM state.
  Deferred to Design C.
- **Hibernation (S4) instead of S3 as the swap**: needs no hypervisor,
  but each swap takes as long as a boot, which is what plain dual boot
  already offers.

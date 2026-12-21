# BareSwap Windows Mailbox Driver (`\\.\BareSwap`)

Minimal WDM kernel driver exposing the hypervisor's 4 KiB `SharedPage` to
`bareswap-agent` via `IOCTL_BARESWAP_CALL` and `IOCTL_BARESWAP_STATUS`.

## Files

- `bareswap_win_uapi.h` — Shared IOCTL codes and 64-byte ABI structs matching `crates/bareswap-protocol`.
- `bareswap_drv.c` — WDM driver (`DriverEntry`, CPUID `0x4000_0000`/`0x4000_0001` discovery, `MmMapIoSpace`, buffered IOCTL dispatch).
- `bareswap_vmmcall.asm` — MASM64 `vmmcall` trampoline (required because MSVC x64 omits inline assembly).

## Building (WDK 10/11)

Open a **Visual Studio x64 Native Tools Command Prompt** with the Windows Driver Kit installed:

```bat
ml64 /c /Fo bareswap_vmmcall.obj bareswap_vmmcall.asm
cl /kernel /W4 /WX /D_KERNEL_MODE /D_AMD64_ /I"%WDKContentRoot%\Include\%WindowsSDKVersion%\km" /c bareswap_drv.c
link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /OUT:bareswap_drv.sys bareswap_drv.obj bareswap_vmmcall.obj ntoskrnl.lib wdmsec.lib
```

> **Safety**: Never install unsigned/test-signed drivers on a production Windows installation. Test inside a dedicated VM or test-signing dual-boot partition.

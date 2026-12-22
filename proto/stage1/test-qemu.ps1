# SPDX-License-Identifier: MIT OR Apache-2.0
# Automated QEMU/OVMF end-to-end verification test for BareSwap UEFI hypervisor.
# Builds bareswap-uefi.efi, packs esp.img, boots QEMU/OVMF headlessly, and
# asserts every required Stage 1 + Stage 2 milestone in the COM1 serial log.

[CmdletBinding()]
param(
    [switch]$Linux,
    [int]$TimeoutSeconds = 30,
    [string]$QemuBin = "C:\Program Files\qemu\qemu-system-x86_64.exe",
    # CI-03: record SHA-256 pins for OVMF / vmlinuz on the first run.
    [switch]$TrustOnFirstUse
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$WorkDir  = Join-Path $PSScriptRoot "work"
$OvmfDir  = Join-Path $PSScriptRoot "ovmf"
$OvmfCode = Join-Path $OvmfDir "OVMF_CODE.fd"
$OvmfVarsSrc = Join-Path $OvmfDir "OVMF_VARS.fd"
$OvmfVars = Join-Path $WorkDir "OVMF_VARS.fd"
$EfiSrc   = Join-Path $RepoRoot "target\x86_64-unknown-uefi\release\bareswap-uefi.efi"
$EfiDst   = Join-Path $WorkDir "BOOTX64.EFI"
$EspImg   = Join-Path $WorkDir "esp.img"
$MkEspExe = Join-Path $WorkDir "mkesp.exe"
$MkEspSrc = Join-Path $PSScriptRoot "mkesp.rs"
$MkInitrdExe = Join-Path $WorkDir "mkinitrd.exe"
$MkInitrdSrc = Join-Path $PSScriptRoot "mkinitrd.rs"
$InitrdPath = Join-Path $WorkDir "initrd"
$SerialLog = Join-Path $WorkDir "serial_e2e_test.log"

if (-not (Test-Path $QemuBin)) {
    throw "QEMU binary not found at $QemuBin"
}
if (-not (Test-Path $OvmfCode) -or -not (Test-Path $OvmfVarsSrc)) {
    throw "OVMF firmware missing in $OvmfDir"
}

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

. (Join-Path $PSScriptRoot "pinned-hashes.ps1")
Assert-PinnedHash -Path $OvmfCode -TrustOnFirstUse:$TrustOnFirstUse
Assert-PinnedHash -Path $OvmfVarsSrc -TrustOnFirstUse:$TrustOnFirstUse

Write-Host "[1/4] Building bareswap-uefi (release, x86_64-unknown-uefi)..."
Push-Location $RepoRoot
try {
    cargo build --release -p bareswap-uefi --target x86_64-unknown-uefi
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally {
    Pop-Location
}

if (-not (Test-Path $MkEspExe) -or ((Get-Item $MkEspSrc).LastWriteTimeUtc -gt (Get-Item $MkEspExe).LastWriteTimeUtc)) {
    Write-Host "[2/4] Building mkesp helper..."
    rustc -O $MkEspSrc -o $MkEspExe
    if ($LASTEXITCODE -ne 0) { throw "rustc mkesp failed" }
}

Write-Host "[2/4] Packing FAT16 ESP image..."
Copy-Item $EfiSrc $EfiDst -Force
# BOOT-02 / BOOT-08: the demos only run with an explicit opt-in in config.json.
$ConfigPath = Join-Path $WorkDir "config.json"
$linuxFlag = if ($Linux) { "true" } else { "false" }
$configJson = "{`"version`":1,`"protection`":{`"demo_mode`":true,`"linux_demo`":$linuxFlag}}"
[System.IO.File]::WriteAllText($ConfigPath, $configJson, (New-Object System.Text.UTF8Encoding($false)))
$VmlinuzPath = Join-Path $WorkDir "vmlinuz"
if ($Linux) {
    if (-not (Test-Path $VmlinuzPath)) {
        throw "Linux bzImage not found at $VmlinuzPath (download Alpine vmlinuz-virt first)"
    }
    Assert-PinnedHash -Path $VmlinuzPath -TrustOnFirstUse:$TrustOnFirstUse
    if (-not (Test-Path $MkInitrdExe) -or ((Get-Item $MkInitrdSrc).LastWriteTimeUtc -gt (Get-Item $MkInitrdExe).LastWriteTimeUtc)) {
        rustc -O $MkInitrdSrc -o $MkInitrdExe
        if ($LASTEXITCODE -ne 0) { throw "rustc mkinitrd failed" }
    }
    & $MkInitrdExe $InitrdPath
    if ($LASTEXITCODE -ne 0) { throw "mkinitrd failed" }
    & $MkEspExe "--config=$ConfigPath" $EspImg $EfiDst $VmlinuzPath $InitrdPath
} else {
    & $MkEspExe "--config=$ConfigPath" $EspImg $EfiDst
}
if ($LASTEXITCODE -ne 0) { throw "mkesp failed" }
Copy-Item $OvmfVarsSrc $OvmfVars -Force
Remove-Item $SerialLog -ErrorAction SilentlyContinue

$MemArg = if ($Linux) { "512M" } else { "256M" }
Write-Host "[3/4] Booting QEMU/OVMF (ram=$MemArg, timeout ${TimeoutSeconds}s)..."
$proc = Start-Process -FilePath $QemuBin -ArgumentList @(
    "-machine", "q35",
    "-smp", "4",
    "-m", $MemArg,
    "-cpu", "EPYC",
    "-net", "none",
    "-nographic",
    "-no-reboot",
    "-drive", "if=pflash,format=raw,readonly=on,file=$OvmfCode",
    "-drive", "if=pflash,format=raw,file=$OvmfVars",
    "-drive", "format=raw,file=$EspImg",
    "-serial", "file:$SerialLog",
    "-monitor", "none"
) -PassThru -NoNewWindow

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$doneMarker = if ($Linux) { "(?m)^\[HV\] TWO-LINUX DEMO OK" } else { "(?m)^\[HV\] BLUE-PILL LIVE TRANSITION OK" }
while (-not $proc.HasExited -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 300
    if ((Test-Path $SerialLog) -and ((Get-Content $SerialLog -Raw -ErrorAction SilentlyContinue) -match $doneMarker)) {
        break
    }
}
if (-not $proc.HasExited) {
    Stop-Process -Id $proc.Id -Force
}

if (-not (Test-Path $SerialLog)) {
    throw "Serial log was not created: $SerialLog"
}

$logText = Get-Content $SerialLog -Raw
Remove-Item $SerialLog -ErrorAction SilentlyContinue

Write-Host "[4/4] Checking required milestones..."
$required = if ($Linux) {
    @(
        "\[ESP\] loaded Linux bzImage",
        "\[ESP\] loaded EFI\\BARESWAP\\INITRD",
        "(?m)^\[HV\] TWO-LINUX MODE:",
        "(?m)^\[HV\] watchdog NMI source: ",
        "(?m)^\[HV\] watchdog NMI tick #1",
        "(?m)^\[S1\] [^\r\n]*Linux version 6\.",
        "(?m)^\[S2\] [^\r\n]*Linux version 6\.",
        # HV-21: guest markers must come from the right slot's serial stream.
        "(?m)^\[S1\] [^\r\n]*\[USERSPACE\] Linux Slot 1 PID 1 ALIVE",
        "(?m)^\[S2\] [^\r\n]*\[USERSPACE\] Linux Slot 2 PID 1 ALIVE",
        "(?m)^\[S1\] [^\r\n]*\[USERSPACE\] Linux Slot 1 PID 1 RESUMED LIVE FROM RAM",
        "(?m)^\[HV\] TWO-LINUX DEMO OK"
    )
} else {
    @(
        "\[COM1\] 16550 UART initialized",
        "cpu svm=true npt=true nrips=(true|false) logical_cpus=4",
        "BootOrder \(\d+ entries\):",
        "\[ESP\] found EFI\\BOOT\\BOOTX64\.EFI",
        "\[HV\] MP Services: 4/4 CPUs enabled -> allocating 16 per-CPU SVM pages",
        "\[HV\] ACPI: RSDP=0x[0-9a-f]+ PM1a=0x604 PM_TMR=0x608 \(24-bit\) S3_SLP_TYP=1 MCFG=0xe0000000",
        "\[HV\] SVM enabled",
        "CPUID leaf=0x40000000 -> eax=0x40000001 ebx=0x65726142 ecx=0x70617753 edx=0x5648",
        "RDMSR 0xc0000080 -> 0xd00 \(SVME hidden\)",
        "NPT isolation OK: slot 2 blocked from slot 1",
        "PCIe ECAM filter OK: hid GPU 01:00\.0 at PA 0xe0100000 -> spoofed 0xffffffff",
        "sentinel=0x11112222 \(RAM preserved!\)",
        "WATCHDOG EXPIRED at real t=\d+ms \(slot 2 hung\) -> rolling back to slot 1!",
        "(?m)^\[HV\] FULL DEMO OK \(ACPI \+ CPUID \+ MSRPM/EFER \+ FPU \+ Mailbox \+ NPT \+ PCIe GPU Hide \+ Fake-S3 \+ PM Timer Rollback\)!",
        "(?m)^\[HV\] BLUE-PILL LIVE TRANSITION OK \(CPUID=BareSwapHV, EFER\.SVME=0, seamless guest return\)!"
    )
}

$missing = @()
foreach ($pattern in $required) {
    if ($logText -notmatch $pattern) {
        $missing += $pattern
    }
}
$forbidden = @()
$badPatterns = @("(?m)^\[HV\] FATAL", "(?m)^\[HV\] ERROR", "(?m)^\[HV\] BLOCKED")
if ($Linux) {
    $badPatterns += @("Stale IRR", "Spurious interrupt")
}
foreach ($badPattern in $badPatterns) {
    if ($logText -match $badPattern) {
        $forbidden += $badPattern
    }
}

if ($missing.Count -gt 0 -or $forbidden.Count -gt 0) {
    Write-Host "--- SERIAL LOG ---"
    Write-Host $logText
    Write-Host "--- MISSING ASSERTIONS ---"
    $missing | ForEach-Object { Write-Host "  MISSING: $_" }
    $forbidden | ForEach-Object { Write-Host "  FORBIDDEN MATCH: $_" }
    exit 1
}

Write-Host "PASS: all $($required.Count)/$($required.Count) live QEMU/OVMF hypervisor assertions succeeded!"
exit 0

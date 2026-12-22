# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Stage-1/2 QEMU prototype: build bareswap-uefi, pack it into a FAT16 MBR ESP
# image and boot it under OVMF with serial output on stdio.
#
# Prerequisites (see docs/prototype-stage1.md):
#   - Windows TCG mode: qemu-system-x86_64 (winget install SoftwareFreedomConservancy.QEMU)
#   - WSL2 KVM mode (-Kvm): WSL2 with /dev/kvm and qemu-system-x86 installed
#   - OVMF_CODE.fd and OVMF_VARS.fd in proto\stage1\ovmf\
#
# Usage:
#   .\proto\stage1\run-qemu.ps1            # build + boot on Windows QEMU (TCG)
#   .\proto\stage1\run-qemu.ps1 -Cpu EPYC  # boot with AMD EPYC CPU (TCG SVM+NPT)
#   .\proto\stage1\run-qemu.ps1 -Kvm       # boot via WSL2 /dev/kvm (-cpu host, native nested SVM)
#   .\proto\stage1\run-qemu.ps1 -Gui       # open QEMU graphical window too
#   .\proto\stage1\run-qemu.ps1 -Rebuild   # force-rebuild the ESP tool

[CmdletBinding()]
param(
    [string]$OvmfCode = (Join-Path $PSScriptRoot 'ovmf\OVMF_CODE.fd'),
    [string]$OvmfVars = (Join-Path $PSScriptRoot 'ovmf\OVMF_VARS.fd'),
    [string]$Cpu = '',
    [string]$WslDistro = '',
    [switch]$Kvm,
    [switch]$Gui,
    [switch]$Rebuild,
    # CI-03: record SHA-256 pins for the OVMF files on the first run.
    [switch]$TrustOnFirstUse
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$WorkDir = Join-Path $PSScriptRoot 'work'
New-Item -ItemType Directory -Force $WorkDir | Out-Null

# 1) Build the UEFI application (release).
Write-Host '==> building bareswap-uefi (x86_64-unknown-uefi, release)'
cargo build --release -p bareswap-uefi --target x86_64-unknown-uefi `
    --manifest-path (Join-Path $RepoRoot 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

$EfiPath = Join-Path $RepoRoot 'target\x86_64-unknown-uefi\release\bareswap-uefi.efi'
if (-not (Test-Path $EfiPath)) { throw "built EFI not found at $EfiPath" }

# 2) Build the ESP image tool (standalone rustc, host target).
$MkespSrc = Join-Path $PSScriptRoot 'mkesp.rs'
$MkespExe = Join-Path $WorkDir 'mkesp.exe'
$NeedsMkespBuild = $Rebuild -or -not (Test-Path $MkespExe) -or (
    (Get-Item $MkespSrc).LastWriteTimeUtc -gt (Get-Item $MkespExe).LastWriteTimeUtc
)
if ($NeedsMkespBuild) {
    Write-Host '==> building mkesp (ESP image tool)'
    rustc -O -o $MkespExe $MkespSrc
    if ($LASTEXITCODE -ne 0) { throw 'rustc mkesp.rs failed' }
}

# 3) Pack the app into a fresh ESP image. BOOT-02: the self-test demo only runs
# with an explicit opt-in in \EFI\BARESWAP\config.json.
$EspImg = Join-Path $WorkDir 'esp.img'
$ConfigPath = Join-Path $WorkDir 'config.json'
[System.IO.File]::WriteAllText($ConfigPath, '{"version":1,"protection":{"demo_mode":true}}',
    (New-Object System.Text.UTF8Encoding($false)))
Write-Host '==> packing ESP image'
& $MkespExe "--config=$ConfigPath" $EspImg $EfiPath
if ($LASTEXITCODE -ne 0) { throw 'mkesp failed' }

if (-not (Test-Path $OvmfCode)) {
    throw "OVMF firmware not found at $OvmfCode. See docs/prototype-stage1.md for download instructions."
}
if (-not (Test-Path $OvmfVars)) {
    throw "OVMF_VARS.fd not found at $OvmfVars. See docs/prototype-stage1.md."
}
. (Join-Path $PSScriptRoot 'pinned-hashes.ps1')
Assert-PinnedHash -Path $OvmfCode -TrustOnFirstUse:$TrustOnFirstUse
Assert-PinnedHash -Path $OvmfVars -TrustOnFirstUse:$TrustOnFirstUse

# 4) Fresh NVRAM copy every run => OVMF loads \EFI\BOOT\BOOTX64.EFI cleanly.
$Nvram = Join-Path $WorkDir 'OVMF_VARS.fd'
Copy-Item $OvmfVars $Nvram -Force

if ($Kvm) {
    function Convert-ToWslPath([string]$WinPath) {
        $full = (Resolve-Path $WinPath).Path
        $drive = $full.Substring(0, 1).ToLowerInvariant()
        $rest = $full.Substring(2).Replace('\', '/')
        return "/mnt/$drive$rest"
    }

    $WslCode = Convert-ToWslPath $OvmfCode
    $WslNvram = Convert-ToWslPath $Nvram
    $WslEsp = Convert-ToWslPath $EspImg
    foreach ($p in @($WslCode, $WslNvram, $WslEsp)) {
        # CI-03: these are single-quoted inside a shell command line.
        if ($p -match "[`'`"``$\r\n]") { throw "Unsupported character in path '$p' (CI-03)" }
    }
    $KvmCpu = if ($Cpu) { $Cpu } else { 'host' }
    if ($KvmCpu -notmatch '^[A-Za-z0-9_.,+=-]+$') {
        throw "Invalid -Cpu value '$KvmCpu' (CI-03)"
    }
    $DisplayFlag = if ($Gui) { '-serial mon:stdio' } else { '-nographic' }

    $QemuCmdLine = "qemu-system-x86_64 -enable-kvm -machine q35 -m 256M -cpu '$KvmCpu' " +
        "-drive if=pflash,format=raw,readonly=on,file='$WslCode' " +
        "-drive if=pflash,format=raw,file='$WslNvram' " +
        "-drive format=raw,file='$WslEsp' " +
        "-net none $DisplayFlag"

    $WslArgs = @()
    if ($WslDistro) { $WslArgs += @('-d', $WslDistro) }
    $WslArgs += @('--', 'sg', 'kvm', '-c', $QemuCmdLine)

    Write-Host '==> booting QEMU via WSL2 /dev/kvm (Ctrl-A then X to quit)'
    & wsl @WslArgs
    exit $LASTEXITCODE
}

# 5) Windows native QEMU (TCG).
$QemuCmd = Get-Command qemu-system-x86_64 -ErrorAction SilentlyContinue
$QemuExe = if ($QemuCmd) {
    $QemuCmd.Source
} else {
    @(
        'C:\Program Files\qemu\qemu-system-x86_64.exe',
        (Join-Path $env:LOCALAPPDATA 'Programs\qemu\qemu-system-x86_64.exe')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $QemuExe) {
    throw @'
qemu-system-x86_64 not found on PATH or standard install locations.
Install QEMU (`winget install SoftwareFreedomConservancy.QEMU`) and retry.
'@
}

$QemuArgs = @(
    '-machine', 'q35',
    '-m', '256M'
)
if ($Cpu) {
    $QemuArgs += @('-cpu', $Cpu)
}
$QemuArgs += @(
    '-drive', "if=pflash,format=raw,readonly=on,file=$OvmfCode",
    '-drive', "if=pflash,format=raw,file=$Nvram",
    '-drive', "format=raw,file=$EspImg",
    '-net', 'none'
)
if ($Gui) {
    $QemuArgs += @('-serial', 'mon:stdio')
} else {
    $QemuArgs += @('-nographic')
}

Write-Host '==> booting QEMU (Ctrl-A then X to quit; serial output on this console)'
& $QemuExe @QemuArgs

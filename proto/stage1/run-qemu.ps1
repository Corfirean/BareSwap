# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Stage-1 QEMU prototype: build bareswap-uefi, pack it into a FAT12 ESP
# image and boot it under OVMF with serial output on stdio.
#
# Prerequisites (see docs/prototype-stage1.md):
#   - qemu-system-x86_64 on PATH
#   - OVMF_CODE.fd and OVMF_VARS.fd in proto\stage1\ovmf\
#
# Usage:
#   .\proto\stage1\run-qemu.ps1          # build (incremental) + boot
#   .\proto\stage1\run-qemu.ps1 -Rebuild # force-rebuild the ESP tool

[CmdletBinding()]
param(
    [string]$OvmfCode = (Join-Path $PSScriptRoot 'ovmf\OVMF_CODE.fd'),
    [string]$OvmfVars = (Join-Path $PSScriptRoot 'ovmf\OVMF_VARS.fd'),
    [switch]$Rebuild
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
$MkespExe = Join-Path $WorkDir 'mkesp.exe'
if ($Rebuild -or -not (Test-Path $MkespExe)) {
    Write-Host '==> building mkesp (ESP image tool)'
    rustc -O -o $MkespExe (Join-Path $PSScriptRoot 'mkesp.rs')
    if ($LASTEXITCODE -ne 0) { throw 'rustc mkesp.rs failed' }
}

# 3) Pack the app into a fresh ESP image.
$EspImg = Join-Path $WorkDir 'esp.img'
Write-Host '==> packing ESP image'
& $MkespExe $EspImg $EfiPath
if ($LASTEXITCODE -ne 0) { throw 'mkesp failed' }

# 4) Check QEMU + OVMF availability.
$Qemu = Get-Command qemu-system-x86_64 -ErrorAction SilentlyContinue
if (-not $Qemu) {
    throw @'
qemu-system-x86_64 not found on PATH.
Install QEMU (e.g. `winget install qemu.qemu`) and retry.
'@
}
if (-not (Test-Path $OvmfCode)) {
    throw "OVMF firmware not found at $OvmfCode. See docs/prototype-stage1.md for download instructions."
}
if (-not (Test-Path $OvmfVars)) {
    throw "OVMF_VARS.fd not found at $OvmfVars. See docs/prototype-stage1.md."
}

# 5) Boot. Fresh NVRAM copy every run => OVMF falls back to removable
#    media boot and loads \EFI\BOOT\BOOTX64.EFI automatically.
$Nvram = Join-Path $WorkDir 'OVMF_VARS.fd'
Copy-Item $OvmfVars $Nvram -Force

Write-Host '==> booting QEMU (Ctrl-A then X to quit; serial output on this console)'
& qemu-system-x86_64 `
    -drive "if=pflash,format=raw,readonly=on,file=$OvmfCode" `
    -drive "if=pflash,format=raw,file=$Nvram" `
    -drive "format=raw,file=$EspImg" `
    -serial mon:stdio `
    -net none
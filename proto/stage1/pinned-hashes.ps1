# SPDX-License-Identifier: MIT OR Apache-2.0
# CI-03: SHA-256 pinning for externally obtained test inputs (OVMF firmware,
# Linux bzImage). Dot-source this file, then call Assert-PinnedHash.
#
# Each input is checked against a "SHA256SUMS" file next to it
# ("<hex>  <file name>" per line, like sha256sum output). A missing or
# mismatching entry stops the run. Pass -TrustOnFirstUse once to record the
# current hashes after you have verified the files yourself.

function Assert-PinnedHash {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [switch]$TrustOnFirstUse
    )
    $item = Get-Item -LiteralPath $Path
    $sums = Join-Path $item.DirectoryName 'SHA256SUMS'
    $actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $expected = $null
    if (Test-Path -LiteralPath $sums) {
        foreach ($line in Get-Content -LiteralPath $sums) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -eq $item.Name) {
                $expected = $Matches[1].ToLowerInvariant()
            }
        }
    }
    if ($null -eq $expected) {
        if ($TrustOnFirstUse) {
            Add-Content -LiteralPath $sums -Value "$actual  $($item.Name)" -Encoding ascii
            Write-Host "  pinned $($item.Name) = $actual (in $sums)"
            return
        }
        throw "No pinned SHA-256 for $($item.FullName) in $sums. Verify the file, then rerun with -TrustOnFirstUse to pin: $actual"
    }
    if ($expected -ne $actual) {
        throw "SHA-256 mismatch for $($item.FullName): expected $expected, got $actual"
    }
}

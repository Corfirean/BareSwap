# Stage 1 QEMU prototype

Run the BareSwap UEFI app under QEMU/OVMF and watch its serial output.

See [../../docs/prototype-stage1.md](../../docs/prototype-stage1.md) for
the full guide and prerequisites (OVMF firmware images).

## Quick start (Windows)

```powershell
# place OVMF_CODE.fd and OVMF_VARS.fd into proto\stage1\ovmf\
.\proto\stage1\run-qemu.ps1
```

## Layout

- `ovmf/` — OVMF firmware images (gitignored, download yourself).
- `work/` — generated disk images and NVRAM state (gitignored).
- `run-qemu.ps1` — build + image + boot script.
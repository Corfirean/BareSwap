/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * BareSwap Windows kernel/userspace ABI for `\\.\BareSwap`.
 *
 * Frame layouts match `crates/bareswap-protocol` (PROTOCOL_VERSION == 1) and
 * `drivers/linux/bareswap_uapi.h` byte-for-byte.
 */

#ifndef BARESWAP_WIN_UAPI_H
#define BARESWAP_WIN_UAPI_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
typedef UINT32 bareswap_u32;
typedef UINT64 bareswap_u64;
#else
#include <stdint.h>
#include <winioctl.h>
typedef uint32_t bareswap_u32;
typedef uint64_t bareswap_u64;
#endif

#define BARESWAP_DEVICE_NAME      L"\\Device\\BareSwap"
#define BARESWAP_SYMLINK_NAME     L"\\DosDevices\\BareSwap"
#define BARESWAP_USER_PATH        L"\\\\.\\BareSwap"

#define BARESWAP_MAGIC            0x42535750U /* "BSWP" */
#define BARESWAP_PROTOCOL_VERSION 1U

#define BARESWAP_CPUID_VENDOR     0x40000000U
#define BARESWAP_CPUID_INFO       0x40000001U
#define BARESWAP_VENDOR_EBX       0x65726142U /* "Bare" */
#define BARESWAP_VENDOR_ECX       0x70617753U /* "Swap" */
#define BARESWAP_VENDOR_EDX       0x00005648U /* "HV\0\0" */

/* DRV-01: require read+write access for hypercalls and read access for status. */
#define IOCTL_BARESWAP_CALL \
	CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_BARESWAP_STATUS \
	CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)

__declspec(align(64)) struct bareswap_shared_header {
	bareswap_u32 magic;
	bareswap_u32 version;
	bareswap_u32 flags;
	bareswap_u32 heartbeat_seq;
	bareswap_u32 active_slot;
	bareswap_u32 target_slot;
	bareswap_u64 last_heartbeat_ms;
	bareswap_u32 reserved[8];
};

__declspec(align(64)) struct bareswap_hv_request {
	bareswap_u32 magic;
	bareswap_u32 version;
	bareswap_u32 hypercall;
	bareswap_u32 target_os;
	bareswap_u32 flags;
	bareswap_u32 seq;
	bareswap_u32 reserved[10];
};

__declspec(align(64)) struct bareswap_hv_response {
	bareswap_u32 magic;
	bareswap_u32 version;
	bareswap_u32 status;
	bareswap_u32 active_os;
	bareswap_u32 seq;
	bareswap_u32 reserved[11];
};

struct bareswap_ioc_call {
	struct bareswap_hv_request req;
	struct bareswap_hv_response resp;
};

#ifdef C_ASSERT
C_ASSERT(sizeof(struct bareswap_shared_header) == 64);
C_ASSERT(sizeof(struct bareswap_hv_request) == 64);
C_ASSERT(sizeof(struct bareswap_hv_response) == 64);
C_ASSERT(sizeof(struct bareswap_ioc_call) == 128);
#endif

#endif /* BARESWAP_WIN_UAPI_H */

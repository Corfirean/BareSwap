/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * BareSwap kernel/userspace ABI for `/dev/bareswap`.
 *
 * Layout is frozen to match `crates/bareswap-protocol` (PROTOCOL_VERSION == 1):
 *   - 64-byte cache-line-aligned SharedHeader  at SharedPage + 0x00
 *   - 64-byte cache-line-aligned HvRequest     at SharedPage + 0x40
 *   - 64-byte cache-line-aligned HvResponse    at SharedPage + 0x80
 */

#ifndef BARESWAP_UAPI_H
#define BARESWAP_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#ifdef __linux__
#include <sys/ioctl.h>
#endif
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#define BARESWAP_MAGIC            0x42535750U /* "BSWP" */
#define BARESWAP_PROTOCOL_VERSION 1U
#define BARESWAP_FRAME_SIZE       64U
#define BARESWAP_SLOT_NONE        0U

/* Hypervisor CPUID discovery leaves */
#define BARESWAP_CPUID_VENDOR     0x40000000U
#define BARESWAP_CPUID_INFO       0x40000001U
#define BARESWAP_VENDOR_EBX       0x65726142U /* "Bare" */
#define BARESWAP_VENDOR_ECX       0x70617753U /* "Swap" */
#define BARESWAP_VENDOR_EDX       0x00005648U /* "HV\0\0" */

/* Hypercall IDs */
#define BARESWAP_HC_NOP           0U
#define BARESWAP_HC_HEARTBEAT     1U
#define BARESWAP_HC_REQUEST_SWAP  2U
#define BARESWAP_HC_QUERY_STATUS  3U
#define BARESWAP_HC_FREEZE        4U
#define BARESWAP_HC_THAW          5U
#define BARESWAP_HC_ROLLBACK      6U
#define BARESWAP_HC_LOG           7U
#define BARESWAP_HC_READ_LOG      8U

/* Status codes (HvStatus — matches crates/bareswap-protocol/src/status.rs) */
#define BARESWAP_STATUS_OK                0U
#define BARESWAP_STATUS_NOT_SUPPORTED     1U
#define BARESWAP_STATUS_BUSY              2U
#define BARESWAP_STATUS_BAD_TARGET        3U
#define BARESWAP_STATUS_PROTOCOL_MISMATCH 4U
#define BARESWAP_STATUS_WATCHDOG_EXPIRED  5U
#define BARESWAP_STATUS_INTERNAL_ERROR    6U
#define BARESWAP_STATUS_NO_SWAP_REQUESTED 7U

struct bareswap_shared_header {
	__u32 magic;
	__u32 version;
	__u32 flags;
	__u32 heartbeat_seq;
	__u32 active_slot;
	__u32 target_slot;
	__u64 last_heartbeat_ms;
	__u32 reserved[8];
} __attribute__((aligned(64)));

struct bareswap_hv_request {
	__u32 magic;
	__u32 version;
	__u32 hypercall;
	__u32 target_os;
	__u32 flags;
	__u32 seq;
	__u32 reserved[10];
} __attribute__((aligned(64)));

struct bareswap_hv_response {
	__u32 magic;
	__u32 version;
	__u32 status;
	__u32 active_os;
	__u32 seq;
	__u32 reserved[11];
} __attribute__((aligned(64)));

struct bareswap_ioc_call {
	struct bareswap_hv_request req;
	struct bareswap_hv_response resp;
};

#define BARESWAP_IOC_MAGIC 'B'
#if defined(__KERNEL__) || defined(__linux__)
#define BARESWAP_IOC_CALL   _IOWR(BARESWAP_IOC_MAGIC, 1, struct bareswap_ioc_call)
#define BARESWAP_IOC_STATUS _IOR(BARESWAP_IOC_MAGIC, 2, struct bareswap_shared_header)
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct bareswap_shared_header) == 64, "SharedHeader must be 64B");
_Static_assert(sizeof(struct bareswap_hv_request) == 64, "HvRequest must be 64B");
_Static_assert(sizeof(struct bareswap_hv_response) == 64, "HvResponse must be 64B");
_Static_assert(sizeof(struct bareswap_ioc_call) == 128, "ioc_call must be 128B");
#endif

#endif /* BARESWAP_UAPI_H */

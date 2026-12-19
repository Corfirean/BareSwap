/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Userspace ABI & offset verification test for `drivers/linux/bareswap_uapi.h`.
 * Verifies exact byte-for-byte parity with `crates/bareswap-protocol`.
 */

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "bareswap_uapi.h"

int main(void)
{
	assert(sizeof(struct bareswap_shared_header) == 64);
	assert(sizeof(struct bareswap_hv_request) == 64);
	assert(sizeof(struct bareswap_hv_response) == 64);
	assert(sizeof(struct bareswap_ioc_call) == 128);

	/* SharedHeader field offsets (matches crates/bareswap-protocol/src/shared.rs) */
	assert(offsetof(struct bareswap_shared_header, magic) == 0);
	assert(offsetof(struct bareswap_shared_header, version) == 4);
	assert(offsetof(struct bareswap_shared_header, flags) == 8);
	assert(offsetof(struct bareswap_shared_header, heartbeat_seq) == 12);
	assert(offsetof(struct bareswap_shared_header, active_slot) == 16);
	assert(offsetof(struct bareswap_shared_header, target_slot) == 20);
	assert(offsetof(struct bareswap_shared_header, last_heartbeat_ms) == 24);

	/* HvRequest field offsets */
	assert(offsetof(struct bareswap_hv_request, magic) == 0);
	assert(offsetof(struct bareswap_hv_request, version) == 4);
	assert(offsetof(struct bareswap_hv_request, hypercall) == 8);
	assert(offsetof(struct bareswap_hv_request, target_os) == 12);
	assert(offsetof(struct bareswap_hv_request, flags) == 16);
	assert(offsetof(struct bareswap_hv_request, seq) == 20);

	/* HvResponse field offsets */
	assert(offsetof(struct bareswap_hv_response, magic) == 0);
	assert(offsetof(struct bareswap_hv_response, version) == 4);
	assert(offsetof(struct bareswap_hv_response, status) == 8);
	assert(offsetof(struct bareswap_hv_response, active_os) == 12);
	assert(offsetof(struct bareswap_hv_response, seq) == 16);

	/* Vendor string parity */
	assert(BARESWAP_MAGIC == 0x42535750U);
	assert(BARESWAP_VENDOR_EBX == 0x65726142U);
	assert(BARESWAP_VENDOR_ECX == 0x70617753U);
	assert(BARESWAP_VENDOR_EDX == 0x00005648U);

	printf("PASS: bareswap_uapi.h ABI matches crates/bareswap-protocol byte-for-byte!\n");
	return 0;
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * BareSwap Windows WDM mailbox driver (`\\.\BareSwap`).
 *
 * Discovers the BareSwap AMD-V hypervisor via CPUID leaves `0x4000_0000`
 * ("BareSwapHV\0\0") and `0x4000_0001` (protocol version, slot id, and
 * 4 KiB SharedPage physical address), maps the SharedPage via `MmMapIoSpace`,
 * and services `IOCTL_BARESWAP_CALL` and `IOCTL_BARESWAP_STATUS` from
 * `bareswap-agent`.
 */

#include <ntddk.h>
#include <wdmsec.h>
#include <intrin.h>

#include "bareswap_win_uapi.h"

#define SHARED_OFF_HEADER   0x00U
#define SHARED_OFF_REQUEST  0x40U
#define SHARED_OFF_RESPONSE 0x80U

extern void bareswap_vmmcall(void);

typedef struct _BARESWAP_DEV_EXT {
	FAST_MUTEX Lock;
	PVOID SharedVa;
	PHYSICAL_ADDRESS SharedPa;
	ULONG SlotId;
} BARESWAP_DEV_EXT, *PBARESWAP_DEV_EXT;

static DRIVER_UNLOAD BareswapUnload;
static DRIVER_DISPATCH BareswapCreateClose;
static DRIVER_DISPATCH BareswapDeviceControl;

static NTSTATUS BareswapCreateClose(
	_In_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);
	Irp->IoStatus.Status = STATUS_SUCCESS;
	Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

static NTSTATUS BareswapDeviceControl(
	_In_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp)
{
	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);
	PBARESWAP_DEV_EXT ext = (PBARESWAP_DEV_EXT)DeviceObject->DeviceExtension;
	PVOID sysBuf = Irp->AssociatedIrp.SystemBuffer;
	ULONG inLen = irpSp->Parameters.DeviceIoControl.InputBufferLength;
	ULONG outLen = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
	NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
	ULONG_PTR info = 0;

	if (!ext->SharedVa) {
		status = STATUS_DEVICE_NOT_READY;
		goto complete;
	}

	switch (irpSp->Parameters.DeviceIoControl.IoControlCode) {
	case IOCTL_BARESWAP_STATUS:
		if (outLen < sizeof(struct bareswap_shared_header) || !sysBuf) {
			status = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		ExAcquireFastMutex(&ext->Lock);
		KeMemoryBarrier();
		RtlCopyMemory(
			sysBuf,
			(PUCHAR)ext->SharedVa + SHARED_OFF_HEADER,
			sizeof(struct bareswap_shared_header));
		ExReleaseFastMutex(&ext->Lock);
		status = STATUS_SUCCESS;
		info = sizeof(struct bareswap_shared_header);
		break;

	case IOCTL_BARESWAP_CALL: {
		struct bareswap_ioc_call *call = (struct bareswap_ioc_call *)sysBuf;
		int i;
		BOOLEAN badReserved = FALSE;
		if (inLen < sizeof(struct bareswap_hv_request) ||
		    outLen < sizeof(struct bareswap_ioc_call) || !call) {
			status = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		/* DRV-02: validate hypercall id and zeroed reserved words. */
		for (i = 0; i < 10; i++) {
			if (call->req.reserved[i] != 0) {
				badReserved = TRUE;
				break;
			}
		}
		if (call->req.magic != BARESWAP_MAGIC ||
		    call->req.version != BARESWAP_PROTOCOL_VERSION ||
		    call->req.hypercall > 8U ||
		    badReserved) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}

		ExAcquireFastMutex(&ext->Lock);
		RtlCopyMemory(
			(PUCHAR)ext->SharedVa + SHARED_OFF_REQUEST,
			&call->req,
			sizeof(call->req));
		KeMemoryBarrier();
		bareswap_vmmcall();
		KeMemoryBarrier();
		RtlCopyMemory(
			&call->resp,
			(PUCHAR)ext->SharedVa + SHARED_OFF_RESPONSE,
			sizeof(call->resp));
		ExReleaseFastMutex(&ext->Lock);

		if (call->resp.magic != BARESWAP_MAGIC ||
		    call->resp.version != BARESWAP_PROTOCOL_VERSION ||
		    call->resp.seq != call->req.seq) {
			status = STATUS_DEVICE_PROTOCOL_ERROR;
			break;
		}

		status = STATUS_SUCCESS;
		info = sizeof(struct bareswap_ioc_call);
		break;
	}

	default:
		status = STATUS_INVALID_DEVICE_REQUEST;
		break;
	}

complete:
	Irp->IoStatus.Status = status;
	Irp->IoStatus.Information = info;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);
	return status;
}

static VOID BareswapUnload(_In_ PDRIVER_OBJECT DriverObject)
{
	UNICODE_STRING symLink;
	PDEVICE_OBJECT devObj = DriverObject->DeviceObject;

	RtlInitUnicodeString(&symLink, BARESWAP_SYMLINK_NAME);
	IoDeleteSymbolicLink(&symLink);

	if (devObj) {
		PBARESWAP_DEV_EXT ext = (PBARESWAP_DEV_EXT)devObj->DeviceExtension;
		if (ext->SharedVa) {
			MmUnmapIoSpace(ext->SharedVa, PAGE_SIZE);
			ext->SharedVa = NULL;
		}
		IoDeleteDevice(devObj);
	}
}

NTSTATUS DriverEntry(
	_In_ PDRIVER_OBJECT DriverObject,
	_In_ PUNICODE_STRING RegistryPath)
{
	int regs[4] = { 0 };
	PHYSICAL_ADDRESS sharedPa;
	PVOID sharedVa;
	UNICODE_STRING devName, symLink;
	PDEVICE_OBJECT devObj = NULL;
	PBARESWAP_DEV_EXT ext;
	NTSTATUS status;

	UNREFERENCED_PARAMETER(RegistryPath);

	__cpuid(regs, (int)BARESWAP_CPUID_VENDOR);
	if ((UINT32)regs[1] != BARESWAP_VENDOR_EBX ||
	    (UINT32)regs[2] != BARESWAP_VENDOR_ECX ||
	    (UINT32)regs[3] != BARESWAP_VENDOR_EDX ||
	    (UINT32)regs[0] < BARESWAP_CPUID_INFO) {
		return STATUS_DEVICE_DOES_NOT_EXIST;
	}

	__cpuid(regs, (int)BARESWAP_CPUID_INFO);
	if ((UINT32)regs[0] != BARESWAP_PROTOCOL_VERSION) {
		return STATUS_REVISION_MISMATCH;
	}

	sharedPa.QuadPart = ((LONGLONG)(UINT32)regs[3] << 32) | (LONGLONG)(UINT32)regs[2];
	if (sharedPa.QuadPart == 0 || (sharedPa.QuadPart & (PAGE_SIZE - 1)) != 0) {
		return STATUS_INVALID_PARAMETER;
	}

	sharedVa = MmMapIoSpace(sharedPa, PAGE_SIZE, MmCached);
	if (!sharedVa) {
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	/* DRV-01: restrict device access to SYSTEM and built-in Administrators only. */
	static const GUID BARESWAP_DEV_CLASS_GUID =
		{ 0x8b4a1e20, 0x7c3f, 0x4d9a, { 0x9e, 0x11, 0x52, 0x41, 0x53, 0x57, 0x41, 0x50 } };
	DECLARE_CONST_UNICODE_STRING(sddlAdminOnly, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

	RtlInitUnicodeString(&devName, BARESWAP_DEVICE_NAME);
	status = IoCreateDeviceSecure(
		DriverObject,
		sizeof(BARESWAP_DEV_EXT),
		&devName,
		FILE_DEVICE_UNKNOWN,
		FILE_DEVICE_SECURE_OPEN,
		FALSE,
		&sddlAdminOnly,
		&BARESWAP_DEV_CLASS_GUID,
		&devObj);
	if (!NT_SUCCESS(status)) {
		MmUnmapIoSpace(sharedVa, PAGE_SIZE);
		return status;
	}

	ext = (PBARESWAP_DEV_EXT)devObj->DeviceExtension;
	ExInitializeFastMutex(&ext->Lock);
	ext->SharedVa = sharedVa;
	ext->SharedPa = sharedPa;
	ext->SlotId = (ULONG)regs[1];

	RtlInitUnicodeString(&symLink, BARESWAP_SYMLINK_NAME);
	status = IoCreateSymbolicLink(&symLink, &devName);
	if (!NT_SUCCESS(status)) {
		MmUnmapIoSpace(sharedVa, PAGE_SIZE);
		IoDeleteDevice(devObj);
		return status;
	}

	DriverObject->MajorFunction[IRP_MJ_CREATE] = BareswapCreateClose;
	DriverObject->MajorFunction[IRP_MJ_CLOSE] = BareswapCreateClose;
	DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = BareswapDeviceControl;
	DriverObject->DriverUnload = BareswapUnload;

	devObj->Flags |= DO_BUFFERED_IO;
	devObj->Flags &= ~DO_DEVICE_INITIALIZING;
	return STATUS_SUCCESS;
}

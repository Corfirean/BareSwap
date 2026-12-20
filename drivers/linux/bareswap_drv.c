// SPDX-License-Identifier: MIT OR Apache-2.0
/*
 * BareSwap Linux kernel mailbox driver (`/dev/bareswap`).
 *
 * Discovers the BareSwap AMD-V hypervisor via CPUID leaves `0x4000_0000`
 * ("BareSwapHV\0\0") and `0x4000_0001` (protocol version, slot id, and
 * 4 KiB SharedPage physical address), maps the SharedPage, and exposes
 * atomic `BARESWAP_IOC_CALL` / `BARESWAP_IOC_STATUS` ioctls to `bareswap-agent`.
 */

#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <asm/cpuid.h>

#include "bareswap_uapi.h"

#define SHARED_OFF_HEADER   0x00U
#define SHARED_OFF_REQUEST  0x40U
#define SHARED_OFF_RESPONSE 0x80U

static DEFINE_MUTEX(bareswap_lock);
static void *bareswap_shared_va;
static phys_addr_t bareswap_shared_pa;
static u32 bareswap_slot_id;

static inline void bareswap_vmmcall(void)
{
	/* AMD-V hypercall instruction (VMEXIT_VMMCALL = 0x81). */
	asm volatile("vmmcall" ::: "memory");
}

static long bareswap_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	if (!bareswap_shared_va)
		return -ENODEV;

	switch (cmd) {
	case BARESWAP_IOC_STATUS: {
		struct bareswap_shared_header hdr;

		mutex_lock(&bareswap_lock);
		rmb();
		memcpy(&hdr, (u8 *)bareswap_shared_va + SHARED_OFF_HEADER, sizeof(hdr));
		mutex_unlock(&bareswap_lock);

		if (copy_to_user(uarg, &hdr, sizeof(hdr)))
			return -EFAULT;
		return 0;
	}
	case BARESWAP_IOC_CALL: {
		struct bareswap_ioc_call call;
		int i;

		if (copy_from_user(&call.req, uarg, sizeof(call.req)))
			return -EFAULT;
		if (call.req.magic != BARESWAP_MAGIC ||
		    call.req.version != BARESWAP_PROTOCOL_VERSION ||
		    call.req.hypercall > BARESWAP_HC_READ_LOG)
			return -EINVAL;
		/* DRV-02: require zeroed reserved fields. */
		for (i = 0; i < 10; i++) {
			if (call.req.reserved[i] != 0)
				return -EINVAL;
		}
		/* DRV-02: require CAP_SYS_ADMIN for privileged state-changing hypercalls. */
		if ((call.req.hypercall == BARESWAP_HC_REQUEST_SWAP ||
		     call.req.hypercall == BARESWAP_HC_FREEZE ||
		     call.req.hypercall == BARESWAP_HC_THAW ||
		     call.req.hypercall == BARESWAP_HC_ROLLBACK) &&
		    !capable(CAP_SYS_ADMIN))
			return -EPERM;

		mutex_lock(&bareswap_lock);
		memcpy((u8 *)bareswap_shared_va + SHARED_OFF_REQUEST,
		       &call.req, sizeof(call.req));
		wmb();
		bareswap_vmmcall();
		rmb();
		memcpy(&call.resp, (u8 *)bareswap_shared_va + SHARED_OFF_RESPONSE,
		       sizeof(call.resp));
		mutex_unlock(&bareswap_lock);

		/* DRV-02: verify hypervisor response framing. */
		if (call.resp.magic != BARESWAP_MAGIC ||
		    call.resp.version != BARESWAP_PROTOCOL_VERSION ||
		    call.resp.seq != call.req.seq)
			return -EIO;

		if (copy_to_user(uarg, &call, sizeof(call)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static int bareswap_open(struct inode *inode, struct file *filp)
{
	return nonseekable_open(inode, filp);
}

static const struct file_operations bareswap_fops = {
	.owner          = THIS_MODULE,
	.open           = bareswap_open,
	.llseek         = noop_llseek,
	.unlocked_ioctl = bareswap_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
};

static struct miscdevice bareswap_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "bareswap",
	.fops  = &bareswap_fops,
	.mode  = 0660,
};

static int __init bareswap_init(void)
{
	unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
	int ret;

	cpuid(BARESWAP_CPUID_VENDOR, &eax, &ebx, &ecx, &edx);
	if (ebx != BARESWAP_VENDOR_EBX ||
	    ecx != BARESWAP_VENDOR_ECX ||
	    edx != BARESWAP_VENDOR_EDX ||
	    eax < BARESWAP_CPUID_INFO) {
		pr_info("bareswap: hypervisor not detected via CPUID 0x40000000\n");
		return -ENODEV;
	}

	cpuid(BARESWAP_CPUID_INFO, &eax, &ebx, &ecx, &edx);
	if (eax != BARESWAP_PROTOCOL_VERSION) {
		pr_err("bareswap: unsupported protocol version %u (expected %u)\n",
		       eax, BARESWAP_PROTOCOL_VERSION);
		return -EPROTONOSUPPORT;
	}

	bareswap_slot_id = ebx;
	bareswap_shared_pa = ((phys_addr_t)edx << 32) | (phys_addr_t)ecx;
	if (!bareswap_shared_pa || (bareswap_shared_pa & (PAGE_SIZE - 1))) {
		pr_err("bareswap: invalid SharedPage PA 0x%llx\n",
		       (unsigned long long)bareswap_shared_pa);
		return -EINVAL;
	}

	bareswap_shared_va = memremap(bareswap_shared_pa, PAGE_SIZE, MEMREMAP_WB);
	if (!bareswap_shared_va) {
		pr_err("bareswap: memremap(0x%llx) failed\n",
		       (unsigned long long)bareswap_shared_pa);
		return -ENOMEM;
	}

	ret = misc_register(&bareswap_miscdev);
	if (ret) {
		memunmap(bareswap_shared_va);
		bareswap_shared_va = NULL;
		return ret;
	}

	pr_info("bareswap: /dev/bareswap ready (slot=%u, shared_pa=0x%llx)\n",
		bareswap_slot_id, (unsigned long long)bareswap_shared_pa);
	return 0;
}

static void __exit bareswap_exit(void)
{
	misc_deregister(&bareswap_miscdev);
	if (bareswap_shared_va) {
		memunmap(bareswap_shared_va);
		bareswap_shared_va = NULL;
	}
	pr_info("bareswap: /dev/bareswap unloaded\n");
}

module_init(bareswap_init);
module_exit(bareswap_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("BareSwap Project");
MODULE_DESCRIPTION("BareSwap AMD-V SharedPage mailbox driver");
MODULE_VERSION("0.1.0");

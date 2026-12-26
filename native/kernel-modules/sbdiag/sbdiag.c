// SPDX-License-Identifier: GPL-2.0
/*
 * Diagnostic kernel-module loader and ABI compatibility probe.
 *
 * Used by Standalone Base storage research tooling to verify that a module
 * can load on the Radio kernel before considering storage module support.
 * Registers no devices, touches no storage and is not a runtime service.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

/**
 * @brief Module init hook; logs that the diagnostic module loaded.
 *
 * Registers nothing and touches no hardware; loading successfully is the
 * whole ABI probe.
 *
 * @return Always 0.
 */
static int __init sbdiag_init(void)
{
	printk(KERN_INFO "sbdiag: loaded (diagnostic only)\n");
	return 0;
}

/**
 * @brief Module exit hook; logs that the diagnostic module unloaded.
 */
static void __exit sbdiag_exit(void)
{
	printk(KERN_INFO "sbdiag: unloaded\n");
}

module_init(sbdiag_init);
module_exit(sbdiag_exit);

MODULE_DESCRIPTION("Squeezebox Radio kernel-module ABI probe");
MODULE_AUTHOR("SBStandaloneBase");
MODULE_LICENSE("GPL");

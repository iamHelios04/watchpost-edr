// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/module.h>

/* Lifecycle stimulus. No callbacks, device nodes, or kernel state changes
 * beyond registration of the module itself.
 */
static int __init helios_lab_lifecycle_init(void)
{
	return 0;
}

static void __exit helios_lab_lifecycle_exit(void)
{
}

module_init(helios_lab_lifecycle_init);
module_exit(helios_lab_lifecycle_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("HELIOS disposable VM module lifecycle test");

#include <scheme.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/string.h>
#include <asm/uaccess.h>
#include <linux/version.h>
#include <linux/device.h>
#include <linux/time.h>
#include <linux/sched.h>
#include <linux/delay.h>

#include "include/fw_mod.h"
#include "common/net/fwPortList.h"
#include "common/net/fwIpList.h"
#include "protection/mod_protect.h"

#include "globals.h"
#include "init.h"
#include "filter.h"
#include "utils/debug.h"

static int __init ipfw_init(void)
{
	int retval = -1;
	DEBUG_MSG(HTTC_TSB_DEBUG,"[*] enter ht-net-filter.\n");
	retval = filterSystemInit();
	return retval;
}

static void __exit ipfw_exit(void)
{
	if(check_module_protect_status(module_name(THIS_MODULE)) == 0){
		return ;
	}
	filterSystemDestroy();
	DEBUG_MSG(HTTC_TSB_DEBUG,"[*] exit ht-net-filter.\n");
	return;
}

module_init(ipfw_init);
module_exit(ipfw_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("ht-tech");
MODULE_DESCRIPTION("ip-port-filter");
MODULE_VERSION("0.99");
MODULE_ALIAS("ip-port firewall");

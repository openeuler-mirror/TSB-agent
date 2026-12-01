#include <scheme.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/string.h>
#include <asm/uaccess.h>
#include <linux/netdevice.h>
#include <linux/netfilter_ipv4.h>	// ip4 netfilter,ipv6则需引入相应 linux/netfilter_ipv6.h
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 10)
#include <linux/interrupt.h>
#endif	/*  */

#include "include/net/ethernet.h"
#include "include/net/ip_hdr.h"
#include "include/net/udp_hdr.h"
#include "include/net/tcp_hdr.h"
#include "common/net/fwPortList.h"
#include "common/net/fwIpList.h"
#include "protection/mod_protect.h"

#include "globals.h"
#include "filter.h"
#include "init.h"
#include "utils/debug.h"

// -------------------------------------------------------------------------------- 
FW_IP_TABLE g_ipWhiteTable;
FW_IP_TABLE g_ipBlackTable;
FW_PORT_TABLE g_portTable;
int filterSystemInit(void)
{
	int retval = 0;
	fwIpTableInit(&g_ipWhiteTable);	//白名单
	fwIpTableInit(&g_ipBlackTable);	// 黑名单
	fwPortTableInit(&g_portTable);	// 端口
	globalModuleInit();
	retval = filterModuleInit();	// 初始化NETFILTER
	if (retval)

	{
		DEBUG_MSG(HTTC_TSB_INFO,"register hook failed\n");
		return -1;
	}

	retval = httc_protect_module_on(module_name(THIS_MODULE));
	if(retval != 0)
	{
		DEBUG_MSG(HTTC_TSB_INFO,"[%s]register protect module[%s] error!\n",__func__, module_name(THIS_MODULE));
	}
	return retval;
}

void filterSystemDestroy(void)
{
	filterModuleDestroy();
	fwIpTableDestroy(&g_ipWhiteTable);
	fwIpTableDestroy(&g_ipBlackTable);
	fwPortTableDestroy(&g_portTable);
	globalModuleDestroy();
	return;
}

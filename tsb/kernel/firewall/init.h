#ifndef __INIT_H__
#define __INIT_H__
#include "include/fw_mod.h"
#include "common/net/fwPortList.h"
#include "common/net/fwIpList.h"

extern FW_IP_TABLE g_ipWhiteTable;
extern FW_IP_TABLE g_ipBlackTable;
extern FW_PORT_TABLE g_portTable;
void filterSystemDestroy(void);
int filterSystemInit(void);

#endif	/*  */

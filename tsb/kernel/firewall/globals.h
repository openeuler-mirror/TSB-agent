#ifndef __GLOBALS_H__
#define __GLOBALS_H__
#include "include/precompile.h"
#include "common/net/fwIpList.h"
#include "common/net/fwPortList.h"

#define NET_CONF_BLACK_FLAGS  0x00000001
#define NET_CONF_PORT_FLAGS   0x00000002
#define NET_CONF_TCP_FLAGS    0x00000004
#define NET_CONF_UDP_FLAGS    0x00000008

typedef struct __GLOBALS 
{
	atomic_t bMainSwitch;
	atomic_t bFilterEnabled;
	atomic_t bHoldBack;
	atomic_t bStudyFlag;
} GLOBALS;

extern FW_IP_TABLE g_ipWhiteTable;
extern FW_IP_TABLE g_ipBlackTable;
extern FW_PORT_TABLE g_portTable;

extern GLOBALS g_globals;
extern void globalModuleInit(void);
extern void globalModuleDestroy(void);
extern void setFilterEnabled(BOOLEAN bEnable);
extern void setHoldBack(BOOLEAN bHoldBack);
extern int setStudyEnabled(BOOLEAN bEnable);

typedef struct __ip_config
{
	unsigned int id;        /* 用户配置ID */
	unsigned int from;      /* 用户开始端口或IP */
	unsigned int to;        /* 用户结束端口或IP */
	unsigned int status;    /* 0bit--黑白名单标记位; 1bit--端口策略; 2bit--TCP标记; 3bit--UDP标记 */
}__attribute__((packed)) ip_config;

typedef struct __network_config
{
	unsigned int reserve1;
	unsigned int reserve2;
	unsigned int port_sw;      /* 网络过滤开关 0--关闭 1--打开 */
	unsigned int total_num;     /* 端口配置策略数量 */
	ip_config item[0];
}__attribute__((packed)) network_config;

#define IS_FW_ENABLED() (0 != atomic_read(&g_globals.bFilterEnabled))
#define IS_FW_HOLDBACK() (0 != atomic_read(&g_globals.bHoldBack))

#define NETWORK_CONFIG_PATH "/usr/local/httcsec/conf/network_config.data"

int ioctl_clear_network_config(unsigned long param, struct file *filp);
int ioctl_reload_network_config(unsigned long param, struct file *filp);
#endif	/*  */

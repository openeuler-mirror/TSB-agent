#ifndef __FW_MOD_H__
#define __FW_MOD_H__
#include "./net/inet_protocol.h"
#include "audit_fmt.h"



#define FILE_DEVICE_IPFILTER  0x00654322



#define DRVFLTIP_IOCTL_INDEX  0x848

#ifndef WIN32
#define FILE_ANY_ACCESS (1)
#define FILE_WRITE_ACCESS (2)
#ifndef CTL_CODE
#define CTL_CODE(a, b, c, d)   (((a) << 16) | (unsigned int )(b))
#endif				/*  */
#endif				/*  */

//
// The MONO device driver IOCTLs
//
#define XIPFILTER_START_IP_HOOK CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX,METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_STOP_IP_HOOK CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX+1, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_ADD_FILTER CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX+2, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define XIPFILTER_CLEAR_FILTER CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX+3, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_SET_HOLDBACK CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX+4, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_UNSET_HOLDBACK CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX+5, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_SET_NIC_INFO CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 10, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_SET_PORT_FILTER_LIST CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 11, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_SET_IP_BLACKLIST CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 12, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_SET_IP_WHITELIST CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 13, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_READ_AUDIT CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 14, METHOD_OUT_DIRECT, FILE_ANY_ACCESS)

#define XIPFILTER_SET_STUDY_FLAG CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 25, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define XIPFILTER_CLEAR_STUDY_FLAG CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 26, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define XIPFILTER_GET_STUDY_FLAG CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 27, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define XIPFILTER_RELOAD_RULES CTL_CODE(FILE_DEVICE_IPFILTER, DRVFLTIP_IOCTL_INDEX + 28, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(1)
typedef struct __IP_FW_PORT {
	unsigned char isTcp;
	unsigned short port;	// -- network byte-order;
} __attribute__ ((packed)) IP_FW_PORT;
typedef struct __NIC_INFO {
	unsigned int iindex;
	unsigned int bHoldback;
} __attribute__ ((packed)) NIC_INFO;
typedef struct __PORT_RANGE {
	unsigned int id;

	// -- host byte order 
	unsigned short from;
	unsigned short to;
	unsigned char tcpFlag;
	unsigned char udpFlag;
	unsigned char bAllow;	// -- 1:means allow
} __attribute__ ((packed)) PORT_RANGE;
typedef struct __IP_RANGE {
	unsigned int id;

	// -- host byte order 
	unsigned int from;
	unsigned int to;
} __attribute__ ((packed)) IP_RANGE;

// -- ruleType:
#define __POLICY_TYPE_IP_WIHTELIST   (0x023)
#define __POLICY_TYPE_IP_BLACKLIST   (0x024)
#define __POLICY_TYPE_PORT_WHITELIST (0x026)
#define __POLICY_TYPE_PORT_BLACKLIST (0x027)
#define __POLICY_TYPE_PORT_NETEVENT  (0x028)

#define __FW_ACTION_DENIED (1)
#define __FW_ACTION_PASS (2)
#define __FW_ACTION_STUDY (3)
#define __FW_ACTION_EVENT (4)	//网络事件，用于态势感知

#define __FW_DIRECTION_IN (0)
#define __FW_DIRECTION_OUT (1)

typedef struct __net_audit_data
{
	unsigned int srcIp;          /* 源IP */
	unsigned int destIp;         /* 目标IP */
	unsigned short srcPort;      /* 源端口 */
	unsigned short destPort;     /* 目标端口 */
	unsigned char protocol;      /* 引用<linux/in.h>中的枚举定义 */
	char action;                 /*  审计结果1: denied, 2: pass */
	char direction;              /* 方向1: out,  0: in  */
}__attribute__((packed))  net_audit_data;

#pragma pack()

#endif				/*  */

#ifndef __FWPORTLIST_H__
#define __FWPORTLIST_H__

#include "../../include/misc/list_head.h"
#include "../../include/fw_mod.h"

#include "../../common/xobject.h"
typedef struct __FW_PORT_TABLE 
{
	rwlock_t lock;
	LIST_HEAD portList;
} FW_PORT_TABLE;

typedef struct __PORT_RANGE_RULE 
{
	XOBJECT objHdr;
	LIST_HEAD head;
	unsigned int ruleId;
	// -- host byte order 
	unsigned int from;
	unsigned int to;
	unsigned char tcpFlag;
	unsigned char udpFlag;
	char bAllow;
} PORT_RANGE_RULE;

void fwPortTableDestroy(FW_PORT_TABLE * table);
int fwPortTableInit(FW_PORT_TABLE * table);
PORT_RANGE_RULE *createPortRangeRule(void);
PORT_RANGE_RULE *fwPortTableCheck(FW_PORT_TABLE * table, unsigned short port, int isTcp);	// -- port -> network-byte-order
int fwPortTableSetRules(FW_PORT_TABLE * table, PORT_RANGE * ranges, int count);
int fwPortTableClear(FW_PORT_TABLE * table);

#endif				/*  */

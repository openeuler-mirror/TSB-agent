#ifndef __FWIPLIST_H__
#define __FWIPLIST_H__

#include "../../include/misc/list_head.h"
#include "../../include/fw_mod.h"
#include "../../common/xobject.h"
typedef struct __FW_RULE_TABLE 
{
	XOBJECT objHdr;
	LIST_HEAD ipList;
} FW_RULE_TABLE;

typedef struct __FW_IP_TABLE 
{
	rwlock_t lock;
	FW_RULE_TABLE *ruleTable;
} FW_IP_TABLE;

typedef struct __IP_RANGE_RULE 
{
	XOBJECT objHdr;
	LIST_HEAD head;
	unsigned int ruleId;

	// -- host byte order 
	unsigned int from;
	unsigned int to;
} IP_RANGE_RULE;

void fwIpTableDestroy(FW_IP_TABLE * table);
int fwIpTableInit(FW_IP_TABLE * table);
IP_RANGE_RULE *createIpRangeRule(void);
IP_RANGE_RULE *fwIpTableCheck(FW_IP_TABLE * table, unsigned int ip);	// -- ip -> network-byte-order
// -- int fwRuleTableSetRule(FW_IP_TABLE * table, IP_RANGE * ranges, int count);
int fwRuleTableAddRule(FW_RULE_TABLE * table, IP_RANGE * range);
int fwIpTableSetRuleTable(FW_IP_TABLE * table, FW_RULE_TABLE * ruleTable);
int fwIpTableSetRules(FW_IP_TABLE * table, IP_RANGE * ranges, int count);
FW_RULE_TABLE *fwRuleTableCreate(void);

#endif	/*  */

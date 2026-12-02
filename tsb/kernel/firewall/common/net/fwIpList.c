#include <scheme.h>
#include "include/net_misc.h"
#include "fwIpList.h"
#include "utils/debug.h"

static int __fwIpTableClear(FW_IP_TABLE * table)
{
	if (table->ruleTable)
	{
		xobject_release(table->ruleTable);
		table->ruleTable = NULL;
	}
	return 0;
}

int fwIpTableInit(FW_IP_TABLE * table)
{
	memset(table, 0, sizeof (*table));
	rwlock_init(&table->lock);
	return 0;
}

void fwIpTableDestroy(FW_IP_TABLE * table)
{
	__fwIpTableClear(table);
	return;
}

static int __fwRuleTableClear(FW_RULE_TABLE * table)
{
	LIST_HEAD *entry;
	while (!__list_is_empty(&table->ipList))
	{
		IP_RANGE_RULE *range;
		__list_remove_head(&table->ipList, entry);
		range = OBJECT_PTR(entry, IP_RANGE_RULE, head);
		xobject_release(range);
	}
	return 0;
}

static void fwRuleTableDestroy(FW_RULE_TABLE * ruleTable)
{
	__fwRuleTableClear(ruleTable);
	kfree(ruleTable);
	return;
}

FW_RULE_TABLE *fwRuleTableCreate(void)
{
	FW_RULE_TABLE *tb = NULL;
	tb = (FW_RULE_TABLE *) kmalloc(sizeof (FW_RULE_TABLE), GFP_ATOMIC);
	if (!tb)
		return NULL;

	memset(tb, 0, sizeof (FW_RULE_TABLE));
	__list_init(&tb->ipList);
	tb->objHdr.destroyPtr = (DestroyAtomPtr) fwRuleTableDestroy;
	xobject_addref(tb);
	return tb;
}

static void __destroyIpRangeRule(IP_RANGE_RULE * range)
{
	kfree(range);
	return;
}

IP_RANGE_RULE *createIpRangeRule(void)
{
	IP_RANGE_RULE *range;
	range = (IP_RANGE_RULE *) kmalloc(sizeof (IP_RANGE_RULE), GFP_ATOMIC);
	if (!range)
		return NULL;

	memset(range, 0, sizeof (IP_RANGE_RULE));
	range->objHdr.destroyPtr = (DestroyAtomPtr) __destroyIpRangeRule;
	xobject_addref(range);
	return range;
}

IP_RANGE_RULE *fwIpTableCheck(FW_IP_TABLE * table, unsigned int ip)
{
	IP_RANGE_RULE *retval = NULL;
	FW_RULE_TABLE *ruleTable = NULL;
	unsigned int hIp;
	LIST_HEAD *entry;
	read_lock(&table->lock);
	hIp = ntohl(ip);
	if (table->ruleTable)
	{
		ruleTable = table->ruleTable;
		xobject_addref(ruleTable);
	}
	read_unlock(&table->lock);
	if (ruleTable)
	{
		for (entry = ruleTable->ipList.next; entry != &ruleTable->ipList;
		     entry = entry->next)
		{
			IP_RANGE_RULE *range;
			range = OBJECT_PTR(entry, IP_RANGE_RULE, head);
			if ((hIp >= ntohl(range->from)) && (hIp <= ntohl(range->to)))
			{
				retval = range;
				xobject_addref(retval);
				goto DONE;
			}
		}
	}
DONE:
	if (ruleTable)
	{
		xobject_release(ruleTable);
	}
	return retval;
}

int fwIpTableSetRuleTable(FW_IP_TABLE * table, FW_RULE_TABLE * ruleTable)
{
	int retval = -1;
	FW_RULE_TABLE *old = NULL;
	write_lock(&table->lock);
	old = table->ruleTable;
	table->ruleTable = ruleTable;
	if (ruleTable)
	{
		xobject_addref(ruleTable);
	}
	write_unlock(&table->lock);
	retval = 0;
	if (old)
	{
		xobject_release(old);
	}
	return retval;
}

int fwRuleTableAddRule(FW_RULE_TABLE * table, IP_RANGE * range)
{
	int retval = -1;
	IP_RANGE_RULE *rule;
	rule = createIpRangeRule();
	if (rule)
	{
		char from[32], to[32];
		rule->from = range->from;
		rule->to = range->to;
		rule->ruleId = range->id;
		__get_ip(from, rule->from);
		__get_ip(to, rule->to);
		printk("[set-ip rules ] (Id.%d) %s->%s\n", rule-> ruleId, from, to );
		__list_add_tail(&table->ipList, &rule->head);
		retval = 0;
	}
	return retval;
}

int fwIpTableSetRules(FW_IP_TABLE * table, IP_RANGE * ranges, int count)
{
	int retval = -1;
	int i;
	FW_RULE_TABLE *ruleTable = NULL;
	ruleTable = fwRuleTableCreate();
	if (ruleTable)
	{
		for (i = 0; i < count; i++)
		{
			fwRuleTableAddRule(ruleTable, &ranges[i]);
		}
	}
	retval = fwIpTableSetRuleTable(table, ruleTable);
	return retval;
}

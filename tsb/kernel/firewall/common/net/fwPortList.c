#include <scheme.h>

#include "fwPortList.h"
#include "utils/debug.h"

static int __fwPortTableClear(FW_PORT_TABLE * table)
{
	LIST_HEAD *entry;
	while (!__list_is_empty(&table->portList))
	{
		PORT_RANGE_RULE *range;
		__list_remove_head(&table->portList, entry);
		range = OBJECT_PTR(entry, PORT_RANGE_RULE, head);
		xobject_release(range);
	}
	return 0;
}

void fwPortTableDestroy(FW_PORT_TABLE * table)
{
	__fwPortTableClear(table);
	return;
}

int fwPortTableInit(FW_PORT_TABLE * table)
{
	rwlock_init(&table->lock);
	__list_init(&table->portList);
	return 0;
}

void __destroyPortRangeRule(PORT_RANGE_RULE * range)
{
	kfree(range);
}

PORT_RANGE_RULE *createPortRangeRule(void)
{
	PORT_RANGE_RULE *range = (PORT_RANGE_RULE *) kmalloc(sizeof (PORT_RANGE_RULE), GFP_ATOMIC);
	if (!range)
		return NULL;
	memset(range, 0, sizeof (PORT_RANGE_RULE));
	range->objHdr.destroyPtr = (DestroyAtomPtr) __destroyPortRangeRule;
	xobject_addref(range);
	return range;
}

PORT_RANGE_RULE *fwPortTableCheck(FW_PORT_TABLE * table, unsigned short port, int isTcp)
{
	PORT_RANGE_RULE *retval = NULL;
	PORT_RANGE_RULE *allowRange = NULL;
	PORT_RANGE_RULE *deniedRange = NULL;
	LIST_HEAD *entry;
	port = ntohs(port);
	read_lock(&table->lock);
	for (entry = table->portList.next; entry != &table->portList; entry = entry->next)
	{
		PORT_RANGE_RULE *range;
		range = OBJECT_PTR(entry, PORT_RANGE_RULE, head);
		if ((isTcp && range->tcpFlag) || ((!isTcp) && range->udpFlag))
		{
			if ((port >= range->from) && (port <= range->to))
			{
				if (!range->bAllow)
				{
					if (!deniedRange)
					{
						deniedRange = range;
						xobject_addref(deniedRange);
					}
				}
				else
				{
					allowRange = range;
					xobject_addref(allowRange);
					break;
				}
			}
		}
	}
	read_unlock(&table->lock);
	if (allowRange)
	{
		retval = allowRange;
		allowRange = NULL;
		if (deniedRange)
		{
			xobject_release(deniedRange);
			deniedRange = NULL;
		}
	}
	else
	{
		if (deniedRange)
		{
			retval = deniedRange;
			deniedRange = NULL;
		}
	}
	return retval;
}

int fwPortTableClear(FW_PORT_TABLE * table)
{
	write_lock(&table->lock);
	__fwPortTableClear(table);
	write_unlock(&table->lock);	
	return 0;
}

int fwPortTableSetRules(FW_PORT_TABLE * table, PORT_RANGE * ranges, int count)
{
	int retval = -1;
	PORT_RANGE_RULE *rule = NULL;
	int i = 0;

	write_lock(&table->lock);
	/*__fwPortTableClear(table); */
	for (i = 0; i < count; i++)
	{
		rule = createPortRangeRule();
		if (rule)
		{
			rule->from = ranges[i].from;
			rule->to = ranges[i].to;
			rule->ruleId = ranges[i].id;
			rule->tcpFlag = ranges[i].tcpFlag;
			rule->udpFlag = ranges[i].udpFlag;
			rule->bAllow = ranges[i].bAllow;

#ifdef WIN32
			DbgPrint("[set-port rules] (No.%d) [%s:%s] %d->%d, allow:%s\n", i,
				 rule->tcpFlag ? "tcp" : "no-tcp",
				 rule->udpFlag ? "udp" : "no-udp", rule->from, rule->to,
				 ranges[i].bAllow ? "allow" : "deny");

#else	/*  */
			DEBUG_MSG(HTTC_TSB_DEBUG,"[set-port rules] (Id.%d) [%s:%s] %d->%d, allow:%s\n", rule->ruleId,
			       rule->tcpFlag ? "tcp" : "no-tcp",
			       rule->udpFlag ? "udp" : "no-udp", rule->from, rule->to,
			       ranges[i].bAllow ? "allow" : "deny");

#endif	/*  */
			__list_add_tail(&table->portList, &rule->head);
		}
	}
	write_unlock(&table->lock);
	return retval;
}

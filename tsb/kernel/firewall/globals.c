#include <scheme.h>
#include "globals.h"
#include "msg/command.h"
#include "tpcm_def.h"
#include "utils/debug.h"

GLOBALS g_globals;
void globalModuleInit(void)
{
	atomic_set(&g_globals.bStudyFlag, 0);
	atomic_set(&g_globals.bFilterEnabled, 1);
	atomic_set(&g_globals.bMainSwitch, 1);
	setHoldBack(FALSE);

	if (httcsec_io_command_register( COMMAND_NET_CONF_CLEAR, (httcsec_io_command_func)ioctl_clear_network_config))
	{
		DEBUG_MSG(HTTC_TSB_INFO,"Command NR duplicated %d.\n",COMMAND_NET_CONF_CLEAR );
		goto lab1;
	}

	if (httcsec_io_command_register(COMMAND_NET_CONF_RELOAD, (httcsec_io_command_func)ioctl_reload_network_config))
	{
		DEBUG_MSG(HTTC_TSB_INFO,"Command NR duplicated %d.\n",COMMAND_NET_CONF_RELOAD );
		goto lab2;
	}

	ioctl_reload_network_config(0, NULL);
	return;
lab2:
	httcsec_io_command_unregister(COMMAND_NET_CONF_CLEAR, (httcsec_io_command_func)ioctl_clear_network_config);
lab1:
	return;
}

void globalModuleDestroy(void)
{
	httcsec_io_command_unregister(COMMAND_NET_CONF_RELOAD, (httcsec_io_command_func)ioctl_reload_network_config);
	httcsec_io_command_unregister(COMMAND_NET_CONF_CLEAR, (httcsec_io_command_func)ioctl_clear_network_config);
	ioctl_clear_network_config(0, NULL);
	return;
}

void setFilterEnabled(BOOLEAN bEnable)
{
	if (bEnable)
	{
		atomic_set(&g_globals.bFilterEnabled, 1);
	}
	else
	{
		atomic_set(&g_globals.bFilterEnabled, 0);
	}
	return;
}

void setMainEnabled(BOOLEAN bEnable)
{
	if (bEnable)
	{
		atomic_set(&g_globals.bMainSwitch, 1);
	}
	else
	{
		atomic_set(&g_globals.bMainSwitch, 0);
	}
	return;
}

void setHoldBack(BOOLEAN bHoldBack)
{
	if (bHoldBack)
	{
		atomic_set(&g_globals.bHoldBack, 1);
	}
	else
	{
		atomic_set(&g_globals.bHoldBack, 0);
	}
	return;
}

int setStudyEnabled(BOOLEAN bEnable)
{
	if (bEnable)
	{
		atomic_set(&g_globals.bStudyFlag, 1);
	}
	else
	{
		atomic_set(&g_globals.bStudyFlag, 0);
	}
	return 0;
}

int ioctl_clear_network_config(unsigned long param, struct file *filp)
{
	fwPortTableClear(&g_portTable);
	fwIpTableSetRules(&g_ipWhiteTable, NULL, 0);
	fwIpTableSetRules(&g_ipBlackTable, NULL, 0);
	return 0;
}

int ioctl_reload_network_config(unsigned long param, struct file *filp)
{
	struct file *file = NULL;
	loff_t offset = 0;
	int rbuf_len = 0;
	ip_config config_data;
	network_config config_head;
	IP_RANGE ip_ranges;
	PORT_RANGE port_ranges;
	FW_RULE_TABLE *rule_white_table = NULL;
	FW_RULE_TABLE *rule_black_table = NULL;
	int retval = 0;

	file = filp_open(NETWORK_CONFIG_PATH, O_RDONLY, 0);
	if (IS_ERR(file))
	{
		DEBUG_MSG(HTTC_TSB_INFO,"network config file open hter!\n");
		return -2;
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
	rbuf_len = kernel_read(file, &config_head, sizeof( network_config ), &offset);
#else
	rbuf_len = kernel_read(file, offset, (char *)&config_head, sizeof(network_config));
#endif
	if(rbuf_len < sizeof(ip_config))
	{
		DEBUG_MSG(HTTC_TSB_INFO,"config file head hter\n");
		return -1;
	}

	if(NTOHL(config_head.port_sw) == 0)
		setMainEnabled(FALSE);
	else
		setMainEnabled(TRUE);

	DEBUG_MSG(HTTC_TSB_DEBUG,"hook switch status [%x]!\n",NTOHL(config_head.port_sw));

	fwPortTableClear(&g_portTable);
	rule_white_table = fwRuleTableCreate();
	rule_black_table = fwRuleTableCreate();

	if(rule_white_table == NULL || rule_black_table == NULL)
	{
		DEBUG_MSG(HTTC_TSB_INFO,"OOM!\n");
		return -1;
	}

	do 
	{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 14, 0)
		rbuf_len = kernel_read(file, &config_data, sizeof( ip_config ), &offset);
#else
		offset = offset + rbuf_len;
		rbuf_len = kernel_read(file, offset, (char *)&config_data, sizeof( ip_config ));
#endif
		if (rbuf_len >= sizeof(ip_config)) 
		{
			if( NTOHL(config_data.status)&NET_CONF_PORT_FLAGS )
			{
				port_ranges.id = NTOHL(config_data.id);
				port_ranges.from = NTOHL(config_data.from);
				port_ranges.to = NTOHL(config_data.to);
				port_ranges.tcpFlag = ( NTOHL(config_data.status) & NET_CONF_TCP_FLAGS ) ? 1:0;
				port_ranges.udpFlag = (NTOHL(config_data.status)&NET_CONF_UDP_FLAGS) ? 1:0;
				port_ranges.bAllow = (NTOHL(config_data.status)&NET_CONF_BLACK_FLAGS) ? 0:1;
				fwPortTableSetRules(&g_portTable, &port_ranges, 1);
			}
			else
			{
				ip_ranges.id = NTOHL(config_data.id);
				ip_ranges.from = config_data.from;
				ip_ranges.to = config_data.to;
				if( NTOHL(config_data.status)&NET_CONF_BLACK_FLAGS )
				{
					DEBUG_MSG(HTTC_TSB_DEBUG,"add ip to black list [%x]!\n",NTOHL(config_data.status));
					retval = fwRuleTableAddRule(rule_black_table, &ip_ranges);
				}
				else
				{
					DEBUG_MSG(HTTC_TSB_DEBUG,"add ip to white list [%x]!\n",NTOHL(config_data.status));
					retval = fwRuleTableAddRule(rule_white_table, &ip_ranges);
				}
			}
		}
	} while (rbuf_len >= sizeof( ip_config ));

	fwIpTableSetRuleTable(&g_ipWhiteTable, rule_white_table);
	fwIpTableSetRuleTable(&g_ipBlackTable, rule_black_table);

	filp_close(file, NULL);
	return retval;
}


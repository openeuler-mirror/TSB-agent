#include <scheme.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/types.h>
#include <linux/string.h>
#include <asm/uaccess.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>	// ip4 netfilter,ipv6则需引入相应 linux/netfilter_ipv6.h
#include <linux/in.h>
#include <linux/ip.h>
#include <net/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 10)
#include <linux/interrupt.h>
#endif

#include "include/net/ethernet.h"
#include "include/misc/net_misc.h"
#include "common/net/fwPortList.h"
#include "common/net/fwIpList.h"

#include "globals.h"
#include "init.h"
#include "filter.h"
#include "tsbapi/tsb_log_notice.h"
#include "function_types.h"
#include "tpcm_def.h"
#include "policy/feature_configure.h"
#include "utils/debug.h"

#define PORT 80
static volatile int g_filter_switch = 1;


#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 10)
#define tcp_hdr(__sk) (__sk->h.th)
#define udp_hdr(__sk) (__sk->h.uh)
#define ip_hdr(__sk) (__sk->nh.iph)

int nf_register_hooks(struct nf_hook_ops net_hooks[], int count)
{
	int i;
	int retval = -1;
	for (i = 0; i < count; i++)
	{
		int err = nf_register_hook(&net_hooks[i]);
		if (err != 0)
		{
			goto DONE;
		}
	}
	retval = 0;
DONE:
	return retval;
}

int nf_unregister_hooks(struct nf_hook_ops net_hooks[], int count)
{
	int i;
	int retval = -1;
	for (i = 0; i < count; i++)
	{
		nf_unregister_hook(&net_hooks[i]);
	}
	retval = 0;
DONE:
	return retval;
}
#elif LINUX_VERSION_CODE < KERNEL_VERSION(4,13,0)

#else
#define nf_register_hooks(net_hooks, count) nf_register_net_hooks(&init_net, net_hooks, count)
#define nf_unregister_hooks(net_hooks, count) nf_unregister_net_hooks(&init_net, net_hooks, count)
#endif

/**
 * @brief 数据包类型 
 */
enum __httc_fw_type_s {
	httc_fw_type_ip = 1,
	httc_fw_type_syn = 2,
	httc_fw_type_ack = 4,
	httc_fw_type_udp = 8,
	httc_fw_type_tcp = 16,
};

/**
 * @brief 防火墙模式 
 */
enum __httc_fw_mode_s {
	httc_fw_mode_normal = 1,
	httc_fw_mode_study = 2,
	httc_fw_mode_ipfilter = 4,
	httc_fw_mode_portfilter = 8,
};

/**
 * @brief 防火墙对数据包的处理结果 
 */
enum __httc_fw_result_s {
	httc_fw_rest_deny = 1,
	httc_fw_rest_pass = 2,
	httc_fw_rest_study = 3,
	httc_fw_rest_event = 4,
	httc_fw_rest_nothing = 5,
};

/**
 * @brief 包信息 
 */
typedef struct __httc_fw_s {
	unsigned int type;
	unsigned int mode;
	unsigned int saddr;
	unsigned int sport;
	unsigned int daddr;
	unsigned int dport;
	unsigned int protocol;
	unsigned int direction;
	unsigned int result;
	unsigned int rule;
} httc_fw_t;

/**
 * @brief httc_fw_skbinfo 
 *   获取数据包的基础信息
 */
int httc_fw_skbinfo(httc_fw_t * fw, struct iphdr *iph, int study, int portfilter)
{
	struct tcphdr *tcph = NULL;
	//设置网络包模式
	fw->mode = fw->mode | study | portfilter;
	fw->saddr = iph->saddr;
	fw->daddr = iph->daddr;
	fw->protocol = iph->protocol;

	tcph = (struct tcphdr *) ((u8 *) iph + (iph->ihl << 2));
	if (fw->protocol == IPPROTO_TCP)
	{
		fw->sport = tcph->source;
		fw->dport = tcph->dest;
		if ((tcph->syn == 1) && (tcph->ack == 0))
		{
			fw->type = httc_fw_type_syn;	//网络事件需要
		}
		else if ((tcph->syn == 0) && (tcph->ack == 1))
		{
			fw->type = httc_fw_type_ack;	//学习模式需要
		}
		else
		{
			fw->type = httc_fw_type_tcp;
		}
	}
	else if (fw->protocol == IPPROTO_UDP)
	{
		fw->sport = tcph->source;
		fw->dport = tcph->dest;
		fw->type = httc_fw_type_udp;
	}

	return NF_ACCEPT;
}

/**
 * @brief httc_fw_study 
 *   学习模式不做拦截
 */
int httc_fw_study(httc_fw_t * fw)
{
	//不是学习模式
	if (!(fw->mode & httc_fw_mode_study))
	{
		return NF_DROP;
	}

	//学习模式需要学习的包
	if ((fw->type & httc_fw_type_ack) || (fw->type & httc_fw_type_udp))
	{
		fw->result = httc_fw_rest_study;
		return NF_ACCEPT;
	}

	//网络事件的包
	if (fw->type & httc_fw_type_syn)
	{
		fw->result = httc_fw_rest_event;
	}

	return NF_ACCEPT;
}

/**
 * @brief httc_fw_ipfilter 
 *   IP策略检查
 */
int httc_fw_ipfilter(httc_fw_t * fw)
{
	unsigned int ip = 0;
	IP_RANGE_RULE *ipRule = NULL;

	ip = fw->direction ? fw->saddr : fw->daddr;

	//先检查是不是在白名单
	ipRule = fwIpTableCheck(&g_ipWhiteTable, ip);
	if (ipRule)
	{
		xobject_release(ipRule);
		return NF_ACCEPT;
	}

	//检查是不是在黑名单
	ipRule = fwIpTableCheck(&g_ipBlackTable, ip);
	if (ipRule)
	{
		fw->result = httc_fw_rest_deny;
		fw->rule = __POLICY_TYPE_IP_BLACKLIST;
		xobject_release(ipRule);
		return NF_DROP;
	}

	return NF_ACCEPT;
}

/**
 * @brief httc_fw_portfilter 
 *   端口控制
 *   TCP只检查入栈本机端口
 *   UDP出入栈都检查本机端口
 */
int httc_fw_portfilter(httc_fw_t * fw)
{
	int retval = NF_ACCEPT;
	PORT_RANGE_RULE *rule = NULL;

	//端口控制未开启则放行
	if (!(fw->mode & httc_fw_mode_portfilter))
	{
		return NF_ACCEPT;
	}

	//不符合的包不检查 
	if (!(fw->type & (httc_fw_type_ack | httc_fw_type_udp)))
	{
		return NF_ACCEPT;
	}

	//端口黑名单检查
	rule = fwPortTableCheck(&g_portTable,
				fw->direction ? fw->dport : fw->sport,
				(fw->type & httc_fw_type_ack) ? 1 : 0);
	if (!rule)
	{
		goto out;
	}

	//策排匹配成功拦截
	if (!rule->bAllow)
	{
		retval = NF_DROP;
		fw->result = httc_fw_rest_deny;
		fw->rule = __POLICY_TYPE_PORT_BLACKLIST;
	}

	xobject_release(rule);

out:
	return retval;
}

//产生网络事件
//如果返回值不是NF_ACCEPT则不产生日志
int httc_fw_netevent(httc_fw_t * fw)
{
	//目前只考虑tcp sync包做网络事件监控
	if (!(fw->type & httc_fw_type_syn))
	{
		return NF_DROP;
	}

	fw->result = httc_fw_rest_event;

	fw->rule = __POLICY_TYPE_PORT_NETEVENT;

	return NF_ACCEPT;
}

int fwWriteAudit(unsigned int srcIp, unsigned short srcPort, unsigned int destIp,
	unsigned short destPort, unsigned short ruleType, 
	unsigned char protocol, char direction, char action)
{
	int retval = -1;
	char *buf = NULL;
	struct log_n* log_head = NULL;
	net_audit_data *net_log_info = NULL;

	buf = kzalloc( 512, GFP_ATOMIC);
	if (buf != NULL)
	{
		log_head = (struct log_n *)buf;
		log_head->category = LOG_CATEGRORY_NET;
		log_head->type = RESULT_SUCCESS;
		log_head->len = sizeof(net_audit_data);
		net_log_info = (net_audit_data*)log_head->data;
		net_log_info->srcIp = NTOHL(srcIp);
		net_log_info->destIp = NTOHL(destIp);
		net_log_info->srcPort = ntohs(srcPort);
		net_log_info->destPort = ntohs(destPort);
		net_log_info->protocol = protocol; 
		net_log_info->action = action;
		net_log_info->direction = direction;

		kernel_audit_log( log_head );
		kfree(buf);
	}
	else
	{
		DEBUG_MSG(HTTC_TSB_INFO,"Enter:[%s], kzalloc hter!\n", __func__);
		goto DONE;
	}

	retval = 0;
DONE:
	return retval;
}

/**
 * @brief httc_fw_log 
 *   产生日志
 *   目前只记录学习的包，拦截策略匹配的包，网络事件的包
 */
void httc_fw_log(httc_fw_t * fw)
{
	if ((fw->mode & httc_fw_mode_study) && (fw->result != httc_fw_rest_study))
	{
		return;
	}

	fwWriteAudit(fw->saddr, fw->sport, fw->daddr, fw->dport, fw->rule,
		     fw->protocol, !fw->direction, fw->result);
}

/**
 * @brief filter_packet 
 *   数据包过滤接口
 */
static int filter_packet(int bIn, struct sk_buff *pskb)
{
	int retval = NF_ACCEPT;
	struct sk_buff *skb = pskb;
	struct iphdr *iph = NULL;
	httc_fw_t fw = {
		.mode = httc_fw_mode_normal | httc_fw_mode_ipfilter,
		.type = httc_fw_type_ip,
		.rule = 0,
		.result = httc_fw_rest_nothing,
	};

	if(0 == atomic_read(&g_globals.bMainSwitch))
		return retval;

	// -- 解析TCP数据包
	iph = ip_hdr(skb);	// -- 获取ip头       
	if (!iph)
	{
		goto out;
	}

	fw.direction = bIn;

	//TCP和UDP偏移的计算一致，获取端口的偏移一致
	//如果返回值不是NF_ACCEPT则表示不是要匹配的包则放行
	retval = httc_fw_skbinfo(&fw, iph,
				 (atomic_read(&g_globals.bStudyFlag) != 0) ? httc_fw_mode_study : 0,
				 IS_FW_ENABLED()? httc_fw_mode_portfilter : 0);
	if (retval != NF_ACCEPT)
	{
		return NF_ACCEPT;
	}
	//所有的协议都受IP策略控制
	//如果返回的NF_DROP表示匹配上了IP策略
	//则需要拦截
	retval = httc_fw_ipfilter(&fw);
	if (retval != NF_ACCEPT)
	{
		goto out_log;
	}

	//如果IP策略检查过了，TCP和UDP需要检查端口策略
	retval = httc_fw_portfilter(&fw);
	if (retval != NF_ACCEPT)
	{
		goto out_log;
	}
out:
	return retval;

out_log:
	httc_fw_log(&fw);
	return retval;
}

/* 
   typedef unsigned int nf_hookfn(unsigned int hooknum,
   struct sk_buff *skb,
   const struct net_device *in,
   const struct net_device *out,
   int (*okfn)(struct sk_buff *));
   */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
static unsigned int NET_HookLocalIn(void *priv,
				    struct sk_buff *pskb, const struct nf_hook_state *state)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
static unsigned int NET_HookLocalIn(unsigned int hook,
				    struct sk_buff *pskb,
				    const struct net_device *in,
				    const struct net_device *out, int (*okfn)(struct sk_buff *))
#else
// -- linux 2.6.18 2.6.21 have been verified as following:
static unsigned int NET_HookLocalIn(unsigned int hook,
				    struct sk_buff * *pskb,
				    const struct net_device *in,
				    const struct net_device *out, int (*okfn)(struct sk_buff *))
#endif
{

	
	if(!g_filter_switch) /*tsb licen 过期g_filter_switch=0 ，有效过期g_filter_switch=1*/
		return NF_ACCEPT;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	return filter_packet(1, pskb);
#else
	return filter_packet(1, *pskb);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
static unsigned int NET_HookLocalOut(void *priv,
				     struct sk_buff *pskb, const struct nf_hook_state *state)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
static unsigned int NET_HookLocalOut(unsigned int hook,
				     struct sk_buff *pskb,
				     const struct net_device *in,
				     const struct net_device *out, int (*okfn)(struct sk_buff *))
#else
static unsigned int NET_HookLocalOut(unsigned int hook,
				     struct sk_buff **pskb,
				     const struct net_device *in,
				     const struct net_device *out, int (*okfn)(struct sk_buff *))
#endif
{
		if(!g_filter_switch)
		return NF_ACCEPT;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	return filter_packet(0, pskb);
#else
	return filter_packet(0, *pskb);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
static unsigned int NET_HookPreRouting(void *priv,
				       struct sk_buff *skb, const struct nf_hook_state *state)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
static unsigned int NET_HookPreRouting(unsigned int hook,
				       struct sk_buff *pskb,
				       const struct net_device *in,
				       const struct net_device *out, int (*okfn)(struct sk_buff *))
#else
static unsigned int NET_HookPreRouting(unsigned int hook,
				       struct sk_buff **pskb,
				       const struct net_device *in,
				       const struct net_device *out, int (*okfn)(struct sk_buff *))
#endif
{
	return NF_ACCEPT;
}

// -- __GENKSYMS__

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
static unsigned int NET_HookPostRouting(void *priv,
					struct sk_buff *skb, const struct nf_hook_state *state)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
static unsigned int NET_HookPostRouting(unsigned int hook,
					struct sk_buff *pskb,
					const struct net_device *in,
					const struct net_device *out, int (*okfn)(struct sk_buff *))
#else
static unsigned int NET_HookPostRouting(unsigned int hook,
					struct sk_buff **pskb,
					const struct net_device *in,
					const struct net_device *out, int (*okfn)(struct sk_buff *))
#endif
{
	return NF_ACCEPT;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 9, 0)
static unsigned int NET_HookForward(void *priv,
				    struct sk_buff *skb, const struct nf_hook_state *state)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
static unsigned int NET_HookForward(unsigned int hook,
				    struct sk_buff *pskb,
				    const struct net_device *in,
				    const struct net_device *out, int (*okfn)(struct sk_buff *))
#else
static unsigned int NET_HookForward(unsigned int hook,
				    struct sk_buff **pskb,
				    const struct net_device *in,
				    const struct net_device *out, int (*okfn)(struct sk_buff *))
#endif
{
	return NF_ACCEPT;
}

// 钩子数组  
static struct nf_hook_ops net_hooks[] = {
	{
	 .hook = (nf_hookfn *) NET_HookLocalIn,	// 发往本地数据包  
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
	 .owner = THIS_MODULE,
#endif
	 .pf = PF_INET,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	 .hooknum = NF_INET_LOCAL_IN,	// -- NF_IP_LOCAL_IN
#else
	 .hooknum = NF_IP_LOCAL_IN,
#endif
	 .priority = NF_IP_PRI_FILTER - 1,
	  },
	{
	 .hook = (nf_hookfn *) NET_HookLocalOut,	// 本地发出数据包  
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
	 .owner = THIS_MODULE,
#endif
	 .pf = PF_INET,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	 .hooknum = NF_INET_LOCAL_OUT,
#else
	 .hooknum = NF_IP_LOCAL_OUT,
#endif
	 .priority = NF_IP_PRI_FILTER - 1,
	  },
	{
	 .hook = (nf_hookfn *) NET_HookForward,	// 转发的数据包---没用上    
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
	 .owner = THIS_MODULE,
#endif
	 .pf = PF_INET,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	 .hooknum = NF_INET_FORWARD,
#else
	 .hooknum = NF_IP_FORWARD,
#endif

	 .priority = NF_IP_PRI_FILTER - 1,
	  },
	{
	 .hook = (nf_hookfn *) NET_HookPreRouting,	// 进入本机路由前     ---没用上  
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
	 .owner = THIS_MODULE,
#endif
	 .pf = PF_INET,

#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	 .hooknum = NF_INET_PRE_ROUTING,
#else
	 .hooknum = NF_IP_PRE_ROUTING,
#endif
	 .priority = NF_IP_PRI_FILTER - 1,
	  },
	{
	 .hook = (nf_hookfn *) NET_HookPostRouting,	// 本机发出包经路由后     ---没用上
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 4, 0)
	 .owner = THIS_MODULE,
#endif
	 .pf = PF_INET,

#if LINUX_VERSION_CODE >= KERNEL_VERSION(2, 6, 32)
	 .hooknum = NF_INET_POST_ROUTING,
#else
	 .hooknum = NF_IP_POST_ROUTING,
#endif
	 .priority = NF_IP_PRI_FILTER - 1,
	  },
};



void update_filter_conf(struct global_control_policy* p_global_policy, int valid_license)
{
g_filter_switch=valid_license;
DEBUG_MSG(HTTC_TSB_DEBUG,"update filter conf g_filter_switch:%d valid_license:%d\r\n",g_filter_switch,valid_license);
}

void net_feature_conf_notify_func(void) 
{
	int ret = 0;
	struct global_control_policy global_policy = { 0 };
	uint32_t tpcm_feature = 0;
	int valid_license = 0;

	ret = get_global_feature_conf(&global_policy, &tpcm_feature, &valid_license);
	if (ret)
		DEBUG_MSG(HTTC_TSB_INFO, "Enter:[%s], get_global_feature_conf hter ret[%d]!\n", __func__, ret);
	else
		update_filter_conf(&global_policy, valid_license);
	
}


int filterModuleInit(void)
{
	int retval;
	
	int ret = 0;
	struct global_control_policy global_policy = {0};
	uint32_t tpcm_feature = 0;
	int valid_license = 0;

	ret = get_global_feature_conf(&global_policy, &tpcm_feature, &valid_license);
	if (ret)
		DEBUG_MSG(HTTC_TSB_INFO,"Enter:[%s], get_global_feature_conf hter ret[%d]!\n",__func__, ret);
	else
		update_filter_conf(&global_policy, valid_license);
	

	ret = register_feature_conf_notify(FEATURE_NET, net_feature_conf_notify_func);
	if (ret)
		DEBUG_MSG(HTTC_TSB_INFO, "Enter:[%s],net register_feature_conf_notify hter ret[%d]!\n", __func__, ret);

	retval = nf_register_hooks(net_hooks, ARRAY_SIZE(net_hooks));	// 安装钩子  
	return retval;
}

void filterModuleDestroy(void)
{
	unregister_feature_conf_notify(FEATURE_NET, net_feature_conf_notify_func);
	nf_unregister_hooks(net_hooks, ARRAY_SIZE(net_hooks));	// 卸载钩子 
}

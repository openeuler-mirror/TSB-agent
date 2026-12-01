
#include <linux/kernel.h>
#include <linux/syscalls.h>
#include <linux/profile.h>
#include <linux/notifier.h>
#include <linux/version.h>

#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#if LINUX_VERSION_CODE >=  KERNEL_VERSION(6, 6, 0)
#include <linux/tracepoint.h>
#endif


#include "utils/debug.h"
#include "policy/feature_configure.h"
#include "msg/command.h"
#include "process_protect.h"

#define NODE_ITEM_USED 0x01
#define NODE_ITEM_FREE 0x00

#define HTTC_PROCESS_PROTECT_ON    0x02
#define HTTC_PROCESS_PROTECT_OFF   0x00
//static volatile int g_protect_process_switch = 0;
int g_protect_process_switch = 0;

struct process_node 
{
	struct list_head list;          
	pid_t pid;
	struct rcu_head rcu_head;      
};

static struct list_head protect_list_head;
static DEFINE_SPINLOCK(protect_list_lock);

static struct process_node* find_protect_node(pid_t pid)
{
	struct process_node* node;

	rcu_read_lock();
	list_for_each_entry_rcu(node, &protect_list_head, list) {
		if (node->pid == pid) {
			rcu_read_unlock();
			return node;
		}
	}
	rcu_read_unlock();
	return NULL;
}

int is_protect_task(struct task_struct* p)
{
	if (!g_protect_process_switch)
					return 0;

	return (find_protect_node(p->pid) != NULL);
}
EXPORT_SYMBOL(is_protect_task);

static void free_node_rcu(struct rcu_head* rh)
{
	struct process_node* node = container_of(rh, struct process_node, rcu_head);
	kfree(node);
}

static void __unprotect_request(pid_t pid)
{
	struct process_node* node = NULL;
	int found = 0;

	spin_lock(&protect_list_lock);
	list_for_each_entry(node, &protect_list_head, list) {
		if (node->pid == pid) {
			list_del_rcu(&node->list);
			found = 1;
			break;
		}
	}
	spin_unlock(&protect_list_lock);

	if (found) {
		call_rcu(&node->rcu_head, free_node_rcu);
		DEBUG_MSG(HTTC_TSB_DEBUG, "__unprotect_request --Remove protect process pid %d\n", pid);
	}
}


//int process_protect_on(int status)
//{
//	//int ret = -1;
//	//struct process_node *pos = NULL;
//	//int loop = 0;
//
//	//mutex_lock(&mutex);
//
//	//for(loop = 0; loop < PROCESS_MAX_NUM; loop++)
//	//{
//	//	pos = &protect_list[loop];
//	//	if(pos->inuse == NODE_ITEM_FREE)
//	//	       continue;	
//
//	//	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_ON )
//	//	{
//	//		pos->flag = HTTC_PROCESS_PROTECT_ON;
//	//		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] process[%d] protected on status[0x%x]\n",__func__,pos->pid,status);
//	//	}
//
//	//	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_OFF )
//	//	{
//	//		pos->flag = HTTC_PROCESS_PROTECT_OFF;
//	//		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] process[%d] protected off status[0x%x]\n",__func__,pos->pid,status);
//	//	}
//	//}
//
//	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_ON )
//	{
//		//pos->flag = HTTC_PROCESS_PROTECT_ON;
//		g_protect_process_switch=1;
//		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] protected on status[0x%x]\n",__func__,status);
//	}
//
//	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_OFF )
//	{
//		//pos->flag = HTTC_PROCESS_PROTECT_OFF;
//		g_protect_process_switch=0;
//		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] protected off status[0x%x]\n",__func__,status);
//	}
//	
//
//	//mutex_unlock(&mutex);
//
//	return 0;
//}

int get_protect_switch()
{
	return g_protect_process_switch;
}


void process_protection_conf_notify_func(int status)
{
	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_ON )
	{
		g_protect_process_switch=1;
		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] protected on status[0x%x]\n",__func__,status);
	}

	if(( status & HTTC_PROCESS_PROTECT_ON) == HTTC_PROCESS_PROTECT_OFF )
	{
		g_protect_process_switch=0;
		DEBUG_MSG(HTTC_TSB_INFO, "Enter[%s] protected off status[0x%x]\n",__func__,status);
	}

	return;
}

static long ioctl_user_protect_request(unsigned long param)
{
	struct process_node* node;
	pid_t pid = current->pid;

	if (find_protect_node(pid)) 
	{
		DEBUG_MSG(HTTC_TSB_DEBUG,"process pid[%d] name[%s] already in protect list\n",current->pid, current->comm);
		return -EEXIST;
	}


	node = kmalloc(sizeof(*node), GFP_KERNEL);
	if (!node) {
		DEBUG_MSG(HTTC_TSB_DEBUG, "ioctl_user_protect_request---kmalloc failed for pid %d\n", pid);
		return -ENOMEM;
	}
	node->pid = pid;
	INIT_LIST_HEAD(&node->list);

	spin_lock(&protect_list_lock);
	list_add_rcu(&node->list, &protect_list_head);
	spin_unlock(&protect_list_lock);

	DEBUG_MSG(HTTC_TSB_DEBUG, "ioctl_user_protect_request----Add protect process pid[%d] name[%s]\n",
		current->pid, current->comm);
	return 0;
}

static long ioctl_user_unprotect_request(unsigned long param)
{
	pid_t pid = current->pid;
	__unprotect_request(pid);
	return 0;
}

void unprotect_request(pid_t pid)
{
	__unprotect_request(pid);
}


#if LINUX_VERSION_CODE >=  KERNEL_VERSION(6, 6, 0)
static int register_tracepoint_flag = 0;
static struct tracepoint* tp_sched_process_exit = NULL;


struct find_tracepoint_cb_data {
	const char* tp_name;
	struct tracepoint* tpoint;
};


static void find_tracepoint_cb(struct tracepoint* tp, void* priv)
{
	struct find_tracepoint_cb_data* data = priv;

	if (!data->tpoint && !strcmp(data->tp_name, tp->name))
	{
		data->tpoint = tp;
	}
}

static struct tracepoint* find_tracepoint(const char* tp_name)
{
	struct find_tracepoint_cb_data data = {
		.tp_name = tp_name,
		.tpoint = NULL,
	};

	for_each_kernel_tracepoint(find_tracepoint_cb, &data);

	return data.tpoint;
}

static void probe_sched_process_exit(void* data, struct task_struct* task)
{
	if (task != NULL)
	{
		unprotect_request(task->pid);

	}
}

static int  register_tracepoint_init(void)
{

	tp_sched_process_exit = find_tracepoint("sched_process_exit");
	if (!tp_sched_process_exit)
	{
		DEBUG_MSG(HTTC_TSB_INFO, "find  sched_process_exit tracepoint error!\n");
		return -1;
	}

	if (tracepoint_probe_register(tp_sched_process_exit, probe_sched_process_exit, NULL))
	{
		DEBUG_MSG(HTTC_TSB_INFO, "register tracepoint  error!\n");
		return -1;
	}

	register_tracepoint_flag = 1;
	return 0;
}


static void  unregister_tracepoint_exit(void)
{
	if (register_tracepoint_flag)
	{
		if (tp_sched_process_exit)
		{
			tracepoint_probe_unregister(tp_sched_process_exit, probe_sched_process_exit, NULL);
		}

	}
}


#else
static int task_exit_handler(struct notifier_block *nb, unsigned long val, void *data)
{
        int ret = 0;
        struct task_struct *tsk = NULL;

        if (data != NULL)
        {
            tsk = (struct task_struct *) data;
			unprotect_request(tsk->pid);
        }

        return ret;
}

static struct notifier_block exit_notifier =
{
        .notifier_call = task_exit_handler,
};
#endif

int httc_process_protect_init(void)
{
	int ret = 0;
	INIT_LIST_HEAD(&protect_list_head);
#if  LINUX_VERSION_CODE >=  KERNEL_VERSION(6, 6, 0)
	ret = register_tracepoint_init();
#else
	ret = profile_event_register(PROFILE_TASK_EXIT, &exit_notifier);
#endif

	if (ret)
	{
		ret = -EINVAL;
	}

	if (httcsec_io_command_register(COMMAND_PROCESS_PROTECT_REQ , (httcsec_io_command_func)ioctl_user_protect_request)) 
	{
		DEBUG_MSG(HTTC_TSB_INFO,"Command NR duplicated %d.\n",COMMAND_PROCESS_PROTECT_REQ);
	}

	if (httcsec_io_command_register(COMMAND_PROCESS_UNPROTECT_REQ , (httcsec_io_command_func)ioctl_user_unprotect_request)) 
	{
		DEBUG_MSG(HTTC_TSB_INFO,"Command NR duplicated %d.\n",COMMAND_PROCESS_UNPROTECT_REQ);
	}


	return 0;
}

void httc_process_protect_exit(void)
{

	struct process_node* node, * n;

#if LINUX_VERSION_CODE >=  KERNEL_VERSION(6, 6, 0)
	unregister_tracepoint_exit();
#else
	profile_event_unregister(PROFILE_TASK_EXIT, &exit_notifier);
#endif

	httcsec_io_command_unregister(COMMAND_PROCESS_PROTECT_REQ , (httcsec_io_command_func)ioctl_user_protect_request);
	httcsec_io_command_unregister(COMMAND_PROCESS_UNPROTECT_REQ , (httcsec_io_command_func)ioctl_user_unprotect_request);


	spin_lock(&protect_list_lock);
	list_for_each_entry_safe(node, n, &protect_list_head, list) 
	{
		list_del_rcu(&node->list);
		call_rcu(&node->rcu_head, free_node_rcu);
	}
	spin_unlock(&protect_list_lock);

	rcu_barrier();

	return;
}

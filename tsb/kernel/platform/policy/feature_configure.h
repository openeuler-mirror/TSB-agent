#ifndef __FEATURE_CONFIGURE_H__
#define __FEATURE_CONFIGURE_H__

#include "../tpcm/tpcmif.h"

#define SM4_KEY_LEN    16
#define TSB_LICENSE_MAX_LEN 272

#define PARENT_PATH    "/usr/bin"
#define PATH           "/usr/bin/.httcsec/"
#define LICENSE_FILE   "tsbinfo"
#define LICENSE_CONFIG_21 "/usr/local/httcsec/ttm/etc/httcsec.conf"

enum {
	FEATURE_WHITELIST = 1,
	FEATURE_DMEASURE,
	FEATURE_PROCESS_IDENTITY,
	FEATURE_ANTI_TRACING,
	FEATURE_PROTECTION,
	FEATURE_FAC,
	FEATURE_NET,
	FEATURE_MAX,
};

/*ͨ�ô�����*/
enum {
    FILE_READ_ERR=-1,
};

struct global_conf {
	struct task_struct *lic_kthread;
	uint64_t license_end_time;
};

struct tsb_user_license
{
	int *puiDataLen;
	char *pcData;
};

struct tsb_write_nv_parameter
{
    uint32_t index;
    int length;
    unsigned char *data;
};

struct tsb_read_nv_parameter
{
    uint32_t index;
    int length;
    unsigned char *data;
};

struct tsb_license_st
{
    int datalen;
    char data[0];
};

int get_global_feature_conf(struct global_control_policy* p_global_policy, uint32_t* p_tpcm_feature, int* p_valid_license);
int get_global_feature_conf_ex(struct global_control_policy* p_global_policy, uint32_t* p_tpcm_feature, \
	uint32_t* p_license_type,int* p_valid_license);
int path_mkdir(const char *parentpath,const char *childpath, umode_t mode);

int register_feature_conf_notify(int type, void *func);
int unregister_feature_conf_notify(int type, void *func);

int policy_linkage_init(void);
void policy_linkage_exit(void);

#endif	/* __FEATURE_CONFIGURE_H__ */

#ifndef __AUDIT_FMT_H__
#define __AUDIT_FMT_H__

// -- for audit
typedef struct __AUDIT_TIME {
	ULONGLONG tv_sec;	/* seconds */
	ULONGLONG tv_usec;	/* microseconds */
} __attribute__ ((packed)) AUDIT_TIME;

#define AUDIT_MAGIC 0xabcd1234

#define AUDIT_TYPE_IMAGE	(1)	// -- 这个是违规加载的模块，这个需要使用
#define AUDIT_TYPE_PROCESS	(2)	// -- 进程启动，这个日志目前可以不用了
#define AUDIT_TYPE_OPERATION (3)	// --
#define AUDIT_TYPE_NET_EVENT (14)
#define AUDIT_TYPE_FLASH_EVENT (15)

//-- 操作日志类型
#define __AUDIT_TYPE_NONE (0)

#define __AUDIT_TYPE_IPBL (2)
#define __AUDIT_TYPE_PORTLIST (3)

#define __AUDIT_TYPE_DEVICE (4)
#define __AUDIT_TYPE_DEVICE_OPERATING (5)

#define __AUDIT_TYPE_LOGIN (6)
#define __AUDIT_TYPE_UKEY_OPERATING (7)

// -- #define AUDIT_TYPE_REG_OP (4)
typedef struct __AUDIT_COMMON_HDR {
	unsigned int magic;	// -- AUDIT_MAGIC 
	unsigned int length;	// -- include length of AUDIT_COMMON_HDR;
	unsigned int auditType;
	AUDIT_TIME auditTime;
} __attribute__ ((packed)) AUDIT_COMMON_HDR;

#endif				/*  */

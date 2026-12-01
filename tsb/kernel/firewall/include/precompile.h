#ifndef __PRECOMPILE_H__
#define __PRECOMPILE_H__

// -- #define __LITTLE_ENDIAN
#ifndef WIN32
	#ifdef __LINUX__
		#include <asm/byteorder.h>
	#endif
#else
	#define __LITTLE_ENDIAN
#endif

// -- 羖啶鐊軗擂齙
#define DBG_LEVEL (1)
#define TEST_LEVEL (2)
#define MSG_LEVEL (3)
#define DISPLAY_PRINTK_LEVEL TEST_LEVEL
 
#ifdef WIN32
	#define __attribute__(x) 
	#undef __LINUX__
#else
	#define __USE_GNU
	#ifdef sun
		#define __SOLARIS__
	#else
		#define __LINUX__
	#endif
#endif

#ifndef WIN32
	#ifndef LONG_PTR
		#define LONG_PTR long long 
	#endif
#endif

#ifdef __LINUX__
#ifdef __IN_KERNEL_MOD__
	#define __LINUX_KERNEL__
#endif
#endif

#include "data_types.h"
#ifdef __LINUX__ // -- linux
	#ifdef __IN_KERNEL_MOD__ 
		// -- kernel 
		#include "linux_kernel_port.h"

	#else
	 // -- application
		#include "linux_app_port.h"
	#endif

#else
	#ifdef __SOLARIS__ // -- solaris
		
		#ifdef __IN_KERNEL_MOD__ 
			// -- kernel 
			// -- #include "linux_kernel_port.h"
		#else
		 // -- application
			#include "linux_app_port.h"
		#endif
	#else
		// -- windows
		#ifdef __cplusplus
			#define __inline__ inline
		#else
			#define __inline__ 
		#endif
		#define unlikely(x) (x)
	#endif	

#endif


#ifdef WIN32
	#define PATH_SEPERATOR_CHAR '\\'
	#define PATH_SEPERATOR_STRING "\\"
#else
	#define PATH_SEPERATOR_CHAR '/'
	#define PATH_SEPERATOR_STRING "/"
#endif

#ifdef __IN_KERNEL_MOD__
	#ifdef WIN32
		// -- #define likely(x) __builtin_expect(!!(x),1)
		// -- #define unlikely(x) __builtin_expect(!!(x),0)	
	#endif
#else
	#ifndef WIN32
		#define likely(x) __builtin_expect(!!(x),1)
		#define unlikely(x) __builtin_expect(!!(x),0)
	#endif
#endif

#undef DbgPrint
 
#ifndef WIN32
#define __xLogPrint(fmt, arg...)					\
	do {								\
		time_t t = time(NULL);					\
		struct tm * now = localtime(&t);			\
		printf("[%.4d-%.2d-%.2d %.2d:%.2d:%.2d]",		\
		1900 + now->tm_year,					\
		now->tm_mon+1,						\
		now->tm_mday,						\
		now->tm_hour,						\
		now->tm_min,						\
		now->tm_sec);						\
		printf("[" __FILE__":%d] " fmt, __LINE__, ##arg);	\
		fflush(stdout);						\
	} while (0);
#endif
	
#ifdef __IN_KERNEL_MOD__ 
	#ifdef WIN32
		#define KPrint(x, y)	\
			do{	\
				if(x >= DISPLAY_PRINTK_LEVEL){ \
					DbgPrint y; \
				}	\
			}while(0)
	#else
		#ifndef KPrint
			#define KPrint(x, y)	\
				do{	\
					if(x >= DISPLAY_PRINTK_LEVEL){ \
						printk y; \
					}	\
				}while(0)
		#endif
	#endif	
#else
	#ifdef WIN32
		#define KPrint(x, y)	\
			do{	\
				if(x >= DISPLAY_PRINTK_LEVEL){ \
					printf y; \
				}	\
			}while(0)
	#else
		#ifndef KPrint
			#define KPrint(x, y)	\
				do{	\
					if(x >= DISPLAY_PRINTK_LEVEL){ \
						__xLogPrint y; \
					}	\
				}while(0)
		#endif

	#endif		
#endif
 
#ifndef WIN32
// -- #define DbgPrint(fmt,arg...) KPrint(MSG_LEVEL, (fmt, ##arg))
#endif

#ifdef WIN32
	#define u_short unsigned short
	#define HDEV HANDLE
	#define HDEV_NULL NULL
#else
	 
	#define HDEV int
	#define HDEV_NULL (-1)
#endif

#ifdef WIN32
	#include "atomic_port.h"
#else
	#ifndef __IN_KERNEL_MOD__
		#include "atomic_port.h"
	#endif
#endif


#define __swap_32(x) \
 (((((unsigned int )(x)) & 0xff000000u) >> 24) | ((((unsigned int )(x)) & 0x00ff0000u) >>  8) |         \
  ((((unsigned int )(x)) & 0x0000ff00u) <<  8) | ((((unsigned int )(x)) & 0x000000ffu) << 24))

#define __swap_16(x) \
 (((((unsigned short )(x)) & 0xff00u) >>  8) |         \
  ((((unsigned short )(x)) & 0x00ffu) <<  8) )
	  

#ifdef _BIG_ENDIAN

	#define __x_htole16(x) __swap_16(x)
	#define __x_htole32(x) __swap_32(x)
	#define __x_letoh16(x) __swap_16(x)
	#define __x_letoh32(x) __swap_32(x)

#else
	
	#define __x_htole16(x) (x)
	#define __x_htole32(x) (x)
	#define __x_letoh16(x) (x)
	#define __x_letoh32(x) (x)
#endif

#endif


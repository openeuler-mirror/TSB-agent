#ifndef __DATA_TYPES_H__
#define __DATA_TYPES_H__

#ifndef WIN32

#ifdef sun
#include <sys/types.h>
#include <stdint.h>

#define u_int64_t uint64_t
#define u_int32_t unsigned int
#define u_int16_t unsigned short
#define u_int8_t unsigned char
#define int64_t  long long int

#endif				/*  */

#define __int64 int64_t

#else				/*  */

// -- #define __int64 long long
// -- #error hello world

#ifndef __GCC_COMPLIE__
#define uint64_t unsigned __int64
#define int64_t __int64
#else				/*  */
#include <stdint.h>
#endif				/*  */

#define u_int64_t unsigned __int64
#define u_int32_t unsigned int
#define u_int16_t unsigned short
#define u_int8_t unsigned char

#endif				/*  */

#ifndef WIN32
    // -- #undef __int64
    // -- #define __int64 int64_t
    // -- #define __xint64 long long
    // -- #define int64_t __int64
    // -- #define u_int64_t unsigned __int64
    // -- #define u_int32_t unsigned int
    // -- #define u_int16_t unsigned short
    // -- #define u_int8_t unsigned char

#define uint_32t unsigned int
#define uint_8t unsigned char
#define uint_16t unsigned short

#define __int8 char
#define __int16 short
#define __int32 int

    // -- #define __int64 int64_t

#define BOOLEAN char
#define UINT unsigned int

#define LONG long

#define PVOID void *
#define LPVOID void *
#define DWORD unsigned int
#define WORD unsigned short

#define LPDWORD DWORD *

#define LONGLONG long long
#define ULONGLONG unsigned long long

#ifndef BOOL
#define BOOL int
#endif				/*  */

#ifndef ULONG
#define ULONG unsigned long
#endif				/*  */

#ifndef TRUE
#define TRUE (1)
#endif				/*  */

#ifndef FALSE
#define FALSE (0)
#endif				/*  */

#endif				/*  */

#endif				/*  */

#ifndef __CONST_DEF_H__
#define __CONST_DEF_H__

#define __WL_AES_KEY ("bacdefghijklmnopqrstuvwxyz1234567890ABCDEFG")
#define __SMS4_KEY_DATA ("stuvwxyz01234567")

#define __HT_UI_PIPNAME ((unsigned short)0x1100)
#define __HT_VDISK_PIPNAME ((unsigned short)0x1200)

#ifdef WIN32
#undef CFG_PATH_LENGTH
#define CFG_PATH_LENGTH (260 * 2)
#endif				/*  */

#define __CNSL_TCP_PORT (10044)

#define NETLINK_FW_MOD (22)	// -- #define MAX_LINKS 32
#define NETLINK_FLASH_MOD (29)

#endif				/*  */

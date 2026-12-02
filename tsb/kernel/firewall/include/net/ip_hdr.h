#ifndef __IP_HDR_H__
#define __IP_HDR_H__

#include "addr.h"
#include "inet_protocol.h"
#include "../data_types.h"
// -- #define __BYTE_ORDER 1
// LET __BYTE_ORDER == __LITTLE_ENDIAN

#pragma pack(1)

struct _TIMESTAMP {
	u_int8_t len;
	u_int8_t ptr;
#ifdef __LITTLE_ENDIAN
	unsigned int flags:4;
	unsigned int overflow:4;
#else
#error this system is not BIG ENDIAN;
	unsigned int overflow:4;
	unsigned int flags:4;
#endif
	u_int32_t data[9];
};

// IP header structure
typedef struct _IP_HDR {
#ifdef __LITTLE_ENDIAN
	u_int8_t ip_hl:4;	/* header length */
	u_int8_t ip_v:4;	/* version */
#else
	u_int8_t ip_v:4;	/* version */
	u_int8_t ip_hl:4;	/* header length */
#endif
	u_int8_t ip_tos;	/* type of service */
	u_short ip_len;		/* total length */
	u_short ip_id;		/* identification */
	u_short ip_off;		/* fragment offset field */
#define	IP_RF 0x8000		/* reserved fragment flag */
#define	IP_DF 0x4000		/* dont fragment flag */
#define	IP_MF 0x2000		/* more fragments flag */
#define	IP_OFFMASK 0x1fff	/* mask for fragmenting bits */
	u_int8_t ip_ttl;	/* time to live */
	u_int8_t ip_p;		/* protocol */
	u_short ip_sum;		/* checksum */
	struct INET_ADDR ip_src;
	struct INET_ADDR ip_dst;	/* source and dest address */
} IP_HDR;

// --- 取自linux的定义;
/* IP flags. */
#define IP_CE           0x8000	/* Flag: "Congestion"           */
#define IP_DF           0x4000	/* Flag: "Don't Fragment"       */
#define IP_MF           0x2000	/* Flag: "More Fragments"       */
#define IP_OFFSET       0x1FFF	/* "Fragment Offset" part       */

/*
* Time stamp option structure.
*/
struct _IP_TIMESTAMP {
	u_int8_t ipt_code;	/* IPOPT_TS */
	u_int8_t ipt_len;	/* size of structure (variable) */
	u_int8_t ipt_ptr;	/* index of current entry */
#ifdef __LITTLE_ENDIAN
	unsigned int ipt_flg:4;	/* flags, see below */
	unsigned int ipt_oflw:4;	/* overflow counter */
#else
	unsigned int ipt_oflw:4;	/* overflow counter */
	unsigned int ipt_flg:4;	/* flags, see below */
#endif
	u_int32_t data[9];
};

#define	IPVERSION	4	/* IP version number */
#define	IP_MAXPACKET	65535	/* maximum packet size */

/*
 * Definitions for IP type of service (ip_tos)
 */
#define	IPTOS_TOS_MASK		0x1E
#define	IPTOS_TOS(tos)		((tos) & IPTOS_TOS_MASK)
#define	IPTOS_LOWDELAY		0x10
#define	IPTOS_THROUGHPUT	0x08
#define	IPTOS_RELIABILITY	0x04
#define	IPTOS_LOWCOST		0x02
#define	IPTOS_MINCOST		IPTOS_LOWCOST

/*
 * Definitions for IP precedence (also in ip_tos) (hopefully unused)
 */
#define	IPTOS_PREC_MASK			0xe0
#define	IPTOS_PREC(tos)                ((tos) & IPTOS_PREC_MASK)
#define	IPTOS_PREC_NETCONTROL		0xe0
#define	IPTOS_PREC_INTERNETCONTROL	0xc0
#define	IPTOS_PREC_CRITIC_ECP		0xa0
#define	IPTOS_PREC_FLASHOVERRIDE	0x80
#define	IPTOS_PREC_FLASH		0x60
#define	IPTOS_PREC_IMMEDIATE		0x40
#define	IPTOS_PREC_PRIORITY		0x20
#define	IPTOS_PREC_ROUTINE		0x00

/*
 * Definitions for options.
 */
#define	IPOPT_COPY			0x80
#define	IPOPT_CLASS_MASK	0x60
#define	IPOPT_NUMBER_MASK	0x1f

#define	IPOPT_COPIED(o)		((o) & IPOPT_COPY)
#define	IPOPT_CLASS(o)		((o) & IPOPT_CLASS_MASK)
#define	IPOPT_NUMBER(o)		((o) & IPOPT_NUMBER_MASK)

#define	IPOPT_CONTROL		0x00
#define	IPOPT_RESERVED1		0x20
#define	IPOPT_DEBMEAS		0x40
#define	IPOPT_MEASUREMENT       IPOPT_DEBMEAS
#define	IPOPT_RESERVED2		0x60

#define	IPOPT_EOL		0	/* end of option list */
#define	IPOPT_END		IPOPT_EOL
#define	IPOPT_NOP		1	/* no operation */
#define	IPOPT_NOOP		IPOPT_NOP

#define	IPOPT_RR		7	/* record packet route */
#define	IPOPT_TS		68	/* timestamp */
#define	IPOPT_TIMESTAMP		IPOPT_TS
#define	IPOPT_SECURITY		130	/* provide s,c,h,tcc */
#define	IPOPT_SEC		IPOPT_SECURITY
#define	IPOPT_LSRR		131	/* loose source route */
#define	IPOPT_SATID		136	/* satnet id */
#define	IPOPT_SID		IPOPT_SATID
#define	IPOPT_SSRR		137	/* strict source route */
#define	IPOPT_RA		148	/* router alert */

/*
 * Offsets to fields in options other than EOL and NOP.
 */
#define	IPOPT_OPTVAL		0	/* option ID */
#define	IPOPT_OLEN		1	/* option length */
#define	IPOPT_OFFSET		2	/* offset within option */
#define	IPOPT_MINOFF		4	/* min value of above */

#define	MAX_IPOPTLEN		40

/* flag bits for ipt_flg */
#define	IPOPT_TS_TSONLY		0	/* timestamps only */
#define	IPOPT_TS_TSANDADDR	1	/* timestamps and addresses */
#define	IPOPT_TS_PRESPEC	3	/* specified modules only */

/* bits for security (not byte swapped) */
#define	IPOPT_SECUR_UNCLASS	0x0000
#define	IPOPT_SECUR_CONFID	0xf135
#define	IPOPT_SECUR_EFTO	0x789a
#define	IPOPT_SECUR_MMMM	0xbc4d
#define	IPOPT_SECUR_RESTR	0xaf13
#define	IPOPT_SECUR_SECRET	0xd788
#define	IPOPT_SECUR_TOPSECRET	0x6bc5

/*
 * Internet implementation parameters.
 */
#define	MAXTTL		255	/* maximum time to live (seconds) */
#define	IPDEFTTL	64	/* default ttl, from RFC 1340 */
#define	IPFRAGTTL	60	/* time to live for frags, slowhz */
#define	IPTTLDEC	1	/* subtracted when forwarding */

#define	IP_MSS		576	/* default maximum segment size */

#pragma pack()

#endif				/* __IP_HDR_H__/ip.h */

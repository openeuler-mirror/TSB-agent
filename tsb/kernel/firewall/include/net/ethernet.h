#ifndef __ETHERNET_H__
#define __ETHERNET_H__
//
//========================code from refdom===================================//
#define EPT_IP		 0x0800	/* type: IP     */
#define EPT_ARP		 0x0806	/* type: ARP */
#define EPT_RARP	 0x8035	/* type: RARP */
#define ARP_HARDWARE 0x0001	/* Dummy type for 802.3 frames  */
#define	ARP_REQUEST	 0x0001	/* ARP request */
#define	ARP_REPLY	 0x0002	/* ARP reply */
#define EPT_IPV6     0x86DD	// -- ip v6
#define EPT_VLAN     0x8100	// -- vlan data;
// -- 0x8863 (pppoe 发现阶段)
// -- 0x8864 (pppoe 会话阶段)
#define MASK_VLAN_ID (4096-1)
#pragma pack(1)			// -- 取消内存大小自动对齐

// ------------------------
typedef struct _EHHDR {
	unsigned char eh_dst[6];	/* destination ethernet addrress */
	unsigned char eh_src[6];	/* source ethernet addresss */
	unsigned short eh_type;	/* ethernet pachet type */
} EHHDR, *PEHHDR;
typedef struct _VLAN_EHHDR {
	unsigned char eh_dst[6];
	unsigned char eh_src[6];
	unsigned short eh_type;	// -- 0x8100               
	unsigned short eh_vlan_tci;	// -- 1-12 VID                    
	unsigned short eh_type_org;
} VLAN_EHHDR, *PVLAN_EHHDR;

// ------------------------
typedef struct _ARP_HDR {
	unsigned short arp_hrd;	/* format of hardware address */
	unsigned short arp_pro;	/* format of protocol address */
	unsigned char arp_hln;	/* length of hardware address */
	unsigned char arp_pln;	/* length of protocol address */
	unsigned short arp_op;	/* ARP/RARP operation */
	unsigned char arp_sha[6];	/* sender hardware address */
	unsigned int arp_spa;	/* sender protocol address */
	unsigned char arp_tha[6];	/* target hardware address */
	unsigned int arp_tpa;	/* target protocol address */

	// -- unsigned char   arp_padding[18];
} ARP_HDR, *PARP_HDR;
typedef struct _ARP_PACKET {
	EHHDR eh_hdr;
	ARP_HDR arp_hdr;
} ARP_PACKET, *PARP_PACKET;
typedef struct _VLAN_ARP_PACKET {
	VLAN_EHHDR eh_hdr;
	ARP_HDR arp_hdr;
} VLAN_ARP_PACKET, *PVLAN_ARP_PACKET;

#pragma pack()

#endif

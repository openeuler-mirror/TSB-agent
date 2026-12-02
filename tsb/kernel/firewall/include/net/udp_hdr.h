#ifndef __UDP_HDR_H__
#define __UDP_HDR_H__

#pragma pack(1)
//typedef struct _udp_hdr udp_hdr;
typedef struct _UDP_HDR {
	u_int16_t uh_sport;	// source port 
	u_int16_t uh_dport;	// destination port 
	u_int16_t uh_ulen;	// udp length   
	// 数据报的长度是指包括报头和数据部分在
	// 内的总的字节数。因为报头的长度是固定
	// 的，所以该域主要被用来计算可变长度的
	// 数据部分（又称为数据负载）。
	u_int16_t uh_sum;	// udp checksum 
} UDP_HDR;


#pragma pack()

#endif				/*  */

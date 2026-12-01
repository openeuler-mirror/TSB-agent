#ifndef __ADDR_H__
#define __ADDR_H__

#pragma pack(1)
struct INET_ADDR {
	union {
		struct {
			u_int8_t s_b1, s_b2, s_b3, s_b4;
		} S_un_b;
		struct {
			u_int16_t s_w1, s_w2;
		} S_un_w;
		u_int32_t S_addr;
	} Sun;
};
#pragma pack()

#endif

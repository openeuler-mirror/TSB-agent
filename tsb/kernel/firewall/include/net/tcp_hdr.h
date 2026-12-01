
#ifndef __TCP_HDR_H__
#define __TCP_HDR_H__
#pragma pack(1)
// tcp_hdr
typedef struct _TCP_HDR {
	u_int16_t source;	// source port;
	u_int16_t dest;		// destination port;
	u_int32_t seq;
	u_int32_t ack_seq;
#ifdef __LITTLE_ENDIAN
	u_int8_t res1:4;
	u_int8_t doff:4;
	u_int8_t fin:1;
	u_int8_t syn:1;
	u_int8_t rst:1;
	u_int8_t psh:1;
	u_int8_t ack:1;
	u_int8_t urg:1;
	u_int8_t res2:2;
#else

#error "cant be BIG ENDIAN"
	u_int8_t doff:4;
	u_int8_t res1:4;
	u_int8_t res2:2;
	u_int8_t urg:1;
	u_int8_t ack:1;
	u_int8_t psh:1;
	u_int8_t rst:1;
	u_int8_t syn:1;
	u_int8_t fin:1;
#endif
	u_int16_t window;
	u_int16_t check;
	u_int16_t urg_ptr;
} TCP_HDR;

//  -- 
//  -- enum
//  -- {
//  --   TCP_ESTABLISHED = 1,
//  --   TCP_SYN_SENT,
//  --   TCP_SYN_RECV,
//  --   TCP_FIN_WAIT1,
//  --   TCP_FIN_WAIT2,
//  --   TCP_TIME_WAIT,
//  --   TCP_CLOSE,
//  --   TCP_CLOSE_WAIT,
//  --   TCP_LAST_ACK,
//  --   TCP_LISTEN,
//  --   TCP_CLOSING   /* now a valid state */
//  -- };
#pragma pack()
static __inline__ int seq_before(unsigned int seq1, unsigned int seq2)
{
	return (int) (seq1 - seq2) < 0;
}

#define seq_after(seq2, seq1)       seq_before(seq1, seq2)

// is s2<=s1<=s3 
static __inline__ int seq_between(unsigned int seq1, unsigned int seq2, unsigned int seq3)
{
	return seq3 - seq2 >= seq1 - seq2;
}

#endif

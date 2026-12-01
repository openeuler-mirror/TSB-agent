#ifndef __CTL_FMT_H__
#define __CTL_FMT_H__

#define __CTL_RESP_OK (0)
#define __CTL_RESP_FAILED (-1)
typedef struct __CTL_HDR {
	unsigned int uCode;
	unsigned int wParam;
	unsigned int lParam;
	unsigned int cntLen;
} __attribute__ ((packed)) CTL_HDR;

typedef struct __IOCTL_PACKET {
	CTL_HDR hdr;
	unsigned char inputBuffer[0];
} __attribute__ ((packed)) IOCTL_PACKET;

#endif				/*  */

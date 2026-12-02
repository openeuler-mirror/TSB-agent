//--来自WinSock.h
#ifndef __INET_PROTOCOL_H__
#define __INET_PROTOCOL_H__

#ifndef _XIPPROTO_IP
#define _XIPPROTO_IP              0               /* dummy for IP */
#endif	/*  */
    
#ifndef _XIPPROTO_ICMP
#define _XIPPROTO_ICMP            1               /* control message protocol */
#endif	/*  */
    
#ifndef _XIPPROTO_IGMP
#define _XIPPROTO_IGMP            2               /* group management protocol */
#endif	/*  */
    
#ifndef _XIPPROTO_GGP
#define _XIPPROTO_GGP             3               /* gateway^2 (deprecated) */
#endif	/*  */
    
#ifndef _XIPPROTO_TCP
#define _XIPPROTO_TCP             6               /* tcp */
#endif	/*  */
    
#ifndef _XIPPROTO_PUP
#define _XIPPROTO_PUP             12              /* pup */
#endif	/*  */
#ifndef _XIPPROTO_UDP
#define _XIPPROTO_UDP             17              /* user datagram protocol */
#endif	/*  */
    
#ifndef _XIPPROTO_IDP
#define _XIPPROTO_IDP             22              /* xns idp */
#endif	/*  */
    
#ifndef _XIPPROTO_ND
#define _XIPPROTO_ND              77              /* UNOFFICIAL net disk proto */
#endif	/*  */
    
#ifndef _XIPPROTO_OSPF
#define _XIPPROTO_OSPF            89 		/* OSPF 协议*/
#endif
    
#ifndef _XIPPROTO_RAW
#define _XIPPROTO_RAW             255             /* raw IP packet */
#endif	/*  */
    
#ifndef _XIPPROTO_MAX
#define _XIPPROTO_MAX             256
#endif
#define	_XIPPROTO_ESP	          50	// -- WFP_ESP_RAW_PROTOCOL_ID
#define	_XIPPROTO_ESP_DST         52	// -- WFP_ESP_RAW_PROTOCOL_ID_DST
#endif

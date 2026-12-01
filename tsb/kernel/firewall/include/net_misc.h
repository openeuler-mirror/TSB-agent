#ifndef __NET_MISC_H__
#define __NET_MISC_H__
__inline__ static char *__get_ip(char *buffer, unsigned int ip)
{
	unsigned char *ptr = (unsigned char *) &ip;

#ifdef WIN32
	_snprintf(buffer, 16, "%d.%d.%d.%d", (unsigned int) ptr[0], (unsigned int) ptr[1],
		  (unsigned int) ptr[2], (unsigned int) ptr[3]);

#else	/*  */
	snprintf(buffer, 16, "%d.%d.%d.%d", (unsigned int) ptr[0], (unsigned int) ptr[1],
		 (unsigned int) ptr[2], (unsigned int) ptr[3]);

#endif /*  */
	buffer[15] = 0;
	return buffer;
}

#endif /*  */

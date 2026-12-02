#ifndef __XOBJECT_H__
#define __XOBJECT_H__
typedef struct __XOBJECT XOBJECT;
typedef void (*DestroyAtomPtr)(void *atom);

#pragma pack(4)
struct __XOBJECT {

#ifdef WIN32
	long lRefCount;

#else	/*  */
	atomic_t lRefCount;

#endif	/*  */
	DestroyAtomPtr destroyPtr;
};

#pragma pack()

#ifdef __cplusplus
extern "C" {

#endif	/*  */
	long xobject_addref(void *atom);
	long xobject_release(void *atom);

#ifdef __cplusplus
}
#endif	/*  */
#endif	/*  */

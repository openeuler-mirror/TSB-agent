#include <scheme.h>

#include "xobject.h"
long xobject_addref(void *atom)
{
	long retval;

#ifdef WIN32
	retval = InterlockedIncrement(&((XOBJECT *) atom)->lRefCount);
#else	/*  */
	retval = atomic_inc_return(&((XOBJECT *) atom)->lRefCount);
#endif	/*  */
	return retval;
}

long xobject_release(void *atom)
{
	long retval;

#ifdef WIN32
	retval = InterlockedDecrement(&((XOBJECT *) atom)->lRefCount);
#else	/*  */
	retval = atomic_dec_return(&((XOBJECT *) atom)->lRefCount);
#endif	/*  */
	if (0 == retval)
	{
		if (((XOBJECT *) atom)->destroyPtr)
		{
			((XOBJECT *) atom)->destroyPtr(atom);
		}
	}
	return retval;
}

# Comment/uncomment the following line to enable/disable debugging
#DEBUG = y

ifeq ($(DEBUG),y)
DEBFLAGS = -O -g -DSCULLP_DEBUG # "-O" is needed to expand inlines
else
DEBFLAGS = -O2
endif

common-OBJECTS = common/xobject.o \
	common/net/fwPortList.o \
	common/net/fwIpList.o 

main-OBJECTS = main.o	\
	filter.o	\
	globals.o \
	init.o

total-OBJECTS = $(main-OBJECTS) $(common-OBJECTS)
KBUILD_EXTRA_SYMBOLS = $(M)/../platform/Module.symvers

EXTRA_CFLAGS += -I$(INC) -I$(SELF_PATH)#
EXTRA_CFLAGS += -I$(src)/../include
EXTRA_CFLAGS += -I$(src)/../platform
TARGET = httcnet.ko

ifneq ($(KERNELRELEASE),)
httcnet-objs := $(total-OBJECTS)
obj-m	:= httcnet.o
else

#添加相应的头文件目录
PRIVATE_INC = $(shell pwd)/include
__SELF = $(shell pwd)/
KERNELDIR ?= /lib/modules/$(shell uname -r)/build
PWD       := $(shell pwd)

modules:
	$(MAKE) -C $(KERNELDIR) M=$(PWD) INC=$(PRIVATE_INC) SELF_PATH=$(__SELF) modules
endif

clean:
	$(MAKE) -C $(KERNELDIR) M=$(PWD) clean
	rm -rf *.o $(total-OBJECTS) *~ core .depend .*.cmd *.ko *.mod.c .tmp_versions 
	rm -rf ../common/.*.o.cmd ../common/net/.*.o.cmd ../dev_ctl_kernel/.*.o.cmd

depend .depend dep:
	$(CC) $(CFLAGS) -M *.c > .depend

ifeq (.depend,$(wildcard .depend))
include .depend
endif

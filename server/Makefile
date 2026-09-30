# Host Server Makefile
CC ?= gcc
CFLAGS ?= -Wall -Wextra -O2
WOLF_BOOT ?= ../Constraint_Env_Sim/boot
INCLUDES = -I$(WOLF_BOOT)/wolfssl -I$(WOLF_BOOT) -DWOLFSSL_USER_SETTINGS
WOLF_SRCS = $(wildcard $(WOLF_BOOT)/wolfcrypt/src/*.c)

TARGET = secure_host_server

all: $(TARGET)

$(TARGET): server.c $(WOLF_SRCS)
	$(CC) $(CFLAGS) server.c $(WOLF_SRCS) $(INCLUDES) -o $(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all clean

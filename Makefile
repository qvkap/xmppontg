CC      := cc
CFLAGS  := -O2 -Wall -Wextra -std=c11 -D_POSIX_C_SOURCE=200809L
PKGS    := libcurl openssl expat yyjson libsignal-protocol-c sqlite3
CFLAGS  += $(shell pkg-config --cflags $(PKGS))
LDFLAGS := $(shell pkg-config --libs $(PKGS)) -lpthread

SRCS    := main.c config.c tg.c xmpp.c omemo.c ini.c
TARGET  := xmpp_tg

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRCS) config.h tg.h xmpp.h omemo.h ini.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)

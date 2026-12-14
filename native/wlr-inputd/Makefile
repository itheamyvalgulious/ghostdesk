CC ?= gcc
WAYLAND_SCANNER ?= wayland-scanner
PKG_CONFIG ?= pkg-config

PKGS := wayland-client xkbcommon
CFLAGS += -O2 -Wall $(shell $(PKG_CONFIG) --cflags $(PKGS)) -I.
LDLIBS := $(shell $(PKG_CONFIG) --libs $(PKGS)) -lrt -lm

PROTO_DIR := protocols
VPTR_XML := $(PROTO_DIR)/wlr-virtual-pointer-unstable-v1.xml
VKBD_XML := $(PROTO_DIR)/virtual-keyboard-unstable-v1.xml

GEN_HEADERS := \
	wlr-virtual-pointer-unstable-v1-client-protocol.h \
	virtual-keyboard-unstable-v1-client-protocol.h

GEN_SOURCES := \
	wlr-virtual-pointer-unstable-v1-protocol.c \
	virtual-keyboard-unstable-v1-protocol.c

TARGET := wlr-inputd

.PHONY: all clean

all: $(TARGET)

wlr-virtual-pointer-unstable-v1-client-protocol.h: $(VPTR_XML)
	$(WAYLAND_SCANNER) client-header $< $@

wlr-virtual-pointer-unstable-v1-protocol.c: $(VPTR_XML)
	$(WAYLAND_SCANNER) private-code $< $@

virtual-keyboard-unstable-v1-client-protocol.h: $(VKBD_XML)
	$(WAYLAND_SCANNER) client-header $< $@

virtual-keyboard-unstable-v1-protocol.c: $(VKBD_XML)
	$(WAYLAND_SCANNER) private-code $< $@

$(TARGET): main.c $(GEN_HEADERS) $(GEN_SOURCES)
	$(CC) $(CFLAGS) -o $@ main.c $(GEN_SOURCES) $(LDFLAGS) $(LDLIBS)

clean:
	rm -f $(TARGET) $(GEN_HEADERS) $(GEN_SOURCES) *.o

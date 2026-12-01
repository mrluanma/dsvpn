CFLAGS_FILE?=.cflags
COMPILE_TEST_FILE?=.test.c
PREFIX?=/usr/local
BACKEND_FILE?=.sctp-backend

UNAME_S := $(shell uname -s)

# The SCTP stack is chosen at compile time: "kernel" (the Linux kernel stack) or
# "usrsctp" (libusrsctp). The kernel stack only exists on Linux, so it is the
# default there and is an error everywhere else.
ifeq ($(UNAME_S),Linux)
SCTP_BACKEND?=kernel
OS_CFLAGS=-D_GNU_SOURCE
else
SCTP_BACKEND?=usrsctp
endif

ifeq ($(strip $(filter kernel usrsctp,$(SCTP_BACKEND))),)
$(error SCTP_BACKEND must be "kernel" or "usrsctp", not "$(SCTP_BACKEND)")
endif

ifeq ($(SCTP_BACKEND),kernel)
ifneq ($(UNAME_S),Linux)
$(error SCTP_BACKEND=kernel is only available on Linux; use SCTP_BACKEND=usrsctp)
endif
SCTP_CFLAGS=-DUSE_KERNEL_SCTP=1
else
USRSCTP_PC?=$(shell pkg-config --exists usrsctp 2>/dev/null && echo usrsctp || echo libusrsctp)
USRSCTP_CFLAGS?=$(shell pkg-config --cflags $(USRSCTP_PC) 2>/dev/null)
USRSCTP_LIBS?=$(shell pkg-config --libs $(USRSCTP_PC) 2>/dev/null)
ifeq ($(strip $(USRSCTP_LIBS)),)
USRSCTP_LIBS=-lusrsctp
endif
ifeq ($(UNAME_S),Darwin)
USRSCTP_PREFIX?=$(shell brew --prefix libusrsctp 2>/dev/null)
ifneq ($(strip $(USRSCTP_PREFIX)),)
USRSCTP_CFLAGS+=-I$(USRSCTP_PREFIX)/include
USRSCTP_LIBS+=-L$(USRSCTP_PREFIX)/lib
endif
endif
endif

# Rebuild when SCTP_BACKEND changes instead of reporting dsvpn as up to date.
ifneq ($(shell cat "$(BACKEND_FILE)" 2>/dev/null),$(SCTP_BACKEND))
$(BACKEND_FILE): FORCE
endif

all: dsvpn

dsvpn: $(CFLAGS_FILE) $(BACKEND_FILE) Makefile src/vpn.c src/charm.c src/os.c include/charm.h include/vpn.h include/os.h
	$(CC) $$(cat "$(CFLAGS_FILE)") $(OPTFLAGS) $(OS_CFLAGS) $(SCTP_CFLAGS) $(USRSCTP_CFLAGS) -Iinclude -pthread -o $@ src/vpn.c src/charm.c src/os.c $(USRSCTP_LIBS)
	strip $@

install: dsvpn
	install -d $(PREFIX)/sbin
	install -m 0755 dsvpn $(PREFIX)/sbin

uninstall:
	rm -f $(PREFIX)/sbin/dsvpn

clean:
	rm -f dsvpn *~ $(CFLAGS_FILE) $(COMPILE_TEST_FILE)

FORCE:

$(BACKEND_FILE):
	printf '%s\n' "$(SCTP_BACKEND)" > "$@"

$(CFLAGS_FILE):
	@CFLAGS="$(CFLAGS)"; \
	if [ -z "$$CFLAGS" ]; then \
		if [ ! -r "$(CFLAGS_FILE)" ]; then \
			echo "int main(void) { return 0; }" > "$(COMPILE_TEST_FILE)"; \
			for flag in -march=native -mtune=native -O3 -Wno-unused-command-line-argument; do \
				$(CC) $${CFLAGS} $${flag} "$(COMPILE_TEST_FILE)" >/dev/null 2>&1 && CFLAGS="$$CFLAGS $$flag"; \
			done; \
			rm -f a.out; \
			CFLAGS="$${CFLAGS} -Wall -W -Wshadow -Wmissing-prototypes"; \
		fi \
	fi; \
	echo "$$CFLAGS" > "$(CFLAGS_FILE)"

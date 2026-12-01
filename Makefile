CFLAGS_FILE?=.cflags
COMPILE_TEST_FILE?=.test.c
PREFIX?=/usr/local

USRSCTP_PC?=$(shell pkg-config --exists usrsctp 2>/dev/null && echo usrsctp || echo libusrsctp)
USRSCTP_CFLAGS?=$(shell pkg-config --cflags $(USRSCTP_PC) 2>/dev/null)
USRSCTP_LIBS?=$(shell pkg-config --libs $(USRSCTP_PC) 2>/dev/null)
ifeq ($(strip $(USRSCTP_LIBS)),)
USRSCTP_LIBS=-lusrsctp
endif
ifeq ($(shell uname -s),Darwin)
USRSCTP_PREFIX?=$(shell brew --prefix libusrsctp 2>/dev/null)
ifneq ($(strip $(USRSCTP_PREFIX)),)
USRSCTP_CFLAGS+=-I$(USRSCTP_PREFIX)/include
USRSCTP_LIBS+=-L$(USRSCTP_PREFIX)/lib
endif
endif

all: dsvpn

dsvpn: $(CFLAGS_FILE) Makefile src/vpn.c src/charm.c src/os.c include/charm.h include/vpn.h include/os.h
	$(CC) $$(cat "$(CFLAGS_FILE)") $(OPTFLAGS) $(USRSCTP_CFLAGS) -Iinclude -pthread -o $@ src/vpn.c src/charm.c src/os.c $(USRSCTP_LIBS)
	strip $@

install: dsvpn
	install -d $(PREFIX)/sbin
	install -m 0755 dsvpn $(PREFIX)/sbin

uninstall:
	rm -f $(PREFIX)/sbin/dsvpn

clean:
	rm -f dsvpn *~ $(CFLAGS_FILE) $(COMPILE_TEST_FILE)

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

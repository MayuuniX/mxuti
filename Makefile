CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Wshadow -Iinclude
LDFLAGS ?=

BUILD := build

CORE := src/core/sha256.c src/core/jcs.c src/core/util.c src/core/knowledge.c src/core/sign.c \
        src/core/trust.c src/core/generator.c src/core/packager.c \
        src/core/scanner.c src/core/libextract.c
CLI  := src/cli/mxuti.c

.PHONY: all test test-sign test-trust test-generate test-package gui gui-check clean install uninstall deb

all: $(BUILD)/mxuti

$(BUILD)/mxuti: $(CORE) $(CLI)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BUILD)/test_sha256: tests/test_sha256.c $(CORE)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BUILD)/test_jcs: tests/test_jcs.c $(CORE)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: $(BUILD)/test_sha256 $(BUILD)/test_jcs $(BUILD)/mxuti
	./$(BUILD)/test_sha256
	./$(BUILD)/test_jcs
	@sh -c 'if [ -x tests/test_sign.sh ];     then tests/test_sign.sh;     else echo "test_sign: skipped";     fi'
	@sh -c 'if [ -x tests/test_trust.sh ];    then tests/test_trust.sh;    else echo "test_trust: skipped";    fi'
	@sh -c 'if [ -x tests/test_generate.sh ]; then tests/test_generate.sh; else echo "test_generate: skipped"; fi'
	@sh -c 'if [ -x tests/test_package.sh ];  then tests/test_package.sh;  else echo "test_package: skipped";  fi'

test-sign: $(BUILD)/mxuti
	@sh -c 'if [ -x tests/test_sign.sh ]; then tests/test_sign.sh; else echo "test_sign: skipped"; fi'

test-trust: $(BUILD)/mxuti
	@sh -c 'if [ -x tests/test_trust.sh ]; then tests/test_trust.sh; else echo "test_trust: skipped"; fi'

test-generate: $(BUILD)/mxuti
	@sh -c 'if [ -x tests/test_generate.sh ]; then tests/test_generate.sh; else echo "test_generate: skipped"; fi'

test-package: $(BUILD)/mxuti
	@sh -c 'if [ -x tests/test_package.sh ]; then tests/test_package.sh; else echo "test_package: skipped"; fi'

GTK_CFLAGS := $(shell pkg-config --cflags gtk+-3.0 2>/dev/null)
GTK_LIBS   := $(shell pkg-config --libs   gtk+-3.0 2>/dev/null)

gui-check:
	@if [ -z "$(GTK_CFLAGS)" ]; then \
		echo "GTK3 dev headers not found."; \
		echo "Install with: sudo apt install libgtk-3-dev"; \
		exit 1; \
	fi

gui: gui-check $(BUILD)/mxuti-gui

$(BUILD)/mxuti-gui: src/gui/main.c $(CORE)
	@mkdir -p $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -Wshadow -Iinclude $(GTK_CFLAGS) -o $@ src/gui/main.c $(CORE) $(GTK_LIBS)

clean:
	rm -rf $(BUILD)

# --- install / uninstall / deb ---
PREFIX ?= $(HOME)/.local
DESTDIR ?=
VERSION := 0.1.0
ARCH := $(shell dpkg-architecture -qDEB_HOST_ARCH 2>/dev/null || echo amd64)

install: all gui
	install -d $(DESTDIR)$(PREFIX)/bin
	install -d $(DESTDIR)$(PREFIX)/share/applications
	install -d $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps
	install -d $(DESTDIR)$(PREFIX)/share/doc/mxuti
	install -m 755 $(BUILD)/mxuti     $(DESTDIR)$(PREFIX)/bin/mxuti
	install -m 755 $(BUILD)/mxuti-gui $(DESTDIR)$(PREFIX)/bin/mxuti-gui
	install -m 644 data/mxuti.desktop           $(DESTDIR)$(PREFIX)/share/applications/
	install -m 644 data/mxuti-terminal.desktop  $(DESTDIR)$(PREFIX)/share/applications/
	install -m 644 data/mxuti.svg               $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/
	install -m 644 README.md ECOSYSTEM.md       $(DESTDIR)$(PREFIX)/share/doc/mxuti/
	install -m 644 docs/LICENSE                 $(DESTDIR)$(PREFIX)/share/doc/mxuti/LICENSE
	install -m 644 docs/copyright               $(DESTDIR)$(PREFIX)/share/doc/mxuti/copyright
	@echo "Installed to $(DESTDIR)$(PREFIX)"

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/mxuti
	rm -f $(DESTDIR)$(PREFIX)/bin/mxuti-gui
	rm -f $(DESTDIR)$(PREFIX)/share/applications/mxuti.desktop
	rm -f $(DESTDIR)$(PREFIX)/share/applications/mxuti-terminal.desktop
	rm -f $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/mxuti.svg
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/mxuti
	@echo "Uninstalled from $(DESTDIR)$(PREFIX)"

deb: all gui
	@bash scripts/build-deb.sh

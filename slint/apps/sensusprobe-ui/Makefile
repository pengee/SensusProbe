# make          the package folder, build/pkg
# make run      in the simulator
# make look     what is on the screens, as text and pictures, and the mistakes in them; sim/ihu_look.py has the steps
# make test     everything; ONLY=car or ONLY="note thread" for the tests that start so. Results and pictures: build/test
# make dist     dist/: the package as a zip and the source code as a zip
# make usb VER=AB   dist/: a VBF for a USB stick (docs/packaging.md: letters go up every time; not the shape for an IHU 3.2)
ROOT    := ../..
IHU_SDK := $(ROOT)/OpenIHU/sdk
APP     := build/unused
EXE     := build/sensusprobeui.exe
RUST    := target/armv7-ihu-ce7/release/sensusprobeui.lib
QT      := build/lib
PKG     := build/pkg
VERSION := $(shell sed -n 's/^VersionName *= *\([^ ;]*\).*/\1/p' app.conf)
include $(IHU_SDK)/sdk.mk
.DEFAULT_GOAL := pkg
# a program that fails a check must not lie there as if it were good
.DELETE_ON_ERROR:
# The IHU 3.0 has a Cortex-A9: no divide instruction, no fused multiply-add. A program for the 3.2's A15 crashes there.
IHU_CFLAGS := $(subst cortex-a15,cortex-a9,$(subst vfpv4-d16,vfpv3-d16,$(IHU_CFLAGS)))
OBJ     := $(addprefix build/,host.o log.o crash.o screen.o rt64.o start.o ihulib.o entry.o) $(patsubst host/car/%.c,build/%.o,$(wildcard host/car/*.c))

# the vendored capture engine (engine/PROVENANCE.md: byte-identical to production):
# same toolchain and flags; -D_WIN32_WCE=700 lights the CE branches; the port
# shims in engine/port provide windows.h/string.h/stdlib.h over the kit's ce.h.
# Its extra coredll imports are generated into build/ext with the kit's own
# ihu-genimports.py - the submodule stays untouched.
EXT        := build/ext
ENG_CFLAGS := $(IHU_CFLAGS) -D_WIN32_WCE=700 -Iengine -Iengine/port -I$(EXT)
OBJ        += $(addprefix build/eng_,$(patsubst %.c,%.o,$(notdir $(wildcard engine/*.c)))) \
              build/eng_libc.o build/eng_log.o build/eng_canary.o
# one rule, all three generator outputs (multi-target: the recipe runs once)
$(EXT)/imports_coredll_ext.h $(EXT)/libihu_coredll_ext.a $(EXT)/coredll_ext.lib: engine/spec/coredll_ext.spec | build
	python3 $(IHU_SDK)/tools/ihu-genimports.py $< --inc $(EXT) --lib $(EXT) --tmp build/genext
build/eng_%.o: engine/%.c engine/cap32.h engine/sp.h $(EXT)/imports_coredll_ext.h Makefile | build
	$(CC) $(ENG_CFLAGS) -c $< -o $@
build/eng_libc.o: engine/port/engine_libc.c engine/port/windows.h engine/port/string.h engine/port/stdlib.h $(EXT)/imports_coredll_ext.h Makefile | build
	$(CC) $(ENG_CFLAGS) -c $< -o $@
build/eng_log.o: engine/port/engine_log.c engine/port/windows.h $(EXT)/imports_coredll_ext.h Makefile | build
	$(CC) $(ENG_CFLAGS) -c $< -o $@
build/eng_canary.o: engine/port/canary.c engine/port/windows.h engine/port/string.h engine/port/stdlib.h engine/cap32.h $(EXT)/imports_coredll_ext.h Makefile | build
	$(CC) $(ENG_CFLAGS) -c $< -o $@

# the internet and the position: only with the folder host/net
ifneq ($(wildcard host/net),)
BEARSSL := $(ROOT)/third_party/bearssl
OBJ     += build/net.o build/roots.o
TLS     := build/bearssl.lib
# BearSSL gets its random numbers and the time from host/net/net.c
TLS_CFLAGS := -isystem host/net/libc -I$(BEARSSL)/inc -DBR_USE_WIN32_RAND=0 -DBR_USE_WIN32_TIME=0
build/%.o: host/net/%.c host/net/net.h host/host.h host/log.h Makefile | build
	$(CC) $(IHU_CFLAGS) $(TLS_CFLAGS) -c $< -o $@
build/bearssl.lib: $(patsubst $(BEARSSL)/src/%.c,build/bearssl/%.o,$(shell find $(BEARSSL)/src -name '*.c'))
	rm -f $@ && llvm-ar rcs $@ $^
build/bearssl/%.o: $(BEARSSL)/src/%.c Makefile
	@mkdir -p $(@D)
	@$(CC) $(IHU_CFLAGS) $(TLS_CFLAGS) -I$(BEARSSL)/src -w -c $< -o $@
endif

pkg: $(EXE) app/qml/main.qml app.conf $(wildcard icons/*.png) LICENSE THIRD-PARTY.md
	rm -rf $(PKG) && mkdir -p $(PKG)/qml
	cp $(EXE) icons/*.png LICENSE THIRD-PARTY.md $(PKG)/
	cp app/qml/main.qml $(PKG)/qml/
	python3 $(ROOT)/tools/ihu-manifest.py app.conf $(PKG)
build/%.o: host/%.c host/host.h host/log.h Makefile | build
	$(CC) $(IHU_CFLAGS) -c $< -o $@
build/%.o: host/car/%.c host/car/car.h host/host.h host/log.h Makefile | build
	$(CC) $(IHU_CFLAGS) -c $< -o $@
build/%.o: host/%.cpp host/host.h host/log.h host/qt51.h host/guard.h app.conf Makefile | build
	clang++ $(IHU_CFLAGS) -DVERSION='L"$(VERSION)"' -std=c++17 -fno-exceptions -fno-rtti -fno-threadsafe-statics -c $< -o $@
build/%.o: $(IHU_SDK)/crt/%.c Makefile | build
	$(CC) $(IHU_CFLAGS) -c $< -o $@
build/entry.o: $(IHU_SDK)/crt/entry.s | build
	$(CC) --target=thumbv7-pc-windows-msvc -c $< -o $@
build: ; mkdir -p build
$(QT)/libihu_qt.a: host/qt.imports | build
	python3 $(IHU_SDK)/tools/ihu-cxximports.py $< --lib $(QT) --tmp build/imports
$(RUST): rustflags.py ui/fonts/none.conf $(wildcard src/*.rs icons/icon.svg) $(wildcard ui/*.slint ui/icons/*.svg ui/kit/*.slint ui/kit/icons/*.svg) Cargo.toml Cargo.lock build.rs armv7-ihu-ce7.json .cargo/config.toml
	FONTCONFIG_FILE="$(CURDIR)/ui/fonts/none.conf" CARGO_ENCODED_RUSTFLAGS="$$(python3 rustflags.py)" cargo build --release
$(EXE): $(OBJ) $(RUST) $(QT)/libihu_qt.a $(TLS) $(EXT)/libihu_coredll_ext.a
	$(LD) /machine:arm /filealign:0x1000 /subsystem:windows /entry:ihu_arm_entry /nodefaultlib /base:0x10000 /Brepro /map:build/sensusprobeui.map \
	  /merge:.rdata=.data /out:$@ $(OBJ) $(RUST) $(TLS) $(QT)/libihu_qt.a $(QT)/Qt5Core.lib $(QT)/Qt5Gui.lib $(QT)/Qt5Quick.lib \
	  $(IHU_SDK)/lib/libihu_coredll.a $(IHU_SDK)/lib/coredll.lib \
	  $(EXT)/libihu_coredll_ext.a $(EXT)/coredll_ext.lib
	python3 $(IHU_SDK)/tools/ihu-cefix.py $@
	python3 $(IHU_SDK)/tools/ihu-check.py $@
	python3 $(ROOT)/tools/ihu-a9-check.py $@
run: pkg
	$(ROOT)/sim/ihu-tile-sim.py $(PKG)/sensusprobeui.exe
# the app as text, with the mistakes in its screens: make look STEPS="full 'tap Add' look"
look: pkg
	$(ROOT)/sim/ihu_look.py . $(STEPS)
test: pkg
	uv run --no-project --python 3.13 --with PySide6-Essentials --with pillow tests/run.py $(PKG) build/test $(ONLY)
THIRD-PARTY.md: Cargo.lock licences.py $(wildcard host/net) $(if $(BEARSSL),$(BEARSSL)/LICENSE.txt) ui/fonts/LICENSE.txt ; python3 licences.py
# the source zip holds all that a build needs besides the Rust crates, which Cargo.lock names
SRC := sensusprobe-ui-$(VERSION)-source
FILES := apps/sensusprobe-ui $(if $(BEARSSL),third_party/bearssl) tools/ihu-manifest.py tools/ihu-a9-check.py tools/test.py sim/ihu-sim.py sim/ihu-tile-sim.py sim/ihu_look.py sim/ihu_loop.py sim/ihu_logs.py sim/ihu_trouble.py sim/ihu_cover.py $(addprefix OpenIHU/sdk/,crt include spec tools runtime Makefile sdk.mk LICENSE)
dist: pkg
	mkdir -p dist && rm -rf dist/$(SRC)* dist/sensusprobe-ui-$(VERSION).zip
	cd $(PKG) && zip -qrX $(CURDIR)/dist/sensusprobe-ui-$(VERSION).zip .
	mkdir dist/$(SRC) && tar -C $(ROOT) -h --exclude=target --exclude=build --exclude=dist --exclude=__pycache__ --exclude='*.o' --exclude='*.exe' -cf - $(FILES) | tar -C dist/$(SRC) -xf -
	cp README.md LICENSE dist/$(SRC)/
	cd dist && zip -qrX $(SRC).zip $(SRC) && rm -rf $(SRC) && ls -l
VER ?= AA
usb: pkg
	mkdir -p dist && python3 $(ROOT)/tools/ihu-usb-pack.py $(PKG) dist/sensusprobe-ui-$(VER).vbf --version $(VER)
.PHONY: pkg run look test dist usb

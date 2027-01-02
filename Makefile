.PHONY: all build debug server server-debug server-static deps test wasm wasm-serve clean

LIB_DIR := .lib
ODIN_ROOT := $(shell odin root)
WASM_PATH := $(shell for d in /opt/homebrew/opt/lld*/bin /usr/local/opt/lld*/bin; do [ -x "$$d/wasm-ld" ] && printf "%s:" "$$d" && break; done)$(PATH)

$(LIB_DIR)/.ready: scripts/setup_libs.sh scripts/Info.plist
	@sh scripts/setup_libs.sh "$(LIB_DIR)"

$(LIB_DIR)/.server_ready: scripts/setup_libs.sh
	@sh scripts/setup_libs.sh "$(LIB_DIR)" --server-only

$(LIB_DIR)/.server_static_ready: scripts/setup_libs.sh
	@sh scripts/setup_libs.sh "$(LIB_DIR)" --server-static

all: build server

deps: $(LIB_DIR)/.ready

build: $(LIB_DIR)/.ready
	odin build src -out:ordp -o:speed -extra-linker-flags:"$$(cat $(LIB_DIR)/ldflags)"

debug: $(LIB_DIR)/.ready
	odin build src -out:ordp -debug -extra-linker-flags:"$$(cat $(LIB_DIR)/ldflags)"

server: $(LIB_DIR)/.server_ready
	odin build src/server -out:ordpd -o:speed -extra-linker-flags:"$$(cat $(LIB_DIR)/server_ldflags)"

server-debug: $(LIB_DIR)/.server_ready
	odin build src/server -out:ordpd -debug -extra-linker-flags:"$$(cat $(LIB_DIR)/server_ldflags)"

server-static: $(LIB_DIR)/.server_static_ready
	odin build src/server -out:ordpd-static -o:speed -extra-linker-flags:"$$(cat $(LIB_DIR)/server_static_ldflags)"

wasm:
	@mkdir -p web
	PATH="$(WASM_PATH)" odin build src/wasm -target:js_wasm32 -out:web/ordp.wasm -o:speed
	@cp "$(ODIN_ROOT)core/sys/wasm/js/odin.js" web/odin.js
	@cp assets/ordp_icon.png web/ordp_icon.png

wasm-serve: wasm
	python3 web/proxy.py

test: $(LIB_DIR)/.ready
	odin test src/wire
	odin test src/config
	odin test src/auth
	odin test src/pdu
	odin test src/dvc
	odin test src/cliprdr
	odin test src/rdpsnd
	odin test src/egfx
	odin test src/video -extra-linker-flags:"$$(cat $(LIB_DIR)/ldflags)"
	odin test src/server -extra-linker-flags:"$$(cat $(LIB_DIR)/server_ldflags)"

clean:
	rm -rf ordp ordpd ordpd-static $(LIB_DIR) web/ordp.wasm web/odin.js web/ordp_icon.png

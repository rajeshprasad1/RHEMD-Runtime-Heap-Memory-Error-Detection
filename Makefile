#***************************************************************************
# RHEMD - Runtime Heap Memory Error Detection
#
# Builds librhemd.so and the test programs in targets/.
# Run "make help" for the list of commands.
#***************************************************************************

CC          = gcc
# -g for line numbers, -O0 to keep them accurate, -fno-builtin so libc calls can be hooked
CFLAGS      = -O0 -g -fno-builtin
SHIM_CFLAGS = -shared -fPIC $(CFLAGS) -Wall -Wextra -Wshadow
FRIDA      ?= $(shell command -v frida || echo $(HOME)/frida-venv/bin/frida)

TARGET_SRC  = $(wildcard targets/*.c)
TARGET_BIN  = $(TARGET_SRC:.c=)

.PHONY: all targets run clean clean-logs help

all: librhemd.so targets

librhemd.so: src/shim.c src/memgrind.c src/memgrind.h
	$(CC) $(SHIM_CFLAGS) src/shim.c src/memgrind.c -o $@

targets: $(TARGET_BIN)

targets/%: targets/%.c
	$(CC) $(CFLAGS) $< -o $@

# case1_direct calls the rhemd_* functions itself, so it links against the library
targets/case1_direct: targets/case1_direct.c librhemd.so
	$(CC) $(CFLAGS) $< -o $@ -L. -lrhemd -Wl,-rpath,'$$ORIGIN/..'

run: librhemd.so $(TARGET)
	@test -n "$(TARGET)" || { echo "usage: make run TARGET=targets/<name>"; exit 2; }
	$(FRIDA) -f $(abspath $(TARGET)) -l scripts/hook.js --runtime=v8 -q -t 60

# hello_packed and rhemd1 have no source, so they are not removed
clean:
	rm -f librhemd.so $(TARGET_BIN)

clean-logs:
	rm -f memgrind.log memgrind-debug.log memgrind-snap.log memgrind-payload.log

help:
	@echo "make                           build librhemd.so and every program in targets/"
	@echo "make run TARGET=targets/<name> run one program under Frida (report in ./memgrind.log)"
	@echo "make clean                     remove build outputs"
	@echo "make clean-logs                remove memgrind logs from this folder"
	@echo "FRIDA=<path>                   use another Frida (default: $(FRIDA))"

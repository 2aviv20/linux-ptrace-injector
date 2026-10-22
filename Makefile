CC = gcc
CFLAGS = -Wall -Wextra -g -O2 -std=c99 -D_POSIX_C_SOURCE=200809L $(addprefix -I,$(INCLUDE_DIRS))
LDFLAGS =
LDLIBS = -ldl
AS = nasm
ASFLAGS = -f bin
BIN_DIR = bin
SRC_DIR = ./src
PAYLOAD_DIR = ./payloads

# payload.bin is architecture-specific machine code, so assemble the source that
# matches the CPU we are building on (same policy as cpu_architecture.c: the
# injector and its payload run on the host that built them).
#   x86-64 -> NASM flat binary from payload_std_out_x86_64.asm
#   arm64  -> GNU as + objcopy (raw .text) from payload_std_out_arm64.s
HOST_ARCH := $(shell uname -m)
GNU_AS  ?= as
OBJCOPY ?= objcopy

# Per-CPU code lives in src/cpu_architecture/: cpu_architecture.c dispatches to
# the per-arch bodies in intel64.c (*_x64) and arm64.c (*_arm64). This is local
# ptrace injection, so the injector runs on the same CPU it was built on; each
# arch file is wrapped in #if, so the non-matching one compiles to nothing.
# ARCH_DIR is also on the include path (see CFLAGS) so the rest of the tree can
# still `#include "cpu_architecture.h"`.
ARCH_DIR = $(SRC_DIR)/cpu_architecture
ARCH_SRC = $(ARCH_DIR)/cpu_architecture.c \
           $(ARCH_DIR)/intel64.c \
           $(ARCH_DIR)/arm64.c
ARCH_HDRS = $(ARCH_DIR)/cpu_architecture.h

# Each injector module lives in its own folder under src/ (module/module.{c,h}),
# with main.c at the src root. Every folder is added to the include path so the
# sources keep using `#include "module.h"` without path prefixes.
MODULE_DIRS = injector_impl \
              input_from_user \
              shellcode_injector \
              shared_object_injector \
              remote_symbols \
              test_output
INCLUDE_DIRS = $(SRC_DIR) $(ARCH_DIR) $(addprefix $(SRC_DIR)/,$(MODULE_DIRS))

INJECTOR_SRC = $(SRC_DIR)/main.c \
               $(SRC_DIR)/injector_impl/injector_impl.c \
               $(SRC_DIR)/input_from_user/input_from_user.c \
               $(SRC_DIR)/shellcode_injector/shellcode_injector.c \
               $(SRC_DIR)/shared_object_injector/shared_object_injector.c \
               $(SRC_DIR)/remote_symbols/remote_symbols.c \
               $(SRC_DIR)/test_output/test_output.c
INJECTOR_HDRS = $(SRC_DIR)/injector_impl/injector_impl.h \
                $(SRC_DIR)/input_from_user/input_from_user.h \
                $(SRC_DIR)/shellcode_injector/shellcode_injector.h \
                $(SRC_DIR)/shared_object_injector/shared_object_injector.h \
                $(SRC_DIR)/remote_symbols/remote_symbols.h \
                $(SRC_DIR)/test_output/test_output.h

TARGETS = $(BIN_DIR)/injector \
          $(BIN_DIR)/payload.bin \
          $(BIN_DIR)/flag.txt \
          $(BIN_DIR)/sharedObject.so

all: $(TARGETS)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/injector: $(INJECTOR_SRC) $(INJECTOR_HDRS) \
                     $(ARCH_SRC) $(ARCH_HDRS) | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ $(INJECTOR_SRC) $(ARCH_SRC) $(LDFLAGS) $(LDLIBS)


ifeq ($(filter aarch64 arm64,$(HOST_ARCH)),)
# x86-64 (and any other host NASM targets): flat binary straight from NASM.
$(BIN_DIR)/payload.bin: $(PAYLOAD_DIR)/payload_std_out_x86_64.asm | $(BIN_DIR)
	$(AS) $(ASFLAGS) -o $@ $<
else
# arm64: assemble to an object, then strip it down to the raw .text bytes.
$(BIN_DIR)/payload.bin: $(PAYLOAD_DIR)/payload_std_out_arm64.s | $(BIN_DIR)
	$(GNU_AS) $< -o $(BIN_DIR)/payload.o
	$(OBJCOPY) -O binary --only-section=.text $(BIN_DIR)/payload.o $@
	rm -f $(BIN_DIR)/payload.o
endif

$(BIN_DIR)/flag.txt: $(PAYLOAD_DIR)/flag.txt | $(BIN_DIR)
	cp $< $@

$(BIN_DIR)/sharedObject.so: $(PAYLOAD_DIR)/sharedObject.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -rf $(BIN_DIR)

# Controlled target programs used by the integration tests. Each tests/target_*.c
# builds to bin/<name>. -pthread is harmless for the single-threaded ones.
$(BIN_DIR)/target_%: tests/target_%.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

# libc-variant targets: one source (tests/target_libc.c), four
# (compiler, linkage) combinations. The musl builds need musl-gcc and are
# skipped automatically when it is not installed, so `make test` still works.
MUSL_CC ?= musl-gcc
HAVE_MUSL := $(shell command -v $(MUSL_CC) >/dev/null 2>&1 && echo yes)

$(BIN_DIR)/target_glibc_dynamic: tests/target_libc.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

$(BIN_DIR)/target_glibc_static: tests/target_libc.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -static -o $@ $< $(LDFLAGS)

$(BIN_DIR)/target_musl_dynamic: tests/target_libc.c | $(BIN_DIR)
	$(MUSL_CC) $(CFLAGS) -o $@ $<

$(BIN_DIR)/target_musl_static: tests/target_libc.c | $(BIN_DIR)
	$(MUSL_CC) $(CFLAGS) -static -o $@ $<

LIBC_TARGETS := $(BIN_DIR)/target_glibc_dynamic $(BIN_DIR)/target_glibc_static
ifeq ($(HAVE_MUSL),yes)
LIBC_TARGETS += $(BIN_DIR)/target_musl_dynamic $(BIN_DIR)/target_musl_static
endif

libc-targets: $(LIBC_TARGETS)
	@echo "Built libc targets: $^"
ifneq ($(HAVE_MUSL),yes)
	@echo "NOTE: musl-gcc not found; skipped target_musl_dynamic/target_musl_static"
endif

# Build every test target binary (the injector itself is built by `all`).
test-build: $(BIN_DIR)/target_multi_thread \
            $(BIN_DIR)/target_single_thread \
            $(BIN_DIR)/target_fork \
            $(BIN_DIR)/target_signals \
            $(BIN_DIR)/target_signal_stress \
            $(LIBC_TARGETS)
	@echo "Built test targets: $^"

# Full test run: clean, build the injector + payloads, build the test target
# programs, then execute the Python integration suite. Recursive $(MAKE) calls
# guarantee the steps run in order. `make test` fails if the suite fails.
PYTHON ?= python3
test:
	$(MAKE) clean
	$(MAKE) all
	$(MAKE) test-build
	$(PYTHON) tests/run_tests.py

.PHONY: all clean test test-build libc-targets

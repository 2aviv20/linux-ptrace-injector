CC = gcc
CFLAGS = -Wall -Wextra -g -O2 -std=c99 -D_POSIX_C_SOURCE=200809L -I$(SRC_DIR)
LDFLAGS =
LDLIBS = -ldl
AS = nasm
ASFLAGS = -f bin
BIN_DIR = bin
SRC_DIR = ./src
PAYLOAD_DIR = ./payloads

# Select the architecture-specific implementation from the host CPU. This is
# local ptrace injection, so the injector runs on the same CPU as its target;
# the architecture built in must match the one it runs on. Add a branch here
# alongside a new src/arch/arch_<arch>.c to support another architecture.
ARCH := $(shell uname -m)
ifeq ($(ARCH),x86_64)
ARCH_SRC = $(SRC_DIR)/arch/arch_x86_64.c
else ifeq ($(ARCH),aarch64)
ARCH_SRC = $(SRC_DIR)/arch/arch_aarch64.c
else
$(error Unsupported architecture '$(ARCH)': build on x86_64 or aarch64)
endif
ARCH_HDRS = $(SRC_DIR)/arch/arch.h \
            $(SRC_DIR)/arch/x86_64.h \
            $(SRC_DIR)/arch/aarch64.h

TARGETS = $(BIN_DIR)/injector \
          $(BIN_DIR)/payload.bin \
          $(BIN_DIR)/flag.txt \
          $(BIN_DIR)/sharedObject.so

all: $(TARGETS)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/injector: $(SRC_DIR)/main.c \
                     $(SRC_DIR)/injector_impl.c \
                     $(SRC_DIR)/input_from_user.c \
                     $(SRC_DIR)/input_from_user.h \
                     $(SRC_DIR)/shellcode_injector.c \
                     $(SRC_DIR)/shellcode_injector.h \
                     $(SRC_DIR)/shared_object_injector.c \
                     $(SRC_DIR)/shared_object_injector.h \
                     $(SRC_DIR)/remote_symbols.c \
                     $(SRC_DIR)/remote_symbols.h \
                     $(SRC_DIR)/test_output.c \
                     $(SRC_DIR)/test_output.h \
                     $(SRC_DIR)/injector_impl.h \
                     $(ARCH_SRC) \
                     $(ARCH_HDRS) | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ \
		$(SRC_DIR)/main.c \
		$(SRC_DIR)/injector_impl.c \
		$(SRC_DIR)/input_from_user.c \
		$(SRC_DIR)/shellcode_injector.c \
		$(SRC_DIR)/shared_object_injector.c \
		$(SRC_DIR)/remote_symbols.c \
		$(SRC_DIR)/test_output.c \
		$(ARCH_SRC) \
		$(LDFLAGS) $(LDLIBS)


$(BIN_DIR)/payload.bin: $(PAYLOAD_DIR)/payload_std_out.asm | $(BIN_DIR)
	$(AS) $(ASFLAGS) -o $@ $<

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

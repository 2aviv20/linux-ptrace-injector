CC = gcc
CFLAGS = -Wall -Wextra -g -O2 -std=c99 -D_POSIX_C_SOURCE=200809L
LDFLAGS =
LDLIBS = -ldl
AS = nasm
ASFLAGS = -f bin
BIN_DIR = bin
SRC_DIR = ./src
PAYLOAD_DIR = ./payloads

TARGETS = $(BIN_DIR)/injector \
          $(BIN_DIR)/example \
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
                     $(SRC_DIR)/injector_impl.h | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ \
		$(SRC_DIR)/main.c \
		$(SRC_DIR)/injector_impl.c \
		$(SRC_DIR)/input_from_user.c \
		$(SRC_DIR)/shellcode_injector.c \
		$(SRC_DIR)/shared_object_injector.c \
		$(SRC_DIR)/remote_symbols.c \
		$(LDFLAGS) $(LDLIBS)

$(BIN_DIR)/example: $(SRC_DIR)/example.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BIN_DIR)/payload.bin: $(PAYLOAD_DIR)/payload_std_out.asm | $(BIN_DIR)
	$(AS) $(ASFLAGS) -o $@ $<

$(BIN_DIR)/flag.txt: $(PAYLOAD_DIR)/flag.txt | $(BIN_DIR)
	cp $< $@

$(BIN_DIR)/sharedObject.so: $(PAYLOAD_DIR)/sharedObject.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -rf $(BIN_DIR)

$(BIN_DIR)/attach_test: tests/attach_test.c injector_impl.c injector_impl.h | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ tests/attach_test.c -Wl,--wrap=ptrace -Wl,--wrap=waitpid $(LDFLAGS)

test: $(BIN_DIR)/attach_test
	./$(BIN_DIR)/attach_test

.PHONY: all clean test

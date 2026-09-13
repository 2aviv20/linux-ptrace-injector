CC = gcc
CFLAGS = -Wall -Wextra -g -O2 -std=c99
LDFLAGS =
AS = nasm
ASFLAGS = -f bin
BIN_DIR = bin
SRC_DIR = .

TARGETS = $(BIN_DIR)/injector $(BIN_DIR)/example \
	$(BIN_DIR)/payload.bin $(BIN_DIR)/payload_write_to_file.bin \
	$(BIN_DIR)/flag.txt

all: $(TARGETS)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/injector: $(SRC_DIR)/injector.c $(SRC_DIR)/injector_impl.c $(SRC_DIR)/injector.h | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ $(SRC_DIR)/injector.c $(SRC_DIR)/injector_impl.c $(LDFLAGS)

$(BIN_DIR)/example: $(SRC_DIR)/example.c | $(BIN_DIR)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(BIN_DIR)/payload.bin: $(SRC_DIR)/payload_std_out.asm | $(BIN_DIR)
	$(AS) $(ASFLAGS) -o $@ $<

$(BIN_DIR)/payload_write_to_file.bin: $(SRC_DIR)/payload_write_to_file.asm | $(BIN_DIR)
	$(AS) $(ASFLAGS) -o $@ $<

$(BIN_DIR)/flag.txt: $(SRC_DIR)/flag.txt | $(BIN_DIR)
	cp $< $@

clean:
	rm -rf $(BIN_DIR)

.PHONY: all clean

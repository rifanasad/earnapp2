# EarnApp peer reimplementation — pure C11 + OpenSSL + pthreads.
# Ground truth: ../RESEARCH.md

CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter
INCLUDES = -Iinclude
LDLIBS   = -lssl -lcrypto -lpthread -ldl -lz

SRC := $(wildcard src/*.c)
OBJ := $(SRC:src/%.c=obj/%.o)
BIN := earnappd

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)
	@echo "Built: $@"

obj/%.o: src/%.c include/eapp.h | obj
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

obj:
	@mkdir -p obj

install: $(BIN)
	install -m 755 $(BIN) /usr/local/bin/$(BIN)
	@echo "Installed /usr/local/bin/$(BIN)"

clean:
	rm -rf obj $(BIN)

.PHONY: all clean install
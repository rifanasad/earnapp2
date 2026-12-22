# EarnApp peer reimplementation — pure C11 + OpenSSL + pthreads.
# Ground truth: ../RESEARCH.md

CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter
INCLUDES = -Iinclude
LDLIBS   = -lssl -lcrypto -lpthread -ldl -lz

SRC := $(wildcard src/*.c)
OBJ := $(SRC:src/%.c=obj/%.o)
BIN := earnappd

TEST_SRC := $(wildcard tests/*.c)
TEST_OBJ := $(TEST_SRC:tests/%.c=tests/obj/%.o)
TEST_BIN := tests/run_tests
TEST_DEPS := obj/common.o obj/tls.o obj/ws.o obj/net.o obj/util.o obj/status.o obj/proxy.o obj/registry.o obj/config.o

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)
	@echo "Built: $@"

obj/%.o: src/%.c include/eapp.h | obj
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

obj:
	@mkdir -p obj

tests/obj/%.o: tests/%.c include/eapp.h tests/mock_server.h tests/test_cert.h | tests/obj
	$(CC) $(CFLAGS) $(INCLUDES) -Itests -c $< -o $@

tests/obj:
	@mkdir -p tests/obj

$(TEST_BIN): $(TEST_OBJ) $(TEST_DEPS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

install: $(BIN)
	install -m 755 $(BIN) /usr/local/bin/$(BIN)
	@echo "Installed /usr/local/bin/$(BIN)"

clean:
	rm -rf obj tests/obj $(BIN) $(TEST_BIN)

.PHONY: all clean install test

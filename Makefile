# EarnApp peer reimplementation — pure C11 + OpenSSL + pthreads.
# Ground truth: ../RESEARCH.md

.DEFAULT_GOAL := all

CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wno-unused-parameter
INCLUDES = -Iinclude
LDLIBS   = -lssl -lcrypto -lpthread -ldl -lz -lm

SRC := $(wildcard src/*.c)
OBJ := $(SRC:src/%.c=obj/%.o)
BIN := earnappd

TEST_SRC := tests/test_main.c tests/mock_server.c
TEST_OBJ := $(TEST_SRC:tests/%.c=tests/obj/%.o)
TEST_BIN := tests/run_tests
TEST_DEPS := obj/common.o obj/tls.o obj/ws.o obj/net.o obj/stream.o obj/loop.o obj/dial.o obj/util.o obj/status.o obj/proxy.o obj/registry.o obj/config.o obj/registration.o

TUNNEL_TEST_BIN := tests/run_tunnel_tests
TUNNEL_TEST_OBJ := tests/obj/test_tunnel.o tests/obj/mock_server.o
TUNNEL_TEST_DEPS := obj/tunnel.o obj/common.o obj/tls.o obj/ws.o obj/net.o obj/stream.o obj/loop.o obj/util.o obj/status.o obj/proxy.o obj/registry.o

QWEN2_TEST_BIN := tests/run_qwen2_tests

DCMPD_BIN := dcmpd
DCMPD_SRCS := src/dcmp.c src/common.c src/util.c src/qwen2.c src/tls.c src/ws.c dcmp/dcmp_main.c

$(DCMPD_BIN): $(DCMPD_SRCS) include/dcmp.h include/eapp.h include/qwen2.h
	$(CC) $(CFLAGS) -Iinclude -o $@ $(DCMPD_SRCS) $(LDLIBS) -lm
	@echo "Built: $@"

DCMP_TEST_BIN := tests/run_dcmp_tests
DCMP_TEST_OBJS := tests/obj/test_dcmp.o obj/dcmp.o obj/common.o obj/util.o obj/qwen2.o obj/tls.o obj/ws.o

$(DCMP_TEST_BIN): $(DCMP_TEST_OBJS)
	$(CC) $(CFLAGS) -o $@ $(DCMP_TEST_OBJS) $(LDLIBS) -lm
	@echo "Built: $@"

dcmp-test: $(DCMP_TEST_BIN)
	./$(DCMP_TEST_BIN)

QWEN2_TEST_OBJ := tests/obj/test_qwen2.o
QWEN2_TEST_DEPS := obj/qwen2.o

$(QWEN2_TEST_BIN): $(QWEN2_TEST_OBJ) $(QWEN2_TEST_DEPS)
	$(CC) $(CFLAGS) -o $@ $(QWEN2_TEST_OBJ) $(QWEN2_TEST_DEPS) -lm
	@echo "Built: $@"

qwen2-test: $(QWEN2_TEST_BIN)
	./$(QWEN2_TEST_BIN) tests/data/qwen2_probe.bin

WORKER_TEST_BIN := tests/run_worker_tests
WORKER_TEST_OBJ := tests/obj/test_worker.o tests/obj/mock_server.o
WORKER_TEST_DEPS := obj/worker.o obj/tunnel.o obj/proxy.o obj/registration.o \
                    obj/registry.o obj/config.o obj/common.o obj/tls.o obj/ws.o \
                    obj/net.o obj/stream.o obj/loop.o obj/dial.o obj/util.o obj/status.o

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

$(TUNNEL_TEST_BIN): $(TUNNEL_TEST_OBJ) $(TUNNEL_TEST_DEPS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

$(WORKER_TEST_BIN): $(WORKER_TEST_OBJ) $(WORKER_TEST_DEPS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

test: $(TEST_BIN) $(TUNNEL_TEST_BIN) $(WORKER_TEST_BIN) $(QWEN2_TEST_BIN) $(DCMP_TEST_BIN)
	./$(TEST_BIN)
	./$(TUNNEL_TEST_BIN)
	./$(WORKER_TEST_BIN)
	./$(QWEN2_TEST_BIN) tests/data/qwen2_probe.bin
	./$(DCMP_TEST_BIN) tests/data/qwen2_probe.bin

install: $(BIN)
	install -m 755 $(BIN) /usr/local/bin/$(BIN)
	@echo "Installed /usr/local/bin/$(BIN)"

clean:
	rm -rf obj tests/obj $(BIN) $(TEST_BIN) $(TUNNEL_TEST_BIN) $(WORKER_TEST_BIN) \
	       $(QWEN2_TEST_BIN) $(DCMP_TEST_BIN) $(DCMPD_BIN)


.PHONY: all clean test dcmp-test qwen2-test

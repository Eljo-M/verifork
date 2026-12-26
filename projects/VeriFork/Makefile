# Offline Linux build. No tools or modules are downloaded.
.DEFAULT_GOAL := help
.PHONY: help build instrumented demo test verify
export GOTOOLCHAIN := local
export GOPROXY := off
export GOSUMDB := off
export GOWORK := off
export GOENV := off
export GOTELEMETRY := off
GO ?= go
PYTHON ?= python3
OUT ?= build
BIN := $(abspath $(OUT))
WORKER_SRC := $(sort $(wildcard engine/src/core/*.cpp)) engine/src/worker/worker_main.cpp
WORKER_FLAGS := -std=c++20 -pthread -Iengine/include -Wall -Wextra -Wpedantic

help:
	@echo 'build    Compile the service into OUT (default build)'
	@echo 'demo     Build and run disposable loopback tests'
	@echo 'test     Rebuild and run the independent Linux test suite'
	@echo 'verify   Read-only verification of bundled evidence'

build:
	mkdir -p "$(BIN)"
	cd controlplane && "$(GO)" build -buildvcs=false -trimpath -o "$(BIN)/veriforkd" ./cmd/veriforkd
	$(CXX) $(WORKER_FLAGS) -O2 $(WORKER_SRC) -o "$(BIN)/verifork_worker"

instrumented:
	mkdir -p "$(BIN)"
	cd controlplane && "$(GO)" build -buildvcs=false -race -o "$(BIN)/veriforkd" ./cmd/veriforkd
	$(CXX) $(WORKER_FLAGS) -O1 -g1 -fno-omit-frame-pointer -no-pie -fsanitize=address,undefined $(WORKER_SRC) -o "$(BIN)/verifork_worker"

demo: build
	"$(PYTHON)" -I -B -S tests/integration.py --run --daemon "$(BIN)/veriforkd" --worker "$(BIN)/verifork_worker"

test:
	"$(PYTHON)" -I -B -S tools/replay.py --run --go "$$(command -v "$(GO)")"

verify:
	"$(PYTHON)" -I -B -S check_release.py

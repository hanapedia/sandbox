# bpf/Makefile

# Tools
CLANG ?= clang

# Detect architecture → __TARGET_ARCH_*
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  BPF_ARCH := x86
else ifneq (,$(filter aarch64 arm64,$(UNAME_M)))
  BPF_ARCH := arm64
else
  BPF_ARCH := x86   # fallback
endif

# Directories
BPF_DIR      := $(abspath .)
INCLUDE_DIRS := \
  -I$(BPF_DIR)/include \
  -I/usr/include \
  -I/usr/include/bpf \
  -I/usr/include/linux \
  -I/usr/include/$(UNAME_M)-linux-gnu

# Compilation flags for eBPF
CFLAGS_BPF := \
  -target bpf \
  -O2 -g \
  -Wall -Werror \
  -D__TARGET_ARCH_$(BPF_ARCH) \
  $(INCLUDE_DIRS)

SRCS := $(wildcard *.bpf.c)
OBJS := $(SRCS:.bpf.c=.bpf.o)

.PHONY: all clean

all: $(OBJS)

%.bpf.o: %.bpf.c include/vmlinux.h
	$(CLANG) $(CFLAGS_BPF) -c $< -o $@

clean:
	rm -f $(OBJS)

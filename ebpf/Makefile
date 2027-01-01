# PackageSentinel eBPF probe — build on the dedicated Linux worker VM.
#
# One-time setup (Ubuntu 22.04/24.04):
#   sudo apt update
#   sudo apt install -y clang llvm libbpf-dev bpftool linux-tools-common \
#       linux-tools-$(uname -r) bpftrace
# The kernel must expose BTF at /sys/kernel/btf/vmlinux
# (CONFIG_DEBUG_INFO_BTF=y, default on Ubuntu) and cgroup v2.
#
# Loading/attaching needs root or CAP_BPF+CAP_PERFMON. Build does not.

CLANG ?= clang
BPFTOOL ?= bpftool
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CFLAGS := -target bpf -O2 -g -Wall -D__TARGET_ARCH_$(ARCH)

all: sentinel_probe.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

sentinel_probe.bpf.o: sentinel_probe.bpf.c vmlinux.h
	$(CLANG) $(CFLAGS) -I. -c $< -o $@

# Optional libbpf skeleton for C consumers; the Python loader uses the
# .bpf.o directly through libbpf.
sentinel_probe.skel.h: sentinel_probe.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

check-deps:
	@command -v $(CLANG) >/dev/null || echo "missing: clang"
	@command -v $(BPFTOOL) >/dev/null || echo "missing: bpftool"
	@test -e /sys/kernel/btf/vmlinux || echo "missing: kernel BTF /sys/kernel/btf/vmlinux"
	@test -e /usr/include/bpf/bpf_helpers.h || echo "missing: libbpf-dev headers"
	@ldconfig -p | grep -q libbpf.so || echo "missing: libbpf.so"
	@command -v bpftrace >/dev/null || echo "missing (fallback only): bpftrace"
	@echo "check-deps done"

clean:
	rm -f sentinel_probe.bpf.o sentinel_probe.skel.h vmlinux.h

.PHONY: all check-deps clean

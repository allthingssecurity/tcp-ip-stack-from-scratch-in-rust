// The smallest XDP program: pass every frame. Used only to ask a driver,
// with `ip link set dev IFACE xdpdrv obj xdp-pass.o sec xdp`, why it
// refuses native XDP (ip prints the driver's extack message). Build:
// clang -O2 -target bpf -I/usr/include/$(uname -m)-linux-gnu -c xdp-pass.c
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int pass(struct xdp_md *ctx)
{
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";

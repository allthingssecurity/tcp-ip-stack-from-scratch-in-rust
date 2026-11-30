// The smallest XDP program: hand every frame to the kernel's stack.
// Used to ask a NIC driver whether it accepts native XDP at all.
// Build: clang -O2 -g -target bpf -c xdp_pass.c -o xdp_pass.o
#include <linux/bpf.h>

__attribute__((section("xdp"), used))
int xdp_pass(struct xdp_md *ctx)
{
	return XDP_PASS;
}

char LICENSE[] __attribute__((section("license"), used)) = "GPL";

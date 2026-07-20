#define KBUILD_MODNAME "vaultpay_xdp"
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/if_ether.h>

// BPF Map to store blocked IPv4 addresses
// Key: u32 (IP address), Value: u8 (dummy placeholder value)
BPF_HASH(blocked_ips, u32, u8);

// Stats Map to count dropped packets per IP
// Key: u32 (IP address), Value: u64 (packet count)
BPF_HASH(drop_stats, u32, u64);

int xdp_drop_ip(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Boundary check ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    // Process only IPv4 packets
    if (eth->h_proto != htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    // Boundary check IPv4 header
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) {
        return XDP_PASS;
    }

    u32 src_ip = iph->saddr;

    // Check if source IP is in blocklist map
    u8 *blocked = blocked_ips.lookup(&src_ip);
    if (blocked) {
        // Increment drop stats counter
        u64 *count = drop_stats.lookup(&src_ip);
        u64 init_val = 1;
        if (count) {
            *count += 1;
        } else {
            drop_stats.update(&src_ip, &init_val);
        }
        
        // Instantly drop packet inside kernel network stack before TCP handshake
        return XDP_DROP;
    }

    return XDP_PASS;
}

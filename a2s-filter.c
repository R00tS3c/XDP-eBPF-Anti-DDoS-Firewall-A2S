#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf_helpers.h>

#define A2S_PORT 27015
#define TOKEN_CAPACITY 3
#define REFILL_NS 1000000000ULL
#define SIGN_LEN 21

struct token_bucket {
    __u64 tokens;
    __u64 last_ns;
};

struct bpf_map_def SEC("maps") buckets = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(__u32),
    .value_size = sizeof(struct token_bucket),
    .max_entries = 16384,
};

static __always_inline int is_a2s_query(void *data, void *data_end, struct udphdr *udph) {
    unsigned char sig[SIGN_LEN] = {
        0xff,0xff,0xff,0xff,
        0x54,0x53,0x6f,0x75,0x72,0x63,0x65,0x20,0x45,0x6e,0x67,0x69,0x6e,0x65,0x20,0x51,0x75,0x65
    };
    unsigned char *payload = (unsigned char *)(udph + 1);
    if ((void*)payload + SIGN_LEN > data_end) return 0;
    #pragma unroll
    for (int i = 0; i < SIGN_LEN; i++) {
        if (payload[i] != sig[i]) return 0;
    }
    return 1;
}

SEC("xdp")
int xdp_a2s_limit(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    __u16 h_proto;
    __u64 nh_off = sizeof(*eth);

    if (data + nh_off > data_end) return XDP_PASS;
    h_proto = eth->h_proto;

    if (h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *iph = data + nh_off;
        if ((void*)iph + sizeof(*iph) > data_end) return XDP_PASS;
        if (iph->protocol != IPPROTO_UDP) return XDP_PASS;
        __u32 ihl = iph->ihl * 4;
        struct udphdr *udph = (void*)iph + ihl;
        if ((void*)udph + sizeof(*udph) > data_end) return XDP_PASS;

        __u16 dst_port = bpf_ntohs(udph->dest);
        if (dst_port != A2S_PORT) return XDP_PASS;

        if (!is_a2s_query(data, data_end, udph)) return XDP_PASS;

        __u32 src = iph->saddr;
        __u64 now = bpf_ktime_get_ns();
        struct token_bucket *tb;
        struct token_bucket init = { .tokens = TOKEN_CAPACITY, .last_ns = now };

        tb = bpf_map_lookup_elem(&buckets, &src);
        if (!tb) {
            init.tokens = TOKEN_CAPACITY;
            init.last_ns = now;
            bpf_map_update_elem(&buckets, &src, &init, BPF_ANY);
            tb = bpf_map_lookup_elem(&buckets, &src);
            if (!tb) return XDP_DROP;
        }

        __u64 elapsed = now - tb->last_ns;
        if (elapsed > 0) {
            __u64 add = elapsed / REFILL_NS;
            if (add) {
                __u64 nt = tb->tokens + add;
                if (nt > TOKEN_CAPACITY) nt = TOKEN_CAPACITY;
                struct token_bucket new = *tb;
                new.tokens = nt;
                new.last_ns = tb->last_ns + add * REFILL_NS;
                bpf_map_update_elem(&buckets, &src, &new, BPF_ANY);
                tb = bpf_map_lookup_elem(&buckets, &src);
                if (!tb) return XDP_DROP;
            }
        }

        if (tb->tokens > 0) {
            struct token_bucket new = *tb;
            new.tokens = tb->tokens - 1;
            new.last_ns = tb->last_ns;
            bpf_map_update_elem(&buckets, &src, &new, BPF_ANY);
            return XDP_PASS;
        } else {
            return XDP_DROP;
        }
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";


// go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u32);
} ip_to_ifindex SEC(".maps");

static __always_inline int handle_ipv4(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return TC_ACT_OK;

	if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
		return TC_ACT_OK;

	struct iphdr *iph = (void *)(eth + 1);
	if ((void *)(iph + 1) > data_end)
		return TC_ACT_OK;

	__u32 dst = iph->daddr;

	__u32 *ifindex = bpf_map_lookup_elem(&ip_to_ifindex, &dst);
	if (!ifindex)
		return TC_ACT_OK;

	return bpf_redirect_peer(*ifindex, 0);
}

SEC("tc")
int tc_redirect_peer(struct __sk_buff *skb)
{
	return handle_ipv4(skb);
}

char __license[] SEC("license") = "Dual MIT/GPL";

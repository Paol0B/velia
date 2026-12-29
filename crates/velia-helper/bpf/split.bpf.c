/*
 * Split tunneling by app. Both programs are attached to
 * user.slice/user-<uid>.slice of the owner.
 *
 * velia_split (cgroup/sock_create) marks the sockets of the cgroups listed in
 * SPLIT with the fwmark of the tunnel, so that routing sends them outside it.
 * It never refuses a socket: an unlisted cgroup is simply not marked.
 *
 * velia_guard (cgroup_skb/egress) drops every packet that carries the mark
 * from a socket whose cgroup is no longer listed: a mark is set once, when the
 * socket is made, and must not outlive the policy that set it. Loopback
 * traffic never leaves the machine and always passes.
 *
 * Only the user API header <linux/bpf.h>; the helpers are declared by hand.
 */
#include <linux/bpf.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
	(void *)BPF_FUNC_map_lookup_elem;
static __u64 (*bpf_get_current_ancestor_cgroup_id)(int ancestor_level) =
	(void *)BPF_FUNC_get_current_ancestor_cgroup_id;
static __u64 (*bpf_skb_ancestor_cgroup_id)(struct __sk_buff *skb, int ancestor_level) =
	(void *)BPF_FUNC_skb_ancestor_cgroup_id;

/* The loopback device: ifindex 1 in every network namespace. */
#define LOOPBACK_IFINDEX 1

/* cgroup id -> 1. MAX_MARKED in src/split.rs. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} SPLIT SEC(".maps");

/* Set by the loader to velia_dbus::helper::VELIA_FWMARK. */
const volatile __u32 velia_mark = 0;

SEC("cgroup/sock_create")
int velia_split(struct bpf_sock *sk)
{
#pragma unroll
	for (int level = 3; level <= 5; level++) {
		__u64 id = bpf_get_current_ancestor_cgroup_id(level);

		if (id && bpf_map_lookup_elem(&SPLIT, &id)) {
			sk->mark = velia_mark;
			break;
		}
	}
	return 1;
}

SEC("cgroup_skb/egress")
int velia_guard(struct __sk_buff *skb)
{
	/* An unset mark (0) would match every unmarked packet: never drop then. */
	if (velia_mark == 0 || skb->mark != velia_mark || skb->ifindex == LOOPBACK_IFINDEX)
		return 1;
#pragma unroll
	for (int level = 3; level <= 5; level++) {
		__u64 id = bpf_skb_ancestor_cgroup_id(skb, level);

		if (id && bpf_map_lookup_elem(&SPLIT, &id))
			return 1;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";

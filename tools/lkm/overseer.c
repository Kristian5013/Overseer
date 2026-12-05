/* tools/lkm/overseer.c — the Overseer LKM (M6): nf_hook fast path.
 *
 * A kernel module for the S25 Ultra GKI kernel (android15-6.6), loaded via
 * KernelSU's `ksud insmod` (kallsyms access — no Module.symvers CRC
 * matching needed; the vermagic mismatch 6.6.143-vs-6.6.127 is tolerated).
 *
 * M6 scope (core-spec): an nf_hook fast path for flow marking in-kernel,
 * replacing the iptables mark rules (faster, less netd noise). The hook
 * runs at PRE_ROUTING and stamps skb->mark on matching IPv4 flows so a
 * later clsact/qdisc can classify by mark without a userspace iptables
 * round-trip. `marked` is a live counter (readable at
 * /sys/module/overseer/parameters/marked) for verification.
 *
 * The diag tap (baseband diagnostics for the cell domain) is the deeper
 * M6b piece — /dev/diag is absent on this device, so it lands later.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/if_ether.h>

/* Flow-marking config. Settable at insmod (overseer.ko mark=0x2 proto=6)
 * and exposed under /sys/module/overseer/parameters. */
static unsigned int ovs_mark = 0x1;
module_param_named(mark, ovs_mark, uint, 0644);
MODULE_PARM_DESC(mark, "nf mark applied to matching flows");

static unsigned int ovs_proto = 0; /* 0 = any; 6 = TCP, 17 = UDP */
module_param_named(proto, ovs_proto, uint, 0644);
MODULE_PARM_DESC(proto, "IP protocol to match (0 = any)");

static unsigned long ovs_marked;
module_param_named(marked, ovs_marked, ulong, 0444);
MODULE_PARM_DESC(marked, "packets marked so far (live counter)");

static unsigned int overseer_hook(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	struct iphdr *iph;

	(void)priv;
	(void)state;
	if (skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;
	iph = ip_hdr(skb);
	if (!iph)
		return NF_ACCEPT;
	if (ovs_proto && iph->protocol != (u8)ovs_proto)
		return NF_ACCEPT;
	skb->mark = ovs_mark;
	ovs_marked++;
	return NF_ACCEPT;
}

static struct nf_hook_ops overseer_ops = {
	.hook		= overseer_hook,
	.pf		= NFPROTO_IPV4,
	.hooknum	= NF_INET_PRE_ROUTING,
	.priority	= NF_IP_PRI_FIRST,
};

static int __init overseer_init(void)
{
	int err;

	err = nf_register_net_hook(&init_net, &overseer_ops);
	if (err) {
		pr_err("overseer: nf_register_net_hook failed %d\n", err);
		return err;
	}
	pr_info("overseer: LKM loaded, nf_hook@PRE_ROUTING mark=0x%x proto=%u\n",
		ovs_mark, ovs_proto);
	return 0;
}

static void __exit overseer_exit(void)
{
	nf_unregister_net_hook(&init_net, &overseer_ops);
	pr_info("overseer: LKM unloaded (marked %lu pkts)\n", ovs_marked);
}

module_init(overseer_init);
module_exit(overseer_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Kristian Pilatovich");
MODULE_DESCRIPTION("Overseer root toolkit LKM — nf_hook flow marking");
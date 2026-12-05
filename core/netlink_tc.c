/* Overseer core — minimal TC ops over RTNETLINK (M2).
 *
 * Root-qdisc add/del/dump only. Wire attrs are hand-rolled rtattr — the
 * kernel layout the RTA_* macros use (rta_len first, rta_type second).
 * All sizes go through the RTA_* and NLMSG_* macros so struct padding
 * cannot sneak in. (M1 lesson: arm64 clang silently pads wire structs.)
 *
 * Root-qdisc model (kernel net/sched/sch_api.c): the default root
 * qdisc has handle 0 and cannot be deleted ("Cannot delete qdisc with
 * handle of zero"); it can only be replaced by grafting a new root,
 * and deleting a non-zero root re-installs the kernel default. Session
 * qdiscs therefore use handle 1: (0x00010000): add = graft 1:<kind>
 * as root, undo = delete 1: (kernel re-installs the default root 0:).
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <errno.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_sched.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>

/* Nested-attr type flag (kernel NLA_FLAG / user NLA_F_NESTED). */
#ifndef NLA_FLAG
#define NLA_FLAG 0x8000
#endif

/* tcmsg (linux/rtnetlink.h) is a fixed-size wire struct; assert it so
 * a header change cannot shift the attribute area. */
#define TC_HDR_LEN ((int)sizeof(struct tcmsg))
_Static_assert(sizeof(struct tcmsg) == 20, "tcmsg wire size");

/* Session root-qdisc handle: "1:" in tc terms. */
#define OVR_QDISC_HANDLE ((unsigned)0x00010000)

int ovr_devname_valid(const char *d)
{
  if (!d)
    return 0;
  size_t l = strlen(d);
  if (l == 0 || l >= IFNAMSIZ)
    return 0;
  for (size_t i = 0; i < l; i++) {
    char c = d[i];
    if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
        !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' &&
        c != '@')
      return 0;
  }
  return 1;
}

static int nl_open(void)
{
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (fd < 0)
    return -1;
  struct sockaddr_nl a;
  memset(&a, 0, sizeof(a));
  a.nl_family = AF_NETLINK;
  if (bind(fd, (void *)&a, sizeof(a)) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

/* Send one netlink message, wait for the ACK (NLM_F_ACK) or done.
 * OVR_NETLINK_DEBUG=1: hexdump the request, print the kernel extack. */
static int nl_request(int fd, struct nlmsghdr *h)
{
  if (getenv("OVR_NETLINK_DEBUG")) {
    fprintf(stderr, "[ovr] -> type=%u flags=0x%x len=%u: ", h->nlmsg_type,
            h->nlmsg_flags, h->nlmsg_len);
    for (size_t i = 0; i < h->nlmsg_len; i++)
      fprintf(stderr, "%02x ", ((uint8_t *)h)[i]);
    fprintf(stderr, "\n");
  }
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0)
    return -1;
  char rbuf[8192];
  for (;;) {
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n <= 0)
      return -1;
    struct nlmsghdr *in = (struct nlmsghdr *)rbuf;
    for (; NLMSG_OK(in, (size_t)n); in = NLMSG_NEXT(in, n)) {
      if (in->nlmsg_type == NLMSG_DONE)
        return 0;
      if (in->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(in);
        if (getenv("OVR_NETLINK_DEBUG") && e->error != 0) {
          size_t alen = (size_t)in->nlmsg_len - NLMSG_HDRLEN -
                        sizeof(struct nlmsgerr);
          struct rtattr *a = (struct rtattr *)(e + 1);
          while (RTA_OK(a, alen)) {
            if (a->rta_type == NLMSGERR_ATTR_MSG &&
                a->rta_len > RTA_LENGTH(0))
              fprintf(stderr, "[ovr] extack: %.*s\n",
                      (int)(a->rta_len - RTA_LENGTH(0)),
                      (const char *)RTA_DATA(a));
            a = RTA_NEXT(a, alen);
          }
        }
        return e->error == 0 ? 0 : e->error;
      }
    }
  }
}

static int attr_put(struct rtattr *a, int type, const void *data, size_t len)
{
  a->rta_type = type;
  a->rta_len = RTA_LENGTH(len);
  memcpy(RTA_DATA(a), data, len);
  return (int)RTA_ALIGN(RTA_LENGTH(len));
}

static void tcmsg_init(struct tcmsg *t, int ifi, unsigned handle,
                       unsigned parent)
{
  t->tcm_family = AF_UNSPEC;
  t->tcm_ifindex = (int)ifi;
  t->tcm_handle = handle;
  t->tcm_parent = parent;
}

/* Root qdisc on `dev`: handle 1:, kind <kind>. NLM_F_CREATE|NLM_F_REPLACE
 * makes this add-or-replace (idempotent). */
int ovr_tc_qdisc_add_root(const char *dev, const char *kind)
{
  if (!ovr_devname_valid(dev) || !kind || !*kind || strlen(kind) > 15)
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 128] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, OVR_QDISC_HANDLE, 0xFFFFFFFF /* TC_H_ROOT */);
  h->nlmsg_type = RTM_NEWQDISC;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  h->nlmsg_seq = 1;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);

  /* Attributes live AFTER the tcmsg, at NLMSG_DATA + TC_HDR_LEN. */
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + TC_HDR_LEN);
  int kind_len = attr_put(a, TCA_KIND, kind, strlen(kind) + 1);
  a = (struct rtattr *)((uint8_t *)a + RTA_ALIGN(kind_len));

  if (strcmp(kind, "htb") == 0) {
    /* HTB qdisc init requires the TCA_OPTIONS nest carrying
     * TCA_HTB_INIT (struct tc_htb_glob, version 3) — kernel htb_init
     * rejects -EINVAL without it (old kernels treat it as optional,
     * same message satisfies both). */
    struct rtattr *nest = a;
    nest->rta_type = TCA_OPTIONS | NLA_FLAG;
    nest->rta_len = 0;
    struct rtattr *inner = (struct rtattr *)(nest + 1);
    struct tc_htb_glob g;
    memset(&g, 0, sizeof(g));
    g.version = 3; /* HTB_VER 0x30011 >> 16 == TC_HTB_MAJOR */
    int ilen = attr_put(inner, TCA_HTB_INIT, &g, sizeof(g));
    nest->rta_len = RTA_LENGTH(0) + RTA_ALIGN(ilen);
    h->nlmsg_len =
        (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) + kind_len +
                   nest->rta_len);
  } else if (strcmp(kind, "netem") == 0) {
    /* netem_init bails -EINVAL without TCA_OPTIONS, and parse_attr
     * requires the opt payload to cover struct tc_netem_qopt (6 x __u32
     * = 24B); the kernel reads latency/limit/gap/loss/duplicate/jitter
     * straight from it. Send sane defaults: 1000-pkt limit, no
     * delay/loss/gap/dup/jitter. */
    struct rtattr *nest = a;
    struct tc_netem_qopt q;
    memset(&q, 0, sizeof(q));
    q.limit = 1000;
    nest->rta_type = TCA_OPTIONS | NLA_FLAG;
    memcpy(nest + 1, &q, sizeof(q));
    nest->rta_len = (unsigned short)RTA_LENGTH(sizeof(q));
    h->nlmsg_len =
        (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) + kind_len +
                   nest->rta_len);
  } else if (strcmp(kind, "tbf") == 0) {
    /* tbf_init bails -EINVAL without TCA_OPTIONS; tbf_change needs
     * TCA_TBF_PARMS (struct tc_tbf_qopt) + a non-zero buffer. Default:
     * 1 Mbit/s (rate_bytes_ps = max(rate, rate64) = 125000 B/s),
     * ethernet linklayer (skips the rate-table path), 1000-pkt limit,
     * 32 kB burst, 1500 mtu. */
    struct rtattr *nest = a;
    struct tc_tbf_qopt q;
    memset(&q, 0, sizeof(q));
    q.rate.rate = 125000;
    q.rate.linklayer = TC_LINKLAYER_ETHERNET;
    q.limit = 1000;
    q.buffer = 32000;
    q.mtu = 1500;
    nest->rta_type = TCA_OPTIONS | NLA_FLAG;
    nest->rta_len = 0;
    struct rtattr *inner = (struct rtattr *)(nest + 1);
    int l1 = attr_put(inner, TCA_TBF_PARMS, &q, sizeof(q));
    inner = (struct rtattr *)((uint8_t *)inner + RTA_ALIGN(l1));
    __u32 burst = 32000;
    int l2 = attr_put(inner, TCA_TBF_BURST, &burst, sizeof(burst));
    nest->rta_len = (unsigned short)(RTA_LENGTH(0) + RTA_ALIGN(l1) +
                                     RTA_ALIGN(l2));
    h->nlmsg_len =
        (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) + kind_len +
                   nest->rta_len);
  } else {
    /* No options for simple roots — the CLI sends nothing beyond
     * TCA_KIND, and nlmsg_len must cover exactly tcmsg + KIND. */
    h->nlmsg_len =
        (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) + kind_len);
  }
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

/* Delete the root qdisc on `dev` (handle 1:). The kernel re-installs
 * its default root qdisc (handle 0) after a root deletion. */
int ovr_tc_qdisc_del_root(const char *dev)
{
  if (!ovr_devname_valid(dev))
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, OVR_QDISC_HANDLE, 0xFFFFFFFF);
  h->nlmsg_type = RTM_DELQDISC;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 2;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

/* Walk one RTM_NEWQDISC dump message; returns 1 and sets kind/handle/
 * parent for any entry of that device. Netlink fields arrive in host
 * byte order. ifi != 0: only accept entries for that device —
 * GETQDISC dumps return ALL devices' qdiscs (kernels up to at least
 * v6.6 do not filter tcm_ifindex server-side; iproute2 filters
 * client-side). */
static int parse_qdisc_entry(struct nlmsghdr *in, unsigned ifi,
                             const char **kind, unsigned *handle,
                             unsigned *parent)
{
  if (in->nlmsg_type != RTM_NEWQDISC)
    return 0;
  struct tcmsg *rt = (struct tcmsg *)NLMSG_DATA(in);
  if (ifi && rt->tcm_ifindex != (int)ifi)
    return 0;
  int alen = (int)(in->nlmsg_len - NLMSG_HDRLEN - sizeof(struct tcmsg));
  const char *k = "unknown";
  for (struct rtattr *a = (struct rtattr *)((uint8_t *)rt + TC_HDR_LEN);
       RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
    if (a->rta_type == TCA_KIND && a->rta_len >= RTA_LENGTH(1))
      k = (const char *)RTA_DATA(a);
  }
  *kind = k;
  *handle = rt->tcm_handle;
  if (parent)
    *parent = rt->tcm_parent;
  return 1;
}

/* Kind of the current root qdisc ("" if none), 0 on success. */
int ovr_tc_root_kind(const char *dev, char *out, size_t len)
{
  out[0] = 0;
  if (!ovr_devname_valid(dev) || len < 2)
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, 0, 0);
  h->nlmsg_type = RTM_GETQDISC;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 3;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0) {
    close(fd);
    return -1;
  }

  int found = 0;
  char rbuf[8192];
  for (;;) {
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n <= 0)
      break;
    struct nlmsghdr *in = (struct nlmsghdr *)rbuf;
    int done = 0;
    for (; NLMSG_OK(in, (size_t)n); in = NLMSG_NEXT(in, n)) {
      if (in->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (in->nlmsg_type == NLMSG_ERROR)
        break;
      const char *kind = 0;
      unsigned handle = 0, parent = 0;
      if (parse_qdisc_entry(in, ifi, &kind, &handle, &parent) &&
          parent == 0xFFFFFFFF && !found) {
        strncpy(out, kind, len - 1);
        out[len - 1] = 0;
        found = 1;
      }
    }
    if (done)
      break;
  }
  close(fd);
  if (!found)
    strcpy(out, "noqueue"); /* kernel noop_qdisc placeholder state */
  return found;
}

/* Dump all qdiscs on `dev`: one "<handle major>:<parent> <kind>\n"
 * line each (handle major = h>>16; root parent shows as 4294967295). */
int ovr_tc_qdisc_show(const char *dev, char *buf, size_t len)
{
  buf[0] = 0;
  if (!ovr_devname_valid(dev))
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, 0, 0);
  h->nlmsg_type = RTM_GETQDISC;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 4;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0) {
    close(fd);
    return -1;
  }

  size_t off = 0;
  int found = 0;
  char rbuf[8192];
  for (;;) {
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n <= 0)
      break;
    struct nlmsghdr *in = (struct nlmsghdr *)rbuf;
    int done = 0;
    for (; NLMSG_OK(in, (size_t)n); in = NLMSG_NEXT(in, n)) {
      if (in->nlmsg_type == NLMSG_DONE) {
        done = 1;
        break;
      }
      if (in->nlmsg_type == NLMSG_ERROR)
        break;
      const char *kind = 0;
      unsigned handle = 0, parent = 0;
      if (!parse_qdisc_entry(in, ifi, &kind, &handle, &parent))
        continue;
      if (off + 64 >= len)
        break;
      off += (size_t)snprintf(buf + off, len - off, "%u:%u %s\n",
                              (handle >> 16) & 0xFFFF,
                              (unsigned)((struct tcmsg *)NLMSG_DATA(in))
                                  ->tcm_parent,
                              kind);
      found++;
    }
    if (done)
      break;
  }
  close(fd);
  if (off == 0 && found == 0)
    snprintf(buf, len, "(none)\n");
  return found;
}

/* ---- htb class + u32 filter (M2 throttle scenario) ----
 *
 * The session qdisc is htb at root handle 1: (0x00010000). Classes are
 * 1:<minor>; the u32 filter matches L3 dst (off 16) and diverts to the
 * class via TCA_U32_CLASSID + TC_U32_TERMINAL (iproute2 "flowid").
 * Wire layouts follow the kernel: htb_change_class (sch_htb.c) reads
 * TCA_OPTIONS as a nest containing TCA_HTB_PARMS (struct tc_htb_opt);
 * u32_change (cls_u32.c) reads TCA_OPTIONS as a nest containing
 * TCA_U32_SEL (struct tc_u32_sel + inline keys) and TCA_U32_CLASSID.
 */

_Static_assert(sizeof(struct tc_u32_key) == 16, "tc_u32_key wire size");

int ovr_tc_class_add(const char *dev, unsigned minor, uint32_t rate_bps)
{
  if (!ovr_devname_valid(dev) || minor == 0 || minor > 0xFFFF ||
      rate_bps == 0)
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 128] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  unsigned handle = OVR_QDISC_HANDLE | minor; /* 1:<minor> */
  tcmsg_init(t, (int)ifi, handle, OVR_QDISC_HANDLE);
  h->nlmsg_type = RTM_NEWTCLASS;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  h->nlmsg_seq = 5;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);

  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + TC_HDR_LEN);
  int len1 = attr_put(a, TCA_KIND, "htb", 4);
  a = (struct rtattr *)((uint8_t *)a + RTA_ALIGN(len1));

  /* Nested TCA_OPTIONS with one TCA_HTB_PARMS (struct tc_htb_opt). */
  struct rtattr *nest = a;
  nest->rta_type = TCA_OPTIONS | NLA_FLAG;
  nest->rta_len = 0;
  struct rtattr *inner = (struct rtattr *)(nest + 1);

  struct tc_htb_opt opt;
  memset(&opt, 0, sizeof(opt));
  /* v7.3+ psched: tc_ratespec.rate is BYTES/second (kernel does
   * rate_bytes_ps = max(conf->rate, TCA_HTB_RATE64); no cell_log/rtab). */
  opt.rate.rate = rate_bps / 8;
  opt.ceil.rate = rate_bps / 8; /* no ceil given: cap == rate */
  int len2 = attr_put(inner, TCA_HTB_PARMS, &opt, sizeof(opt));
  nest->rta_len = RTA_LENGTH(0) + RTA_ALIGN(len2);

  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) +
                            len1 + nest->rta_len);
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

int ovr_tc_class_del(const char *dev, unsigned minor)
{
  if (!ovr_devname_valid(dev) || minor == 0 || minor > 0xFFFF)
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 32] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, OVR_QDISC_HANDLE | minor, OVR_QDISC_HANDLE);
  h->nlmsg_type = RTM_DELTCLASS;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 6;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + TC_HDR_LEN);
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(h->nlmsg_len) +
                            attr_put(a, TCA_KIND, "htb", 4));
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

int ovr_tc_filter_add(const char *dev, const char *dst_ip, unsigned minor)
{
  if (!ovr_devname_valid(dev) || minor == 0 || minor > 0xFFFF)
    return -1;
  struct in_addr d;
  if (inet_pton(AF_INET, dst_ip, &d) != 1)
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 128] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  /* handle 0 = kernel assigns a kid; tcm_info encodes prio (maj) and
   * the protocol (min, __be16) — TC_H_MAKE(0, ETH_P_IP). */
  tcmsg_init(t, (int)ifi, 0, OVR_QDISC_HANDLE);
  t->tcm_info = TC_H_MAKE(0, htons(ETH_P_IP));
  h->nlmsg_type = RTM_NEWTFILTER;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
  h->nlmsg_seq = 7;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);

  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + TC_HDR_LEN);
  int len1 = attr_put(a, TCA_KIND, "u32", 4);
  a = (struct rtattr *)((uint8_t *)a + RTA_ALIGN(len1));

  /* Nested TCA_OPTIONS: TCA_U32_SEL (sel + inline key) +
   * TCA_U32_CLASSID (divert target, iproute2 "flowid"). */
  struct rtattr *nest = a;
  nest->rta_type = TCA_OPTIONS | NLA_FLAG;
  nest->rta_len = 0;
  struct rtattr *inner = (struct rtattr *)(nest + 1);

  /* 16-byte u32 sel header (flags..hmask, natural alignment — the pad
   * byte after nkeys is part of the ABI, exactly like the UAPI struct).
   * Explicit so we don't depend on the sysroot's tc_u32_sel (which may
   * carry a flexible keys[] and trip clang). */
  struct ovr_u32_selhdr {
    uint8_t flags;
    uint8_t offshift;
    uint8_t nkeys;
    uint16_t offmask; /* be16 */
    uint16_t off;
    int16_t offoff;
    int16_t hoff;
    uint32_t hmask; /* be32 */
  };
  _Static_assert(sizeof(struct ovr_u32_selhdr) == 16, "sel header ABI");
  struct tc_u32_key key1;

  struct ovr_u32_selhdr sel;
  memset(&sel, 0, sizeof(sel));
  sel.flags = TC_U32_TERMINAL;
  sel.nkeys = 1;
  memset(&key1, 0, sizeof(key1));
  key1.val = d.s_addr;    /* network order */
  key1.mask = htonl(0xFFFFFFFF); /* exact match */
  key1.off = 16; /* L3 offset of the IPv4 dst field */
  key1.offmask = 0;
  uint8_t u32_payload[32];
  memcpy(u32_payload, &sel, sizeof(sel));
  memcpy(u32_payload + sizeof(sel), &key1, sizeof(key1));
  int len2 = attr_put(inner, TCA_U32_SEL, u32_payload,
                      sizeof(sel) + sizeof(key1));
  inner = (struct rtattr *)((uint8_t *)inner + RTA_ALIGN(len2));
  uint32_t classid = OVR_QDISC_HANDLE | minor;
  int len3 = attr_put(inner, TCA_U32_CLASSID, &classid, sizeof(classid));
  nest->rta_len = RTA_LENGTH(0) + RTA_ALIGN(len2) + RTA_ALIGN(len3);

  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(TC_HDR_LEN)) +
                            len1 + nest->rta_len);
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

/* Delete filters under the session root: kernel semantics — prio 0 flushes
 * the whole chain, but only when protocol/handle/kind are all unset
 * (tc_del_tfilter in cls_api.c). This is exactly what "tc filter del dev X
 * parent 1:" does. The session owns the qdisc, so a chain flush is the
 * clean undo. */
int ovr_tc_filter_del(const char *dev)
{
  if (!ovr_devname_valid(dev))
    return -1;
  unsigned ifi = if_nametoindex(dev);
  if (!ifi)
    return -1;
  int fd = nl_open();
  if (fd < 0)
    return -1;

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 32] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  struct tcmsg *t = (struct tcmsg *)NLMSG_DATA(h);
  tcmsg_init(t, (int)ifi, 0, OVR_QDISC_HANDLE);
  h->nlmsg_type = RTM_DELTFILTER;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 8;
  h->nlmsg_pid = 0;
  h->nlmsg_len = NLMSG_LENGTH(TC_HDR_LEN);
  int rc = nl_request(fd, h);
  close(fd);
  return rc;
}

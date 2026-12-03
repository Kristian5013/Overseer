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

  uint8_t buf[NLMSG_HDRLEN + TC_HDR_LEN + 64] = {0};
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
  h->nlmsg_len =
      (unsigned)(NLMSG_ALIGN(h->nlmsg_len) + attr_put(a, TCA_KIND, kind,
                                                      strlen(kind) + 1));
  a = (struct rtattr *)((uint8_t *)a + RTA_ALIGN(a->rta_len));
  /* TCA_OPTIONS: u32 zero — simple roots ignore it. */
  uint32_t zero = 0;
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(h->nlmsg_len) +
                            attr_put(a, TCA_OPTIONS, &zero, sizeof(zero)));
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

/* Walk one RTM_NEWQDISC dump message; returns 1 and sets kind/handle if
 * the entry is a root (parent == TC_H_ROOT). Netlink fields arrive in
 * host byte order. */
static int parse_qdisc_entry(struct nlmsghdr *in, const char **kind,
                             unsigned *handle)
{
  if (in->nlmsg_type != RTM_NEWQDISC)
    return 0;
  struct tcmsg *rt = (struct tcmsg *)NLMSG_DATA(in);
  if (rt->tcm_parent != 0xFFFFFFFF)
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
      unsigned handle = 0;
      if (parse_qdisc_entry(in, &kind, &handle) && !found) {
        strncpy(out, kind, len - 1);
        out[len - 1] = 0;
        found = 1;
      }
    }
    if (done)
      break;
  }
  close(fd);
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
      unsigned handle = 0;
      if (!parse_qdisc_entry(in, &kind, &handle))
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

/* Overseer core — IPv4 route ops over RTNETLINK (M2, session live recipe).
 *
 * Adds/removes the MAIN-table default route that Android policy routing
 * leaves out (see docs/poc-network.md, M2 live findings): forwarded
 * packets (mark=0, iif <wifi>) hit "iif <if> lookup main" and need a
 * default in main or they die with ICMP net-unreachable.
 *
 * Wire format copied from iproute2 ip/iproute.c iproute_modify()
 * (`ip route add default via <gw> dev <if>`):
 *   RTM_NEWROUTE, NLM_F_REQUEST|CREATE|EXCL,
 *   rtmsg { family=AF_INET, dst_len=0, table=RT_TABLE_MAIN,
 *           protocol=RTPROT_BOOT, scope=RT_SCOPE_UNIVERSE,
 *           type=RTN_UNICAST },
 *   attrs: RTA_DST (0.0.0.0, 4B), RTA_GATEWAY (gw, 4B, network order),
 *          RTA_OIF (ifindex, 4B, host order).
 * Delete mirrors it with RTM_DELROUTE / NLM_F_REQUEST and
 * rtm_scope=RT_SCOPE_NOWHERE (the kernel matches on dst+oif).
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>

_Static_assert(sizeof(struct rtmsg) == 12, "rtmsg wire size");

static int nl_open_route(void)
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

static int nl_request_ack(int fd, struct nlmsghdr *h)
{
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0)
    return -1;
  char rbuf[2048];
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
        return e->error == 0 ? 0 : e->error;
      }
    }
  }
}

static int attr_append(struct nlmsghdr *h, size_t max, int type,
                       const void *data, size_t len)
{
  struct rtattr *a = (struct rtattr *)((uint8_t *)NLMSG_DATA(h) +
                                       (h->nlmsg_len - NLMSG_HDRLEN));
  if ((size_t)h->nlmsg_len + RTA_ALIGN(RTA_LENGTH(len)) > max)
    return -1;
  a->rta_type = (unsigned)type;
  a->rta_len = RTA_LENGTH(len);
  memcpy(RTA_DATA(a), data, len);
  h->nlmsg_len += (unsigned)RTA_ALIGN(RTA_LENGTH(len));
  return 0;
}

static int route_default_msg(int type, unsigned flags, const char *dev,
                             const char *gw_ip, struct nlmsghdr *h,
                             size_t max)
{
  struct in_addr gw;
  if (inet_pton(AF_INET, gw_ip, &gw) != 1)
    return -1;
  int oif = (int)if_nametoindex(dev);
  if (!oif)
    return -1;

  memset(h, 0, sizeof(struct nlmsghdr) + sizeof(struct rtmsg));
  h->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
  h->nlmsg_type = (unsigned)type;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
  h->nlmsg_seq = 1;
  h->nlmsg_pid = 0;

  struct rtmsg *r = (struct rtmsg *)NLMSG_DATA(h);
  r->rtm_family = AF_INET;
  r->rtm_dst_len = 0; /* default */
  r->rtm_table = RT_TABLE_MAIN;
  if (type == RTM_NEWROUTE) {
    r->rtm_protocol = RTPROT_BOOT;
    r->rtm_scope = RT_SCOPE_UNIVERSE;
    r->rtm_type = RTN_UNICAST;
  } else {
    r->rtm_scope = RT_SCOPE_NOWHERE;
  }

  uint32_t zero = 0; /* 0.0.0.0, network order */
  if (attr_append(h, max, RTA_DST, &zero, 4) < 0)
    return -1;
  if (attr_append(h, max, RTA_GATEWAY, &gw.s_addr, 4) < 0)
    return -1;
  uint32_t oif_be = (uint32_t)(unsigned int)oif;
  if (attr_append(h, max, RTA_OIF, &oif_be, 4) < 0)
    return -1;
  return 0;
}

/* Add-or-replace (idempotent, `ip route replace` semantics): the live
 * phone may already carry the default from the manual M1 recipe. The
 * kernel route key is (dst, oif, table), so REPLACE only touches a
 * route with the same oif. */
int ovr_route_add_default(const char *dev, const char *gw_ip)
{
  if (!ovr_devname_valid(dev))
    return -1;
  uint8_t buf[NLMSG_HDRLEN + sizeof(struct rtmsg) + 96] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  if (route_default_msg(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, dev, gw_ip,
                        h, sizeof(buf)) < 0)
    return -1;
  int fd = nl_open_route();
  if (fd < 0)
    return -1;
  int rc = nl_request_ack(fd, h);
  close(fd);
  return rc; /* 0 ok, negative errno on failure */
}

int ovr_route_del_default(const char *dev, const char *gw_ip)
{
  if (!ovr_devname_valid(dev))
    return -1;
  uint8_t buf[NLMSG_HDRLEN + sizeof(struct rtmsg) + 96] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  if (route_default_msg(RTM_DELROUTE, 0, dev, gw_ip, h, sizeof(buf)) < 0)
    return -1;
  int fd = nl_open_route();
  if (fd < 0)
    return -1;
  int rc = nl_request_ack(fd, h);
  close(fd);
  return rc; /* 0 ok, -ENOENT if not present */
}

/* ---- neighbour pin (RTM_NEWNEIGH / RTM_DELNEIGH) ----
 *
 * `ip neigh replace <ip> lladdr <mac> nud permanent dev <if>` wire
 * format (iproute2 ip/ipneigh.c ipneigh_modify, v6.6-compatible):
 * ndmsg { family=AF_INET, state=NUD_PERMANENT, ifindex }, attrs
 * NDA_DST (4B ip) + NDA_LLADDR (6B mac). Delete mirrors it with
 * RTM_DELROUTE's flags (NLM_F_REQUEST only) and NDA_DST — the kernel
 * deletes the entry by dst; the state field is not consulted.
 *
 * Needed on the through-phone path: the victim laptop runs
 * arp_ignore=8 (silent to who-has), so without a pinned entry the
 * phone's ARP resolution for the victim fails and every SYN-ACK/
 * return packet queues forever (observed live: neighbor .142 FAILED,
 * TCP connect timeouts).
 */
_Static_assert(sizeof(struct ndmsg) == 12, "ndmsg wire size");

static int mac_parse(const char *s, uint8_t *out)
{
  unsigned b[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4],
             &b[5]) != 6)
    return -1;
  for (int i = 0; i < 6; i++) {
    if (b[i] > 0xFF)
      return -1;
    out[i] = (uint8_t)b[i];
  }
  return 0;
}

static int neigh_msg(int type, unsigned flags, const char *dev,
                     const char *ip, const uint8_t *mac,
                     struct nlmsghdr *h, size_t max)
{
  struct in_addr ipa;
  int oif;
  if (inet_pton(AF_INET, ip, &ipa) != 1)
    return -1;
  oif = (int)if_nametoindex(dev);
  if (!oif)
    return -1;

  memset(h, 0, sizeof(struct nlmsghdr) + sizeof(struct ndmsg));
  h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
  h->nlmsg_type = (unsigned)type;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
  h->nlmsg_seq = 2;
  h->nlmsg_pid = 0;

  struct ndmsg *r = (struct ndmsg *)NLMSG_DATA(h);
  r->ndm_family = AF_INET;
  r->ndm_state = NUD_PERMANENT;
  r->ndm_ifindex = (int)oif;

  if (attr_append(h, max, NDA_DST, &ipa.s_addr, 4) < 0)
    return -1;
  if (type == RTM_NEWNEIGH &&
      attr_append(h, max, NDA_LLADDR, mac, 6) < 0)
    return -1;
  return 0;
}

int ovr_neigh_pin(const char *dev, const char *ip, const char *mac)
{
  uint8_t m[6];
  if (!ovr_devname_valid(dev) || mac_parse(mac, m) < 0)
    return -1;
  uint8_t buf[NLMSG_HDRLEN + sizeof(struct ndmsg) + 64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  if (neigh_msg(RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, dev, ip, m, h,
                sizeof(buf)) < 0)
    return -1;
  int fd = nl_open_route();
  if (fd < 0)
    return -1;
  int rc = nl_request_ack(fd, h);
  close(fd);
  return rc;
}

int ovr_neigh_unpin(const char *dev, const char *ip)
{
  uint8_t m[6] = {0};
  if (!ovr_devname_valid(dev))
    return -1;
  uint8_t buf[NLMSG_HDRLEN + sizeof(struct ndmsg) + 64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)buf;
  if (neigh_msg(RTM_DELNEIGH, 0, dev, ip, m, h, sizeof(buf)) < 0)
    return -1;
  int fd = nl_open_route();
  if (fd < 0)
    return -1;
  int rc = nl_request_ack(fd, h);
  close(fd);
  return rc; /* 0 ok, -ENOENT if not present */
}

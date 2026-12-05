/* Overseer core — nl80211 read path (M3a).
 *
 * Hand-rolled nl80211 over AF_NETLINK + NETLINK_GENERIC. nl80211 has no
 * fixed-size message header like RTNETLINK: payload is raw attributes
 * right after the nlmsghdr.
 *
 * All values below are verified against the v6.6 UAPI
 * (include/uapi/linux/nl80211.h) and v6.6 net/wireless/nl80211.c:
 *
 *  commands: GET_WIPHY=1 GET_INTERFACE=5 NEW_INTERFACE=7
 *            DEL_INTERFACE=8 START_AP=15 STOP_AP=16 GET_STATION=17
 *            DEL_STATION=20 SET_BSS=25 GET_SCAN=32 TRIGGER_SCAN=33
 *            GET_SURVEY=50
 *  response types: NEW_INTERFACE=7 NEW_STATION=19 NEW_SCAN_RESULTS=34
 *                  NEW_SURVEY_RESULTS=51
 *  iftypes: STATION=2 AP=3 MONITOR=6
 *  attributes: WIPHY=1 IFINDEX=3 IFNAME=4 IFTYPE=5 MAC=6
 *               BEACON_INTERVAL=12 DTIM_PERIOD=13 BEACON_HEAD=14
 *               WIPHY_FREQ=38 BSS=47 SSID=52 AUTH_TYPE=53
 *               SURVEY_INFO=84 TX_POWER_LEVEL=98 WDEV=153
 *               SCAN_FLAGS=158 SURVEY_RADIO_STATS=218
 *  nested nl80211_sta_info: INACTIVE_TIME=1 RX_BYTES=2 TX_BYTES=3
 *               SIGNAL=7 TX_BITRATE=8 RX_PACKETS=9 TX_PACKETS=10
 *               SIGNAL_AVG=13 RX_BITRATE=14 CONNECTED_TIME=16
 *               BEACON_LOSS=18
 *  nested nl80211_bss: BSSID=1 FREQUENCY=2 BEACON_INTERVAL=4
 *               CAPABILITY=5 INFORMATION_ELEMENTS=6 SIGNAL_MBM=7
 *               SEEN_MS_AGO=10
 *  nested nl80211_rate_info: BITRATE=1 (u16, 100kbit/s) MCS=2
 *               BITRATE32=5 (u32, 100kbit/s)
 *  nested nl80211_survey_info: FREQUENCY=1 NOISE=2 IN_USE=3 TIME=4
 *               TIME_BUSY=5 TIME_RX=7 TIME_TX=8 TIME_SCAN=9
 *               (times are u64, milliseconds; noise u8 dBm)
 *
 * Station entries: in managed (STA) mode the wdev's station dump yields
 * ONE entry whose MAC is the AP's BSSID, with the link's signal /
 * bitrates / byte counters. In AP mode it yields one entry per client.
 */
#define _GNU_SOURCE

#include "overseer.h"
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/genetlink.h> /* struct rtattr + RTA_* (wire layout) */

/* ---- verified v6.6 uapi constants ---- */

/* nl80211 is a GENERIC NETLINK family. 0x10 is the nlctrl family,
 * NOT nl80211: nl80211's id is assigned at boot (verified live: 0x2b).
 * The command lives in the genlmsghdr payload prefix, and responses
 * carry the response command (NEW_*) in the same place. Resolve the
 * family id once via the controller and cache it for the process. */
#define OVR_WIFI_CTRL_FAMILY 0x10 /* nlctrl */
static uint16_t s_family_id; /* nl80211 family id, 0 = unresolved */

struct ovr_genlmsghdr {
  uint8_t cmd;
  uint8_t version;
  uint16_t resv;
};
_Static_assert(sizeof(struct ovr_genlmsghdr) == 4, "genlmsghdr wire size");

enum {
  OVR_WIFI_CMD_GET_INTERFACE = 5,
  OVR_WIFI_CMD_NEW_INTERFACE = 7,
  OVR_WIFI_CMD_START_AP = 15,
  OVR_WIFI_CMD_STOP_AP = 16,
  OVR_WIFI_CMD_GET_STATION = 17,
  OVR_WIFI_CMD_NEW_STATION = 19,
  OVR_WIFI_CMD_GET_SCAN = 32,
  OVR_WIFI_CMD_TRIGGER_SCAN = 33,
  OVR_WIFI_CMD_NEW_SCAN_RESULTS = 34,
  OVR_WIFI_CMD_GET_SURVEY = 50,
  OVR_WIFI_CMD_NEW_SURVEY_RESULTS = 51,
};

enum {
  OVR_WIFI_IFTYPE_STATION = 2,
  OVR_WIFI_IFTYPE_AP = 3,
};

enum {
  OVR_WIFI_ATTR_WIPHY = 1,
  OVR_WIFI_ATTR_IFINDEX = 3,
  OVR_WIFI_ATTR_IFNAME = 4,
  OVR_WIFI_ATTR_IFTYPE = 5,
  OVR_WIFI_ATTR_MAC = 6,
  OVR_WIFI_ATTR_BEACON_INTERVAL = 12,
  OVR_WIFI_ATTR_DTIM_PERIOD = 13,
  OVR_WIFI_ATTR_BEACON_HEAD = 14,
  OVR_WIFI_ATTR_WIPHY_FREQ = 38,
  OVR_WIFI_ATTR_BSS = 47,
  OVR_WIFI_ATTR_SSID = 52,
  OVR_WIFI_ATTR_AUTH_TYPE = 53,
  OVR_WIFI_ATTR_PRIVACY = 70,
  OVR_WIFI_ATTR_SURVEY_INFO = 84,
  OVR_WIFI_ATTR_TX_POWER_LEVEL = 98,
  OVR_WIFI_ATTR_WDEV = 153,
  OVR_WIFI_ATTR_SCAN_FLAGS = 158,
  OVR_WIFI_ATTR_SURVEY_RADIO_STATS = 218,
  OVR_WIFI_ATTR_STA_INFO = 21,
};

enum {
  OVR_WIFI_STA_INFO_RX_BYTES = 2,
  OVR_WIFI_STA_INFO_TX_BYTES = 3,
  OVR_WIFI_STA_INFO_SIGNAL = 7,
  OVR_WIFI_STA_INFO_TX_BITRATE = 8,
  OVR_WIFI_STA_INFO_RX_PACKETS = 9,
  OVR_WIFI_STA_INFO_TX_PACKETS = 10,
  OVR_WIFI_STA_INFO_SIGNAL_AVG = 13,
  OVR_WIFI_STA_INFO_RX_BITRATE = 14,
  OVR_WIFI_STA_INFO_CONNECTED_TIME = 16,
  OVR_WIFI_STA_INFO_BEACON_LOSS = 18,
};

enum {
  OVR_WIFI_BSS_BSSID = 1,
  OVR_WIFI_BSS_FREQUENCY = 2,
  OVR_WIFI_BSS_BEACON_INTERVAL = 4,
  OVR_WIFI_BSS_CAPABILITY = 5,
  OVR_WIFI_BSS_INFORMATION_ELEMENTS = 6,
  OVR_WIFI_BSS_SIGNAL_MBM = 7,
  OVR_WIFI_BSS_SEEN_MS_AGO = 10,
};

enum {
  OVR_WIFI_RATE_INFO_BITRATE = 1, /* u16, 100kbit/s */
  OVR_WIFI_RATE_INFO_BITRATE32 = 5, /* u32, 100kbit/s */
};

enum {
  OVR_WIFI_SURVEY_INFO_FREQUENCY = 1,
  OVR_WIFI_SURVEY_INFO_NOISE = 2,
  OVR_WIFI_SURVEY_INFO_IN_USE = 3,
  OVR_WIFI_SURVEY_INFO_TIME = 4,
  OVR_WIFI_SURVEY_INFO_TIME_BUSY = 5,
  OVR_WIFI_SURVEY_INFO_TIME_RX = 7,
  OVR_WIFI_SURVEY_INFO_TIME_TX = 8,
  OVR_WIFI_SURVEY_INFO_TIME_SCAN = 9,
};

/* ---- netlink plumbing ---- */

static int wfi_open(void)
{
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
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

/* Query nlctrl for the nl80211 family id (CTRL_CMD_GETFAMILY).
 * Response: NEWFAMILY message with CTRL_ATTR_FAMILY_NAME + _ID,
 * then an NLMSG_ERROR(0) ack. 0 on success, kernel error otherwise. */
static int wfi_resolve_family(int fd)
{
  if (s_family_id)
    return 0;
  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = OVR_WIFI_CTRL_FAMILY;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 0;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = CTRL_CMD_GETFAMILY;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
  struct rtattr *ra = (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  const char *name = "nl80211";
  size_t nl = __builtin_strlen(name) + 1;
  ra->rta_type = CTRL_ATTR_FAMILY_NAME;
  ra->rta_len = RTA_LENGTH(nl);
  memcpy(RTA_DATA(ra), name, nl);
  h->nlmsg_len =
      (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + RTA_ALIGN(RTA_LENGTH(nl)));
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0)
    return -1;

  char rbuf[8192];
  for (;;) {
    ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n <= 0)
      return -1;
    struct nlmsghdr *in = (struct nlmsghdr *)rbuf;
    for (; NLMSG_OK(in, (size_t)n); in = NLMSG_NEXT(in, n)) {
      if (in->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(in);
        return e->error;
      }
      if (in->nlmsg_type != OVR_WIFI_CTRL_FAMILY)
        continue;
      if (in->nlmsg_len < NLMSG_HDRLEN + 4)
        continue;
      struct ovr_genlmsghdr *ig =
          (struct ovr_genlmsghdr *)NLMSG_DATA(in);
      if (ig->cmd != CTRL_CMD_NEWFAMILY)
        continue;
      int is_target = 0;
      uint16_t id = 0;
      size_t rem = in->nlmsg_len - NLMSG_HDRLEN - 4;
      uint8_t *pos = (uint8_t *)NLMSG_DATA(in) + 4;
      for (struct rtattr *a = (struct rtattr *)pos; RTA_OK(a, rem);
           a = RTA_NEXT(a, rem)) {
        if (a->rta_type == CTRL_ATTR_FAMILY_NAME) {
          int l = (int)(a->rta_len - RTA_LENGTH(0));
          if (l > 0 &&
              __builtin_strncmp(RTA_DATA(a), "nl80211", 8) == 0)
            is_target = 1;
        } else if (a->rta_type == CTRL_ATTR_FAMILY_ID) {
          memcpy(&id, RTA_DATA(a), sizeof(id));
        }
      }
      if (is_target && id) {
        s_family_id = id;
        return 0;
      }
    }
  }
}

/* wfi_open + family-id resolution in one step. */
static int wfi_net_open(void)
{
  int fd = wfi_open();
  if (fd < 0)
    return -1;
  if (wfi_resolve_family(fd) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int attr_put(struct rtattr *a, int type, const void *data, size_t len)
{
  a->rta_type = type;
  a->rta_len = RTA_LENGTH(len);
  memcpy(RTA_DATA(a), data, len);
  return (int)RTA_ALIGN(RTA_LENGTH(len));
}

/* Send request, block until NLMSG_DONE/NLMSG_ERROR. Returns 0 on ok,
 * the kernel error (negative) on NLMSG_ERROR. */
static int wfi_request(int fd, struct nlmsghdr *h)
{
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
        return e->error == 0 ? 0 : e->error;
      }
    }
  }
}

static uint32_t ifindex_valid(const char *dev)
{
  if (!ovr_devname_valid(dev))
    return 0;
  return if_nametoindex(dev);
}


/* Response command for a generic-netlink message (0 = not nl80211). */
static uint8_t genl_cmd(const struct nlmsghdr *in)
{
  if (in->nlmsg_type != s_family_id)
    return 0;
  if (in->nlmsg_len < NLMSG_HDRLEN + 4)
    return 0;
  return ((const struct ovr_genlmsghdr *)NLMSG_DATA(in))->cmd;
}

/* Driver-reported station signal: wcn/qualcomm-class drivers put a signed
 * dBm byte in the low 8 bits of the u32 container (-36 => 0xFFFFFFDC).
 * Verified on-wire (strace + iw cross-check, Dec 2026). */
static int32_t mbm_to_signed(uint32_t v)
{
  v &= 0xFF;
  if (v > 127)
    v -= 256;
  return (int32_t)v * 100;
}

/* STA_SIGNAL may arrive as a dBm byte (wcn) or plain mBm (other drivers);
 * distinguish by magnitude: plausible dBm fits in signed byte range x100. */
static int32_t sta_signal_to_mbm(uint32_t v)
{
  int32_t s = (int32_t)v;
  if (s > 1000 || s < -1000)
    return s;
  return mbm_to_signed(v);
}

/* ---- iface (GET_INTERFACE dump) ---- */

/* iftype + wiphy idx of dev; 0 on ok, -1 on error, -2 if dev absent. */
static int iface_info(unsigned ifi, uint8_t *iftype, uint32_t *wiphy,
                      char *ssid, size_t ssid_len, uint32_t *freq_mhz,
                      uint32_t *tx_power_mbm)
{
  *iftype = 0;
  if (wiphy)
    *wiphy = 0;
  if (ssid)
    ssid[0] = 0;
  if (freq_mhz)
    *freq_mhz = 0;
  if (tx_power_mbm)
    *tx_power_mbm = 0;

  int fd = wfi_net_open();

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 1;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_GET_INTERFACE;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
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
      if (genl_cmd(in) != OVR_WIFI_CMD_NEW_INTERFACE)
        continue;
      int alen = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
      unsigned got_ifi = 0;
      for (struct rtattr *a =
           (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4);
           RTA_OK(a, alen); a = RTA_NEXT(a, alen)) {
        if (a->rta_type == OVR_WIFI_ATTR_IFINDEX &&
            a->rta_len >= RTA_LENGTH(4))
          got_ifi = *(uint32_t *)RTA_DATA(a);
        else if (a->rta_type == OVR_WIFI_ATTR_IFTYPE &&
                 a->rta_len >= RTA_LENGTH(4))
          *iftype = *(uint32_t *)RTA_DATA(a);
        else if (a->rta_type == OVR_WIFI_ATTR_WIPHY &&
                 a->rta_len >= RTA_LENGTH(4))
          *wiphy = *(uint32_t *)RTA_DATA(a);
        else if (a->rta_type == OVR_WIFI_ATTR_SSID &&
                 a->rta_len > RTA_LENGTH(0) && ssid && ssid_len > 1) {
          size_t l = a->rta_len - RTA_LENGTH(0);
          if (l >= ssid_len)
            l = ssid_len - 1;
          memcpy(ssid, RTA_DATA(a), l);
          ssid[l] = 0;
        }
        else if (a->rta_type == OVR_WIFI_ATTR_WIPHY_FREQ &&
                 a->rta_len >= RTA_LENGTH(4) && freq_mhz)
          *freq_mhz = *(uint32_t *)RTA_DATA(a);
        else if (a->rta_type == OVR_WIFI_ATTR_TX_POWER_LEVEL &&
                 a->rta_len >= RTA_LENGTH(4) && tx_power_mbm)
          *tx_power_mbm = *(uint32_t *)RTA_DATA(a);
      }
      if (got_ifi == (unsigned)ifi) {
        found = 1;
        break;
      }
    }
    if (done)
      break;
  }
  close(fd);
  return found ? 0 : -2;
}

/* ---- station dump (GET_STATION) ---- */

static int parse_station_entry(struct nlmsghdr *in, unsigned ifi,
                               ovr_wifi_station_info_t *s)
{
  if (genl_cmd(in) != OVR_WIFI_CMD_NEW_STATION)
    return 0;
  int alen = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
  unsigned got_ifi = 0;
  const uint8_t *mac = 0;
  for (struct rtattr *a =
               (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4); RTA_OK(a, alen);
       a = RTA_NEXT(a, alen)) {
    if (a->rta_type == OVR_WIFI_ATTR_IFINDEX && a->rta_len >= RTA_LENGTH(4))
      got_ifi = *(uint32_t *)RTA_DATA(a);
    else if (a->rta_type == OVR_WIFI_ATTR_MAC &&
             a->rta_len >= RTA_LENGTH(6))
      mac = (const uint8_t *)RTA_DATA(a);
  }
  if (got_ifi != (unsigned)ifi || !mac)
    return 0;
  snprintf(s->mac, sizeof(s->mac), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0],
           mac[1], mac[2], mac[3], mac[4], mac[5]);

  /* Nested NL80211_ATTR_STA_INFO carries nl80211_sta_info attrs.
   * RTA_NEXT() decrements the length argument, so the first walk
   * consumes `alen` — recompute it for this second pass. */
  alen = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
  for (struct rtattr *a =
               (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4); RTA_OK(a, alen);
       a = RTA_NEXT(a, alen)) {
    if ((a->rta_type & NLA_TYPE_MASK) != OVR_WIFI_ATTR_STA_INFO)
      continue;
    int nlen = (int)(a->rta_len - RTA_LENGTH(0));
    if (getenv("OVR_WIFI_DEBUG"))
      fprintf(stderr, "DBG STA_INFO attr rta_type=0x%x rta_len=%u nlen=%d\n",
              (unsigned)a->rta_type, (unsigned)a->rta_len, nlen);
    for (struct rtattr *n = (struct rtattr *)RTA_DATA(a); RTA_OK(n, nlen);
         n = RTA_NEXT(n, nlen)) {
      if (getenv("OVR_WIFI_DEBUG"))
        fprintf(stderr, "  DBG nested attr type=0x%x len=%u\n",
                (unsigned)n->rta_type, (unsigned)n->rta_len);
      switch (n->rta_type) {
      case OVR_WIFI_STA_INFO_RX_BYTES:
        if (n->rta_len >= RTA_LENGTH(4))
          s->rx_bytes = *(uint32_t *)RTA_DATA(n);
        break;
      case OVR_WIFI_STA_INFO_TX_BYTES:
        if (n->rta_len >= RTA_LENGTH(4))
          s->tx_bytes = *(uint32_t *)RTA_DATA(n);
        break;
      case OVR_WIFI_STA_INFO_SIGNAL:
        if (n->rta_len >= RTA_LENGTH(1))
          s->signal_mbm = sta_signal_to_mbm(*(uint32_t *)RTA_DATA(n));
        break;
      case OVR_WIFI_STA_INFO_SIGNAL_AVG:
        if (n->rta_len >= RTA_LENGTH(1))
          s->signal_avg_mbm = sta_signal_to_mbm(*(uint32_t *)RTA_DATA(n));
        break;
      case OVR_WIFI_STA_INFO_TX_BITRATE:
      case OVR_WIFI_STA_INFO_RX_BITRATE: {
        /* nested nl80211_rate_info: prefer BITRATE32, fall back to
         * legacy u16 BITRATE (both in 100kbit/s). */
        int32_t mbps = -1;
        int nlen2 = (int)(n->rta_len - RTA_LENGTH(0));
        for (struct rtattr *r = (struct rtattr *)RTA_DATA(n);
             RTA_OK(r, nlen2); r = RTA_NEXT(r, nlen2)) {
          if (r->rta_type == OVR_WIFI_RATE_INFO_BITRATE32 &&
              r->rta_len >= RTA_LENGTH(4))
            mbps = (int32_t)(*(uint32_t *)RTA_DATA(r) / 10);
          else if (r->rta_type == OVR_WIFI_RATE_INFO_BITRATE &&
                   r->rta_len >= RTA_LENGTH(2))
            mbps = (int32_t)(*(uint16_t *)RTA_DATA(r) / 10);
        }
        if (n->rta_type == OVR_WIFI_STA_INFO_TX_BITRATE)
          s->tx_rate_mbps = mbps;
        else
          s->rx_rate_mbps = mbps;
        break;
      }
      case OVR_WIFI_STA_INFO_RX_PACKETS:
        if (n->rta_len >= RTA_LENGTH(4))
          s->rx_packets = *(uint32_t *)RTA_DATA(n);
        break;
      case OVR_WIFI_STA_INFO_TX_PACKETS:
        if (n->rta_len >= RTA_LENGTH(4))
          s->tx_packets = *(uint32_t *)RTA_DATA(n);
        break;
      case OVR_WIFI_STA_INFO_CONNECTED_TIME:
        if (n->rta_len >= RTA_LENGTH(4))
          s->connected_time_s = *(uint32_t *)RTA_DATA(n) / 1000;
        break;
      case OVR_WIFI_STA_INFO_BEACON_LOSS:
        if (n->rta_len >= RTA_LENGTH(4))
          s->beacon_loss = *(uint32_t *)RTA_DATA(n);
        break;
      default:
        break;
      }
    }
  }
  return 1;
}

static void station_zero(ovr_wifi_station_info_t *s)
{
  memset(s, 0, sizeof(*s));
  s->signal_mbm = -1;
  s->signal_avg_mbm = -1;
  s->tx_rate_mbps = -1;
  s->rx_rate_mbps = -1;
}

int ovr_wifi_station_dump(const char *dev, ovr_wifi_station_info_t *out, int n,
                          int *count)
{
  *count = 0;
  unsigned ifi = ifindex_valid(dev);
  if (!ifi || n <= 0)
    return -1;
  int fd = wfi_net_open();

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 2;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_GET_STATION;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int alen = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len =
      (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + alen);
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0) {
    close(fd);
    return -1;
  }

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
      if (*count < n) {
        station_zero(&out[*count]);
        if (parse_station_entry(in, ifi, &out[*count]))
          *count += 1;
      }
    }
    if (done)
      break;
  }
  close(fd);
  return 0;
}

int ovr_wifi_station_info(const char *dev, ovr_wifi_station_info_t *s)
{
  int count = 0;
  int rc = ovr_wifi_station_dump(dev, s, 1, &count);
  if (rc < 0)
    return rc;
  return count > 0 ? 0 : -2;
}

/* ---- scan (TRIGGER_SCAN + GET_SCAN) ---- */

int ovr_wifi_scan_trigger(const char *dev)
{
  unsigned ifi = ifindex_valid(dev);
  if (!ifi)
    return -1;
  int fd = wfi_net_open();

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 3;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_TRIGGER_SCAN;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int alen = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + alen);
  int rc = wfi_request(fd, h);
  close(fd);
  return rc;
}

/* Parse one NEW_SCAN_RESULTS message. BSSID + nested BSS attrs; SSID is
 * extracted from INFORMATION_ELEMENTS (element id 0). */
static void parse_bss_ies(const uint8_t *ies, size_t len, char *ssid,
                          size_t ssid_len)
{
  ssid[0] = 0;
  size_t off = 0;
  while (off + 2 <= len) {
    uint8_t el_len = ies[off + 1];
    if (off + 2 + (size_t)el_len > len)
      break;
    uint8_t id = ies[off];
    if (id == 0 && el_len > 0) {
      size_t l = (size_t)el_len;
      if (l >= ssid_len)
        l = ssid_len - 1;
      memcpy(ssid, ies + off + 2, l);
      ssid[l] = 0;
      return;
    }
    off += 2 + (size_t)el_len;
  }
}

int ovr_wifi_scan_results(const char *dev, ovr_wifi_scan_bss_t *out, int n,
                          int *count)
{
  *count = 0;
  unsigned ifi = ifindex_valid(dev);
  if (!ifi || n <= 0)
    return -1;
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;
  /* A GET_SCAN dump can block while the driver scan is in flight
   * (the kernel serializes the scan cache); bound each recv so we can
   * return the partial cache instead of hanging. */
  struct timeval tv;
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 4;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_GET_SCAN;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int alen = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len =
      (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + alen);
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0) {
    close(fd);
    return -1;
  }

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
      if (genl_cmd(in) != OVR_WIFI_CMD_NEW_SCAN_RESULTS)
        continue;
      int alen2 = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
      unsigned got_ifi = 0;
      int have_ifi = 0;
      int bss_n = 0;
      for (struct rtattr *a2 =
               (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4);
           RTA_OK(a2, alen2); a2 = RTA_NEXT(a2, alen2)) {
        if (a2->rta_type == OVR_WIFI_ATTR_IFINDEX &&
            a2->rta_len >= RTA_LENGTH(4)) {
          got_ifi = *(uint32_t *)RTA_DATA(a2);
          have_ifi = 1;
        }
        if ((a2->rta_type & NLA_TYPE_MASK) == OVR_WIFI_ATTR_BSS)
          bss_n++;
      }
      if (getenv("OVR_WIFI_DEBUG"))
        fprintf(stderr, "DBG scan msg: bss=%d ifi=%u%s want=%u count=%d\n",
                bss_n, have_ifi ? (unsigned)got_ifi : 0,
                have_ifi ? "" : "(none)", (unsigned)ifi, *count);
      /* Scan dumps are wdev-wide; skip entries of other wdevs when the
       * kernel labels them. */
      if (have_ifi && got_ifi != (unsigned)ifi)
        continue;
      if (*count >= n)
        break;
      ovr_wifi_scan_bss_t *b = &out[*count];
      memset(b, 0, sizeof(*b));
      b->signal_mbm = -1;
      /* second top-level pass: alen2 was consumed by the walk above */
      alen2 = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
      for (struct rtattr *a2 =
               (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4);
           RTA_OK(a2, alen2); a2 = RTA_NEXT(a2, alen2)) {
        if ((a2->rta_type & NLA_TYPE_MASK) != OVR_WIFI_ATTR_BSS)
          continue;
        int nlen = (int)(a2->rta_len - RTA_LENGTH(0));
        for (struct rtattr *x = (struct rtattr *)RTA_DATA(a2);
             RTA_OK(x, nlen); x = RTA_NEXT(x, nlen)) {
          switch (x->rta_type) {
          case OVR_WIFI_BSS_BSSID:
            if (x->rta_len >= RTA_LENGTH(6)) {
              const uint8_t *m = (const uint8_t *)RTA_DATA(x);
              snprintf(b->bssid, sizeof(b->bssid), "%02x:%02x:%02x:%02x:"
                       "%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
            }
            break;
          case OVR_WIFI_BSS_FREQUENCY:
            if (x->rta_len >= RTA_LENGTH(4))
              b->freq_mhz = *(uint32_t *)RTA_DATA(x);
            break;
          case OVR_WIFI_BSS_BEACON_INTERVAL:
            if (x->rta_len >= RTA_LENGTH(2))
              b->beacon_interval_ms = *(uint16_t *)RTA_DATA(x);
            break;
          case OVR_WIFI_BSS_CAPABILITY:
            if (x->rta_len >= RTA_LENGTH(2))
              b->capability = *(uint16_t *)RTA_DATA(x);
            break;
          case OVR_WIFI_BSS_INFORMATION_ELEMENTS:
            parse_bss_ies((const uint8_t *)RTA_DATA(x),
                          x->rta_len - RTA_LENGTH(0), b->ssid, sizeof(b->ssid));
            break;
          case OVR_WIFI_BSS_SIGNAL_MBM:
            /* uapi: signed u32, mBm (wiphy CFG80211_SIGNAL_TYPE_MBM).
             * Verified on-wire against iw (Dec 2026): e.g. -3468 => -34.68 dBm. */
            if (x->rta_len >= RTA_LENGTH(4))
              b->signal_mbm = (int32_t)*(uint32_t *)RTA_DATA(x);
            break;
          case 8: /* NL80211_BSS_SIGNAL_UNSPEC: unsigned u8, dBm */
            if (x->rta_len >= RTA_LENGTH(1))
              b->signal_mbm = (int32_t)(*(uint8_t *)RTA_DATA(x)) * 100;
            break;
          case OVR_WIFI_BSS_SEEN_MS_AGO:
            if (x->rta_len >= RTA_LENGTH(4))
              b->seen_ms = *(uint32_t *)RTA_DATA(x);
            break;
          default:
            break;
          }
        }
        break;
      }
      *count += 1;
    }
    if (done)
      break;
  }
  close(fd);
  return 0;
}

/* ---- survey (GET_SURVEY) ---- */

int ovr_wifi_survey(const char *dev, ovr_wifi_survey_t *out, int n, int *count)
{
  *count = 0;
  unsigned ifi = ifindex_valid(dev);
  if (!ifi || n <= 0)
    return -1;
  int fd = wfi_net_open();

  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  h->nlmsg_seq = 5;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_GET_SURVEY;
  g->version = 1;
  g->resv = 0;
  h->nlmsg_len = NLMSG_LENGTH(4);
  struct rtattr *a =
      (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int alen = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len =
      (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + alen);
  if (send(fd, (void *)h, (size_t)h->nlmsg_len, 0) < 0) {
    close(fd);
    return -1;
  }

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
      if (genl_cmd(in) != OVR_WIFI_CMD_NEW_SURVEY_RESULTS)
        continue;
      if (*count >= n)
        break;
      ovr_wifi_survey_t *s = &out[*count];
      memset(s, 0, sizeof(*s));
      int alen2 = (int)(in->nlmsg_len - NLMSG_HDRLEN - 4);
      for (struct rtattr *a2 =
               (struct rtattr *)((uint8_t *)NLMSG_DATA(in) + 4);
           RTA_OK(a2, alen2); a2 = RTA_NEXT(a2, alen2)) {
        if ((a2->rta_type & NLA_TYPE_MASK) != OVR_WIFI_ATTR_SURVEY_INFO)
          continue;
        int nlen = (int)(a2->rta_len - RTA_LENGTH(0));
        for (struct rtattr *x = (struct rtattr *)RTA_DATA(a2);
             RTA_OK(x, nlen); x = RTA_NEXT(x, nlen)) {
          switch (x->rta_type) {
          case OVR_WIFI_SURVEY_INFO_FREQUENCY:
            if (x->rta_len >= RTA_LENGTH(4))
              s->freq_mhz = *(uint32_t *)RTA_DATA(x);
            break;
          case OVR_WIFI_SURVEY_INFO_NOISE:
            if (x->rta_len >= RTA_LENGTH(1))
              s->noise_mbm = (int32_t)*(uint8_t *)RTA_DATA(x) * 100;
            break;
          case OVR_WIFI_SURVEY_INFO_IN_USE:
            s->in_use = 1;
            break;
          case OVR_WIFI_SURVEY_INFO_TIME:
            s->time_ms = x->rta_len >= RTA_LENGTH(8)
                            ? *(uint64_t *)RTA_DATA(x)
                            : 0;
            break;
          case OVR_WIFI_SURVEY_INFO_TIME_BUSY:
            s->busy_ms = x->rta_len >= RTA_LENGTH(8)
                            ? *(uint64_t *)RTA_DATA(x)
                            : 0;
            break;
          case OVR_WIFI_SURVEY_INFO_TIME_RX:
            s->rx_ms = x->rta_len >= RTA_LENGTH(8)
                          ? *(uint64_t *)RTA_DATA(x)
                          : 0;
            break;
          case OVR_WIFI_SURVEY_INFO_TIME_TX:
            s->tx_ms = x->rta_len >= RTA_LENGTH(8)
                          ? *(uint64_t *)RTA_DATA(x)
                          : 0;
            break;
          case OVR_WIFI_SURVEY_INFO_TIME_SCAN:
            s->scan_ms = x->rta_len >= RTA_LENGTH(8)
                            ? *(uint64_t *)RTA_DATA(x)
                            : 0;
            break;
          default:
            break;
          }
        }
        *count += 1;
      }
    }
    if (done)
      break;
  }
  close(fd);
  return 0;
}

/* Current-association BSSID from the kernel scan cache: the BSS whose
 * SSID and frequency match the client interface's configuration.
 * Qualcomm's wcn driver puts the phone's own MAC in its station entry
 * (mac80211 puts the AP there instead), so the station MAC is not
 * always the BSSID — the scan cache is the driver-neutral source.
 * Returns 0 + best match, -1 when the cache holds no match. */
static int bss_find_current(const char *dev, const char *ssid,
                            uint32_t freq_mhz, char *bssid_out)
{
  ovr_wifi_scan_bss_t arr[16];
  int count = 0;
  if (ovr_wifi_scan_results(dev, arr, 16, &count) < 0)
    return -1;
  int best_i = -1;
  for (int i = 0; i < count; i++) {
    if (arr[i].ssid[0] && !strcmp(arr[i].ssid, ssid) &&
        arr[i].freq_mhz == freq_mhz && arr[i].signal_mbm > -10000) {
      if (best_i < 0 || arr[i].signal_mbm > arr[best_i].signal_mbm)
        best_i = i;
    }
  }
  if (best_i < 0)
    return -1;
  snprintf(bssid_out, 18, "%s", arr[best_i].bssid);
  return 0;
}

/* High-level composite: iface + station link info in one struct. */
int ovr_wifi_status(const char *dev, ovr_wifi_status_t *st)
{
  memset(st, 0, sizeof(*st));
  st->signal_mbm = -1;
  st->signal_avg_mbm = -1;
  st->tx_rate_mbps = -1;
  st->rx_rate_mbps = -1;

  unsigned ifi = ifindex_valid(dev);
  if (!ifi)
    return -1;

  uint32_t wiphy = 0, freq = 0, txp = 0;
  int rc = iface_info(ifi, &st->iftype, &wiphy, st->ssid, sizeof(st->ssid),
                      &freq, &txp);
  if (rc < 0)
    return rc;
  st->wiphy_idx = wiphy;
  st->freq_mhz = freq;
  st->tx_power_mbm = txp;

  ovr_wifi_station_info_t s;
  if (ovr_wifi_station_info(dev, &s) == 0) {
    st->bssid[0] = 0;
    char bssid[18] = {0};
    if (st->iftype == OVR_WIFI_IFTYPE_STATION && st->freq_mhz &&
        st->ssid[0] &&
        bss_find_current(dev, st->ssid, st->freq_mhz, bssid) == 0) {
      /* Scan-cache match wins: driver-neutral (mac80211 station entry
       * holds the AP, the wcn entry holds our own MAC). */
      snprintf(st->bssid, sizeof(st->bssid), "%s", bssid);
    } else if (st->iftype == OVR_WIFI_IFTYPE_STATION) {
      /* Fallback: station entry's MAC (the AP on mac80211). */
      snprintf(st->bssid, sizeof(st->bssid), "%s", s.mac);
    }
    st->signal_mbm = s.signal_mbm;
    st->signal_avg_mbm = s.signal_avg_mbm;
    st->tx_rate_mbps = s.tx_rate_mbps;
    st->rx_rate_mbps = s.rx_rate_mbps;
    st->tx_bytes = s.tx_bytes;
    st->rx_bytes = s.rx_bytes;
    st->tx_packets = s.tx_packets;
    st->rx_packets = s.rx_packets;
    st->connected_time_s = s.connected_time_s;
    st->beacon_loss = s.beacon_loss;
  }
  return 0;
}

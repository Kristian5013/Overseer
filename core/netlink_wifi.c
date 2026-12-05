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
#include <sys/ioctl.h>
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
  OVR_WIFI_CMD_DEL_INTERFACE = 8,
  OVR_WIFI_CMD_START_AP = 15,
  OVR_WIFI_CMD_STOP_AP = 16,
  OVR_WIFI_CMD_GET_STATION = 17,
  OVR_WIFI_CMD_NEW_STATION = 19,
  OVR_WIFI_CMD_GET_SCAN = 32,
  OVR_WIFI_CMD_TRIGGER_SCAN = 33,
  OVR_WIFI_CMD_NEW_SCAN_RESULTS = 34,
  OVR_WIFI_CMD_GET_SURVEY = 50,
  OVR_WIFI_CMD_NEW_SURVEY_RESULTS = 51,
  OVR_WIFI_CMD_CONNECT = 46,
  OVR_WIFI_CMD_NEW_CONNECT = 47,
  OVR_WIFI_CMD_DISCONNECT = 48,
  OVR_WIFI_CMD_AUTHENTICATE = 37,
  OVR_WIFI_CMD_ASSOCIATE = 38,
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
  OVR_WIFI_ATTR_SCAN_FLAGS = 158,
  OVR_WIFI_ATTR_BSS = 47,
  OVR_WIFI_ATTR_SSID = 52,
  OVR_WIFI_ATTR_AUTH_TYPE = 53,
  OVR_WIFI_ATTR_PRIVACY = 70,
  OVR_WIFI_ATTR_SURVEY_INFO = 84,
  OVR_WIFI_ATTR_TX_POWER_LEVEL = 98,
  OVR_WIFI_ATTR_WDEV = 153,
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
  /* NLMSGERR_ATTR_MSG extack: ask the kernel to embed error strings. */
  int one = 1;
  setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one));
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
        if (getenv("OVR_WIFI_DEBUG") && e->error) {
          /* extack: NLMSGERR_ATTR_MSG (1). Attr offset depends on how
           * much of the original message the kernel embedded: try both
           * the header-only and the full-embed layouts. */
          unsigned cands[2] = {
              NLMSG_ALIGN(sizeof(struct nlmsgerr)),
              4u + NLMSG_ALIGN(e->msg.nlmsg_len)};
          for (int c = 0; c < 2; c++) {
            unsigned off = cands[c];
            if (off + 4 > in->nlmsg_len)
              continue;
            int xlen = (int)(in->nlmsg_len - off);
            struct rtattr *xa = (struct rtattr *)((uint8_t *)e + off);
            for (; RTA_OK(xa, xlen); xa = RTA_NEXT(xa, xlen))
              if ((xa->rta_type & NLA_TYPE_MASK) == 1)
                fprintf(stderr, "DBG extack: %s\n", (char *)RTA_DATA(xa));
          }
        }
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

int ovr_wifi_scan_trigger(const char *dev, bool flush)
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
  if (flush) {
    /* NL80211_SCAN_FLAG_FLUSH: expire entries from previous scans —
     * kills immortal stale BSS entries (e.g. a zero-BSSID beacon seen
     * before an addr fix) that CONNECT would otherwise latch onto. */
    uint32_t flags = 2;
    struct rtattr *a2 = (struct rtattr *)
        ((uint8_t *)req + NLMSG_ALIGN(NLMSG_LENGTH(4)) + alen);
    alen += attr_put(a2, OVR_WIFI_ATTR_SCAN_FLAGS, &flags, sizeof(flags));
  }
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

/* ---- softap (M3b): NEW_INTERFACE + link up + START_AP ---- */

/* SIOCSIFFLAGS link-up. 0 = ok, -1 = error. */
static int wfi_link_up(const char *ifname)
{
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0)
    return -1;
  struct ifreq ir;
  memset(&ir, 0, sizeof(ir));
  strncpy(ir.ifr_name, ifname, IFNAMSIZ - 1);
  int rc = -1;
  if (ioctl(s, SIOCGIFFLAGS, &ir) == 0) {
    ir.ifr_flags |= IFF_UP;
    rc = ioctl(s, SIOCSIFFLAGS, &ir) < 0 ? -1 : 0;
  }
  close(s);
  return rc;
}

/* DS Parameter Set channel number from a frequency. */
static uint8_t wfi_freq_to_channel(uint32_t freq_mhz)
{
  if (freq_mhz >= 2407 && freq_mhz < 2500)
    return (uint8_t)((freq_mhz - 2407) / 5);
  if (freq_mhz >= 4900 && freq_mhz < 5900)
    return (uint8_t)((freq_mhz - 5000) / 5);
  return 0;
}

/* NEW_INTERFACE: WIPHY + IFNAME + IFTYPE (fd already open). */
static int wfi_new_iface(int fd, uint32_t wiphy, const char *ifname,
                         uint32_t iftype)
{
  uint8_t req[256] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
  h->nlmsg_seq = 7;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_NEW_INTERFACE;
  g->version = 1;
  g->resv = 0;
  uint8_t *p = req + NLMSG_ALIGN(NLMSG_LENGTH(4));
  struct rtattr *a = (struct rtattr *)p;
  int n = attr_put(a, OVR_WIFI_ATTR_WIPHY, &wiphy, sizeof(wiphy));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_IFNAME, ifname, strlen(ifname) + 1);
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_IFTYPE, &iftype, sizeof(iftype));
  p += n;
  h->nlmsg_len = (unsigned)(p - req);
  if (getenv("OVR_WIFI_DEBUG")) {
    fprintf(stderr, "DBG new_iface len=%u:", h->nlmsg_len);
    for (unsigned i = 0; i < h->nlmsg_len; i++)
      fprintf(stderr, " %02x", req[i]);
    fprintf(stderr, "\n");
  }
  int rc = wfi_request(fd, h);
  if (getenv("OVR_WIFI_DEBUG"))
    fprintf(stderr, "DBG new_iface(%s) rc=%d\n", ifname, rc);
  return rc;
}

/* Resolve the parent's wiphy, then create a vif of the given type.
 * 0 ok, -1 bad args, -2 parent absent / ifname exists. */
int ovr_wifi_iface_add(const char *parent, const char *ifname, uint32_t iftype)
{
  if (!parent[0] || !ifname[0] || !ovr_devname_valid(ifname))
    return -1;
  unsigned pifi = ifindex_valid(parent);
  if (!pifi)
    return -2;
  if (ifindex_valid(ifname))
    return -2;
  uint32_t wiphy = 0, freq0 = 0, txp = 0;
  uint8_t viftype = 0;
  char pssid[33] = {0};
  if (iface_info(pifi, &viftype, &wiphy, pssid, sizeof(pssid), &freq0,
                 &txp) < 0)
    return -2;
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;
  int rc = wfi_new_iface(fd, wiphy, ifname, iftype);
  close(fd);
  return rc;
}

/* NL80211_CMD_CONNECT on a station vif (open network: no auth attrs).
 * The ack means "accepted"; auth/assoc complete asynchronously.
 * `bssid` (optional, ATTR_MAC) forces the target BSS — wcn's connect
 * selection otherwise picks a stale cache entry. */
int ovr_wifi_connect(const char *dev, const char *ssid, uint32_t freq_mhz,
                     const char *bssid)
{
  if (!dev[0] || !ssid[0])
    return -1;
  unsigned ifi = ifindex_valid(dev);
  if (!ifi)
    return -2;
  /* CONNECT on a down netdev returns ENETDOWN. */
  if (wfi_link_up(dev) < 0)
    return -1;
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;
  uint8_t req[256] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 11;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_CONNECT;
  g->version = 1;
  g->resv = 0;
  uint8_t *p = req + NLMSG_ALIGN(NLMSG_LENGTH(4));
  struct rtattr *a = (struct rtattr *)p;
  int n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  p += n;
  size_t sl = strlen(ssid);
  if (sl > 32)
    sl = 32;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_SSID, ssid, sl);
  p += n;
  if (freq_mhz) {
    a = (struct rtattr *)p;
    n = attr_put(a, OVR_WIFI_ATTR_WIPHY_FREQ, &freq_mhz, sizeof(freq_mhz));
    p += n;
  }
  if (bssid && bssid[0]) {
    uint8_t mac[6];
    if (sscanf(bssid, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1],
               &mac[2], &mac[3], &mac[4], &mac[5]) == 6) {
      a = (struct rtattr *)p;
      n = attr_put(a, OVR_WIFI_ATTR_MAC, mac, sizeof(mac));
      p += n;
    }
  }
  h->nlmsg_len = (unsigned)(p - req);
  int rc = wfi_request(fd, h);
  close(fd);
  return rc;
}

int ovr_wifi_disconnect(const char *dev)
{
  unsigned ifi = ifindex_valid(dev);
  if (!dev[0] || !ifi)
    return -2;
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;
  uint8_t req[64] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 12;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_DISCONNECT;
  g->version = 1;
  g->resv = 0;
  struct rtattr *a = (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + n);
  int rc = wfi_request(fd, h);
  close(fd);
  return rc;
}

/* AUTHENTICATE + ASSOCIATE against an explicit BSSID (open network).
 * Deterministic alternative to CONNECT: cfg80211's connect picks a BSS
 * by SSID+freq and can latch onto a stale/zero-BSSID cache entry, while
 * assoc_bss() looks the BSS up by (chan, bssid, ssid). Both commands
 * require MAC + WIPHY_FREQ + SSID (v6.6 nl80211_authenticate /
 * nl80211_assoc_bss). */
int ovr_wifi_auth_assoc(const char *dev, const char *ap_mac,
                        const char *ssid, uint32_t freq_mhz)
{
  if (!dev[0] || !ap_mac[0] || !ssid[0])
    return -1;
  unsigned ifi = ifindex_valid(dev);
  if (!ifi)
    return -2;
  uint8_t mac[6];
  if (sscanf(ap_mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1],
             &mac[2], &mac[3], &mac[4], &mac[5]) != 6)
    return -1;
  if (wfi_link_up(dev) < 0)
    return -1;
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;
  size_t sl = strlen(ssid);
  if (sl > 32)
    sl = 32;

  uint8_t req[256] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 13;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_AUTHENTICATE;
  g->version = 1;
  g->resv = 0;
  uint8_t *p = req + NLMSG_ALIGN(NLMSG_LENGTH(4));
  struct rtattr *a = (struct rtattr *)p;
  int n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_MAC, mac, sizeof(mac));
  p += n;
  uint32_t auth_open = 0; /* NL80211_AUTHTYPE_OPEN_SYSTEM */
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_AUTH_TYPE, &auth_open, sizeof(auth_open));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_SSID, ssid, sl);
  p += n;
  if (freq_mhz) {
    a = (struct rtattr *)p;
    n = attr_put(a, OVR_WIFI_ATTR_WIPHY_FREQ, &freq_mhz, sizeof(freq_mhz));
    p += n;
  }
  h->nlmsg_len = (unsigned)(p - req);
  int rc = wfi_request(fd, h);
  if (getenv("OVR_WIFI_DEBUG"))
    fprintf(stderr, "DBG auth rc=%d\n", rc);
  if (rc < 0) {
    close(fd);
    return rc;
  }
  /* The auth ACK means "accepted", not "authenticated": the AP's auth
   * response lands ~20ms later. Firing ASSOCIATE immediately hits the
   * driver mid-auth -> EBUSY. Give the auth response time to land. */
  usleep(150000);

  /* ASSOCIATE: same addressing attrs, no auth type. */
  memset(req, 0, sizeof(req));
  h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 14;
  h->nlmsg_pid = 0;
  g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_ASSOCIATE;
  g->version = 1;
  g->resv = 0;
  p = req + NLMSG_ALIGN(NLMSG_LENGTH(4));
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_MAC, mac, sizeof(mac));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_SSID, ssid, sl);
  p += n;
  if (freq_mhz) {
    a = (struct rtattr *)p;
    n = attr_put(a, OVR_WIFI_ATTR_WIPHY_FREQ, &freq_mhz, sizeof(freq_mhz));
    p += n;
  }
  h->nlmsg_len = (unsigned)(p - req);
  rc = wfi_request(fd, h);
  if (getenv("OVR_WIFI_DEBUG"))
    fprintf(stderr, "DBG assoc rc=%d\n", rc);
  close(fd);
  return rc;
}

int ovr_wifi_ap_create(const char *parent, const char *ifname,
                       const char *ssid, uint32_t freq_mhz,
                       uint32_t beacon_interval_tu)
{
  if (!parent[0] || !ifname[0] || !ssid[0] || !ovr_devname_valid(ifname))
    return -1;
  unsigned pifi = ifindex_valid(parent);
  if (!pifi)
    return -2;
  if (ifindex_valid(ifname))
    return -2; /* exists already */
  if (beacon_interval_tu == 0)
    beacon_interval_tu = 100;

  uint32_t wiphy = 0, freq0 = 0, txp = 0;
  uint8_t iftype = 0;
  char pssid[33] = {0};
  if (iface_info(pifi, &iftype, &wiphy, pssid, sizeof(pssid), &freq0, &txp) < 0)
    return -2;
  if (!freq_mhz)
    freq_mhz = freq0; /* evil twin: same channel as the parent's AP */

  int fd = wfi_net_open();
  if (fd < 0)
    return -1;

  /* 1. NEW_INTERFACE: WIPHY (parent) + IFNAME + IFTYPE=AP */
  int rc = wfi_new_iface(fd, wiphy, ifname, OVR_WIFI_IFTYPE_AP);
  if (rc < 0) {
    close(fd);
    return rc;
  }

  /* 2. link up */
  int lup = wfi_link_up(ifname);
  if (getenv("OVR_WIFI_DEBUG"))
    fprintf(stderr, "DBG link_up(%s) rc=%d\n", ifname, lup);
  if (lup < 0) {
    (void)ovr_wifi_ap_remove(ifname);
    close(fd);
    return -1;
  }

  /* 3. START_AP: BEACON_HEAD = full 802.11 mgmt beacon header (36 B:
   * frame control, duration, addr1/2/3, seq, timestamp, beacon interval,
   * capability — validate_beacon_head walks IEs from byte 36) followed by
   * SSID + supported-rates + DS-set IEs. BEACON_INTERVAL (TU),
   * DTIM_PERIOD, WIPHY_FREQ, SSID — all required by nl80211_start_ap
   * except WIPHY_FREQ/SSID (v6.6).
   * OVR_HEAD knob (debug): hdr|ssid|sr|srd(default)|ht — which IEs go
   * into the head; iwlwifi was silent with some variants. */
  const char *hmode = getenv("OVR_HEAD");
  if (!hmode)
    hmode = "srd";
  uint8_t head[160] = {0};
  head[0] = 0x80; /* frame control: management, beacon subtype */
  /* duration/addr/seq/timestamp left zero — the driver fills them. */
  head[32] = (uint8_t)(beacon_interval_tu & 0xFF); /* beacon interval, LE */
  head[33] = (uint8_t)(beacon_interval_tu >> 8);
  head[34] = 0x11; /* capability: ESS | short preamble, LE */
  size_t hl = 36;
  size_t sl = strlen(ssid);
  if (sl > 32)
    sl = 32;
  if (strcmp(hmode, "hdr") != 0) {
    head[hl++] = 0; /* SSID element id */
    head[hl++] = (uint8_t)sl;
    memcpy(head + hl, ssid, sl);
    hl += sl;
  }
  static const uint8_t rates[] = {0x82, 0x84, 0x8B, 0x96, /* basic 1..11 */
                                  0x0C, 0x12, 0x18, 0x24, 0x30, 0x48};
  if (strcmp(hmode, "sr") == 0 || strcmp(hmode, "srd") == 0 ||
      strcmp(hmode, "ht") == 0) {
    head[hl++] = 1; /* supported rates element id */
    head[hl++] = (uint8_t)sizeof(rates);
    memcpy(head + hl, rates, sizeof(rates));
    hl += sizeof(rates);
  }
  if (strcmp(hmode, "srd") == 0 || strcmp(hmode, "ht") == 0) {
    if (freq_mhz) {
      head[hl++] = 3; /* DS Parameter Set */
      head[hl++] = 1;
      head[hl++] = wfi_freq_to_channel(freq_mhz);
    }
  }
  if (strcmp(hmode, "ht") == 0) {
    /* HT capabilities IE (id 45, len 26): minimal HT caps */
    head[hl++] = 45;
    head[hl++] = 26;
    head[hl + 0] = 0x00; /* HT caps info: ldpa... */
    head[hl + 1] = 0x07; /* max A-MSDU... */
    hl += 26;
  }
  /* Addresses: addr1 = broadcast, addr2/3 = this vif's MAC (hostapd
   * style). Some drivers transmit the template addresses verbatim —
   * zeroed addr2/3 made the iwlwifi AP invisible over the air. */
  {
    int as = socket(AF_INET, SOCK_DGRAM, 0);
    if (as >= 0) {
      struct ifreq air;
      memset(&air, 0, sizeof(air));
      strncpy(air.ifr_name, ifname, IFNAMSIZ - 1);
      if (ioctl(as, SIOCGIFHWADDR, &air) == 0) {
        const uint8_t *m = (const uint8_t *)air.ifr_hwaddr.sa_data;
        memset(head + 4, 0xFF, 6); /* DA = broadcast */
        memcpy(head + 10, m, 6);   /* SA */
        memcpy(head + 16, m, 6);   /* BSSID */
      }
      close(as);
    }
  }

  uint8_t req[512] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 8;
  h->nlmsg_pid = 0;
  g->cmd = OVR_WIFI_CMD_START_AP;
  g->version = 1;
  g->resv = 0;
  unsigned apifi = ifindex_valid(ifname);
  if (!apifi) {
    close(fd);
    return -1;
  }
  uint8_t *p = req + NLMSG_ALIGN(NLMSG_LENGTH(4));
  struct rtattr *a = (struct rtattr *)p;
  int n;
  n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &apifi, sizeof(apifi));
  p += n;
  uint32_t bi = beacon_interval_tu;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_BEACON_INTERVAL, &bi, sizeof(bi));
  p += n;
  uint32_t dtim = 2;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_DTIM_PERIOD, &dtim, sizeof(dtim));
  p += n;
  a = (struct rtattr *)p;
  n = attr_put(a, OVR_WIFI_ATTR_BEACON_HEAD, head, hl);
  p += n;
  if (freq_mhz) {
    a = (struct rtattr *)p;
    n = attr_put(a, OVR_WIFI_ATTR_WIPHY_FREQ, &freq_mhz, sizeof(freq_mhz));
    p += n;
  }
  a = (struct rtattr *)p;
  /* SSID attr WITHOUT NUL: wcn rebuilds the beacon's SSID IE from this
   * attribute, so a NUL here makes the over-air SSID IE 1 byte longer
   * than the scan/assoc SSID (datalen != ssid_len -> is_bss false ->
   * "BSS not found"). Keep it strlen-exact. */
  n = attr_put(a, OVR_WIFI_ATTR_SSID, ssid, sl);
  p += n;
  h->nlmsg_len = (unsigned)(p - req);
  rc = wfi_request(fd, h);
  if (getenv("OVR_WIFI_DEBUG"))
    fprintf(stderr, "DBG start_ap rc=%d\n", rc);
  close(fd);
  if (rc < 0) {
    (void)ovr_wifi_ap_remove(ifname); /* rollback */
    return rc;
  }
  return 0;
}

int ovr_wifi_ap_remove(const char *ifname)
{
  if (!ifname[0] || !ovr_devname_valid(ifname))
    return -1;
  unsigned ifi = ifindex_valid(ifname);
  if (!ifi)
    return 0; /* idempotent: already gone */
  int fd = wfi_net_open();
  if (fd < 0)
    return -1;

  /* STOP_AP — best effort ("not running" is fine) */
  uint8_t req[128] = {0};
  struct nlmsghdr *h = (struct nlmsghdr *)req;
  struct rtattr *a;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 9;
  h->nlmsg_pid = 0;
  struct ovr_genlmsghdr *g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_STOP_AP;
  g->version = 1;
  g->resv = 0;
  a = (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  int n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + n);
  (void)wfi_request(fd, h);

  /* DEL_INTERFACE */
  memset(req, 0, sizeof(req));
  h = (struct nlmsghdr *)req;
  h->nlmsg_type = s_family_id;
  h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  h->nlmsg_seq = 10;
  h->nlmsg_pid = 0;
  g = (struct ovr_genlmsghdr *)NLMSG_DATA(h);
  g->cmd = OVR_WIFI_CMD_DEL_INTERFACE;
  g->version = 1;
  g->resv = 0;
  a = (struct rtattr *)((uint8_t *)NLMSG_DATA(h) + 4);
  n = attr_put(a, OVR_WIFI_ATTR_IFINDEX, &ifi, sizeof(ifi));
  h->nlmsg_len = (unsigned)(NLMSG_ALIGN(NLMSG_LENGTH(4)) + n);
  int rc = wfi_request(fd, h);
  close(fd);
  return rc < 0 ? rc : 0;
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

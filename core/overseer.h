/* Overseer core — module API (M2). */
#ifndef OVERSEER_H
#define OVERSEER_H

#include <stddef.h>
#include <stdint.h>

#define OVERSEER_VERSION "0.2.0-m3"
#define OVERSEER_MAX_MODULES 8
#define OVERSEER_LINE_MAX 4096

/* ---- session engine (spec section 5) ---- */

#define OVERSEER_NAME_MAX 64
#define OVERSEER_MAX_MUTATIONS 32
#define OVERSEER_TARGET_MAX 128
#define OVERSEER_SNAP_MAX 512

typedef enum {
  MUT_TC_QDISC = 1,
  MUT_TC_CLASS,
  MUT_TC_FILTER,
  MUT_NFT_RULE,
  MUT_ARP_TASK,
  MUT_LINK_STATE,
  MUT_PROP,
  MUT_ROUTE,
  MUT_NAT,
  MUT_WIFI_AP,
  MUT_BT,
  MUT_CELL,
  MUT_SYS,
} mut_kind_t;

typedef struct {
  mut_kind_t kind;
  char target[OVERSEER_TARGET_MAX]; /* e.g. "wlan0:root:qdisc:htb" */
  char before[OVERSEER_SNAP_MAX];   /* kernel state before the mutation */
  char undo[OVERSEER_SNAP_MAX];     /* internal undo cmd, "tc.del:<dev>" */
  int undone;
  int undo_failed;
} mutation_t;

typedef struct {
  char name[OVERSEER_NAME_MAX];
  mutation_t muts[OVERSEER_MAX_MUTATIONS];
  int n;
  int active;
} session_t;

typedef struct overseer_ctx overseer_ctx_t;

typedef struct {
  const char *name; /* "core", "net", "wifi", "bt", "cell", "sys" */
  int (*init)(overseer_ctx_t *ctx);
  int (*shutdown)(overseer_ctx_t *ctx);
  /* cmd = "<sub>" after the module prefix; args_json = raw line. */
  int (*dispatch)(overseer_ctx_t *ctx, const char *cmd,
                  const char *args_json, char *out, size_t out_len);
  /* Internal undo dispatch: 0 = ok, -1 = failed, -2 = not my command. */
  int (*undo)(overseer_ctx_t *ctx, const char *undo_cmd);
} overseer_module_t;

struct overseer_ctx {
  session_t session;
  const overseer_module_t *modules[OVERSEER_MAX_MODULES];
  int nmodules;
};

/* session engine (core/session.c). All return 0 on success, -1 on error. */
int ovr_session_start(overseer_ctx_t *ctx, const char *name);
int ovr_session_add(overseer_ctx_t *ctx, mut_kind_t kind, const char *target,
                    const char *before, const char *undo_cmd);
/* Stop: dispatch each undo in reverse order via the module registry. */
int ovr_session_stop(overseer_ctx_t *ctx, char *report, size_t len);
int ovr_session_status(overseer_ctx_t *ctx, char *out, size_t len);

/* minimal JSON arg extraction (M2 — string/number, no nesting) */
int ovr_arg_str(const char *json, const char *key, char *out, size_t len);
int ovr_arg_i(const char *json, const char *key, long *out);

/* netlink TC ops (core/netlink_tc.c).
 *
 * Root-qdisc model (kernel, net/sched/sch_api.c): the default root
 * qdisc has handle 0 and CANNOT be deleted ("Cannot delete qdisc with
 * handle of zero"); it can only be replaced by grafting a new root.
 * Deleting a non-zero root re-installs the kernel default. So session
 * qdiscs use handle 1: (0x00010000): add = replace root with 1:<kind>,
 * undo = delete 1: (kernel re-installs the default root, handle 0). */
int ovr_tc_qdisc_add_root(const char *dev, const char *kind);
int ovr_tc_qdisc_del_root(const char *dev);
/* Root-qdisc kind ("noqueue"/"pfifo_fast"/...), "" if none. */
int ovr_tc_root_kind(const char *dev, char *out, size_t len);
/* dump: one "<handle major>:<parent> <kind>" line per qdisc on dev. */
int ovr_tc_qdisc_show(const char *dev, char *buf, size_t len);
/* [a-z0-9._-@], 1..15 chars — safe to embed in netlink/tc strings. */
int ovr_devname_valid(const char *d);

/* M2 htb throttle: class + u32 filter under the session root qdisc
 * (handle 1:). minor = classid minor (1:<minor>). The u32 filter
 * matches L3 dst IP and diverts to the class (kernel assigns the
 * filter handle; filter_del removes the whole proto set under root). */
int ovr_tc_class_add(const char *dev, unsigned minor, uint32_t rate_bps);
int ovr_tc_class_del(const char *dev, unsigned minor);
int ovr_tc_filter_add(const char *dev, const char *dst_ip, unsigned minor);
int ovr_tc_filter_del(const char *dev);

/* IPv4 default route in the MAIN table (RTM_NEWROUTE/RTM_DELROUTE;
 * Android policy routing leaves main without a default — see
 * docs/poc-network.md M2 live). 0 ok, negative errno otherwise
 * (route_del: -ENOENT if not present). */
int ovr_route_add_default(const char *dev, const char *gw_ip);
int ovr_route_del_default(const char *dev, const char *gw_ip);

/* Neighbour pin `ip neigh replace <ip> lladdr <mac> nud permanent dev
 * <if>` (RTM_NEWNEIGH/RTM_DELNEIGH). Needed on the through-phone path:
 * the victim runs arp_ignore=8 (silent to who-has), so the phone must
 * hold a PERMANENT entry or return traffic queues in ARP. */
int ovr_neigh_pin(const char *dev, const char *ip, const char *mac);
int ovr_neigh_unpin(const char *dev, const char *ip);

/* nat POSTROUTING MASQUERADE -s <src> via the system iptables binary.
 * add: 0 = added, 1 = already present, -1 error, -ENOENT no iptables.
 * del: 0 = deleted, -ENOENT = absent, -1 error. */
int ovr_nat_masq_add(const char *src_ip);
int ovr_nat_masq_del(const char *src_ip);

/* wifi module (M3a): nl80211 read path (status / scan / stations /
 * survey). All wire values verified against v6.6 uapi + net/wireless/
 * nl80211.c — see netlink_wifi.c. */
typedef struct {
  char mac[32];
  int32_t signal_mbm;    /* last PPDU, mBm; -1 = n/a */
  int32_t signal_avg_mbm;
  int32_t tx_rate_mbps;  /* -1 = n/a */
  int32_t rx_rate_mbps;
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint32_t tx_packets;
  uint32_t rx_packets;
  uint32_t connected_time_s;
  uint32_t beacon_loss;
} ovr_wifi_station_info_t;

typedef struct {
  char bssid[32];
  char ssid[33];
  uint32_t freq_mhz;
  int32_t signal_mbm; /* -1 = n/a */
  uint32_t seen_ms;
  uint16_t beacon_interval_ms;
  uint16_t capability;
} ovr_wifi_scan_bss_t;

typedef struct {
  uint32_t freq_mhz;
  uint64_t time_ms;
  uint64_t busy_ms;
  uint64_t rx_ms;
  uint64_t tx_ms;
  uint64_t scan_ms;
  uint32_t in_use;
  int32_t noise_mbm;
} ovr_wifi_survey_t;

typedef struct {
  uint8_t iftype; /* nl80211_iftype: 2=station, 3=ap */
  uint32_t wiphy_idx;
  char ssid[33]; /* associated/own SSID, may be empty */
  char bssid[32]; /* AP BSSID in station mode, may be empty */
  uint32_t freq_mhz;
  uint32_t tx_power_mbm;
  int32_t signal_mbm;
  int32_t signal_avg_mbm;
  int32_t tx_rate_mbps;
  int32_t rx_rate_mbps;
  uint64_t tx_bytes;
  uint64_t rx_bytes;
  uint32_t tx_packets;
  uint32_t rx_packets;
  uint32_t connected_time_s;
  uint32_t beacon_loss;
} ovr_wifi_status_t;

int ovr_wifi_status(const char *dev, ovr_wifi_status_t *st);
int ovr_wifi_station_info(const char *dev, ovr_wifi_station_info_t *s);
int ovr_wifi_station_dump(const char *dev, ovr_wifi_station_info_t *out, int n,
                          int *count);
int ovr_wifi_scan_trigger(const char *dev, bool flush);
int ovr_wifi_scan_results(const char *dev, ovr_wifi_scan_bss_t *out, int n,
                          int *count);
int ovr_wifi_survey(const char *dev, ovr_wifi_survey_t *out, int n, int *count);

/* wifi AP (M3b): softap evil-twin lifecycle over nl80211.
 * create: NEW_INTERFACE (WIPHY=parent's wiphy, IFNAME, IFTYPE=AP) →
 * link up (ioctl) → START_AP (BEACON_INTERVAL/DTIM_PERIOD + BEACON_HEAD
 * with SSID+rates IEs, WIPHY_FREQ, SSID). remove: STOP_AP + DEL_INTERFACE.
 * 0 = ok, -1 = bad args/socket, -2 = parent absent or ifname exists,
 * negative = kernel errno. */
int ovr_wifi_ap_create(const char *parent, const char *ifname,
                       const char *ssid, uint32_t freq_mhz,
                       uint32_t beacon_interval_tu);
int ovr_wifi_ap_remove(const char *ifname);

/* Plain vif of any nl80211 iftype (no link-up, no START_AP): the
 * station-vif half of the evil-twin E2E (a client vif that CONNECTs
 * to our AP). Same return convention as ovr_wifi_ap_create. */
int ovr_wifi_iface_add(const char *parent, const char *ifname, uint32_t iftype);

/* NL80211_CMD_CONNECT (open network) on a station vif; ack = accepted,
 * auth/assoc complete asynchronously. DISCONNECT mirror. */
int ovr_wifi_connect(const char *dev, const char *ssid, uint32_t freq_mhz,
                     const char *bssid);
int ovr_wifi_disconnect(const char *dev);

/* AUTHENTICATE + ASSOCIATE against an explicit BSSID (deterministic
 * alternative to CONNECT — see netlink_wifi.c). */
int ovr_wifi_auth_assoc(const char *dev, const char *ap_mac,
                        const char *ssid, uint32_t freq_mhz);

#endif /* OVERSEER_H */

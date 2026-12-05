/* Overseer core — wifi module (M3a).
 *
 * nl80211 read path: status / scan / stations / survey. Read-only
 * commands — no session required (spec: only mutations are session-
 * gated). All wire parsing lives in netlink_wifi.c.
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int wifi_init(overseer_ctx_t *ctx) { (void)ctx; return 0; }
static int wifi_shutdown(overseer_ctx_t *ctx) { (void)ctx; return 0; }

static void json_escape(char *dst, size_t dst_len, const char *src)
{
  size_t q = 0;
  for (size_t i = 0; src[i] && q + 3 < dst_len; i++) {
    unsigned char c = (unsigned char)src[i];
    if (c == '"' || c == '\\') {
      dst[q++] = '\\';
      dst[q++] = (char)c;
    } else if (c >= 0x20 && c < 0x7F) {
      dst[q++] = (char)c;
    }
  }
  dst[q] = 0;
}

static int wifi_dispatch(overseer_ctx_t *ctx, const char *cmd,
                         const char *args_json, char *out, size_t out_len)
{
  char dev[IFNAMSIZ + 1] = {0};
  (void)ctx;

  if (ovr_arg_str(args_json, "dev", dev, sizeof(dev)) < 0)
    snprintf(dev, sizeof(dev), "wlan0");
  if (!ovr_devname_valid(dev)) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"args: {dev} (invalid)\"}");
    return 0;
  }

  if (strcmp(cmd, "status") == 0) {
    ovr_wifi_status_t st;
    int rc = ovr_wifi_status(dev, &st);
    if (rc == -2) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no wifi interface %s\"}", dev);
      return 0;
    }
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"nl80211: rc=%d\"}", rc);
      return 0;
    }
    char ssid[64];
    json_escape(ssid, sizeof(ssid), st.ssid);
    const char *ifname = st.iftype == 2 ? "station"
                        : st.iftype == 3 ? "ap"
                        : "other";
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"iftype\":\"%s\","
             "\"wiphy\":%u,\"ssid\":\"%s\",\"bssid\":\"%s\","
             "\"freq_mhz\":%u,\"tx_power_mbm\":%u,\"signal_mbm\":%d,"
             "\"signal_avg_mbm\":%d,\"tx_rate_mbps\":%d,\"rx_rate_mbps\":%d,"
             "\"tx_bytes\":%llu,\"rx_bytes\":%llu,\"tx_packets\":%u,"
             "\"rx_packets\":%u,\"connected_time_s\":%u,\"beacon_loss\":%u}}",
             dev, ifname, st.wiphy_idx, ssid, st.bssid, st.freq_mhz,
             st.tx_power_mbm, st.signal_mbm, st.signal_avg_mbm,
             st.tx_rate_mbps, st.rx_rate_mbps,
             (unsigned long long)st.tx_bytes,
             (unsigned long long)st.rx_bytes, st.tx_packets, st.rx_packets,
             st.connected_time_s, st.beacon_loss);
    return 0;
  }

  if (strcmp(cmd, "stations") == 0) {
    ovr_wifi_station_info_t arr[32];
    int count = 0;
    int rc = ovr_wifi_station_dump(dev, arr, 32, &count);
    if (rc < 0) {
      snprintf(out, out_len, "{\"ok\":false,\"error\":\"nl80211: rc=%d\"}", rc);
      return 0;
    }
    size_t q = 0;
    q = (size_t)snprintf(out, out_len,
                         "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"count\":%d,"
                         "\"stations\":[",
                         dev, count);
    for (int i = 0; i < count && q + 1 < out_len; i++) {
      char mac[64];
      json_escape(mac, sizeof(mac), arr[i].mac);
      q += (size_t)snprintf(
          out + q, out_len - q,
          "%s{\"mac\":\"%s\",\"signal_mbm\":%d,\"signal_avg_mbm\":%d,"
          "\"tx_rate_mbps\":%d,\"rx_rate_mbps\":%d,\"tx_bytes\":%llu,"
          "\"rx_bytes\":%llu,\"tx_packets\":%u,\"rx_packets\":%u,"
          "\"connected_time_s\":%u,\"beacon_loss\":%u}",
          i ? "," : "", mac, arr[i].signal_mbm, arr[i].signal_avg_mbm,
          arr[i].tx_rate_mbps, arr[i].rx_rate_mbps,
          (unsigned long long)arr[i].tx_bytes,
          (unsigned long long)arr[i].rx_bytes, arr[i].tx_packets,
          arr[i].rx_packets, arr[i].connected_time_s, arr[i].beacon_loss);
    }
    q = (size_t)snprintf(out + q, out_len - q, "]}}");
    (void)q;
    return 0;
  }

  if (strcmp(cmd, "scan") == 0) {
    long wait_ms = 3000;
    if (ovr_arg_i(args_json, "wait_ms", &wait_ms) == 0) {
      if (wait_ms < 500 || wait_ms > 10000)
        wait_ms = 3000;
    }
    long flush_i = 0;
    bool flush = false;
    if (ovr_arg_i(args_json, "flush", &flush_i) == 0 && flush_i)
      flush = true;
    /* Trigger a fresh scan; EPERM (non-root) falls back to cached
     * results with a `stale` marker instead of failing. The driver fills
     * the kernel scan cache progressively (band by band, and a full
     * wcn scan can take well over 10s), so after a trigger we poll the
     * cache until the budget (wait_ms + 5s, capped at 10s) expires and
     * keep the read with the most BSSes seen so far. */
    int stale = 0;
    int rc = ovr_wifi_scan_trigger(dev, flush);
    if (rc < 0) {
      if (rc != -1) {
        snprintf(out, out_len,
                 "{\"ok\":false,\"error\":\"trigger: rc=%d\"}", rc);
        return 0;
      }
      stale = 1;
    }
    ovr_wifi_scan_bss_t arr[64];
    int count = 0;
    if (stale) {
      rc = ovr_wifi_scan_results(dev, arr, 64, &count);
    } else {
      long budget_ms = wait_ms + 5000;
      if (budget_ms > 15000)
        budget_ms = 15000;
      long waited = 0;
      int best = 0;
      ovr_wifi_scan_bss_t best_arr[64];
      while (waited < budget_ms) {
        struct timespec ts = {0, 500 * 1000000L};
        nanosleep(&ts, NULL);
        waited += 500;
        int n = 0;
        rc = ovr_wifi_scan_results(dev, arr, 64, &n);
        if (rc < 0)
          break;
        if (n > best) {
          best = n;
          for (int i = 0; i < n; i++)
            best_arr[i] = arr[i];
        }
      }
      count = best;
      for (int i = 0; i < count; i++)
        arr[i] = best_arr[i];
    }
    if (rc < 0 && count == 0) {
      snprintf(out, out_len, "{\"ok\":false,\"error\":\"scan: rc=%d\"}", rc);
      return 0;
    }
    /* Strongest first; the response line is bounded (4096), so cap the
     * list at 24 entries. */
    for (int i = 0; i < count; i++)
      for (int j = i + 1; j < count; j++)
        if (arr[j].signal_mbm > arr[i].signal_mbm) {
          ovr_wifi_scan_bss_t tmp = arr[i];
          arr[i] = arr[j];
          arr[j] = tmp;
        }
    if (count > 24)
      count = 24;
    size_t q = 0;
    q = (size_t)snprintf(out, out_len,
                         "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"count\":%d,"
                         "\"stale\":%s,\"bss\":[",
                         dev, count, stale ? "true" : "false");
    for (int i = 0; i < count && q + 1 < out_len; i++) {
      char bssid[64], ssid[64];
      json_escape(bssid, sizeof(bssid), arr[i].bssid);
      json_escape(ssid, sizeof(ssid), arr[i].ssid);
      q += (size_t)snprintf(
          out + q, out_len - q,
          "%s{\"bssid\":\"%s\",\"ssid\":\"%s\",\"freq_mhz\":%u,"
          "\"signal_mbm\":%d,\"seen_ms\":%u,\"beacon_interval_ms\":%u}",
          i ? "," : "", bssid, ssid, arr[i].freq_mhz, arr[i].signal_mbm,
          arr[i].seen_ms, arr[i].beacon_interval_ms);
    }
    q = (size_t)snprintf(out + q, out_len - q, "]}}");
    (void)q;
    return 0;
  }

  if (strcmp(cmd, "survey") == 0) {
    ovr_wifi_survey_t arr[128];
    int count = 0;
    int rc = ovr_wifi_survey(dev, arr, 128, &count);
    if (rc < 0) {
      snprintf(out, out_len, "{\"ok\":false,\"error\":\"survey: rc=%d\"}", rc);
      return 0;
    }
    size_t q = 0;
    q = (size_t)snprintf(out, out_len,
                         "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"count\":%d,"
                         "\"channels\":[",
                         dev, count);
    for (int i = 0; i < count && q + 1 < out_len; i++) {
      size_t avail = out_len - q;
      int n = snprintf(out + q, avail,
                       "%s{\"freq_mhz\":%u,\"in_use\":%u,\"time_ms\":%llu,"
                       "\"busy_ms\":%llu,\"noise_mbm\":%d}",
                       i ? "," : "", arr[i].freq_mhz, arr[i].in_use,
                       (unsigned long long)arr[i].time_ms,
                       (unsigned long long)arr[i].busy_ms, arr[i].noise_mbm);
      if (n < 0)
        break;
      /* clamp so q never overshoots out_len — else the final
       * `out_len - q` wraps to ~SIZE_MAX and FORTIFY trips (SSIZE_MAX),
       * which killed the daemon on a full survey buffer. */
      q += ((size_t)n >= avail) ? avail - 1 : (size_t)n;
    }
    if (q < out_len)
      q = (size_t)snprintf(out + q, out_len - q, "]]}");
    (void)q;
    return 0;
  }

  if (strcmp(cmd, "ap.start") == 0) {
    char parent[IFNAMSIZ + 1] = {0};
    char ifname[IFNAMSIZ + 1] = {0};
    char ssid[33] = {0};
    long freq = 0, bi = 0;
    (void)ovr_arg_str(args_json, "parent", parent, sizeof(parent));
    if (ovr_arg_str(args_json, "ifname", ifname, sizeof(ifname)) < 0 ||
        ovr_arg_str(args_json, "ssid", ssid, sizeof(ssid)) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {ifname, ssid"
               "[, parent, freq_mhz, beacon_interval_tu]}\"}");
      return 0;
    }
    if (!parent[0])
      snprintf(parent, sizeof(parent), "wlan0");
    if (!ovr_devname_valid(parent)) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: parent (invalid)\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    (void)ovr_arg_i(args_json, "freq_mhz", &freq);
    (void)ovr_arg_i(args_json, "beacon_interval_tu", &bi);
    if (bi < 0 || bi > 1000)
      bi = 0; /* 0 => default 100 TU inside ap_create */
    int rc = ovr_wifi_ap_create(parent, ifname, ssid, (uint32_t)freq,
                                (uint32_t)bi);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"ap.create: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:ap", ifname);
    snprintf(before, sizeof(before), "ssid=%s,parent=%s,freq=%ld,bi=%ld",
             ssid, parent, freq, bi);
    snprintf(undo, sizeof(undo), "ap.del:%s", ifname);
    ovr_session_add(ctx, MUT_WIFI_AP, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"ifname\":\"%s\",\"ssid\":\"%s\","
             "\"parent\":\"%s\",\"freq_mhz\":%ld}}",
             ifname, ssid, parent, freq);
    return 0;
  }

  if (strcmp(cmd, "ap.stop") == 0) {
    char ifname[IFNAMSIZ + 1] = {0};
    if (ovr_arg_str(args_json, "ifname", ifname, sizeof(ifname)) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {ifname}\"}");
      return 0;
    }
    if (!ovr_devname_valid(ifname)) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: ifname (invalid)\"}");
      return 0;
    }
    int rc = ovr_wifi_ap_remove(ifname);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"ap.remove: rc=%d\"}", rc);
      return 0;
    }
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"ifname\":\"%s\",\"removed\":true}}",
             ifname);
    return 0;
  }

  if (strcmp(cmd, "iface.add") == 0) {
    char parent[IFNAMSIZ + 1] = {0};
    char ifname[IFNAMSIZ + 1] = {0};
    char tstr[16] = {0};
    (void)ovr_arg_str(args_json, "parent", parent, sizeof(parent));
    if (ovr_arg_str(args_json, "ifname", ifname, sizeof(ifname)) < 0 ||
        ovr_arg_str(args_json, "iftype", tstr, sizeof(tstr)) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {ifname, iftype"
               "[, parent]} (station|ap|monitor|mesh_point|p2p_go)\"}");
      return 0;
    }
    if (!parent[0])
      snprintf(parent, sizeof(parent), "wlan0");
    long t = !strcmp(tstr, "station") ? 2 : !strcmp(tstr, "ap") ? 3
             : !strcmp(tstr, "monitor") ? 6
             : !strcmp(tstr, "mesh_point") ? 7
             : !strcmp(tstr, "p2p_go") ? 8 : -1;
    if (t < 0 || !ovr_devname_valid(parent)) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: iftype/parent (invalid)\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    int rc = ovr_wifi_iface_add(parent, ifname, (uint32_t)t);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"iface.add: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:vif", ifname);
    snprintf(before, sizeof(before), "iftype=%ld,parent=%s", t, parent);
    snprintf(undo, sizeof(undo), "iface.del:%s", ifname);
    ovr_session_add(ctx, MUT_WIFI_AP, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"ifname\":\"%s\",\"iftype\":%ld,"
             "\"parent\":\"%s\"}}",
             ifname, t, parent);
    return 0;
  }

  if (strcmp(cmd, "connect") == 0) {
    char ssid[33] = {0};
    char bssid[32] = {0};
    long freq = 0;
    if (ovr_arg_str(args_json, "ssid", ssid, sizeof(ssid)) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {dev, ssid[, freq_mhz"
               "[, bssid]]}\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    (void)ovr_arg_i(args_json, "freq_mhz", &freq);
    (void)ovr_arg_str(args_json, "bssid", bssid, sizeof(bssid));
    int rc = ovr_wifi_connect(dev, ssid, (uint32_t)freq,
                              bssid[0] ? bssid : NULL);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"connect: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:connect", dev);
    snprintf(before, sizeof(before), "ssid=%s,freq=%ld", ssid, freq);
    snprintf(undo, sizeof(undo), "iface.disconnect:%s", dev);
    ovr_session_add(ctx, MUT_WIFI_AP, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"ssid\":\"%s\","
             "\"freq_mhz\":%ld,\"note\":\"async\"}}",
             dev, ssid, freq);
    return 0;
  }

  if (strcmp(cmd, "assoc") == 0) {
    char bssid[32] = {0};
    char ssid[33] = {0};
    long freq = 0;
    if (ovr_arg_str(args_json, "bssid", bssid, sizeof(bssid)) < 0 ||
        ovr_arg_str(args_json, "ssid", ssid, sizeof(ssid)) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {dev, bssid, ssid"
               "[, freq_mhz]}\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    (void)ovr_arg_i(args_json, "freq_mhz", &freq);
    int rc = ovr_wifi_auth_assoc(dev, bssid, ssid, (uint32_t)freq);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"assoc: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:assoc", dev);
    snprintf(before, sizeof(before), "bssid=%s,ssid=%s,freq=%ld", bssid,
             ssid, freq);
    snprintf(undo, sizeof(undo), "iface.disconnect:%s", dev);
    ovr_session_add(ctx, MUT_WIFI_AP, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"bssid\":\"%s\","
             "\"ssid\":\"%s\",\"freq_mhz\":%ld}}",
             dev, bssid, ssid, freq);
    return 0;
  }

  if (strcmp(cmd, "disconnect") == 0) {
    int rc = ovr_wifi_disconnect(dev);
    if (rc < 0 && rc != -2) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"disconnect: rc=%d\"}", rc);
      return 0;
    }
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"disconnected\":true}}",
             dev);
    return 0;
  }

  snprintf(out, out_len, "{\"ok\":false,\"error\":\"unknown wifi cmd: %s\"}",
           cmd);
  return 0;
}

/* Internal undo dispatch (session engine): "ap.del:" / "iface.del:"
 * remove a vif (STOP_AP best-effort + DEL_INTERFACE, idempotent);
 * "iface.disconnect:" drops a connection. -2 = not our command. */
static int wifi_undo(overseer_ctx_t *ctx, const char *undo_cmd)
{
  (void)ctx;
  if (strncmp(undo_cmd, "ap.del:", 7) == 0)
    return ovr_wifi_ap_remove(undo_cmd + 7) < 0 ? -1 : 0;
  if (strncmp(undo_cmd, "iface.del:", 10) == 0)
    return ovr_wifi_ap_remove(undo_cmd + 10) < 0 ? -1 : 0;
  if (strncmp(undo_cmd, "iface.disconnect:", 17) == 0)
    return ovr_wifi_disconnect(undo_cmd + 17) < 0 ? -1 : 0;
  return -2;
}

const overseer_module_t wifi_module = {
    .name = "wifi",
    .init = wifi_init,
    .shutdown = wifi_shutdown,
    .dispatch = wifi_dispatch,
    .undo = wifi_undo,
};

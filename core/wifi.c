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
    /* Trigger a fresh scan; EPERM (non-root) falls back to cached
     * results with a `stale` marker instead of failing. The driver fills
     * the kernel scan cache progressively (band by band, and a full
     * wcn scan can take well over 10s), so after a trigger we poll the
     * cache until the budget (wait_ms + 5s, capped at 10s) expires and
     * keep the read with the most BSSes seen so far. */
    int stale = 0;
    int rc = ovr_wifi_scan_trigger(dev);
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
      q += (size_t)snprintf(
          out + q, out_len - q,
          "%s{\"freq_mhz\":%u,\"in_use\":%u,\"time_ms\":%llu,"
          "\"busy_ms\":%llu,\"noise_mbm\":%d}",
          i ? "," : "", arr[i].freq_mhz, arr[i].in_use,
          (unsigned long long)arr[i].time_ms,
          (unsigned long long)arr[i].busy_ms, arr[i].noise_mbm);
    }
    q = (size_t)snprintf(out + q, out_len - q, "]}}");
    (void)q;
    return 0;
  }

  snprintf(out, out_len, "{\"ok\":false,\"error\":\"unknown wifi cmd: %s\"}",
           cmd);
  return 0;
}

const overseer_module_t wifi_module = {
    .name = "wifi",
    .init = wifi_init,
    .shutdown = wifi_shutdown,
    .dispatch = wifi_dispatch,
    .undo = 0,
};

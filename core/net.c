/* Overseer core — net module (M2).
 *
 * Dispatches net.* IPC commands: tc.add / tc.del / tc.show / status.
 * Every mutation is recorded in the active session (spec: only overseerd
 * mutates kernel state; mutations outside a session are refused — the
 * netlink add/del is atomic, so refusal happens before any kernel touch).
 * Undo commands are internal ("tc.del:<dev>", "tc.add:<dev>:<kind>") and
 * are resolved by net_undo() at session.stop / auto-restore.
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>

static int net_init(overseer_ctx_t *ctx) { (void)ctx; return 0; }
static int net_shutdown(overseer_ctx_t *ctx) { (void)ctx; return 0; }

static int kind_valid(const char *k)
{
  if (!k || !*k || strlen(k) > 15)
    return 0;
  for (const char *p = k; *p; p++) {
    char c = *p;
    if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '_' &&
        c != '-')
      return 0;
  }
  return 1;
}

/* Internal undo: "tc.del:<dev>" / "tc.add:<dev>:<kind>".
 * 0 = ok, -1 = failed, -2 = not mine. */
static int net_undo(overseer_ctx_t *ctx, const char *undo_cmd)
{
  (void)ctx;
  char dev[IFNAMSIZ + 1] = {0};
  char kind[16] = {0};
  int rc;
  if (strncmp(undo_cmd, "tc.del:", 7) == 0) {
    snprintf(dev, sizeof(dev), "%s", undo_cmd + 7);
    rc = ovr_tc_qdisc_del_root(dev);
    return rc == 0 ? 0 : -1;
  }
  if (strncmp(undo_cmd, "tc.add:", 7) == 0) {
    const char *rest = undo_cmd + 7;
    size_t l = strcspn(rest, ":");
    if (l >= sizeof(dev) || l == 0 || rest[l] != ':')
      return -2;
    memcpy(dev, rest, l);
    dev[l] = 0;
    snprintf(kind, sizeof(kind), "%s", rest + l + 1);
    rc = ovr_tc_qdisc_add_root(dev, kind);
    return rc == 0 ? 0 : -1;
  }
  return -2;
}

static int net_dispatch(overseer_ctx_t *ctx, const char *cmd,
                       const char *args_json, char *out, size_t out_len)
{
  char dev[IFNAMSIZ + 1] = {0};
  char kind[16] = {0};

  if (strcmp(cmd, "tc.add") == 0) {
    if (ovr_arg_str(args_json, "dev", dev, sizeof(dev)) < 0 ||
        ovr_arg_str(args_json, "kind", kind, sizeof(kind)) < 0 ||
        !ovr_devname_valid(dev) || !kind_valid(kind)) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {dev, kind} (invalid)\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    char before[OVERSEER_SNAP_MAX] = {0};
    ovr_tc_root_kind(dev, before, sizeof(before));
    int rc = ovr_tc_qdisc_add_root(dev, kind);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"tc qdisc add: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:root:qdisc:%s", dev, kind);
    snprintf(undo, sizeof(undo), "tc.del:%s", dev);
    ovr_session_add(ctx, MUT_TC_QDISC, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"kind\":\"%s\","
             "\"before\":\"%s\"}}",
             dev, kind, before);
    return 0;
  }

  if (strcmp(cmd, "tc.del") == 0) {
    if (ovr_arg_str(args_json, "dev", dev, sizeof(dev)) < 0 ||
        !ovr_devname_valid(dev)) {
      snprintf(out, out_len, "{\"ok\":false,\"error\":\"args: {dev}\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    char before[OVERSEER_SNAP_MAX] = {0};
    ovr_tc_root_kind(dev, before, sizeof(before));
    if (!*before) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no root qdisc on dev\"}");
      return 0;
    }
    int rc = ovr_tc_qdisc_del_root(dev);
    if (rc < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"tc qdisc del: rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "%s:root:qdisc", dev);
    snprintf(undo, sizeof(undo), "tc.add:%s:%s", dev, before);
    ovr_session_add(ctx, MUT_TC_QDISC, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"removed\":\"%s\"}}",
             dev, before);
    return 0;
  }

  if (strcmp(cmd, "tc.show") == 0 || strcmp(cmd, "status") == 0) {
    if (ovr_arg_str(args_json, "dev", dev, sizeof(dev)) < 0)
      snprintf(dev, sizeof(dev), "wlan0");
    char snaps[OVERSEER_SNAP_MAX] = {0};
    ovr_tc_qdisc_show(dev, snaps, sizeof(snaps));
    char items[OVERSEER_SNAP_MAX] = {0};
    size_t q = 0;
    int first = 1;
    char *save = snaps;
    for (char *line = strtok_r(save, "\n", &save); line;
         line = strtok_r(0, "\n", &save)) {
      if (strncmp(line, "(none)", 6) == 0)
        continue;
      size_t l = strlen(line);
      if (q + l + 3 >= sizeof(items))
        break;
      items[q++] = first ? '[' : ',';
      first = 0;
      items[q++] = '"';
      memcpy(items + q, line, l);
      q += l;
      items[q++] = '"';
    }
    if (!first)
      items[q++] = ']';
    items[q] = 0;
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"dev\":\"%s\",\"qdiscs\":%s}}",
             dev, first ? "[]" : items);
    return 0;
  }

  snprintf(out, out_len, "{\"ok\":false,\"error\":\"unknown net cmd: %s\"}",
           cmd);
  return 0;
}

const overseer_module_t net_module = {
    .name = "net",
    .init = net_init,
    .shutdown = net_shutdown,
    .dispatch = net_dispatch,
    .undo = net_undo,
};

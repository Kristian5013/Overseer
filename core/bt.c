/* bt.c — M4a: Bluetooth read path.
 *
 * Control-path verdict (probed on S25 Ultra, Dec 2026): the kernel bt
 * stack is loaded (bluetooth/hci_uart/btbcm/btqca) but NO hci dev is
 * registered (bind(hci0..3) -> ENOTDEV, /sys/class/bluetooth empty) —
 * the QTI bt HAL owns the chip. There is no btmgmt (not BlueZ) and no
 * raw-HCI path. So bt is driven through Android's BluetoothManagerService:
 *   - `dumpsys bluetooth_manager`  -> reads (status, bonded, nearby, profiles)
 *   - `cmd bluetooth_manager`      -> adapter control (M4b: on/off/BLE)
 * This module shells out + parses (the iptc_nat.c pattern), not hand-rolled
 * nl80211/HCI wire like the net/wifi modules.
 *
 * dumpsys bluetooth_manager is ~2 MB; the sections we need (Status, Bonded,
 * Other devices, Enabled Profile Services) are all in the first ~100 lines,
 * so we capture the first BT_CAP bytes and drain the rest.
 *
 * M4a = reads (status/paired/nearby/profiles), argless. M4b = mutations
 * (adapter on/off/BLE via cmd, session-gated + undo); GATT-MITM/relay/
 * discovery are bounded by cmd/dumpsys (need the app/HAL) — see docs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "overseer.h"

static const char *DS_PATHS[] = {"/system/bin/dumpsys", "/system/xbin/dumpsys",
                                 "/bin/dumpsys", "/usr/bin/dumpsys", NULL};
static const char *CMD_PATHS[] = {"/system/bin/cmd", "/system/xbin/cmd",
                                  "/bin/cmd", "/usr/bin/cmd", NULL};

#define BT_CAP 262144 /* capture the first 256KB of dumpsys stdout */
#define BT_NEARBY_MAX 20 /* nearby devices emitted per call (resp is 4KB) */

static char g_ds[BT_CAP];

/* fork + pipe(STDOUT) + execv over a path list; capture the first
 * out_len-1 bytes of stdout, drain (discard) the rest; waitpid. Returns
 * the exit code (0 ok) or a negative errno. Mirrors iptc_nat.c's ipt_run
 * but captures stdout instead of stderr. `paths` selects the binary
 * (DS_PATHS for dumpsys reads, CMD_PATHS for cmd bluetooth_manager). */
static int bt_run(const char **paths, char **argv, char *out, size_t out_len) {
  int pipefd[2];
  pid_t pid;
  int status;
  if (out && out_len)
    out[0] = 0;
  if (pipe(pipefd) < 0)
    return -errno;
  pid = fork();
  if (pid < 0) {
    int e = errno;
    close(pipefd[0]);
    close(pipefd[1]);
    return -e;
  }
  if (pid == 0) {
    close(pipefd[0]);
    dup2(pipefd[1], STDOUT_FILENO);
    close(pipefd[1]);
    for (int i = 0; paths[i]; i++)
      execv(paths[i], argv);
    _exit(127);
  }
  close(pipefd[1]);
  size_t got = 0;
  for (;;) {
    char tmp[4096];
    ssize_t n = read(pipefd[0], tmp, sizeof tmp);
    if (n <= 0)
      break;
    if (out && got < out_len - 1) {
      size_t c = (size_t)n;
      if (got + c > out_len - 1)
        c = (out_len - 1) - got;
      memcpy(out + got, tmp, c);
      got += c;
    }
  }
  if (out)
    out[got] = 0;
  close(pipefd[0]);
  if (waitpid(pid, &status, 0) < 0)
    return -errno;
  if (WIFEXITED(status))
    return WEXITSTATUS(status);
  return -EIO;
}

/* ---- parse helpers over the captured dumpsys text ---- */

/* Find `prefix`, then copy the text after it up to `endc` (or newline),
 * trimming spaces. Returns 1 if found. */
static int val_after(const char *s, const char *prefix, char endc, char *out,
                     size_t out_len) {
  const char *p = strstr(s, prefix);
  if (!p)
    return 0;
  p += strlen(prefix);
  const char *e = p;
  while (*e && *e != '\n' && *e != endc)
    e++;
  size_t n = (size_t)(e - p);
  if (n >= out_len)
    n = out_len - 1;
  /* trim leading/trailing spaces */
  while (n && (*p == ' ' || *p == '\t')) {
    p++;
    n--;
  }
  while (n && (p[n - 1] == ' ' || p[n - 1] == '\r'))
    n--;
  memcpy(out, p, n);
  out[n] = 0;
  return 1;
}

/* Parse one bonded/nearby device line:
 *   "  XX:..:B4:B9(Public ) => XX:.. [ DUAL ] [0x7C010C] [Pairing ..]
 *    [ACL ..] [ Encryption status(..): .. ] <NAME>"
 * addr = leading mac-ish token; class = the [0x......] token; dual/le =
 * the [ DUAL ]/[  LE  ]/[BR/EDR] flag; name = text after the final
 * "Encryption status .. ]". */
static void dev_parse(const char *line, char *addr, size_t alen, char *name,
                      size_t nlen, char *cls, size_t clen, int *dual,
                      int *le) {
  addr[0] = name[0] = cls[0] = 0;
  *dual = *le = 0;
  const char *p = line;
  while (*p == ' ' || *p == '\t')
    p++;
  /* addr: up to '(' or space */
  const char *a = p;
  while (*p && *p != '(' && *p != ' ' && *p != '\t')
    p++;
  size_t n = (size_t)(p - a);
  if (n >= alen)
    n = alen - 1;
  memcpy(addr, a, n);
  addr[n] = 0;
  /* class: [0x......] */
  const char *c = strstr(line, "[0x");
  if (c) {
    c += 1; /* include the "0x" prefix -> "0x7C010C" */
    const char *ce = c;
    while (*ce && *ce != ']')
      ce++;
    size_t cn = (size_t)(ce - c);
    if (cn >= clen)
      cn = clen - 1;
    memcpy(cls, c, cn);
    cls[cn] = 0;
  }
  /* flags */
  if (strstr(line, "[ DUAL ]") || strstr(line, "[DUAL]"))
    *dual = 1;
  if (strstr(line, "[  LE  ]") || strstr(line, "[ LE ]") ||
      strstr(line, "[LE]"))
    *le = 1;
  /* name: after "Encryption status" ... "]" */
  const char *es = strstr(line, "Encryption status");
  if (es) {
    const char *br = strchr(es, ']');
    if (br) {
      br++;
      while (*br == ' ' || *br == '\t')
        br++;
      const char *ne = br;
      while (*ne && *ne != '\n' && *ne != '\r')
        ne++;
      size_t nn = (size_t)(ne - br);
      if (nn >= nlen)
        nn = nlen - 1;
      memcpy(name, br, nn);
      name[nn] = 0;
    }
  }
}

/* JSON-escape a string into out (escapes " \ and control chars; passes
 * UTF-8 through). Returns bytes written. */
static size_t jesc(const char *s, char *out, size_t out_len) {
  size_t o = 0;
  for (; *s && o + 4 < out_len; s++) {
    if (*s == '"' || *s == '\\') {
      out[o++] = '\\';
      out[o++] = *s;
    } else if ((unsigned char)*s < 0x20) {
      o += (size_t)snprintf(out + o, out_len - o, "\\u%04x", *s);
    } else {
      out[o++] = *s;
    }
  }
  out[o] = 0;
  return o;
}

/* ---- commands ---- */

static int bt_status(char *out, size_t out_len) {
  char st[32] = {0}, addr[40] = {0}, name[96] = {0}, up[64] = {0};
  /* locate the "Bluetooth Status:" block and parse its fields */
  const char *bs = strstr(g_ds, "Bluetooth Status:");
  const char *blk = bs ? bs : g_ds;
  val_after(blk, "State:", '\n', st, sizeof st);
  val_after(blk, "Address:", '\n', addr, sizeof addr);
  val_after(blk, "Name:", '\n', name, sizeof name);
  val_after(blk, "Uptime:", '\n', up, sizeof up);
  char eaddr[128], ename[192];
  jesc(addr, eaddr, sizeof eaddr);
  jesc(name, ename, sizeof ename);
  return snprintf(out, out_len,
                  "{\"ok\":true,\"data\":{\"state\":\"%s\",\"address\":\"%s\","
                  "\"name\":\"%s\",\"uptime\":\"%s\"}}",
                  st, eaddr, ename, up);
}

/* Emit a JSON array of device objects from the captured text, scanning
 * lines between `from` and the next blank-ish section. Each device line
 * has the "=> " marker. `cap` limits the count. */
static int dev_array(const char *from, char *out, size_t out_len, int cap,
                     int *count_out, int *trunc_out) {
  size_t o = 0;
  int count = 0, shown = 0, trunc = 0;
  const char *p = from;
  o += (size_t)snprintf(out + o, out_len - o, "[");
  while (p && *p && shown < cap) {
    const char *nl = strchr(p, '\n');
    size_t ll = nl ? (size_t)(nl - p) : strlen(p);
    /* a device line contains "=> " */
    int is_dev = 0;
    for (size_t i = 0; i + 1 < ll; i++)
      if (p[i] == '=' && p[i + 1] == '>') {
        is_dev = 1;
        break;
      }
    if (is_dev) {
      char line[512];
      size_t cp = ll < sizeof(line) - 1 ? ll : sizeof(line) - 1;
      memcpy(line, p, cp);
      line[cp] = 0;
      char addr[40], name[160], cls[16];
      int dual, le;
      dev_parse(line, addr, sizeof addr, name, sizeof name, cls, sizeof cls,
                &dual, &le);
      char ea[128], en[224];
      jesc(addr, ea, sizeof ea);
      jesc(name, en, sizeof en);
      size_t w = (size_t)snprintf(out + o, out_len - o,
                                  "%s{\"addr\":\"%s\",\"name\":\"%s\","
                                  "\"class\":\"%s\",\"dual\":%s,\"le\":%s}",
                                  shown ? "," : "", ea, en, cls,
                                  dual ? "true" : "false", le ? "true" : "false");
      o += w;
      shown++;
      count++;
    } else if (count > 0 && ll == 0) {
      /* blank line after devices started = end of the list */
      break;
    }
    if (!nl)
      break;
    p = nl + 1;
    /* stop if we've run far past the section (guard) */
    if ((size_t)(p - from) > 4096 && count > 0) {
      /* keep scanning a bit more; sections are short */
    }
  }
  o += (size_t)snprintf(out + o, out_len - o, "]");
  if (count_out)
    *count_out = count;
  if (trunc_out)
    *trunc_out = trunc;
  return (int)o;
}

static int bt_paired(char *out, size_t out_len) {
  const char *bd = strstr(g_ds, "Bonded devices:");
  if (!bd)
    return snprintf(out, out_len,
                    "{\"ok\":true,\"data\":{\"count\":0,\"devices\":[]}}");
  /* count is on the same line: "Bonded devices: 5" */
  char cnt[16] = {0};
  val_after(bd, "Bonded devices:", '\n', cnt, sizeof cnt);
  const char *arr_start = strchr(bd, '\n');
  arr_start = arr_start ? arr_start + 1 : bd;
  char arr[2048];
  int n = 0, trunc = 0;
  dev_array(arr_start, arr, sizeof arr, 24, &n, &trunc);
  char ecnt[16];
  jesc(cnt, ecnt, sizeof ecnt);
  return snprintf(out, out_len,
                  "{\"ok\":true,\"data\":{\"count\":%s,\"devices\":%s}}",
                  ecnt, arr);
}

static int bt_nearby(char *out, size_t out_len) {
  const char *od = strstr(g_ds, "Other devices:");
  if (!od)
    return snprintf(out, out_len,
                    "{\"ok\":true,\"data\":{\"count\":0,\"shown\":0,"
                    "\"truncated\":false,\"devices\":[]}}");
  char cnt[16] = {0};
  val_after(od, "Other devices:", '\n', cnt, sizeof cnt);
  const char *arr_start = strchr(od, '\n');
  arr_start = arr_start ? arr_start + 1 : od;
  char arr[3072];
  int n = 0, trunc = 0;
  dev_array(arr_start, arr, sizeof arr, BT_NEARBY_MAX, &n, &trunc);
  char ecnt[16];
  jesc(cnt, ecnt, sizeof ecnt);
  return snprintf(out, out_len,
                  "{\"ok\":true,\"data\":{\"count\":%s,\"shown\":%d,"
                  "\"truncated\":%s,\"devices\":%s}}",
                  ecnt, n, (n >= BT_NEARBY_MAX) ? "true" : "false", arr);
}

static int bt_profiles(char *out, size_t out_len) {
  const char *eps = strstr(g_ds, "Enabled Profile Services:");
  if (!eps)
    return snprintf(out, out_len,
                    "{\"ok\":true,\"data\":{\"count\":0,\"profiles\":[]}}");
  /* Format: "Enabled Profile Services:" then indented bare names
   * ("  GATT", "  A2DP", ...), ending at the first non-indented line.
   * Start scanning at the first line AFTER the header. */
  const char *hdr_nl = strchr(eps, '\n');
  const char *p = hdr_nl ? hdr_nl + 1
                         : eps + strlen("Enabled Profile Services:");
  char arr[1024];
  size_t o = 0;
  int count = 0;
  o += (size_t)snprintf(arr + o, sizeof(arr) - o, "[");
  while (count < 24) {
    const char *nl = strchr(p, '\n');
    if (!nl)
      break;
    const char *s = p, *e = nl;
    int indented = (s < e && (*s == ' ' || *s == '\t'));
    if (!indented)
      break; /* section ended */
    while (s < e && (*s == ' ' || *s == '\t'))
      s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\r' || e[-1] == '\t'))
      e--;
    size_t n = (size_t)(e - s);
    if (n > 0 && n < 60) {
      char nm[64], en[96];
      memcpy(nm, s, n);
      nm[n] = 0;
      jesc(nm, en, sizeof en);
      o += (size_t)snprintf(arr + o, sizeof(arr) - o,
                            "%s{\"profile\":\"%s\"}", count ? "," : "", en);
      count++;
    }
    p = nl + 1;
  }
  o += (size_t)snprintf(arr + o, sizeof(arr) - o, "]");
  return snprintf(out, out_len,
                  "{\"ok\":true,\"data\":{\"count\":%d,\"profiles\":%s}}",
                  count, arr);
}

/* ---- M4b: adapter control (cmd bluetooth_manager) ---- */

/* Run `cmd bluetooth_manager <sub>` (one subcommand); returns exit code. */
static int bt_cmd1(const char *sub) {
  char *argv[] = {"cmd", "bluetooth_manager", (char *)sub, NULL};
  char buf[256];
  return bt_run(CMD_PATHS, argv, buf, sizeof buf);
}

/* Adapter on/off: cmd enable|disable. On→enable + wait-for-state:STATE_ON.
 * Off→disable: on Samsung the adapter lands at BLE_ON (system BLE services
 * — NearbyService/BeaconManager — pin the LE side), so STATE_OFF is
 * unreachable and we must NOT wait for it. Returns 0 on success. */
static int bt_adapter_set(int on) {
  int rc = bt_cmd1(on ? "enable" : "disable");
  if (rc != 0)
    return rc;
  if (!on)
    return 0; /* BLE_ON is the floor; no wait-for-state:STATE_OFF */
  return bt_cmd1("wait-for-state:STATE_ON");
}

/* BLE-only mode on/off: cmd enableBle|disableBle. */
static int bt_ble_set(int on) { return bt_cmd1(on ? "enableBle" : "disableBle"); }

/* Read the adapter state from a fresh dumpsys ("ON"/"OFF"); -1 on failure. */
static int bt_state_now(char *out, size_t out_len) {
  char *argv[] = {"dumpsys", "bluetooth_manager", NULL};
  if (bt_run(DS_PATHS, argv, g_ds, sizeof g_ds) != 0)
    return -1;
  const char *bs = strstr(g_ds, "Bluetooth Status:");
  if (!bs)
    return -1;
  return val_after(bs, "State:", '\n', out, out_len) ? 0 : -1;
}

/* ---- module ---- */

static int bt_dispatch(overseer_ctx_t *ctx, const char *cmd,
                       const char *args_json, char *out, size_t out_len) {
  if (strcmp(cmd, "status") == 0 || strcmp(cmd, "paired") == 0 ||
      strcmp(cmd, "nearby") == 0 || strcmp(cmd, "profiles") == 0) {
    char *argv[] = {"dumpsys", "bluetooth_manager", NULL};
    int rc = bt_run(DS_PATHS, argv, g_ds, sizeof g_ds);
    if (rc != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"dumpsys rc=%d\"}", rc);
      return 0;
    }
    if (strcmp(cmd, "status") == 0)
      return bt_status(out, out_len);
    if (strcmp(cmd, "paired") == 0)
      return bt_paired(out, out_len);
    if (strcmp(cmd, "nearby") == 0)
      return bt_nearby(out, out_len);
    return bt_profiles(out, out_len);
  }

  if (strcmp(cmd, "adapter") == 0 || strcmp(cmd, "ble") == 0) {
    char state[16] = {0};
    if (ovr_arg_str(args_json, "state", state, sizeof state) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {state: \\\"on\\\"|\\\"off\\\"}\"}");
      return 0;
    }
    int on = strcmp(state, "on") == 0;
    if (!on && strcmp(state, "off") != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"state must be on|off\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    int is_adapter = strcmp(cmd, "adapter") == 0;
    /* prior state for the undo (adapter is readable; BLE records the
     * inverse of what we set). */
    char prior[16] = {0};
    if (is_adapter)
      bt_state_now(prior, sizeof prior);
    int rc = is_adapter ? bt_adapter_set(on) : bt_ble_set(on);
    if (rc != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"%s rc=%d\"}", cmd, rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "bt:%s", cmd);
    if (is_adapter) {
      /* undo restores the prior: ON→on, anything else (BLE_ON/OFF)→off */
      const char *pl = (strcmp(prior, "ON") == 0) ? "on" : "off";
      snprintf(before, sizeof(before), "state=%s", prior[0] ? prior : "?");
      snprintf(undo, sizeof(undo), "adapter:%s", pl);
    } else {
      snprintf(before, sizeof(before), "ble=%s", on ? "on" : "off");
      snprintf(undo, sizeof(undo), "ble:%s", on ? "off" : "on");
    }
    ovr_session_add(ctx, MUT_BT, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"%s\":\"%s\",\"prior\":\"%s\"}}", cmd,
             on ? "on" : "off", prior[0] ? prior : "?");
    return 0;
  }

  snprintf(out, out_len,
           "{\"ok\":false,\"error\":\"unknown bt cmd: %s\"}", cmd);
  return 0;
}

/* Session undo: restore adapter / BLE state. 0 ok, -1 fail, -2 not mine. */
static int bt_undo(overseer_ctx_t *ctx, const char *undo_cmd) {
  (void)ctx;
  if (strncmp(undo_cmd, "adapter:", 8) == 0) {
    const char *s = undo_cmd + 8;
    int on = strcmp(s, "on") == 0 || strcmp(s, "ON") == 0;
    return bt_adapter_set(on) == 0 ? 0 : -1;
  }
  if (strncmp(undo_cmd, "ble:", 4) == 0) {
    const char *s = undo_cmd + 4;
    int on = strcmp(s, "on") == 0 || strcmp(s, "ON") == 0;
    return bt_ble_set(on) == 0 ? 0 : -1;
  }
  return -2;
}

static int bt_init(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}
static int bt_shutdown(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}

const overseer_module_t bt_module = {
    .name = "bt",
    .init = bt_init,
    .shutdown = bt_shutdown,
    .dispatch = bt_dispatch,
    .undo = bt_undo, /* M4b: adapter/BLE state restore */
};

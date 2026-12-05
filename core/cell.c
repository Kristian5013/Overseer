/* core/cell.c — M5 cellular/telephony domain (phone-driven).
 *
 * The modem is owned by the radio HAL (android.hardware.radio.*); raw
 * QMI/diag is not exposed to userspace — the same situation as bt's hci
 * dev. So cell = shell-out + parse, the bt.c pattern:
 *
 *   dumpsys telephony.registry -> service state / signal / cells
 *   dumpsys isub               -> SIM / subscription
 *   cmd phone                  -> control (M5b: network types, modem)
 *
 * `dumpsys telephony.registry` is huge (the "last known state" block plus
 * a growing event log); we capture the first CELL_CAP bytes and parse the
 * FIRST occurrence of each field, which lives in the last-known-state
 * block. tools/test/09_cell.sh is the phone-driven regression.
 */

#include "overseer.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define CELL_CAP 262144
#define CELLS_MAX 8

static const char *DS_PATHS[] = {"/system/bin/dumpsys", "/system/xbin/dumpsys",
                                 "/bin/dumpsys", "/usr/bin/dumpsys", NULL};
static const char *CMD_PATHS[] = {"/system/bin/cmd", "/system/xbin/cmd",
                                  "/bin/cmd", "/usr/bin/cmd", NULL};
static const char *CONTENT_PATHS[] = {"/system/bin/content", "/system/xbin/content",
                                      "/bin/content", "/usr/bin/content", NULL};
static const char *SVC_PATHS[] = {"/system/bin/svc", "/system/xbin/svc",
                                  "/bin/svc", "/usr/bin/svc", NULL};
static const char *SETTINGS_PATHS[] = {"/system/bin/settings",
                                       "/system/xbin/settings",
                                       "/bin/settings", "/usr/bin/settings",
                                       NULL};

static char g_ds[CELL_CAP];

/* fork + pipe(STDOUT) + execv over a path list; capture the first
 * out_len-1 bytes of stdout, drain (discard) the rest; waitpid. Returns
 * the exit code (0 ok) or a negative errno. (bt.c's bt_run, duplicated so
 * each module stays self-contained.) `paths` selects the binary (DS_PATHS
 * for dumpsys reads, CMD_PATHS for cmd phone control). */
static int cell_run(const char **paths, char **argv, char *out,
                    size_t out_len) {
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

/* Find `prefix`, then copy the text between the next '(' and ')' after it.
 * For "mVoiceRegState=0(IN_SERVICE)" with prefix "mVoiceRegState=" this
 * yields "IN_SERVICE". Returns 1 if found. */
static int val_paren(const char *s, const char *prefix, char *out,
                     size_t out_len) {
  const char *p = strstr(s, prefix);
  if (!p)
    return 0;
  p += strlen(prefix);
  const char *o = strchr(p, '(');
  if (!o)
    return 0;
  o++;
  const char *c = strchr(o, ')');
  if (!c)
    return 0;
  size_t n = (size_t)(c - o);
  if (n >= out_len)
    n = out_len - 1;
  memcpy(out, o, n);
  out[n] = 0;
  return 1;
}

/* JSON-escape `s` into `out` (escape " / \ / control chars, pass UTF-8
 * through). Returns bytes written. */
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

/* ---- M5b control helpers (cmd phone) ---- */

/* Run `cmd phone <sub...>` capturing stdout; returns the exit code
 * (0 = the command succeeded / printed "completed"). */
static int cell_cmd_out(char **sub, char *out, size_t out_len) {
  char *argv[8];
  argv[0] = "cmd";
  argv[1] = "phone";
  int n = 2;
  for (int i = 0; sub[i] && n < 6; i++)
    argv[n++] = sub[i];
  argv[n] = NULL;
  return cell_run(CMD_PATHS, argv, out, out_len);
}

/* The allowed-network-types bitmask layout, DECODED live on S25 Ultra:
 * `set-allowed-network-types-for-users` takes a 20-char 0/1 string parsed
 * base-2 (Long.parseLong(s,2)); index i maps to the RAT below (index 0 =
 * NR … index 19 = GPRS). The LTE bit (index 7) covers LTE and LTE_CA
 * together. `-s 0` (slot) is required or the set resolves subId -1 and
 * fails. */
struct nt_bit {
  const char *name;
  int idx;
};
static const struct nt_bit NT_BITS[] = {
    {"NR", 0},             {"IWLAN", 2},        {"TD_SCDMA", 3},
    {"GSM", 4},            {"HSPA+", 5},        {"CDMA - eHRPD", 6},
    {"LTE", 7},            {"LTE_CA", 7},       {"CDMA - EvDo rev. B", 8},
    {"iDEN", 9},           {"HSPA", 10},        {"HSUPA", 11},
    {"HSDPA", 12},         {"CDMA - 1xRTT", 13}, {"CDMA - EvDo rev. A", 14},
    {"CDMA - EvDo rev. 0", 15}, {"CDMA", 16},   {"UMTS", 17},
    {"EDGE", 18},          {"GPRS", 19},
};
#define NT_N ((int)(sizeof(NT_BITS) / sizeof(NT_BITS[0])))

/* Pipe-separated RAT names (the `get-allowed-network-types-for-users`
 * output) -> a 20-char 0/1 mask string. Unknown names are skipped. Used
 * to capture the prior mask for the session undo. */
static void names_to_binary(const char *names, char *out) {
  for (int i = 0; i < 20; i++)
    out[i] = '0';
  out[20] = 0;
  const char *p = names;
  while (*p) {
    const char *s = p;
    while (*p && *p != '|')
      p++;
    size_t n = (size_t)(p - s);
    if (*p == '|')
      p++;
    while (n && (*s == ' ' || *s == '\t' || *s == '\r')) {
      s++;
      n--;
    }
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
      n--;
    for (int b = 0; b < NT_N; b++) {
      if ((int)strlen(NT_BITS[b].name) == (int)n &&
          strncmp(NT_BITS[b].name, s, n) == 0) {
        out[NT_BITS[b].idx] = '1';
        break;
      }
    }
  }
}

/* ---- commands ---- */

/* cell.status: service state, operator, radio technology, data state. */
static int cell_status(char *out, size_t out_len) {
  const char *ss = strstr(g_ds, "mServiceState=");
  if (!ss) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"no mServiceState in registry\"}");
    return 0;
  }
  char vrs[24] = {0}, drs[24] = {0}, op[48] = {0}, rv[16] = {0}, rd[16] = {0},
       man[16] = {0}, mcc[12] = {0}, mnc[12] = {0}, dcs[8] = {0}, da[8] = {0};
  val_paren(ss, "mVoiceRegState=", vrs, sizeof vrs);
  val_paren(ss, "mDataRegState=", drs, sizeof drs);
  val_after(ss, "mOperatorAlphaLong=", ',', op, sizeof op);
  val_paren(ss, "getRilVoiceRadioTechnology=", rv, sizeof rv);
  val_paren(ss, "getRilDataRadioTechnology=", rd, sizeof rd);
  val_after(ss, "isManualNetworkSelection=", '(', man, sizeof man);
  val_after(ss, "mMcc=", ' ', mcc, sizeof mcc);
  val_after(ss, "mMnc=", ' ', mnc, sizeof mnc);
  val_after(g_ds, "mDataConnectionState=", '\n', dcs, sizeof dcs);
  val_after(g_ds, "mDataActivity=", '\n', da, sizeof da);
  char oesc[96];
  jesc(op, oesc, sizeof oesc);
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"voice_reg\":\"%s\",\"data_reg\":\"%s\","
           "\"operator\":\"%s\",\"rat_voice\":\"%s\",\"rat_data\":\"%s\","
           "\"manual_sel\":\"%s\",\"mcc\":\"%s\",\"mnc\":\"%s\","
           "\"data_conn_state\":\"%s\",\"data_activity\":\"%s\"}}",
           vrs, drs, oesc, rv, rd, man, mcc, mnc, dcs, da);
  return 0;
}

/* cell.signal: serving-cell signal strength (first rssi=/rsrp=/... which
 * live in the mSignalStrength mLte block). */
static int cell_signal(char *out, size_t out_len) {
  char rssi[8] = {0}, rsrp[8] = {0}, rsrq[8] = {0}, rssnr[12] = {0},
       level[4] = {0}, rat[8] = {0}, cqi[12] = {0};
  val_after(g_ds, "rssi=", ' ', rssi, sizeof rssi);
  val_after(g_ds, "rsrp=", ' ', rsrp, sizeof rsrp);
  val_after(g_ds, "rsrq=", ' ', rsrq, sizeof rsrq);
  val_after(g_ds, "rssnr=", ' ', rssnr, sizeof rssnr);
  val_after(g_ds, "cqi=", ' ', cqi, sizeof cqi);
  val_after(g_ds, "level=", ' ', level, sizeof level);
  val_after(g_ds, "rat=", ',', rat, sizeof rat);
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"rat\":\"%s\",\"rssi\":\"%s\","
           "\"rsrp\":\"%s\",\"rsrq\":\"%s\",\"rssnr\":\"%s\",\"cqi\":\"%s\","
           "\"level\":\"%s\"}}",
           rat, rssi, rsrp, rsrq, rssnr, cqi, level);
  return 0;
}

/* cell.cells: the mCellInfo array — serving (mRegistered=YES) + neighbors.
 * ci/pci/tac/earfcn are privacy-masked in dumpsys, so we report
 * registered/bands/mcc/mnc + signal. */
static int cell_cells(char *out, size_t out_len) {
  const char *ci = strstr(g_ds, "mCellInfo=[");
  if (!ci) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"no mCellInfo in registry\"}");
    return 0;
  }
  char arr[3200];
  size_t ao = 0;
  arr[0] = 0;
  int n = 0;
  const char *p = ci;
  while (n < CELLS_MAX) {
    const char *e = strstr(p, "CellInfoLte:{");
    if (!e)
      break;
    const char *nx = strstr(e + 13, "CellInfoLte:{");
    /* bound each entry slice; the buf copy truncates long tails anyway */
    size_t elen = nx ? (size_t)(nx - e) : strlen(e);
    char buf[640];
    size_t cn = elen < sizeof(buf) - 1 ? elen : sizeof(buf) - 1;
    memcpy(buf, e, cn);
    buf[cn] = 0;
    char reg[4] = {0}, bands[8] = {0}, mcc[12] = {0}, mnc[12] = {0},
         rssi[8] = {0}, rsrp[8] = {0}, rsrq[8] = {0}, level[4] = {0};
    val_after(buf, "mRegistered=", ' ', reg, sizeof reg);
    val_after(buf, "mBands=[", ']', bands, sizeof bands);
    val_after(buf, "mMcc=", ' ', mcc, sizeof mcc);
    val_after(buf, "mMnc=", ' ', mnc, sizeof mnc);
    val_after(buf, "rssi=", ' ', rssi, sizeof rssi);
    val_after(buf, "rsrp=", ' ', rsrp, sizeof rsrp);
    val_after(buf, "rsrq=", ' ', rsrq, sizeof rsrq);
    val_after(buf, "level=", ' ', level, sizeof level);
    if (ao + 200 < sizeof(arr)) {
      ao += (size_t)snprintf(
          arr + ao, sizeof(arr) - ao,
          "%s{\"registered\":\"%s\",\"bands\":\"%s\",\"mcc\":\"%s\","
          "\"mnc\":\"%s\",\"rssi\":\"%s\",\"rsrp\":\"%s\",\"rsrq\":\"%s\","
          "\"level\":\"%s\"}",
          n ? "," : "", reg, bands, mcc, mnc, rssi, rsrp, rsrq, level);
    }
    n++;
    p = nx ? nx : e + elen;
    if (!nx)
      break;
  }
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"count\":%d,\"cells\":[%s]}}", n, arr);
  return 0;
}

/* cell.sim: SIM / subscription info from `dumpsys isub`. */
static int cell_sim(char *out, size_t out_len) {
  char *argv[] = {"dumpsys", "isub", NULL};
  char isub[8192];
  int rc = cell_run(DS_PATHS, argv, isub, sizeof isub);
  if (rc != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"dumpsys isub rc=%d\"}", rc);
    return 0;
  }
  char amc[8] = {0}, dsub[8] = {0}, slot0[40] = {0}, icc0[40] = {0};
  val_after(isub, "Active modem count=", '\n', amc, sizeof amc);
  val_after(isub, "defaultSubId=", '\n', dsub, sizeof dsub);
  val_after(isub, "Logical SIM slot 0:", '\n', slot0, sizeof slot0);
  const char *icc = strstr(isub, "ICCID:");
  if (icc)
    val_after(icc, "slot 0:", '\n', icc0, sizeof icc0);
  char sescc[96];
  jesc(icc0, sescc, sizeof sescc);
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"active_modems\":\"%s\","
           "\"default_sub\":\"%s\",\"slot0\":\"%s\",\"iccid_slot0\":\"%s\"}}",
           amc, dsub, slot0, sescc);
  return 0;
}

/* ---- module ---- */

#define SMS_MAX 12
#define SMS_BODY 96

/* Clamp len to maxlen bytes, backing off to a UTF-8 char boundary so a
 * multi-byte char is never cut in half (a dangling lead byte like 0xd0
 * breaks the JSON's UTF-8 decode downstream). */
static size_t utf8_clamp(const char *s, size_t len, size_t maxlen) {
  if (len <= maxlen)
    return len;
  size_t bl = maxlen;
  while (bl > 0 && ((unsigned char)s[bl] & 0xC0) == 0x80)
    bl--;
  return bl;
}

/* cell.sms: the SMS inbox via `content query` — for OTP interception.
 * Parses "Row: N address=…, body=…" lines into {address, body}. */
static int cell_sms(char *out, size_t out_len) {
  char *argv[] = {"content", "query", "--uri", "content://sms/inbox",
                  "--projection", "address,body", NULL};
  static char buf[32768];
  int rc = cell_run(CONTENT_PATHS, argv, buf, sizeof buf);
  if (rc != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"content query rc=%d\"}", rc);
    return 0;
  }
  char arr[3600];
  size_t ao = 0;
  arr[0] = 0;
  int n = 0;
  const char *p = buf;
  while (n < SMS_MAX) {
    const char *row = strstr(p, "Row: ");
    if (!row)
      break;
    const char *nl = strchr(row, '\n');
    size_t rl = nl ? (size_t)(nl - row) : strlen(row);
    char line[640];
    size_t cl = rl < sizeof(line) - 1 ? rl : sizeof(line) - 1;
    memcpy(line, row, cl);
    line[cl] = 0;
    char addr[48] = {0}, body[SMS_BODY + 1] = {0};
    const char *a = strstr(line, "address=");
    const char *b = strstr(line, ", body=");
    if (a) {
      const char *ae = b ? b : line + cl;
      size_t al = utf8_clamp(a + 8, (size_t)(ae - (a + 8)), sizeof(addr) - 1);
      memcpy(addr, a + 8, al);
      addr[al] = 0;
    }
    if (b) {
      size_t bl = utf8_clamp(b + 7, strlen(b + 7), SMS_BODY);
      memcpy(body, b + 7, bl);
      body[bl] = 0;
    }
    char aesc[96], besc[SMS_BODY * 2 + 1];
    jesc(addr, aesc, sizeof aesc);
    jesc(body, besc, sizeof besc);
    if (ao + 220 < sizeof(arr))
      ao += (size_t)snprintf(arr + ao, sizeof(arr) - ao,
                             "%s{\"address\":\"%s\",\"body\":\"%s\"}",
                             n ? "," : "", aesc, besc);
    n++;
    if (!nl)
      break;
    p = row + rl + 1;
  }
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"count\":%d,\"messages\":[%s]}}", n, arr);
  return 0;
}

static int cell_dispatch(overseer_ctx_t *ctx, const char *cmd,
                         const char *args_json, char *out, size_t out_len) {
  if (strcmp(cmd, "status") == 0 || strcmp(cmd, "signal") == 0 ||
      strcmp(cmd, "cells") == 0) {
    char *argv[] = {"dumpsys", "telephony.registry", NULL};
    int rc = cell_run(DS_PATHS, argv, g_ds, sizeof g_ds);
    if (rc != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"dumpsys rc=%d\"}", rc);
      return 0;
    }
    if (strcmp(cmd, "status") == 0)
      return cell_status(out, out_len);
    if (strcmp(cmd, "signal") == 0)
      return cell_signal(out, out_len);
    return cell_cells(out, out_len);
  }
  if (strcmp(cmd, "sim") == 0)
    return cell_sim(out, out_len);
  if (strcmp(cmd, "sms") == 0)
    return cell_sms(out, out_len);

  /* M5b: force RAT (allowed network types). Session-gated; the undo
   * restores the prior mask (read via get-names -> binary). */
  if (strcmp(cmd, "network-types") == 0) {
    char mask[32] = {0};
    if (ovr_arg_str(args_json, "mask", mask, sizeof mask) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {mask: \\\"<0/1 string>\\\"}\"}");
      return 0;
    }
    int valid = mask[0] != 0;
    for (const char *m = mask; *m; m++)
      if (*m != '0' && *m != '1')
        valid = 0;
    if (!valid) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"mask must be a 0/1 binary string\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    char *sub_get[] = {"get-allowed-network-types-for-users", "-s", "0", NULL};
    char names[256] = {0};
    cell_cmd_out(sub_get, names, sizeof names);
    char *nl = strchr(names, '\n');
    if (nl)
      *nl = 0;
    char prior[24];
    names_to_binary(names, prior);
    char *sub_set[] = {"set-allowed-network-types-for-users", "-s", "0",
                       mask, NULL};
    char buf[256] = {0};
    int rc = cell_cmd_out(sub_set, buf, sizeof buf);
    if (rc != 0) {
      char *bnl = strchr(buf, '\n');
      if (bnl)
        *bnl = 0;
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"set network-types rc=%d: %s\"}",
               rc, buf);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "cell:network-types");
    snprintf(before, sizeof(before), "mask=%s", prior);
    snprintf(undo, sizeof(undo), "network-types:%s", prior);
    ovr_session_add(ctx, MUT_CELL, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"mask\":\"%s\",\"prior\":\"%s\"}}",
             mask, prior);
    return 0;
  }

  /* M5b: modem restart (direct action; may be permission-gated). */
  if (strcmp(cmd, "modem") == 0) {
    char action[16] = {0};
    if (ovr_arg_str(args_json, "action", action, sizeof action) < 0 ||
        strcmp(action, "restart") != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {action: \\\"restart\\\"}\"}");
      return 0;
    }
    char *sub[] = {"restart-modem", NULL};
    char buf[256] = {0};
    int rc = cell_cmd_out(sub, buf, sizeof buf);
    char *nl = strchr(buf, '\n');
    if (nl)
      *nl = 0;
    snprintf(out, out_len,
             "{\"ok\":%s,\"data\":{\"modem\":\"restart\",\"rc\":%d,"
             "\"result\":\"%s\"}}",
             rc == 0 ? "true" : "false", rc, buf);
    return 0;
  }

  /* M5b: IMS (VoLTE) on/off (direct action). */
  if (strcmp(cmd, "ims") == 0) {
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
    char *sub[3];
    sub[0] = "ims";
    sub[1] = on ? "enable" : "disable";
    sub[2] = NULL;
    char buf[256] = {0};
    int rc = cell_cmd_out(sub, buf, sizeof buf);
    char *nl = strchr(buf, '\n');
    if (nl)
      *nl = 0;
    snprintf(out, out_len,
             "{\"ok\":%s,\"data\":{\"ims\":\"%s\",\"rc\":%d}}",
             rc == 0 ? "true" : "false", on ? "on" : "off", rc);
    return 0;
  }

  /* M5b: mobile data on/off (svc data). Session-gated; the undo restores
   * the prior data state (settings get global mobile_data, 1 = on). */
  if (strcmp(cmd, "data") == 0) {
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
    char *sargv[] = {"settings", "get", "global", "mobile_data", NULL};
    char pv[16] = {0};
    cell_run(SETTINGS_PATHS, sargv, pv, sizeof pv);
    char *pn = strchr(pv, '\n');
    if (pn)
      *pn = 0;
    const char *prior = strcmp(pv, "0") == 0 ? "off" : "on";
    char *dargv[] = {"svc", "data", on ? "enable" : "disable", NULL};
    char buf[256] = {0};
    int rc = cell_run(SVC_PATHS, dargv, buf, sizeof buf);
    if (rc != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"svc data rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "cell:data");
    snprintf(before, sizeof(before), "data=%s", prior);
    snprintf(undo, sizeof(undo), "data:%s", prior);
    ovr_session_add(ctx, MUT_CELL, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"data\":\"%s\",\"prior\":\"%s\"}}",
             on ? "on" : "off", prior);
    return 0;
  }

  snprintf(out, out_len,
           "{\"ok\":false,\"error\":\"unknown cell cmd: %s\"}", cmd);
  return 0;
}

/* Session undo: restore the allowed network types. 0 ok, -1 fail, -2
 * not mine. */
static int cell_undo(overseer_ctx_t *ctx, const char *undo_cmd) {
  (void)ctx;
  if (strncmp(undo_cmd, "network-types:", 14) == 0) {
    char *sub[5];
    sub[0] = "set-allowed-network-types-for-users";
    sub[1] = "-s";
    sub[2] = "0";
    sub[3] = (char *)(undo_cmd + 14);
    sub[4] = NULL;
    char buf[256];
    return cell_cmd_out(sub, buf, sizeof buf) == 0 ? 0 : -1;
  }
  if (strncmp(undo_cmd, "data:", 5) == 0) {
    const char *s = undo_cmd + 5;
    int on = strcmp(s, "on") == 0 || strcmp(s, "ON") == 0;
    char *dargv[] = {"svc", "data", on ? "enable" : "disable", NULL};
    char buf[256];
    return cell_run(SVC_PATHS, dargv, buf, sizeof buf) == 0 ? 0 : -1;
  }
  return -2;
}

static int cell_init(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}

static int cell_shutdown(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}

const overseer_module_t cell_module = {
    .name = "cell",
    .init = cell_init,
    .shutdown = cell_shutdown,
    .dispatch = cell_dispatch,
    .undo = cell_undo, /* M5b: network-type restore */
};
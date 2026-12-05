/* core/sys.c — sys domain: SELinux / Doze / AppOps / setprop / LKM loading.
 *
 * The "sys" row of the domains table: SELinux/Doze/AppOps, setprop, LKM
 * module loading (nf hooks, diag tap). Like bt/cell the hardware/framework
 * is owned elsewhere, so this is shell-out + parse (the bt.c/cell.c
 * pattern): read /sys + /proc files directly, shell out to getprop/setprop
 * and dumpsys for the rest.
 *
 * Reads:  sys.selinux, sys.doze, sys.getprop, sys.lkm
 * Writes: sys.setenforce (session-gated + undo), sys.setprop,
 *         sys.insmod, sys.rmmod
 */

#include "overseer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#define SYS_CAP 131072 /* /proc/modules + dumpsys deviceidle fit well under */
#define LKM_MAX 60

static const char *DS_PATHS[] = {"/system/bin/dumpsys", "/system/xbin/dumpsys",
                                 "/bin/dumpsys", "/usr/bin/dumpsys", NULL};
static const char *PROP_PATHS[] = {"/system/bin/getprop", "/system/xbin/getprop",
                                   "/bin/getprop", "/usr/bin/getprop", NULL};
static const char *SETPROP_PATHS[] = {"/system/bin/setprop", "/system/xbin/setprop",
                                      "/bin/setprop", "/usr/bin/setprop", NULL};
static const char *INSMOD_PATHS[] = {"/system/bin/insmod", "/system/xbin/insmod",
                                     "/bin/insmod", "/usr/bin/insmod", NULL};
static const char *RMMOD_PATHS[] = {"/system/bin/rmmod", "/system/xbin/rmmod",
                                    "/bin/rmmod", "/usr/bin/rmmod", NULL};

static char g_buf[SYS_CAP];

/* fork + pipe(STDOUT) + execv over a path list; capture the first
 * out_len-1 bytes, drain the rest; waitpid. (cell.c's cell_run.) */
static int sys_run(const char **paths, char **argv, char *out, size_t out_len) {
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

/* Read a whole sysfs/proc file. Returns 0 ok, negative errno. */
static int sys_read_file(const char *path, char *out, size_t out_len) {
  int fd = open(path, 0);
  if (fd < 0)
    return -errno;
  size_t got = 0;
  ssize_t n;
  while (out_len && got < out_len - 1 &&
         (n = read(fd, out + got, out_len - 1 - got)) > 0)
    got += (size_t)n;
  out[got] = 0;
  close(fd);
  /* strip a trailing newline */
  if (got && out[got - 1] == '\n')
    out[--got] = 0;
  return 0;
}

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

/* sys.selinux: the enforcing mode from /sys/fs/selinux/enforce (1/0). */
static int sys_selinux(char *out, size_t out_len) {
  char e[8] = {0};
  if (sys_read_file("/sys/fs/selinux/enforce", e, sizeof e) != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"no /sys/fs/selinux/enforce\"}");
    return 0;
  }
  int enforcing = e[0] == '1';
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"mode\":\"%s\",\"enforce\":%d}}",
           enforcing ? "Enforcing" : "Permissive", enforcing);
  return 0;
}

/* sys.doze: the device-idle (doze) state from dumpsys deviceidle. */
static int sys_doze(char *out, size_t out_len) {
  char *argv[] = {"dumpsys", "deviceidle", NULL};
  int rc = sys_run(DS_PATHS, argv, g_buf, sizeof g_buf);
  if (rc != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"dumpsys deviceidle rc=%d\"}", rc);
    return 0;
  }
  /* mState=IDLE / mState=INACTIVE / mState=ACTIVE ... */
  const char *p = strstr(g_buf, "mState=");
  char state[24] = "?";
  if (p) {
    p += 7;
    size_t n = 0;
    while (*p && *p != '\n' && *p != ' ' && *p != ')' && n < sizeof(state) - 1)
      state[n++] = *p++;
    state[n] = 0;
  }
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"doze_state\":\"%s\"}}", state);
  return 0;
}

/* sys.getprop {name}: getprop <name>. */
static int sys_getprop(const char *name, char *out, size_t out_len) {
  char *argv[4] = {"getprop", (char *)name, NULL};
  char val[256] = {0};
  int rc = sys_run(PROP_PATHS, argv, val, sizeof val);
  if (rc != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"getprop rc=%d\"}", rc);
    return 0;
  }
  size_t vl = strlen(val); /* trim the trailing newline getprop emits */
  while (vl && (val[vl - 1] == '\n' || val[vl - 1] == '\r' || val[vl - 1] == ' '))
    val[--vl] = 0;
  char vesc[520];
  jesc(val, vesc, sizeof vesc);
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"name\":\"%s\",\"value\":\"%s\"}}",
           name, vesc);
  return 0;
}

/* sys.lkm: the loaded kernel modules from /proc/modules. */
static int sys_lkm(char *out, size_t out_len) {
  char mods[8192];
  if (sys_read_file("/proc/modules", mods, sizeof mods) != 0) {
    snprintf(out, out_len,
             "{\"ok\":false,\"error\":\"no /proc/modules\"}");
    return 0;
  }
  char arr[4000];
  size_t ao = 0;
  arr[0] = 0;
  int n = 0;
  const char *line = mods;
  while (*line && n < LKM_MAX) {
    const char *nl = strchr(line, '\n');
    size_t llen = nl ? (size_t)(nl - line) : strlen(line);
    /* /proc/modules: "name size refs ..."; the name is the first token. */
    char name[64] = {0};
    size_t cn = 0;
    while (cn < llen - 1 && cn < sizeof(name) - 1 && line[cn] != ' ') {
      name[cn] = line[cn];
      cn++;
    }
    name[cn] = 0;
    if (name[0] && ao + 80 < sizeof(arr))
      ao += (size_t)snprintf(arr + ao, sizeof(arr) - ao, "%s\"%s\"",
                             n ? "," : "", name);
    n++;
    if (!nl)
      break;
    line = nl + 1;
  }
  snprintf(out, out_len,
           "{\"ok\":true,\"data\":{\"count\":%d,\"modules\":[%s]}}", n, arr);
  return 0;
}

/* ---- mutations ---- */

/* sys.setprop {name} {value}: setprop. */
static int sys_setprop(const char *name, const char *value,
                       char *out, size_t out_len) {
  char *argv[4] = {"setprop", (char *)name, (char *)value, NULL};
  char buf[128] = {0};
  int rc = sys_run(SETPROP_PATHS, argv, buf, sizeof buf);
  char nesc[260], vesc[260];
  jesc(name, nesc, sizeof nesc);
  jesc(value, vesc, sizeof vesc);
  snprintf(out, out_len,
           "{\"ok\":%s,\"data\":{\"name\":\"%s\",\"value\":\"%s\"}}",
           rc == 0 ? "true" : "false", nesc, vesc);
  return 0;
}

/* sys.insmod {path}: load a kernel module (LKM mode). */
static int sys_insmod(const char *path, char *out, size_t out_len) {
  char *argv[3] = {"insmod", (char *)path, NULL};
  char buf[256] = {0};
  int rc = sys_run(INSMOD_PATHS, argv, buf, sizeof buf);
  char pesc[260];
  jesc(path, pesc, sizeof pesc);
  snprintf(out, out_len,
           "{\"ok\":%s,\"data\":{\"insmod\":\"%s\",\"rc\":%d}}",
           rc == 0 ? "true" : "false", pesc, rc);
  return 0;
}

/* sys.rmmod {name}: unload a kernel module. */
static int sys_rmmod(const char *name, char *out, size_t out_len) {
  char *argv[3] = {"rmmod", (char *)name, NULL};
  char buf[256] = {0};
  int rc = sys_run(RMMOD_PATHS, argv, buf, sizeof buf);
  char nesc[128];
  jesc(name, nesc, sizeof nesc);
  snprintf(out, out_len,
           "{\"ok\":%s,\"data\":{\"rmmod\":\"%s\",\"rc\":%d}}",
           rc == 0 ? "true" : "false", nesc, rc);
  return 0;
}

/* Write /sys/fs/selinux/enforce (1 enforcing / 0 permissive). */
static int sys_write_enforce(int enforcing) {
  int fd = open("/sys/fs/selinux/enforce", O_WRONLY);
  if (fd < 0)
    return -errno;
  char v = enforcing ? '1' : '0';
  ssize_t w = write(fd, &v, 1);
  close(fd);
  return w == 1 ? 0 : -EIO;
}

/* ---- module ---- */

static int sys_dispatch(overseer_ctx_t *ctx, const char *cmd,
                        const char *args_json, char *out, size_t out_len) {
  if (strcmp(cmd, "selinux") == 0)
    return sys_selinux(out, out_len);
  if (strcmp(cmd, "doze") == 0)
    return sys_doze(out, out_len);
  if (strcmp(cmd, "lkm") == 0)
    return sys_lkm(out, out_len);
  if (strcmp(cmd, "getprop") == 0) {
    char name[128] = {0};
    if (ovr_arg_str(args_json, "name", name, sizeof name) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {name: \\\"prop.name\\\"}\"}");
      return 0;
    }
    return sys_getprop(name, out, out_len);
  }

  if (strcmp(cmd, "setprop") == 0) {
    char name[128] = {0}, value[256] = {0};
    if (ovr_arg_str(args_json, "name", name, sizeof name) < 0 ||
        ovr_arg_str(args_json, "value", value, sizeof value) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {name, value}\"}");
      return 0;
    }
    return sys_setprop(name, value, out, out_len);
  }
  if (strcmp(cmd, "insmod") == 0) {
    char path[256] = {0};
    if (ovr_arg_str(args_json, "path", path, sizeof path) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {path}\"}");
      return 0;
    }
    return sys_insmod(path, out, out_len);
  }
  if (strcmp(cmd, "rmmod") == 0) {
    char name[64] = {0};
    if (ovr_arg_str(args_json, "name", name, sizeof name) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {name}\"}");
      return 0;
    }
    return sys_rmmod(name, out, out_len);
  }

  /* setenforce: session-gated SELinux mode flip with undo. */
  if (strcmp(cmd, "setenforce") == 0) {
    char mode[16] = {0};
    if (ovr_arg_str(args_json, "mode", mode, sizeof mode) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"args: {mode: enforcing|permissive}\"}");
      return 0;
    }
    int enforcing = strcmp(mode, "enforcing") == 0 ||
                    strcmp(mode, "Enforcing") == 0 || strcmp(mode, "1") == 0;
    int permissive = strcmp(mode, "permissive") == 0 ||
                     strcmp(mode, "Permissive") == 0 || strcmp(mode, "0") == 0;
    if (!enforcing && !permissive) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"mode must be enforcing|permissive\"}");
      return 0;
    }
    if (!ctx->session.active) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"no active session\"}");
      return 0;
    }
    char prior[8] = {0};
    sys_read_file("/sys/fs/selinux/enforce", prior, sizeof prior);
    int rc = sys_write_enforce(enforcing);
    if (rc != 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"setenforce rc=%d\"}", rc);
      return 0;
    }
    char target[OVERSEER_TARGET_MAX];
    char before[OVERSEER_SNAP_MAX];
    char undo[OVERSEER_SNAP_MAX];
    snprintf(target, sizeof(target), "sys:selinux");
    snprintf(before, sizeof(before), "enforce=%s", prior[0] ? prior : "?");
    snprintf(undo, sizeof(undo), "selinux:%s", prior[0] ? prior : "1");
    ovr_session_add(ctx, MUT_SYS, target, before, undo);
    snprintf(out, out_len,
             "{\"ok\":true,\"data\":{\"setenforce\":\"%s\",\"prior\":\"%s\"}}",
             enforcing ? "enforcing" : "permissive", prior[0] ? prior : "?");
    return 0;
  }

  snprintf(out, out_len,
           "{\"ok\":false,\"error\":\"unknown sys cmd: %s\"}", cmd);
  return 0;
}

/* Session undo: restore the SELinux enforce mode. 0 ok, -1 fail, -2 not mine. */
static int sys_undo(overseer_ctx_t *ctx, const char *undo_cmd) {
  (void)ctx;
  if (strncmp(undo_cmd, "selinux:", 8) == 0) {
    const char *s = undo_cmd + 8;
    int enforcing = s[0] == '1';
    return sys_write_enforce(enforcing) == 0 ? 0 : -1;
  }
  return -2;
}

static int sys_init(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}

static int sys_shutdown(overseer_ctx_t *ctx) {
  (void)ctx;
  return 0;
}

const overseer_module_t sys_module = {
    .name = "sys",
    .init = sys_init,
    .shutdown = sys_shutdown,
    .dispatch = sys_dispatch,
    .undo = sys_undo,
};
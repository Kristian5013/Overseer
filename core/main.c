/* overseerd — Overseer core daemon (M2).
 *
 * Single control plane: unix-socket IPC + module registry + session engine
 * (auto-restore) + net module (TC ops over netlink).
 *
 * Build (host):   cc -std=c23 -Wall -Wextra -O2 core/main.c core/session.c
 *                 core/netlink_tc.c core/net.c -o build/overseerd
 * Usage:          build/overseerd [--socket PATH] [--tcp host:port] [--version]
 *                 --socket @name binds an abstract unix socket (for
 *                 `adb forward localabstract:`).
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCKET_PATH_MAX 256

typedef struct {
  char path[SOCKET_PATH_MAX];
  int listen_fd;
  int is_tcp;
} server_t;

static server_t g_server;
static volatile sig_atomic_t g_stop = 0;
static overseer_ctx_t g_ctx;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* ---- module registry (lives in the shared ctx) ---- */

static void module_register(const overseer_module_t *m)
{
  if (g_ctx.nmodules < OVERSEER_MAX_MODULES)
    g_ctx.modules[g_ctx.nmodules++] = m;
}

/* ---- builtin "core" module ---- */

static int core_init(overseer_ctx_t *ctx) { (void)ctx; return 0; }
static int core_shutdown(overseer_ctx_t *ctx) { (void)ctx; return 0; }

static int core_dispatch(overseer_ctx_t *ctx, const char *cmd,
                         const char *args_json, char *out, size_t out_len)
{
  if (strcmp(cmd, "status") == 0) {
    snprintf(out, out_len,
             "{\"ok\":true,\"version\":\"" OVERSEER_VERSION "\",\"modules\":[");
    size_t off = strlen(out);
    for (int i = 0; i < ctx->nmodules; i++)
      off += (size_t)snprintf(out + off, out_len - off,
                              "%s\"%s\"", i ? "," : "",
                              ctx->modules[i]->name);
    snprintf(out + off, out_len - off, "]}");
    return 0;
  }
  if (strcmp(cmd, "ping") == 0) {
    snprintf(out, out_len, "{\"ok\":true,\"pong\":true}");
    return 0;
  }
  if (strcmp(cmd, "session.start") == 0) {
    char name[OVERSEER_NAME_MAX] = {0};
    ovr_arg_str(args_json, "name", name, sizeof(name));
    if (ovr_session_start(ctx, name) < 0) {
      snprintf(out, out_len,
               "{\"ok\":false,\"error\":\"session start failed \"\n"
               "(missing name or session already active)\"}");
      return 0;
    }
    snprintf(out, out_len, "{\"ok\":true,\"data\":{\"session\":\"%s\"}}", name);
    return 0;
  }
  if (strcmp(cmd, "session.stop") == 0) {
    char report[OVERSEER_LINE_MAX] = {0};
    int rc = ovr_session_stop(ctx, report, sizeof(report));
    snprintf(out, out_len,
             "{\"ok\":%s,\"data\":%s}", rc == 0 ? "true" : "false", report);
    return 0;
  }
  if (strcmp(cmd, "session.status") == 0) {
    ovr_session_status(ctx, out, out_len);
    return 0;
  }
  snprintf(out, out_len, "{\"ok\":false,\"error\":\"unknown cmd: %s\"}", cmd);
  return 0;
}

extern const overseer_module_t net_module;
extern const overseer_module_t wifi_module;
extern const overseer_module_t bt_module;
extern const overseer_module_t cell_module;
extern const overseer_module_t sys_module;

static const overseer_module_t core_module = {
    .name = "core",
    .init = core_init,
    .shutdown = core_shutdown,
    .dispatch = core_dispatch,
};

/* ---- IPC: JSON lines, minimal cmd extraction ---- */

static int dispatch_line(overseer_ctx_t *ctx, const char *line, char *resp,
                         size_t resp_len)
{
  /* M2: find "cmd":"<name>" — no full JSON parser yet. */
  const char *p = strstr(line, "\"cmd\"");
  char cmd[64] = {0};
  if (p) {
    p = strchr(p + 5, ':');
    if (p) {
      p++;
      while (*p == ' ' || *p == '\t')
        p++;
      if (*p == '"') {
        p++;
        while (*p && *p != '"' && *p != '\n') {
          size_t l = strlen(cmd);
          if (l < sizeof(cmd) - 1)
            cmd[l] = *p;
          p++;
        }
      }
    }
  }
  if (cmd[0] == 0) {
    snprintf(resp, resp_len, "{\"ok\":false,\"error\":\"missing cmd\"}");
    return 0;
  }
  for (int i = 0; i < ctx->nmodules; i++) {
    size_t n = strlen(ctx->modules[i]->name);
    if (strncmp(cmd, ctx->modules[i]->name, n) == 0 &&
        (cmd[n] == '.' || cmd[n] == '\0')) {
      const char *sub = cmd + n;
      if (*sub == '.')
        sub++;
      if (ctx->modules[i]->dispatch)
        return ctx->modules[i]->dispatch(ctx, sub, line, resp, resp_len);
    }
  }
  return core_dispatch(ctx, cmd, line, resp, resp_len);
}

/* ---- socket server ---- */

static int server_start_unix(const char *path)
{
  strncpy(g_server.path, path, sizeof(g_server.path) - 1);
  if (path[0] != '@')
    unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_un a;
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  if (path[0] == '@') { /* abstract namespace */
    a.sun_path[0] = 0;
    strncpy(a.sun_path + 1, path + 1, sizeof(a.sun_path) - 2);
  } else {
    strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
  }
  if (bind(fd, (void *)&a, sizeof(a)) < 0 || listen(fd, 4) < 0) {
    close(fd);
    return -1;
  }
  fchmod(fd, 0666); /* adb forward (adbd=shell uid) must be able to connect */
  struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  g_server.listen_fd = fd;
  return 0;
}

static int server_start_tcp(const char *host, int port)
{
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
    a.sin_addr.s_addr = htonl(INADDR_ANY);
  }
  if (bind(fd, (void *)&a, sizeof(a)) < 0 || listen(fd, 4) < 0) {
    close(fd);
    return -1;
  }
  struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  g_server.listen_fd = fd;
  g_server.is_tcp = 1;
  snprintf(g_server.path, sizeof(g_server.path), "tcp:%s:%d",
           host, port);
  return 0;
}

static int server_start(const char *spec)
{
  if (strncmp(spec, "tcp:", 4) == 0) {
    char host[128] = {0};
    int port = 0;
    if (sscanf(spec + 4, "%127[^:]:%d", host, &port) != 2)
      return -1;
    return server_start_tcp(host, port);
  }
  return server_start_unix(spec);
}

static void serve_forever(void)
{
  char line[OVERSEER_LINE_MAX];
  char resp[OVERSEER_LINE_MAX];
  char outp[OVERSEER_LINE_MAX + 2];
  for (;;) {
    if (g_stop)
      break;
    struct sockaddr_storage ca;
    socklen_t cl = sizeof(ca);
    int c = accept(g_server.listen_fd, (void *)&ca, &cl);
    if (c < 0) {
      if (errno == EINTR) {
        if (g_stop)
          break;
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
        continue;
      break;
    }
    /* Idle client: bounded I/O on the accepted fd so a stalled peer
     * (partial line without newline) cannot pin the single-threaded
     * loop and hold accept() hostage (M2 live incident). */
    struct timeval ctv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &ctv, sizeof(ctv));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &ctv, sizeof(ctv));
    for (;;) {
      if (g_stop)
        break;
      ssize_t n = read(c, line, sizeof(line) - 1);
      if (n < 0) {
        if (errno == EINTR)
          continue;
        break; /* EAGAIN = idle timeout, or a real error */
      }
      if (n == 0)
        break;
      line[n] = 0;
      if (dispatch_line(&g_ctx, line, resp, sizeof(resp)) < 0)
        snprintf(resp, sizeof(resp),
                 "{\"ok\":false,\"error\":\"dispatch failed\"}");
      size_t len = snprintf(outp, sizeof(outp), "%s\n", resp);
      ssize_t w = write(c, outp, len);
      (void)w;
    }
    close(c);
  }
}

static void server_stop(void)
{
  if (g_server.listen_fd >= 0)
    close(g_server.listen_fd);
  if (!g_server.is_tcp && g_server.path[0] && g_server.path[0] != '@')
    unlink(g_server.path);
}

int main(int argc, char **argv)
{
  const char *sock = "/tmp/overseer.sock";
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--version") == 0) {
      puts(OVERSEER_VERSION);
      return 0;
    }
    if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc)
      sock = argv[++i];
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGPIPE, SIG_IGN);

  module_register(&core_module);
  module_register(&net_module);
  module_register(&wifi_module);
  module_register(&bt_module);
  module_register(&cell_module);
  module_register(&sys_module);
  for (int m = 0; m < g_ctx.nmodules; m++)
    if (g_ctx.modules[m]->init)
      g_ctx.modules[m]->init(&g_ctx);

  if (server_start(sock) < 0) {
    fprintf(stderr, "overseerd: bind %s failed: %s\n", sock, strerror(errno));
    return 1;
  }
  printf("overseerd " OVERSEER_VERSION " listening on %s (%d modules)\n",
         sock, g_ctx.nmodules);
  fflush(stdout);

  serve_forever();
  server_stop();

  /* auto-restore: an active session at exit means we never got
   * session.stop (panic / app death) — roll back before shutdown. */
  if (g_ctx.session.active) {
    char report[OVERSEER_LINE_MAX] = {0};
    ovr_session_stop(&g_ctx, report, sizeof(report));
    printf("overseerd: auto-restore on exit: %s\n", report);
  }

  for (int m = g_ctx.nmodules - 1; m >= 0; m--)
    if (g_ctx.modules[m]->shutdown)
      g_ctx.modules[m]->shutdown(&g_ctx);
  printf("overseerd: clean shutdown\n");
  return 0;
}

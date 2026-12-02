/* overseerd — Overseer core daemon (M0 skeleton).
 *
 * Single control plane: unix-socket IPC + module registry + clean shutdown.
 * M1 adds the net module (netlink/tc/nft + ARP spoof task).
 *
 * Build (host):   cc -std=c23 -Wall -Wextra -O2 core/main.c -o build/overseerd
 * Usage:          build/overseerd [--socket PATH] [--version]
 */
#define _POSIX_C_SOURCE 200809L

#include "overseer.h"

#include <errno.h>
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
} server_t;

static server_t g_server;
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* ---- module registry ---- */

static const overseer_module_t *g_modules[OVERSEER_MAX_MODULES];
static int g_nmodules = 0;

static void module_register(const overseer_module_t *m)
{
  if (g_nmodules < OVERSEER_MAX_MODULES)
    g_modules[g_nmodules++] = m;
}

/* ---- builtin "core" module ---- */

static int core_init(overseer_ctx_t *ctx) { (void)ctx; return 0; }
static int core_shutdown(overseer_ctx_t *ctx) { (void)ctx; return 0; }

static int core_dispatch(overseer_ctx_t *ctx, const char *cmd,
                         const char *args_json, char *out, size_t out_len)
{
  (void)ctx; (void)args_json;
  if (strcmp(cmd, "status") == 0) {
    snprintf(out, out_len,
             "{\"ok\":true,\"version\":\"" OVERSEER_VERSION "\","
             "\"modules\":" /* filled below */);
    size_t off = (size_t)strlen(out);
    off += (size_t)snprintf(out + off, out_len - off, "[");
    for (int i = 0; i < g_nmodules; i++)
      off += (size_t)snprintf(out + off, out_len - off,
                              "%s\"%s\"", i ? "," : "", g_modules[i]->name);
    off += (size_t)snprintf(out + off, out_len - off, "]}");
    return 0;
  }
  if (strcmp(cmd, "ping") == 0) {
    snprintf(out, out_len, "{\"ok\":true,\"pong\":true}");
    return 0;
  }
  snprintf(out, out_len, "{\"ok\":false,\"error\":\"unknown cmd: %s\"}", cmd);
  return 0;
}

static const overseer_module_t core_module = {
  .name = "core",
  .init = core_init,
  .shutdown = core_shutdown,
  .dispatch = core_dispatch,
};

/* ---- IPC: JSON lines, M0 single-field parser ---- */

static int dispatch_line(const char *line, char *resp, size_t resp_len)
{
  /* M0: find "cmd":"<name>" — no full JSON parser yet (M2). */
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
  for (int i = 0; i < g_nmodules; i++) {
    size_t n = strlen(g_modules[i]->name);
    if (strncmp(cmd, g_modules[i]->name, n) == 0 &&
        (cmd[n] == '.' || cmd[n] == '\0')) {
      const char *sub = cmd + n;
      if (*sub == '.')
        sub++;
      if (g_modules[i]->dispatch)
        return g_modules[i]->dispatch(NULL, sub, line, resp, resp_len);
    }
  }
  return core_dispatch(NULL, cmd, line, resp, resp_len);
}

/* ---- socket server ---- */

static int server_start(const char *path)
{
  strncpy(g_server.path, path, sizeof(g_server.path) - 1);
  unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;
  struct sockaddr_un a;
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, path, sizeof(a.sun_path) - 1);
  if (bind(fd, (void *)&a, sizeof(a)) < 0 || listen(fd, 4) < 0) {
    close(fd);
    return -1;
  }
  fchmod(fd, 0660);
  struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  g_server.listen_fd = fd;
  return 0;
}

static void serve_forever(void)
{
  char line[OVERSEER_LINE_MAX];
  char resp[OVERSEER_LINE_MAX];
  char outp[OVERSEER_LINE_MAX];
  for (;;) {
    if (g_stop)
      break;
    struct sockaddr_un ca;
    socklen_t cl = sizeof(ca);
    int c = accept(g_server.listen_fd, (void *)&ca, &cl);
    if (c < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
        continue;
      break;
    }
    for (;;) {
      if (g_stop)
        break;
      ssize_t n = read(c, line, sizeof(line) - 1);
      if (n <= 0)
        break;
      line[n] = '\0';
      if (dispatch_line(line, resp, sizeof(resp)) < 0)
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
  for (int m = 0; m < g_nmodules; m++)
    if (g_modules[m]->init)
      g_modules[m]->init(NULL);

  if (server_start(sock) < 0) {
    fprintf(stderr, "overseerd: bind %s failed: %s\n", sock, strerror(errno));
    return 1;
  }
  printf("overseerd " OVERSEER_VERSION " listening on %s (%d modules)\n",
         sock, g_nmodules);
  fflush(stdout);

  serve_forever();
  server_stop();

  for (int m = g_nmodules - 1; m >= 0; m--)
    if (g_modules[m]->shutdown)
      g_modules[m]->shutdown(NULL);
  printf("overseerd: clean shutdown (restore: none pending)\n");
  return 0;
}

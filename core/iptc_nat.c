/* Overseer core — nat table MASQUERADE rule ops (M2, session live recipe).
 *
 * The AP drops/loses replies addressed to a forwarded client IP when the
 * client's own frames and the phone's forwarded frames teach it two MACs
 * for one IP (docs/poc-network.md, M2 live findings). The fix is to
 * MASQUERADE the victim's outbound flow at the phone so the AP only ever
 * sees the phone's stable lease; return traffic de-NATs on conntrack.
 *
 * Backend: exec the system `iptables` binary (netd's own tool; both the
 * legacy setsockopt backend and the nft compat backend accept
 * "-t nat POSTROUTING ... -j MASQUERADE" identically). The native legacy
 * wire (SO_SET_REPLACE whole-table blob on an AF_INET raw socket, see
 * iptables libiptc/libiptc.c) is the M3 target alongside nft.
 *
 * Argv-only exec, no shell; all arguments are validated before exec.
 */
#define _GNU_SOURCE

#include "overseer.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* Android + desktop candidates, in precedence order. */
static const char *const IPT_PATHS[] = {
    "/system/bin/iptables",
    "/system/xbin/iptables",
    "/vendor/bin/iptables",
    "/sbin/iptables",
    "/usr/sbin/iptables",
    "/usr/bin/iptables",
};

/* Run iptables with a fixed argv; returns exit code (0 ok), negative
 * errno on exec/wait failure. stderr tail (up to 128B) into err if set. */
static int ipt_run(char **argv, char *err, size_t err_len)
{
  int pipefd[2];
  pid_t pid;
  int status;

  if (err)
    err[0] = 0;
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
    /* child */
    close(pipefd[0]);
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[1]);
    for (size_t i = 0; i < sizeof(IPT_PATHS) / sizeof(IPT_PATHS[0]); i++)
      execv(IPT_PATHS[i], argv);
    _exit(127);
  }
  close(pipefd[1]);

  size_t got = 0;
  if (err) {
    for (;;) {
      char tmp[128];
      ssize_t n = read(pipefd[0], tmp, sizeof(tmp));
      if (n <= 0)
        break;
      if (got + n < err_len) {
        memcpy(err + got, tmp, (size_t)n);
        got += (size_t)n;
        err[got] = 0;
      }
    }
  }
  close(pipefd[0]);

  if (waitpid(pid, &status, 0) < 0)
    return -errno;
  if (WIFEXITED(status))
    return WEXITSTATUS(status);
  return -EIO;
}

/* Validate an IPv4 dotted-quad (exec argv safety). */
static int ipv4_valid(const char *s)
{
  struct in_addr a;
  if (!s || inet_pton(AF_INET, s, &a) != 1)
    return 0;
  if (strcmp(s, inet_ntoa(a)) != 0) /* rejects leading zeros etc. */
    return 0;
  return 1;
}

/* 0 = rule added, 1 = already present, -1 = error, -ENOENT = no iptables. */
int ovr_nat_masq_add(const char *src_ip)
{
  char *argv[] = {"iptables", "-t", "nat", "-C", "POSTROUTING", "-s",
                  (char *)src_ip, "-j",  "MASQUERADE", 0};
  char err[128];
  if (!ipv4_valid(src_ip))
    return -EINVAL;
  int rc = ipt_run(argv, err, sizeof(err));
  if (rc == 0)
    return 1; /* -C matched: rule already there */
  if (rc == 127)
    return -ENOENT;
  argv[3] = "-A";
  rc = ipt_run(argv, err, sizeof(err));
  return rc == 0 ? 0 : (rc == 127 ? -ENOENT : -1);
}

/* 0 = deleted, -ENOENT = was not present, -1 = error. */
int ovr_nat_masq_del(const char *src_ip)
{
  char *argv[] = {"iptables", "-t", "nat", "-D", "POSTROUTING", "-s",
                  (char *)src_ip, "-j",  "MASQUERADE", 0};
  char err[128];
  if (!ipv4_valid(src_ip))
    return -EINVAL;
  for (int i = 0; i < 8; i++) {
    int rc = ipt_run(argv, err, sizeof(err));
    if (rc == 0)
      continue; /* deleted one; loop removes any duplicates */
    /* iptables exits 1 when the rule does not match — undo target
     * already absent, which is the desired end state. */
    return (rc == 1 || rc == 127) ? -ENOENT : -1;
  }
  return 0;
}

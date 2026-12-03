/* uclient — minimal AF_UNIX stream client for testing overseerd on the phone.
 * Usage: uclient /data/local/tmp/ov.sock '{"cmd":"session.status"}'
 * Build (arm64): see build script; pushed to /data/local/tmp/uclient.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

int main(int argc, char **argv)
{
  if (argc < 3)
  {
    fprintf(stderr, "usage: %s <unix-socket> <json-line>\n", argv[0]);
    return 2;
  }
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
  {
    perror("socket");
    return 1;
  }
  struct sockaddr_un a;
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof(a.sun_path) - 1);
  if (connect(fd, (void *)&a, sizeof(a)) < 0)
  {
    perror("connect");
    return 1;
  }
  const char *cmd = argv[2];
  size_t n = strlen(cmd);
  if (write(fd, cmd, n) != (ssize_t)n || write(fd, "\n", 1) != 1)
  {
    perror("write");
    return 1;
  }
  char buf[4096];
  ssize_t r = read(fd, buf, sizeof(buf) - 1);
  if (r <= 0)
  {
    printf("READ_%d\n", (int)r);
    return 0;
  }
  buf[r] = 0;
  fputs(buf, stdout);
  fputc('\n', stdout);
  close(fd);
  return 0;
}

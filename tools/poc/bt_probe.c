/* bt probe: does AF_BLUETOOTH HCI work on this phone?
 * Raw defines (no bluez headers needed). Tries socket creation + bind to
 * hci0 across HCI channels, plus L2CAP/RFCOMM socket creation. */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>

#define AF_BLUETOOTH_ 31
#define BTPROTO_HCI 1
#define BTPROTO_L2CAP 2
#define BTPROTO_RFCOMM 3
#define HCI_CHANNEL_RAW 0
#define HCI_CHANNEL_USER 1
#define HCI_CHANNEL_MONITOR 2
#define HCI_CHANNEL_CONTROL 3

struct sockaddr_hci_p {
  unsigned short hci_family;
  unsigned short hci_dev;
  unsigned short hci_channel;
};

int main(void) {
  int fd = socket(AF_BLUETOOTH_, SOCK_RAW, BTPROTO_HCI);
  printf("socket(RAW,HCI)      = %d  errno=%d (%s)\n", fd, errno,
         strerror(errno));
  if (fd >= 0) {
    /* Sweep hci dev ids 0..3: any successful bind => a kernel hci dev
     * exists and raw HCI is viable. ENOTDEV => that id is absent. */
    for (unsigned dev = 0; dev <= 3; dev++) {
      struct sockaddr_hci_p a;
      memset(&a, 0, sizeof(a));
      a.hci_family = AF_BLUETOOTH_;
      a.hci_dev = (unsigned short)dev;
      a.hci_channel = HCI_CHANNEL_RAW;
      errno = 0;
      int rc = bind(fd, (struct sockaddr *)&a, sizeof(a));
      printf("  bind(hci%u,RAW)     = %d  errno=%d (%s)\n", dev, rc, errno,
             strerror(errno));
    }
    close(fd);
  }
  /* L2CAP + RFCOMM sockets also require a registered hci dev. */
  int l = socket(AF_BLUETOOTH_, SOCK_SEQPACKET, BTPROTO_L2CAP);
  printf("socket(L2CAP)        = %d  errno=%d (%s)\n", l, errno,
         strerror(errno));
  if (l >= 0)
    close(l);
  int r = socket(AF_BLUETOOTH_, SOCK_SEQPACKET, BTPROTO_RFCOMM);
  printf("socket(RFCOMM)       = %d  errno=%d (%s)\n", r, errno,
         strerror(errno));
  if (r >= 0)
    close(r);
  return 0;
}

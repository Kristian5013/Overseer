/* whohas — send one broadcast ARP request for a target IP. */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_packet.h>

#define ETH_HDR_LEN 14
#define ARP_HDR_LEN 28

#pragma pack(push, 1)
struct arp_msg {
  uint16_t hw;
  uint16_t proto;
  uint8_t hwlen;
  uint8_t protolen;
  uint16_t op;
  uint8_t sha[6];
  uint32_t spa;
  uint8_t tha[6];
  uint32_t tpa;
};
#pragma pack(pop)

int main(int argc, char **argv)
{
  if (argc < 3) {
    fprintf(stderr, "usage: %s <iface> <target_ip>\n", argv[0]);
    return 1;
  }
  int fd = socket(AF_PACKET, SOCK_DGRAM, 0x0806);
  if (fd < 0) {
    perror("socket");
    return 1;
  }
  struct sockaddr_ll ll;
  memset(&ll, 0, sizeof(ll));
  ll.sll_family = AF_PACKET;
  ll.sll_protocol = htons(0x0806);
  ll.sll_ifindex = if_nametoindex(argv[1]);
  ll.sll_halen = 6;
  if (bind(fd, (void *)&ll, sizeof(ll)) < 0) {
    perror("bind");
    return 1;
  }
  uint8_t out[ETH_HDR_LEN + ARP_HDR_LEN];
  memset(out, 0, sizeof(out));
  memset(out, 0xff, 6); /* dst broadcast */
  out[12] = 0x08;
  out[13] = 0x06;
  struct arp_msg *r = (struct arp_msg *)(out + ETH_HDR_LEN);
  r->hw = htons(1);
  r->proto = htons(0x0800);
  r->hwlen = 6;
  r->protolen = 4;
  r->op = htons(1);
  /* fill sha + spa from the interface (some targets require them). */
  int cfd = socket(AF_INET, SOCK_DGRAM, 0);
  if (cfd >= 0) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
    if (ioctl(cfd, SIOCGIFHWADDR, &ifr) == 0)
      memcpy(out + 6, ifr.ifr_hwaddr.sa_data, 6); /* eth src mac */
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
    if (ioctl(cfd, SIOCGIFADDR, &ifr) == 0)
      r->spa = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr;
    close(cfd);
  }
  r->tpa = inet_addr(argv[2]);
  if (sendto(fd, out, sizeof(out), 0, (void *)&ll, sizeof(ll)) < 0) {
    perror("sendto");
    return 1;
  }
  printf("who-has %s sent (broadcast)\n", argv[2]);
  return 0;
}

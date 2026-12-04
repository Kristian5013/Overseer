cmake_minimum_required(VERSION 3.16)
project(overseer C)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(overseerd
  core/main.c
  core/session.c
  core/netlink_tc.c
  core/netlink_route.c
  core/iptc_nat.c
  core/net.c
  core/netlink_wifi.c
  core/wifi.c
)
target_compile_options(overseerd PRIVATE -Wall -Wextra)

# M2+: libmnl + libnftnl (MIT); NDK toolchain for arm64-android builds.

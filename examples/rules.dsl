# Overseer rule DSL — M2 (PoC syntax, illustrative)
session "net-lab"
  arp.spoof gateway
  throttle dest 192.168.0.42
    down 2 mbit
    up   1 mbit
  drop   dest 192.168.0.43 port 443 proto tcp
  log    session "net-lab" every 1s
# Semantics:
#   arp.spoof gateway  -> answer all WhoHas(<gw>) with our MAC; 1 Hz keepalive
#   throttle dest X    -> per-destination qdisc (down: egress tbf/netem,
#                         up: ingress clsact if available)
#   drop ...           -> nft mangle/forward drop with counters
# Idempotent: re-applying the same session is a no-op.

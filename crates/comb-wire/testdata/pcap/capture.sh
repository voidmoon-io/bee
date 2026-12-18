#!/usr/bin/env bash
# Regenerate the checked-in captures in this directory from real Linux kernel traffic.
#
#   crates/comb-wire/testdata/pcap/capture.sh
#
# Runs unprivileged: `unshare -rn` gives a private network namespace with no route to any real
# network, and a second namespace holds the peer, joined to ours by a veth pair. Every address is
# fixed (02:00:00:00:00:0x, 10.9.0.0/24, fd00:9::/64), so the files contain nothing about the
# machine that made them. Timestamps start at zero. Sequence numbers, IP IDs and flow labels are the
# kernel's own and change on every run.
#
# Needs: bash, unshare, nsenter, ip, ethtool, ping, python3. sniff.py does the capturing.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

if [[ ${1:-} != --inside ]]; then
  exec unshare --user --map-root-user --net "$0" --inside
fi

work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

A=02:00:00:00:00:01
B=02:00:00:00:00:02

ip link set lo up
unshare --net sleep infinity &
peer=$!
sleep 0.2
on_peer() { nsenter --target "$peer" --net "$@"; }

ip link add name wa address $A type veth peer name wb address $B
ip link set wb netns "$peer"
on_peer ip link set lo up

# Checksums are computed in software, so the capture holds the bytes that go on a real wire.
ethtool -K wa tx off rx off tso off gso off gro off >/dev/null 2>&1 || true
on_peer ethtool -K wb tx off rx off tso off gso off gro off >/dev/null 2>&1 || true

ip addr add 10.9.0.1/24 dev wa
ip addr add fd00:9::1/64 dev wa nodad
on_peer ip addr add 10.9.0.2/24 dev wb
on_peer ip addr add fd00:9::2/64 dev wb nodad

# capture NAME CMD...: record wa while CMD runs, into NAME.pcap.
capture() {
  local name=$1 log="$work/$1.log"
  shift
  rm -f "$work/stop"
  python3 -I "$here/sniff.py" wa "$here/$name.pcap" "$work/stop" >"$log" &
  local t=$!
  until grep -q listening "$log"; do
    kill -0 $t 2>/dev/null || exit 1
    sleep 0.05
  done
  "$@"
  sleep 0.5
  touch "$work/stop"
  wait $t
  echo "$name: $(tail -n 1 "$log")"
}

# Carrier appearing: duplicate address detection (NDP) and MLDv2 reports behind a hop-by-hop
# header. The sniffer needs wa up, so the peer end comes up second.
ip link set wa up
link_up() {
  on_peer ip link set wb up
  sleep 2.5
}
capture link-up link_up

cat >"$work/echo.py" <<'EOF'
import socket, sys, threading
def tcp(fam, addr):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 7)); s.listen()
    while True:
        c, _ = s.accept()
        with c:
            while d := c.recv(65536):
                c.sendall(d)
def udp(fam, addr):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((addr, 7))
    while True:
        d, a = s.recvfrom(65536)
        s.sendto(d, a)
for fam, addr in [(socket.AF_INET, "10.9.0.2"), (socket.AF_INET6, "fd00:9::2")]:
    for f in (tcp, udp):
        threading.Thread(target=f, args=(fam, addr), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
EOF
on_peer python3 -I "$work/echo.py" >"$work/echo.out" &
until grep -q ready "$work/echo.out"; do sleep 0.05; done

forget() {
  ip neigh flush dev wa
  on_peer ip neigh flush dev wb
}

# ARP, then echo requests and replies, plain and with IPv4 options (record route, timestamps).
icmp4() {
  forget
  ping -c 2 -i 0.2 -W 1 10.9.0.2 >/dev/null
  ping -c 1 -W 1 -R 10.9.0.2 >/dev/null || true
  ping -c 1 -W 1 -T tsonly 10.9.0.2 >/dev/null || true
  ping -c 1 -W 1 -T tsandaddr 10.9.0.2 >/dev/null || true
}
capture icmp4 icmp4

# Neighbor solicitation and advertisement, then ICMPv6 echo to global and link-local addresses.
icmp6() {
  forget
  ping -6 -c 2 -i 0.2 -W 1 fd00:9::2 >/dev/null
  ping -6 -c 1 -W 1 fe80::ff:fe00:2%wa >/dev/null
}
capture icmp6 icmp6

cat >"$work/tcp.py" <<'EOF'
import socket
socket.setdefaulttimeout(2)
for fam, peer in [(socket.AF_INET, "10.9.0.2"), (socket.AF_INET6, "fd00:9::2")]:
    # A whole connection: handshake with MSS, SACK, timestamps and window scale, data, urgent
    # data, and FIN in both directions.
    with socket.create_connection((peer, 7)) as s:
        s.sendall(b"hello, wire\n")
        s.recv(100)
        s.send(b"!", socket.MSG_OOB)
        s.sendall(b"x" * 3000)
        # The urgent byte leaves the stream at the server, so 3000 bytes come back.
        got = 0
        while got < 3000:
            got += len(s.recv(65536))
    # A closed port: SYN, then RST.
    try:
        socket.create_connection((peer, 9), timeout=1).close()
    except OSError:
        pass
EOF
capture tcp python3 -I "$work/tcp.py"

cat >"$work/udp.py" <<'EOF'
import socket
IPPROTO_IPV6 = socket.IPPROTO_IPV6
for fam, peer in [(socket.AF_INET, "10.9.0.2"), (socket.AF_INET6, "fd00:9::2")]:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(1)
    s.sendto(b"ping over udp", (peer, 7)); s.recvfrom(100)
    # A closed port: ICMP or ICMPv6 destination unreachable, quoting our datagram.
    s.sendto(b"nobody home", (peer, 9))
    try: s.recvfrom(100)
    except OSError: pass
    s.close()
# IPv4 options set by the sender: router alert, then two NOPs and end of list.
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, bytes([0x94, 4, 0, 0, 1, 1, 0, 0]))
s.sendto(b"with options", ("10.9.0.2", 7)); s.recvfrom(100)
# IPv6 extension headers set by the sender: destination options (PadN), and hop-by-hop
# (router alert).
for opt, hdr in [(59, bytes([0, 0, 1, 4, 0, 0, 0, 0])), (54, bytes([0, 0, 5, 2, 0, 0, 1, 0]))]:
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.settimeout(1)
    # IPV6_DSTOPTS = 59, IPV6_HOPOPTS = 54 on Linux.
    s.setsockopt(IPPROTO_IPV6, opt, hdr)
    s.sendto(b"with an extension header", ("fd00:9::2", 7)); s.recvfrom(100)
EOF
capture udp python3 -I "$work/udp.py"

# Fragmentation: IPv4 fragments, and IPv6 fragment headers, from a 1280-byte MTU.
fragments() {
  ip link set wa mtu 1280
  on_peer ip link set wb mtu 1280
  ping -c 1 -W 1 -s 3000 10.9.0.2 >/dev/null
  ping -6 -c 1 -W 1 -s 3000 fd00:9::2 >/dev/null
  ip link set wa mtu 1500
  on_peer ip link set wb mtu 1500
}
capture fragments fragments

# 802.1Q: a VLAN interface over each end of the veth pair.
vlan() {
  ip link add link wa name wa.10 type vlan id 10
  on_peer ip link add link wb name wb.10 type vlan id 10
  ip addr add 10.10.0.1/24 dev wa.10
  on_peer ip addr add 10.10.0.2/24 dev wb.10
  ip link set wa.10 up
  on_peer ip link set wb.10 up
  ping -c 2 -i 0.2 -W 1 10.10.0.2 >/dev/null
}
capture vlan vlan

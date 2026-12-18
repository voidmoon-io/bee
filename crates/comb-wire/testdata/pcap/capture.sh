#!/usr/bin/env bash
# Regenerate the checked-in captures in this directory from real Linux kernel traffic.
#
#   crates/comb-wire/testdata/pcap/capture.sh
#
# Runs unprivileged: `unshare -rn` gives a private network namespace with no route to any real
# network, and a second namespace holds the peer, joined to ours by a veth pair. Every address is
# fixed (02:00:00:00:00:0x, 10.9.0.0/24, 10.10.0.0/24, fd00:9::/64), payloads and IPv4 timestamp
# options are fixed, and pcap timestamps start at zero, so the files contain nothing about the
# machine that made them. Sequence numbers, IP IDs, flow labels and NDP nonces are the kernel's own
# and change on every run.
#
# Needs: bash, unshare, nsenter, ip, ethtool, python3. sniff.py does the capturing and ping.py
# sends the probes, with fixed payloads so the captures carry no wall-clock timestamps.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

if [[ ${1:-} != --inside ]]; then
  exec unshare --user --map-root-user --net "$0" --inside
fi

work=$(mktemp -d)
cleanup() {
  trap - EXIT INT TERM
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

A=02:00:00:00:00:01
B=02:00:00:00:00:02

ip link set lo up
unshare --net sh -c 'touch "$1"; exec sleep infinity' sh "$work/peer-ready" &
peer=$!
until [[ -e "$work/peer-ready" ]]; do
  kill -0 "$peer" 2>/dev/null || { echo "capture.sh: peer namespace exited" >&2; exit 1; }
  sleep 0.05
done
on_peer() { nsenter --target "$peer" --net "$@"; }

ip link add name wa address $A type veth peer name wb address $B
ip link set wb netns "$peer"
on_peer ip link set lo up

# Checksums are computed in software, so the capture holds the bytes that go on a real wire.
ethtool -K wa tx off rx off tso off gso off gro off >/dev/null 2>&1 \
  || echo "capture.sh: warning: could not turn off offloads on wa" >&2
on_peer ethtool -K wb tx off rx off tso off gso off gro off >/dev/null 2>&1 \
  || echo "capture.sh: warning: could not turn off offloads on wb" >&2

ip addr add 10.9.0.1/24 dev wa
ip addr add fd00:9::1/64 dev wa nodad
on_peer ip addr add 10.9.0.2/24 dev wb
on_peer ip addr add fd00:9::2/64 dev wb nodad

# capture NAME CMD...: record wa while CMD runs, into NAME.pcap.
capture() {
  local name=$1 log="$work/$1.log"
  shift
  rm -f "$work/stop"
  python3 -I "$here/sniff.py" wa "$work/$name.pcap" "$work/stop" >"$log" &
  local t=$!
  until grep -q listening "$log"; do
    kill -0 "$t" 2>/dev/null || { cat "$log" >&2; exit 1; }
    sleep 0.05
  done
  "$@"
  sleep 0.5
  touch "$work/stop"
  wait "$t"
  mv "$work/$name.pcap" "$here/$name.pcap"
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
cat >"$work/ping.py" <<'EOF'
# A tiny ICMP echo client. Unlike iputils ping it sends a fixed payload and fixed IPv4 timestamp
# options, so the captures don't record the wall-clock time they were made.
import socket, struct, sys, time

args = sys.argv[1:]
ipv6 = False
count, interval, timeout, size, choice, dest = 1, 0.2, 1.0, 56, None, None
i = 0
while i < len(args):
    a = args[i]; i += 1
    if a == "-6": ipv6 = True
    elif a == "-c": count = int(args[i]); i += 1
    elif a == "-i": interval = float(args[i]); i += 1
    elif a == "-W": timeout = float(args[i]); i += 1
    elif a == "-s": size = int(args[i]); i += 1
    elif a == "-R": choice = "rr"
    elif a == "-T": choice = args[i]; i += 1
    elif a.startswith("-"): raise SystemExit(f"ping.py: unknown option {a}")
    else: dest = a
if dest is None: raise SystemExit("ping.py: no destination")
scope = 0
if "%" in dest:
    dest, iface = dest.split("%", 1)
    scope = socket.if_nametoindex(iface)

def checksum(data):
    if len(data) % 2: data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff

pattern = bytes(range(256))
payload = (pattern * ((size + 255) // 256))[:size]
ident = 0x1234

def options():
    if choice is None: return None
    if choice == "rr":
        # Record route; the kernel fills in the pointer and addresses.
        return bytes([1, 7, 39, 4]) + bytes(36)
    if choice == "tsonly":
        # A full timestamp option (pointer past the last slot), so the kernel keeps these fixed
        # values instead of writing the wall clock.
        stamps = b"".join(struct.pack("!I", n) for n in range(1, 10))
        return bytes([68, 40, 41, 0]) + stamps
    if choice == "tsandaddr":
        slots = b"".join(
            socket.inet_aton(addr) + struct.pack("!I", ts)
            for addr, ts in [("10.9.0.1", 1), ("10.9.0.2", 2), ("10.9.0.1", 3), ("10.9.0.2", 4)]
        )
        return bytes([68, 36, 37, 1]) + slots
    raise SystemExit(f"ping.py: unknown option -T {choice}")

opts = options()
if ipv6:
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    if opts is not None:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, opts)

for seq in range(1, count + 1):
    if ipv6:
        # Raw ICMPv6 sockets get their checksum filled in by the kernel.
        msg = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + payload
        s.sendto(msg, (dest, 0, 0, scope))
    else:
        head = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        msg = struct.pack("!BBHHH", 8, 0, checksum(head + payload), ident, seq) + payload
        s.sendto(msg, (dest, 0))
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise SystemExit(f"ping.py: no reply from {dest} seq {seq}")
        s.settimeout(left)
        try:
            data, _ = s.recvfrom(65535)
        except socket.timeout:
            raise SystemExit(f"ping.py: no reply from {dest} seq {seq}")
        if ipv6:
            icmp = data[40:] if len(data) >= 40 and data[0] >> 4 == 6 else data
            if len(icmp) >= 8 and icmp[0] == 129:
                got = struct.unpack("!HH", icmp[4:8])
                if got == (ident, seq): break
        else:
            if len(data) < 20 or data[0] >> 4 != 4: continue
            icmp = data[(data[0] & 15) * 4:]
            if len(icmp) >= 8 and icmp[0] == 0:
                got = struct.unpack("!HH", icmp[4:8])
                if got == (ident, seq): break
    if seq != count:
        time.sleep(interval)
EOF
# Run directly rather than through on_peer, so $! is the python process itself and cleanup kills it.
nsenter --target "$peer" --net python3 -I "$work/echo.py" >"$work/echo.out" &
echo_pid=$!
until grep -q ready "$work/echo.out"; do
  kill -0 "$echo_pid" 2>/dev/null || { cat "$work/echo.out" >&2; exit 1; }
  sleep 0.05
done

forget() {
  ip neigh flush dev wa
  on_peer ip neigh flush dev wb
}

# ARP, then echo requests and replies, plain and with IPv4 options (record route, timestamps).
ping() { python3 -I "$work/ping.py" "$@"; }
icmp4() {
  forget
  ping -c 2 -i 0.2 -W 1 10.9.0.2 >/dev/null
  ping -c 1 -W 1 -R 10.9.0.2 >/dev/null
  ping -c 1 -W 1 -T tsonly 10.9.0.2 >/dev/null
  ping -c 1 -W 1 -T tsandaddr 10.9.0.2 >/dev/null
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

# Captured traffic

Real frames from the Linux kernel. They are used to:
- check that every frame dissects with no anomalies and rebuilds byte for byte (`tests/captures.rs`);
- compare comb-wire against etherparse (`tests/differential.rs`);
- seed the fuzzer (`fuzz/src/bin/seed.rs`).

| File | Traffic |
|---|---|
| `link-up.pcap` | Carrier coming up: NDP duplicate address detection, router solicitation, MLDv2 reports behind a hop-by-hop header. |
| `icmp4.pcap` | ARP, ICMP echo, echo with IPv4 record route and timestamp options. |
| `icmp6.pcap` | Neighbor solicitation and advertisement, ICMPv6 echo to global and link-local addresses. |
| `tcp.pcap` | Full TCP connections over IPv4 and IPv6 (MSS, SACK, timestamps, window scale, urgent data, FIN), and a RST from a closed port. |
| `udp.pcap` | UDP echo, ICMP and ICMPv6 port unreachable, IPv4 router alert option, IPv6 destination options and hop-by-hop headers. |
| `fragments.pcap` | IPv4 fragments and IPv6 fragment headers at a 1280-byte MTU. |
| `vlan.pcap` | 802.1Q-tagged ARP, ICMP and MLD. |

## Making them

`./capture.sh` regenerates every file. It needs no root: `unshare -rn` gives a private network
namespace with no route to any real network, and a veth pair joins it to a second namespace that
plays the peer. `sniff.py` records with an `AF_PACKET` socket and writes classic pcap. tcpdump's
AppArmor profile on Ubuntu refuses signals from confined callers, which is why it isn't used.
Checksum offload is turned off, so every checksum in the files is computed and correct.

Addresses, ICMP payloads and IPv4 timestamp options are fixed, and pcap timestamps are relative to
the first frame, so the files hold nothing about the machine that made them. Sequence numbers, IP
IDs, flow labels and NDP nonces come from the kernel and change on every run. After regenerating,
run the tests, then regenerate the fuzz seeds (see `fuzz/README.md`).

## Licensing

Every file here was generated for this repository by `capture.sh` and is covered by the
repository's license. No third-party captures are included. Before adding a public sample, record
its source and license in this file; leave out anything whose license doesn't allow
redistribution.

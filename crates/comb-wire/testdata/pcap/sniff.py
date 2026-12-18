"""Write every frame seen on one interface to a classic pcap file, until a stop file appears.

    python3 -I sniff.py IFACE OUT.pcap STOPFILE

Used by capture.sh in place of tcpdump, whose AppArmor profile on Ubuntu refuses signals from
confined callers. Needs CAP_NET_RAW, which `unshare -rn` gives. The kernel moves 802.1Q tags out of
the frame into packet metadata; they are put back, as libpcap does. Timestamps count from the
start of the capture, so the files don't record when they were made.
"""

import os
import select
import socket
import struct
import sys
import time

SOL_PACKET = 263
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 0x10
TP_STATUS_VLAN_TPID_VALID = 0x40
ETH_P_ALL = 0x0003
LINKTYPE_ETHERNET = 1
SNAPLEN = 262144

iface, out, stop = sys.argv[1:]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
s.bind((iface, 0))
start = time.monotonic()
count = 0
with open(out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, LINKTYPE_ETHERNET))
    print("listening", flush=True)
    while not os.path.exists(stop):
        if not select.select([s], [], [], 0.05)[0]:
            continue
        frame, anc, _, _ = s.recvmsg(SNAPLEN, socket.CMSG_SPACE(20))
        now = time.monotonic() - start
        for level, kind, data in anc:
            if level == SOL_PACKET and kind == PACKET_AUXDATA:
                status, _, _, _, _, tci, tpid = struct.unpack("<IIIHHHH", data[:20])
                if status & TP_STATUS_VLAN_VALID:
                    if not status & TP_STATUS_VLAN_TPID_VALID:
                        tpid = 0x8100
                    frame = frame[:12] + struct.pack(">HH", tpid, tci) + frame[12:]
        sec, usec = int(now), int((now % 1) * 1_000_000)
        f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)
        count += 1
print(f"{count} packets captured", flush=True)

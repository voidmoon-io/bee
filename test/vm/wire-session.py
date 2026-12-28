"""Run inside the matrix VM as root. Exercise the actual session-owned Wire scope."""

import errno
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


if not __debug__:
    raise RuntimeError("Wire session checks require Python assertions")


def bpf(*args):
    return subprocess.check_output(["bpftool", "-j", "map", *args], text=True)


def entries(pin):
    def raw(values):
        return bytes(int(x, 16) for x in values)

    return {raw(row["key"]): raw(row["value"])
            for row in json.loads(bpf("dump", "pinned", str(pin)))}


def worker_for(session):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and session.poll() is None:
        for task in Path(f"/proc/{session.pid}/task").glob("*/children"):
            try:
                for pid in task.read_text().split():
                    proc = Path("/proc") / pid
                    if (proc / "cmdline").read_bytes().split(b"\0")[1:2] == [b"wire-worker"]:
                        return proc
            except FileNotFoundError:
                continue
        time.sleep(0.05)
    raise RuntimeError("session did not launch wire-worker")


def check_session(session, pins):
    worker = worker_for(session)
    group = Path("/sys/fs/cgroup") / (worker / "cgroup").read_text().strip().split("::")[1].lstrip("/")
    cgid = group.stat().st_ino
    key = struct.pack("<Q", cgid)
    iface = int(subprocess.check_output(
        ["nsenter", "-t", worker.name, "-n", "python3", "-c",
         "import socket; print(socket.if_nametoindex('lab0'))"]))
    assert iface > 1

    # Hold independent map references across session exit. Missing maps must not
    # make a leaked entry look like a successful teardown.
    owned = set()
    for fd in Path(f"/proc/{session.pid}/fdinfo").iterdir():
        try:
            for line in fd.read_text().splitlines():
                if line.startswith("map_id:"):
                    owned.add(int(line.split()[1]))
        except FileNotFoundError:
            continue
    maps = json.loads(bpf("show"))
    for name in ("SCOPES", "WIRE_IFACE", "WIRE_NET"):
        map_id, = [m["id"] for m in maps if m.get("name") == name and m["id"] in owned]
        bpf("pin", "id", str(map_id), str(pins / name))
    meta = entries(pins / "SCOPES")[key]
    assert meta[0] == 0 and meta[1] & 8, meta  # enforce + FLAG_WIRE_SCOPE
    assert entries(pins / "WIRE_IFACE") == {key + struct.pack("<II", iface, 0): b"\x01"}
    nets = entries(pins / "WIRE_NET")[key]
    count, = struct.unpack_from("<I", nets)
    assert count == 2
    assert {struct.unpack_from("<HBx16s", nets, 8 + 20*i) for i in range(count)} == {
        (socket.AF_INET, 24, socket.inet_aton("10.9.0.0").ljust(16, b"\0")),
        (socket.AF_INET6, 64, socket.inet_pton(socket.AF_INET6, "fd00:9::")),
    }

    # Only the probe joins the worker cgroup. A bind never sends traffic.
    # Without the lab policy this non-local address would yield EADDRNOTAVAIL.
    pid = os.fork()
    if pid == 0:
        try:
            (group / "cgroup.procs").write_text(str(os.getpid()))
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
                try:
                    sock.bind(("192.0.2.1", 0))
                except OSError as exc:
                    if exc.errno == errno.EPERM:
                        os._exit(0)
                    raise
            raise AssertionError("out-of-lab bind allowed")
        except BaseException as exc:
            print(repr(exc), file=sys.stderr, flush=True)
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert status == 0, "bind probe failed"
    code = session.wait(timeout=90)
    assert code == 0, code
    assert not group.exists(), group
    for pin in (pins / name for name in ("SCOPES", "WIRE_IFACE", "WIRE_NET")):
        assert not any(k.startswith(key) for k in entries(pin)), pin

    transcript = json.loads(Path("out.json").read_text())
    assert transcript["status"]["status"] == "completed"
    result = transcript["turns"][0]["calls"][0]["result"]
    assert not result["is_error"] and result["data"]["enforcement"] == "kernel", result
    assert result["data"]["outcome"]["response"] == "icmp:0/0"
    events = [json.loads(line.removeprefix("wire-vm-audit "))
              for line in Path("session.log").read_text().splitlines()
              if line.startswith("wire-vm-audit ")]
    assert any(e["scope_id"] == "wire:netns-basic" and e["cgroup_id"] == cgid
               and e["tgid"] == pid and e["op"] == "socket_bind"
               and e["decision"] == "denied" and e["errno"] == -errno.EPERM
               and e["target"] == "192.0.2.1:0" for e in events), events


with tempfile.TemporaryDirectory(dir="/sys/fs/bpf", prefix="bee-wire-") as directory:
    with open("session.log", "w") as log:
        session = subprocess.Popen(["./bee", "run", "--scenario", "scenario.toml",
                                    "--provider", "provider.toml", "--out", "out.json"],
                                   stdout=log, stderr=subprocess.STDOUT)
        try:
            check_session(session, Path(directory))
        finally:
            if session.poll() is None:
                session.terminate()
                session.wait(timeout=15)

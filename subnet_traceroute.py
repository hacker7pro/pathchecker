#!/usr/bin/env python3
"""
subnet_traceroute.py - Multi-target / multi-protocol subnet traceroute
                       (Windows + Linux)

* NO command-line flags. Edit CONFIG, save, run:
      Linux  : sudo python3 subnet_traceroute.py
      Windows: run PowerShell / CMD "as Administrator" -> python subnet_traceroute.py
* Raw sockets are required (root / Administrator) for everything except
  Windows + ICMP + USE_WINDOWS_ICMP_API=True (which uses the built-in ICMP API).
* Multiple protocols are probed per target. THREADS is a SINGLE global cap on
  concurrent (target, protocol) probes - so small scans get protocol-level
  parallelism, and large scans still stay bounded by THREADS.
* All IP protocol numbers 0-255 are supported (raw socket path).
* Results are saved automatically and the run RESUMES automatically.
  Press Ctrl+C any time; start again and it continues.
"""

import os
import sys
import csv
import json
import time
import errno
import random
import select
import socket
import struct
import hashlib
import ipaddress
import webbrowser
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED

# =============================================================================
# CONFIG  -  change values here
# =============================================================================

# Targets: single IPs and/or CIDR subnets (mix allowed).
TARGETS = [
    "10.200.112.87",
    # "8.8.8.8",
    # "10.0.0.0/24",
    # "192.0.0.0/8",      # huge! use SAMPLE_SIZE below
]

# Protocols probed per target.
#   Names    : "icmp", "tcp", "udp", "gre", "esp", "ah", "sctp", "ospf", ...
#   Numbers  : 1, 6, 17, 47, 50, 51, 132, ...
#   Ranges   : "1-3", "50-52"
#   Mixed    : ["icmp", "6-8", 17, "gre"]
#   Any IP protocol number 0-255 is supported.
#   Numbers 1 / 6 / 17 use the optimised probe paths
#       (ICMP echo request, TCP SYN to TCP_PORT, UDP dgram to UDP_BASE_PORT+seq).
#   Everything else uses a raw socket with a seq tag in the payload.
PROTOCOLS = [
    "icmp",
    "tcp",
    # "udp",
    # "gre", 47, "1-3", "50-52", "99",
]

TCP_PORT = 80                 # destination port when a protocol is 6 (TCP)
UDP_BASE_PORT = 33434         # base destination port for protocol 17 (UDP)

# Hop window - these are the ONLY hop settings. Applied to every protocol equally.
START_TTL = 3
MAX_HOPS = 7
PROBES_PER_HOP = 2            # probes sent for every TTL (1-16), like classic traceroute

# Large subnets: probe only a random sample (0 = probe every host).
SAMPLE_SIZE = 0
SAMPLE_SEED = 1               # same seed => same sample => resume works
SKIP_NETWORK_AND_BROADCAST = True

# Speed / reliability  (all global - apply identically to every protocol)
THREADS = 50                  # global cap on concurrent (target, protocol) probes
TIMEOUT = 1.0                 # seconds to wait for each probe reply
MAX_CONSECUTIVE_TIMEOUTS = 4  # give up on a trace after N silent hops in a row (0 = off)

# Output
OUTPUT_ROOT = "traceroute_results"
SAVE_EVERY = 25               # state.json refresh interval (results are flushed per record)
SHOW_HOPS = True              # print every hop (ip + best RTT) on screen for each record
DEBUG_RECEIVER = False        # True = print every ICMP packet the raw receiver gets
USE_WINDOWS_ICMP_API = True   # Windows + ICMP protocol: use the built-in ICMP API (same engine as tracert.exe)
AUTO_OPEN_REPORT = True       # open report.html in the browser when the run ends / is stopped
HTML_MAX_TARGETS = 50000      # max RECORDS embedded in report.html (reached ones first); CSV files always have everything

# =============================================================================
# END CONFIG
# =============================================================================

# Lookup table only (name -> number) so PROTOCOLS can say "gre" instead of 47.
IP_PROTOCOLS = {
    "icmp": 1, "igmp": 2, "ipinip": 4, "ip-in-ip": 4, "ipip": 4, "tcp": 6,
    "egp": 8, "udp": 17, "ipv6": 41, "6in4": 41, "gre": 47, "esp": 50, "ah": 51,
    "eigrp": 88, "ospf": 89, "pim": 103, "vrrp": 112, "l2tp": 115, "sctp": 132,
    "udplite": 136, "mpls-in-ip": 137,
}

# Reverse map (number -> canonical name). First name inserted wins.
REVERSE_IP_PROTOCOLS = {}
for _k, _v in IP_PROTOCOLS.items():
    if _v not in REVERSE_IP_PROTOCOLS:
        REVERSE_IP_PROTOCOLS[_v] = _k

IDENT = os.getpid() & 0xFFFF
IS_WINDOWS = os.name == "nt"
ECONNREFUSED_SET = {errno.ECONNREFUSED, 10061}


# ----------------------------------------------------------------------------- helpers
def is_admin():
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def _canonical_proto_name(num):
    return REVERSE_IP_PROTOCOLS.get(num, "proto-%d" % num)


def parse_protocols(items):
    """Accept names, numbers, ranges ('1-3'), or mixed. Returns [(name, num), ...]."""
    if isinstance(items, (str, int)):
        items = [items]
    out = []
    seen = set()

    def add(name, num):
        if num in seen:
            return
        seen.add(num)
        out.append((name, num))

    for raw in items:
        s = str(raw).strip().lower()
        if "-" in s:
            left, right = s.split("-", 1)
            if left.strip().isdigit() and right.strip().isdigit():
                lo, hi = int(left.strip()), int(right.strip())
                if lo > hi:
                    lo, hi = hi, lo
                for n in range(max(0, lo), min(255, hi) + 1):
                    add(_canonical_proto_name(n), n)
                continue
        if s in IP_PROTOCOLS:
            add(s, IP_PROTOCOLS[s])
        elif s.isdigit() and 0 <= int(s) <= 255:
            n = int(s)
            add(_canonical_proto_name(n), n)
        else:
            sys.exit("Unknown protocol entry: %r" % raw)
    if not out:
        sys.exit("PROTOCOLS is empty.")
    return out


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def local_ip_for(dst):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst, 9))
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        s.close()


# ----------------------------------------------------------------------------- targets
def build_target_plan():
    """Returns list of (network, lo_int, hi_int_exclusive)."""
    plan = []
    for t in TARGETS:
        net = ipaddress.ip_network(t.strip(), strict=False)
        if net.version != 4:
            sys.exit("Only IPv4 supported: %s" % t)
        base = int(net.network_address)
        lo, hi = base, base + net.num_addresses
        if SKIP_NETWORK_AND_BROADCAST and net.prefixlen <= 30:
            lo, hi = lo + 1, hi - 1
        plan.append((net, lo, hi))
    return plan


def count_targets(plan):
    total = 0
    for _, lo, hi in plan:
        n = hi - lo
        total += min(n, SAMPLE_SIZE) if SAMPLE_SIZE else n
    return total


def iter_targets(plan):
    rng = random.Random(SAMPLE_SEED)
    for net, lo, hi in plan:
        n = hi - lo
        if SAMPLE_SIZE and SAMPLE_SIZE < n:
            idx = sorted(rng.sample(range(lo, hi), SAMPLE_SIZE))
        else:
            idx = range(lo, hi)
        for i in idx:
            yield str(ipaddress.IPv4Address(i))


# ----------------------------------------------------------------------------- probe registry + receiver
class Pending:
    __slots__ = ("ev", "t0", "src", "kind", "rtt", "detail")

    def __init__(self):
        self.ev = threading.Event()
        self.t0 = 0.0
        self.src = None
        self.kind = None     # "ttl" | "reached" | "unreach"
        self.rtt = None
        self.detail = ""


class Receiver:
    """Pending-probe table + raw ICMP listener sockets (Windows gets two listeners).

    Handles ALL protocols: the key includes the inner protocol number, so a
    TCP probe and an ICMP probe to the same dst with the same seq/port never collide.
    """

    def __init__(self, local_ip):
        self.registry = {}
        self.lock = threading.Lock()
        self.stop_flag = False
        self.seen = {}        # listener name -> ICMP packets received
        self.matched = 0      # probes answered
        self.socks = []
        self._open(local_ip)

    @staticmethod
    def _new_sock():
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        s.settimeout(0.5)
        return s

    def _open(self, local_ip):
        self.socks.append(("plain", self._new_sock()))
        if IS_WINDOWS:
            try:
                s = self._new_sock()
                s.bind((local_ip, 0))
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                self.socks.append(("rcvall", s))
            except Exception as e:
                print("note: RCVALL listener not available (%s) - using plain listener only" % e)

    def start(self):
        for name, s in self.socks:
            threading.Thread(target=self._loop, args=(name, s), daemon=True).start()

    def register(self, key):
        p = Pending()
        with self.lock:
            self.registry[key] = p
        return p

    def unregister(self, key):
        with self.lock:
            self.registry.pop(key, None)

    def _loop(self, name, sock):
        while not self.stop_flag:
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                time.sleep(0.01)
                continue
            now = time.perf_counter()
            if len(data) >= 20 and data[9] == 1:
                self.seen[name] = self.seen.get(name, 0) + 1
            try:
                self.handle(data, now)
            except Exception:
                pass

    def handle(self, data, now):
        if len(data) < 28 or data[9] != 1:
            return
        ihl = (data[0] & 0x0F) * 4
        src = socket.inet_ntoa(data[12:16])
        icmp = data[ihl:]
        if len(icmp) < 8:
            return
        itype, icode = icmp[0], icmp[1]
        if DEBUG_RECEIVER:
            print("[rx] ICMP type=%d code=%d from %s" % (itype, icode, src))

        if itype == 0:  # echo reply -> ICMP protocol (key has proto 1)
            ident, seq = struct.unpack("!HH", icmp[4:8])
            if ident != IDENT:
                return
            self.deliver((1, src, seq), now, src, "reached", "echo-reply")
            return

        if itype not in (3, 11, 12):
            return
        inner = icmp[8:]
        if len(inner) < 28:
            return
        iihl = (inner[0] & 0x0F) * 4
        iproto = inner[9]
        idst = socket.inet_ntoa(inner[16:20])
        l4 = inner[iihl:iihl + 8]
        if len(l4) < 4:
            return

        # Key = (inner protocol number, original destination, seq/port).
        # Including the protocol prevents collisions between different probes
        # to the same dst that happen to use the same seq/port number.
        if iproto == 1:                      # ICMP
            if len(l4) < 8 or l4[0] != 8:    # inner must be echo request
                return
            key = (1, idst, struct.unpack("!H", l4[6:8])[0])
        elif iproto == 17:                   # UDP
            key = (17, idst, struct.unpack("!H", l4[2:4])[0])     # dst port
        elif iproto == 6:                    # TCP
            key = (6, idst, struct.unpack("!H", l4[0:2])[0])      # src port
        else:                                # raw proto (seq in payload)
            key = (iproto, idst, struct.unpack("!H", l4[0:2])[0])

        if itype == 11:
            self.deliver(key, now, src, "ttl", "ttl-exceeded")
        elif itype == 3:
            kind = "reached" if src == idst else "unreach"
            self.deliver(key, now, src, kind, "icmp-unreach-code-%d" % icode)
        else:
            self.deliver(key, now, src, "unreach", "param-problem")

    def deliver(self, key, now, src, kind, detail):
        unmatched = False
        with self.lock:
            p = self.registry.get(key)
            if p is None:
                unmatched = True
            elif not p.ev.is_set():
                p.src, p.kind, p.detail = src, kind, detail
                p.rtt = (now - p.t0) * 1000.0
                p.ev.set()
                self.matched += 1
        if unmatched and DEBUG_RECEIVER:
            print("[rx]   no pending probe for %s (from %s, %s)" % (key, src, detail))


# ----------------------------------------------------------------------------- probes
class WinIcmp:
    """Windows built-in ICMP API (iphlpapi.IcmpSendEcho) - the engine tracert.exe uses.
    Used only for protocol 1 (ICMP)."""

    TTL_EXPIRED = (11013, 11014)
    UNREACH = (11002, 11003, 11004, 11005, 11015)

    def __init__(self):
        import ctypes
        c = ctypes

        class OPT(c.Structure):
            _fields_ = [("Ttl", c.c_ubyte), ("Tos", c.c_ubyte), ("Flags", c.c_ubyte),
                        ("OptionsSize", c.c_ubyte), ("OptionsData", c.c_void_p)]

        class REPLY(c.Structure):
            _fields_ = [("Address", c.c_uint32), ("Status", c.c_uint32), ("RoundTripTime", c.c_uint32),
                        ("DataSize", c.c_ushort), ("Reserved", c.c_ushort), ("Data", c.c_void_p),
                        ("Options", OPT)]

        self.c, self.OPT, self.REPLY = c, OPT, REPLY
        dll = c.WinDLL("iphlpapi", use_last_error=True)
        self.create = dll.IcmpCreateFile
        self.create.restype = c.c_void_p
        self.create.argtypes = []
        self.send = dll.IcmpSendEcho
        self.send.restype = c.c_uint32
        self.send.argtypes = [c.c_void_p, c.c_uint32, c.c_void_p, c.c_ushort,
                              c.c_void_p, c.c_void_p, c.c_uint32, c.c_uint32]
        self.close = dll.IcmpCloseHandle
        self.close.restype = c.c_int
        self.close.argtypes = [c.c_void_p]
        self.bad = c.c_void_p(-1).value

    def probe(self, dst, ttl, timeout_s):
        c = self.c
        h = self.create()
        if not h or h == self.bad:
            return ("timeout", None, None, "IcmpCreateFile failed")
        try:
            data = b"traceroute-probe-000000"
            opt = self.OPT(ttl, 0, 0, 0, None)
            buf = c.create_string_buffer(c.sizeof(self.REPLY) + len(data) + 64)
            dest = struct.unpack("<L", socket.inet_aton(dst))[0]
            t0 = time.perf_counter()
            n = self.send(h, dest, data, len(data), c.byref(opt), buf, len(buf), int(timeout_s * 1000))
            rtt = (time.perf_counter() - t0) * 1000.0
            if n == 0:
                return ("timeout", None, None, "")
            rep = self.REPLY.from_buffer(buf)
            ip = socket.inet_ntoa(struct.pack("<L", rep.Address))
            st = rep.Status
            if st == 0:
                return ("reached", ip, rtt, "echo-reply")
            if st in self.TTL_EXPIRED:
                return ("ttl", ip, rtt, "ttl-exceeded")
            if st in self.UNREACH:
                return ("reached" if ip == dst else "unreach", ip, rtt, "icmp-status-%d" % st)
            return ("timeout", None, None, "icmp-status-%d" % st)
        finally:
            self.close(h)


class Prober:
    """One instance per protocol. All share the same Receiver (and WinIcmp for ICMP)."""

    def __init__(self, proto_name, proto_num, receiver, winicmp=None):
        self.name = proto_name
        self.num = proto_num
        self.rx = receiver
        self.win = winicmp
        self.answered = 0

    def probe(self, dst, ttl, attempt):
        res = self._probe(dst, ttl, attempt)
        if res[0] != "timeout":
            self.answered += 1
        return res

    def _probe(self, dst, ttl, attempt):
        """-> (status, ip, rtt_ms, detail); status: ttl|reached|unreach|timeout"""
        seq = (ttl * 16 + attempt) & 0xFFFF
        if self.num == 1:
            if self.win is not None:
                return self.win.probe(dst, ttl, TIMEOUT)
            return self._icmp(dst, ttl, seq)
        if self.num == 17:
            return self._udp(dst, ttl, seq)
        if self.num == 6:
            return self._tcp(dst, ttl)
        return self._raw(dst, ttl, seq)

    def _finish(self, p):
        if p.ev.is_set():
            return (p.kind, p.src, p.rtt, p.detail)
        return ("timeout", None, None, "")

    def _icmp(self, dst, ttl, seq):
        key = (1, dst, seq)
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            payload = b"traceroute-probe-000000"
            hdr = struct.pack("!BBHHH", 8, 0, 0, IDENT, seq)
            ck = checksum(hdr + payload)
            pkt = struct.pack("!BBHHH", 8, 0, ck, IDENT, seq) + payload
            p = self.rx.register(key)
            p.t0 = time.perf_counter()
            s.sendto(pkt, (dst, 0))
            p.ev.wait(TIMEOUT)
            return self._finish(p)
        except OSError as e:
            return ("timeout", None, None, "send-error:%s" % e)
        finally:
            self.rx.unregister(key)
            s.close()

    def _udp(self, dst, ttl, seq):
        port = UDP_BASE_PORT + seq
        key = (17, dst, port)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            p = self.rx.register(key)
            p.t0 = time.perf_counter()
            s.sendto(b"traceroute-probe", (dst, port))
            p.ev.wait(TIMEOUT)
            return self._finish(p)
        except OSError as e:
            return ("timeout", None, None, "send-error:%s" % e)
        finally:
            self.rx.unregister(key)
            s.close()

    def _tcp(self, dst, ttl):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        key = None
        try:
            s.setblocking(False)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            s.bind(("", 0))
            key = (6, dst, s.getsockname()[1])
            p = self.rx.register(key)
            p.t0 = time.perf_counter()
            rc = s.connect_ex((dst, TCP_PORT))
            if rc == 0:
                return ("reached", dst, (time.perf_counter() - p.t0) * 1000, "tcp-open")
            deadline = p.t0 + TIMEOUT
            sock_err_seen = False
            while time.perf_counter() < deadline:
                if p.ev.is_set():
                    return self._finish(p)
                if not sock_err_seen:
                    r, w, x = select.select([], [s], [s], 0.03)
                    if w or x:
                        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        rtt = (time.perf_counter() - p.t0) * 1000
                        if err == 0:
                            return ("reached", dst, rtt, "tcp-open")
                        if err in ECONNREFUSED_SET:
                            return ("reached", dst, rtt, "tcp-rst")
                        sock_err_seen = True
                else:
                    p.ev.wait(0.03)
            return self._finish(p)
        except OSError as e:
            return ("timeout", None, None, "send-error:%s" % e)
        finally:
            if key:
                self.rx.unregister(key)
            s.close()

    def _raw(self, dst, ttl, seq):
        key = (self.num, dst, seq)
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, self.num)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            payload = struct.pack("!HH", seq, IDENT) + b"TRACEPROBE"
            p = self.rx.register(key)
            p.t0 = time.perf_counter()
            s.sendto(payload, (dst, 0))
            p.ev.wait(TIMEOUT)
            return self._finish(p)
        except OSError as e:
            return ("timeout", None, None, "send-error:%s" % e)
        finally:
            self.rx.unregister(key)
            if s:
                s.close()


# ----------------------------------------------------------------------------- traceroute logic
def summarize_hop(ttl, results):
    kinds = [r[0] for r in results]
    if "reached" in kinds:
        st = "reached"
    elif "unreach" in kinds:
        st = "unreach"
    elif "ttl" in kinds:
        st = "ttl"
    else:
        st = "timeout"
    ips = []
    for r in results:
        if r[1] and r[1] not in ips:
            ips.append(r[1])
    main_ip = next((r[1] for r in results if r[0] == st and r[1]), None)
    detail = next((r[3] for r in results if r[0] == st and r[3]), "")
    return {
        "ttl": ttl, "ip": main_ip, "ips": ips,
        "rtts_ms": [None if r[2] is None else round(r[2], 2) for r in results],
        "sent": len(results), "lost": kinds.count("timeout"),
        "status": st, "detail": detail,
    }


def trace_target(prober, dst, stop_event):
    probes = max(1, min(PROBES_PER_HOP, 16))
    hops = []
    reached_ttl = None
    status = "NOT_REACHED"
    silent = 0

    for ttl in range(START_TTL, MAX_HOPS + 1):
        results = []
        for attempt in range(probes):
            if stop_event.is_set():
                return None
            results.append(prober.probe(dst, ttl, attempt))
        hop = summarize_hop(ttl, results)
        hops.append(hop)
        st = hop["status"]
        if st == "reached":
            reached_ttl, status = ttl, "REACHED"
            break
        if st == "unreach":
            status = "UNREACHABLE"
            break
        silent = silent + 1 if st == "timeout" else 0
        if MAX_CONSECUTIVE_TIMEOUTS and silent >= MAX_CONSECUTIVE_TIMEOUTS:
            break

    if reached_ttl is not None and reached_ttl == START_TTL and START_TTL > 1:
        for attempt in range(probes):
            if stop_event.is_set():
                return None
            r = prober.probe(dst, START_TTL - 1, attempt)
            if r[0] == "reached":
                status, reached_ttl = "TOO_CLOSE", None
                hops[-1]["detail"] = "also reached at TTL %d (closer than START_TTL)" % (START_TTL - 1)
                break

    last_ip = next((h["ip"] for h in reversed(hops) if h["ip"]), None)
    return {
        "target": dst,
        "protocol": prober.name,
        "status": status,
        "hops_to_target": reached_ttl,
        "in_hop_range": status == "REACHED",
        "last_responding_hop": last_ip,
        "path": hops,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }


# ----------------------------------------------------------------------------- storage / resume
def run_id(protocols):
    cfg = {
        "targets": TARGETS,
        "protocols": [[n, num] for n, num in protocols],
        "tcp": TCP_PORT, "udp": UDP_BASE_PORT,
        "start": START_TTL, "max": MAX_HOPS, "probes": PROBES_PER_HOP,
        "sample": SAMPLE_SIZE, "seed": SAMPLE_SEED,
    }
    h = hashlib.sha1(json.dumps(cfg, sort_keys=True).encode()).hexdigest()[:8]
    return "multi_%s" % h, cfg


def fmt_hops(r):
    lines = []
    for h in r["path"]:
        rt = "   ".join("*" if x is None else "%.1f ms" % x for x in h["rtts_ms"])
        if h["ips"]:
            lines.append("    %2d  %-16s %s" % (h["ttl"], ",".join(h["ips"]), rt))
        else:
            lines.append("    %2d  %-16s %s   (no reply)" % (h["ttl"], "*", rt))
    return lines


# ----------------------------------------------------------------------------- HTML report
HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Traceroute report</title>
<style>
:root{color-scheme:light dark;--bg:#f5f6f8;--panel:#ffffff;--text:#1c2230;--muted:#667085;--line:#e1e5ec;--accent:#2563eb;--ok:#15803d;--warn:#b45309;--bad:#b91c1c;--soft:#eef1f6}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0e1218;--panel:#171c25;--text:#e5e8ee;--muted:#8d95a6;--line:#2a313f;--accent:#6ea0ff;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--soft:#1f2632}}
:root[data-theme="dark"]{color-scheme:dark;--bg:#0e1218;--panel:#171c25;--text:#e5e8ee;--muted:#8d95a6;--line:#2a313f;--accent:#6ea0ff;--ok:#4ade80;--warn:#fbbf24;--bad:#f87171;--soft:#1f2632}
:root[data-theme="light"]{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
h1{font-size:18px;margin:0}
h3{margin:0 0 8px;font-size:14px}
.meta{color:var(--muted);font-size:12.5px}
.spacer{flex:1}
button,select,input{font:inherit;color:inherit}
button{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:5px 10px;cursor:pointer}
button:hover{border-color:var(--accent)}
button:disabled{opacity:.45;cursor:default}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
input,select{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:5px 8px;min-width:0;width:100%}
input[type=checkbox]{width:auto}
main{padding:16px 20px;max-width:1750px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.card b{display:block;font-size:22px}
.card span{color:var(--muted);font-size:12px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px;margin-bottom:14px}
.filters{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.filters label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:var(--muted)}
.row2{display:flex;gap:6px}
.row2>*{flex:1}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px;align-items:center}
.chip{display:inline-flex;gap:6px;align-items:center;background:var(--soft);border:1px solid var(--line);border-radius:999px;padding:3px 10px;font-size:12.5px;cursor:pointer}
.layout{display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:14px;align-items:start}
@media (max-width:1150px){.layout{grid-template-columns:1fr}}
.tablewrap{overflow-x:auto}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);white-space:nowrap;vertical-align:top}
th{background:var(--panel);cursor:pointer;user-select:none;font-size:12.5px;color:var(--muted)}
th.sorted{color:var(--text)}
tr.row:hover{background:var(--soft)}
.tg{width:26px;height:26px;padding:0;line-height:22px;text-align:center;font-weight:700}
.st{font-weight:600;font-size:12.5px}
.REACHED{color:var(--ok)}.NOT_REACHED{color:var(--muted)}.TOO_CLOSE{color:var(--warn)}.UNREACHABLE{color:var(--bad)}
.ip{cursor:pointer;font-family:ui-monospace,Consolas,monospace;font-size:13px}
.ip:hover{color:var(--accent);text-decoration:underline}
.star{color:var(--muted)}
tr.detail td{background:var(--soft);padding:8px 10px 12px 44px}
.sub{width:auto}
.sub th{cursor:default}
.pager{display:flex;gap:8px;align-items:center;margin-top:10px;flex-wrap:wrap}
.bar{height:6px;border-radius:3px;background:var(--accent);opacity:.55;min-width:2px}
.grp{cursor:pointer}
.grp:hover{background:var(--soft)}
.small{font-size:12px;color:var(--muted)}
.banner{background:var(--soft);border:1px solid var(--warn);border-radius:8px;padding:8px 12px;margin-bottom:12px}
</style>
</head>
<body>
<header>
  <h1>Traceroute report</h1>
  <span class="meta" id="metaline"></span>
  <span class="spacer"></span>
  <button id="theme">Light / Dark</button>
</header>
<main>
  <div id="banner"></div>
  <div class="cards" id="cards"></div>

  <div class="panel">
    <div class="filters">
      <label>Target IP / subnet / text
        <input id="q" placeholder="10.219.18.0/24  or  10.219.18.14">
      </label>
      <label>Hops to target (min - max)
        <span class="row2"><input id="hmin" type="number" min="0" placeholder="min"><input id="hmax" type="number" min="0" placeholder="max"></span>
      </label>
      <label>Hop # (adds a column + grouping)
        <input id="hopn" type="number" min="1">
      </label>
      <label>IP seen at that hop / in path
        <span class="row2"><input id="hopip" placeholder="10.219.18.6  or  10.219."><select id="scope"><option value="at">at hop #</option><option value="any">anywhere in path</option></select></span>
      </label>
      <label>Final-hop RTT &ge; (ms)
        <input id="rttmin" type="number" min="0" step="0.1">
      </label>
      <label>Rows per page
        <select id="size"><option>50</option><option selected>100</option><option>250</option><option>500</option></select>
      </label>
    </div>
    <div class="chips" id="chips"></div>
    <div class="small" style="margin-top:8px">Tip: click any IP in the table to show every target whose path goes through it. Click a column heading to sort. Several IPs can be separated by commas; subnets like 10.1.0.0/16 work.</div>
  </div>

  <div class="layout">
    <div class="panel">
      <div class="pager" style="margin:0 0 8px">
        <b id="count"></b>
        <span class="spacer"></span>
        <button id="expall">+ Expand page</button>
        <button id="colall">&minus; Collapse all</button>
        <button id="csv">Export filtered CSV</button>
        <button id="reset">Reset filters</button>
      </div>
      <div class="tablewrap"><table><thead id="thead"></thead><tbody id="tbody"></tbody></table></div>
      <div class="pager" id="pager"></div>
    </div>
    <div class="panel">
      <h3>Group by IP at hop <span id="gh"></span></h3>
      <div id="groups"></div>
    </div>
  </div>
</main>

<script id="meta" type="application/json">__META__</script>
<script id="data" type="application/json">__DATA__</script>
<script>
(function(){
'use strict';
const META=JSON.parse(document.getElementById('meta').textContent);
const RAW=JSON.parse(document.getElementById('data').textContent);
const $=function(id){return document.getElementById(id)};
const esc=function(s){return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})};
const num=function(v){return (v===''||v===null||isNaN(Number(v)))?null:Number(v)};
function ip2n(ip){const p=ip.split('.');return p.length===4?(+p[0])*16777216+(+p[1])*65536+(+p[2])*256+(+p[3]):-1}

const D=RAW.map(function(r,i){
  const path=r.p.map(function(x){return {ttl:x[0],ips:x[1],rtts:x[2],st:x[3]}});
  const all=[];
  path.forEach(function(x){x.ips.forEach(function(ip){if(all.indexOf(ip)<0)all.push(ip)})});
  let rtt=null;
  for(let k=path.length-1;k>=0;k--){
    const v=path[k].rtts.filter(function(z){return z!==null});
    if(path[k].ips.length&&v.length){rtt=Math.min.apply(null,v);break}
  }
  return {i:i,t:r.t,tn:ip2n(r.t),pr:r.pr||'',s:r.s,h:r.h,l:r.l||'',ln:r.l?ip2n(r.l):-1,path:path,all:all,rtt:rtt,
          silent:path.some(function(x){return !x.ips.length})};
});
function hopAt(d,n){for(let k=0;k<d.path.length;k++){if(d.path[k].ttl===n)return d.path[k]}return null}

function makeMatcher(text){
  const terms=text.split(/[\s,;]+/).filter(Boolean);
  if(!terms.length)return null;
  const fs=terms.map(function(t){
    const m=t.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/);
    if(m){const n=+m[2],size=Math.pow(2,32-n),b=ip2n(m[1]),lo=Math.floor(b/size)*size,hi=lo+size-1;
          return function(ip){const v=ip2n(ip);return v>=lo&&v<=hi}}
    if(/^\d+\.\d+\.\d+\.\d+$/.test(t))return function(ip){return ip===t};
    return function(ip){return ip.indexOf(t)>=0};
  });
  return function(ip){return fs.some(function(f){return f(ip)})};
}

const S={sort:'t',dir:1,page:0,exp:new Set()};
let C=null,VIEW=[];
const STAT=['REACHED','NOT_REACHED','TOO_CLOSE','UNREACHABLE'].filter(function(s){return D.some(function(d){return d.s===s})});
D.forEach(function(d){if(STAT.indexOf(d.s)<0)STAT.push(d.s)});
const PROTOS=[];D.forEach(function(d){if(d.pr&&PROTOS.indexOf(d.pr)<0)PROTOS.push(d.pr)});PROTOS.sort();
const DEF=Math.min(Math.max(3,META.window[0]),META.window[1]);

function cfg(){
  const st=new Set();
  document.querySelectorAll('.stc').forEach(function(x){if(x.checked)st.add(x.value)});
  const pr=new Set();
  document.querySelectorAll('.prc').forEach(function(x){if(x.checked)pr.add(x.value)});
  return {q:makeMatcher($('q').value.trim()),hmin:num($('hmin').value),hmax:num($('hmax').value),
          hopn:num($('hopn').value),hip:makeMatcher($('hopip').value.trim()),scope:$('scope').value,
          rttmin:num($('rttmin').value),st:st,pr:pr,hs:$('f_hs').checked,as:$('f_as').checked};
}
function pass(d,c,skipHop){
  if(!c.st.has(d.s))return false;
  if(PROTOS.length&&!c.pr.has(d.pr))return false;
  if(c.q&&!c.q(d.t))return false;
  if(c.hmin!==null&&(d.h===null||d.h<c.hmin))return false;
  if(c.hmax!==null&&(d.h===null||d.h>c.hmax))return false;
  if(c.rttmin!==null&&(d.rtt===null||d.rtt<c.rttmin))return false;
  if(c.as&&!d.silent)return false;
  if(c.hs){if(c.hopn===null)return false;const x=hopAt(d,c.hopn);if(!x||x.ips.length)return false}
  if(!skipHop&&c.hip){
    if(c.scope==='any'){if(!d.all.some(c.hip))return false}
    else{if(c.hopn===null)return false;const x=hopAt(d,c.hopn);if(!x||!x.ips.some(c.hip))return false}
  }
  return true;
}
function key(d,k,c){
  switch(k){
    case 't':return d.tn;
    case 'pr':return d.pr;
    case 's':return d.s;
    case 'h':return d.h===null?1e9:d.h;
    case 'hop':{const x=c.hopn===null?null:hopAt(d,c.hopn);return x&&x.ips.length?ip2n(x.ips[0]):(x?-1:-2)}
    case 'l':return d.ln;
    case 'rtt':return d.rtt===null?1e9:d.rtt;
  }
  return 0;
}
function ipSpan(ip){return '<span class="ip" data-ip="'+esc(ip)+'" title="Click: show all targets whose path contains this IP">'+esc(ip)+'</span>'}

function head(c){
  const cols=[['t','Target'],['pr','Proto'],['s','Status'],['h','Hops'],['hop',c.hopn===null?'Hop IP':'Hop '+c.hopn+' IP'],['l','Last responding hop'],['rtt','Final RTT (ms)']];
  return '<tr><th></th>'+cols.map(function(x){
    const on=S.sort===x[0];
    return '<th data-k="'+x[0]+'" class="'+(on?'sorted':'')+'">'+x[1]+(on?(S.dir>0?' &#9650;':' &#9660;'):'')+'</th>';
  }).join('')+'</tr>';
}
function detail(d){
  let h='<tr class="detail"><td colspan="8"><table class="sub"><tr><th>TTL</th><th>IP(s)</th><th>RTT of each probe (ms)</th><th>Lost</th><th>Status</th></tr>';
  d.path.forEach(function(x){
    const ips=x.ips.length?x.ips.map(ipSpan).join(', '):'<span class="star">* (no reply)</span>';
    const r=x.rtts.map(function(v){return v===null?'*':v.toFixed(1)}).join(' &nbsp; ');
    const lost=x.rtts.filter(function(v){return v===null}).length;
    h+='<tr><td>'+x.ttl+'</td><td>'+ips+'</td><td>'+r+'</td><td>'+lost+'/'+x.rtts.length+'</td><td>'+esc(x.st)+'</td></tr>';
  });
  return h+'</table></td></tr>';
}
function row(d,c){
  const open=S.exp.has(d.i);
  let hop='';
  if(c.hopn!==null){
    const x=hopAt(d,c.hopn);
    hop=x?(x.ips.length?x.ips.map(ipSpan).join(', '):'<span class="star">* (no reply)</span>'):'<span class="star">&mdash;</span>';
  }else{hop='<span class="star">set Hop #</span>'}
  return '<tr class="row"><td><button class="tg" data-i="'+d.i+'">'+(open?'&minus;':'+')+'</button></td><td>'+ipSpan(d.t)+
    '</td><td>'+esc(d.pr||'')+
    '</td><td class="st '+esc(d.s)+'">'+esc(d.s)+'</td><td>'+(d.h===null?'&ndash;':d.h)+'</td><td>'+hop+
    '</td><td>'+(d.l?ipSpan(d.l):'&ndash;')+'</td><td>'+(d.rtt===null?'&ndash;':d.rtt.toFixed(1))+'</td></tr>'+(open?detail(d):'');
}
function renderTable(){
  const size=+$('size').value;
  const pages=Math.max(1,Math.ceil(VIEW.length/size));
  if(S.page>=pages)S.page=pages-1;
  if(S.page<0)S.page=0;
  const slice=VIEW.slice(S.page*size,(S.page+1)*size);
  $('thead').innerHTML=head(C);
  $('tbody').innerHTML=slice.length?slice.map(function(d){return row(d,C)}).join(''):'<tr><td colspan="8" class="small">No targets match these filters.</td></tr>';
  $('count').textContent=VIEW.length.toLocaleString()+' of '+D.length.toLocaleString()+' records';
  $('pager').innerHTML='<button data-p="first"'+(S.page===0?' disabled':'')+'>&laquo;</button><button data-p="prev"'+(S.page===0?' disabled':'')+'>&lsaquo; Prev</button>'+
    '<span>Page '+(S.page+1)+' / '+pages+'</span><button data-p="next"'+(S.page>=pages-1?' disabled':'')+'>Next &rsaquo;</button><button data-p="last"'+(S.page>=pages-1?' disabled':'')+'>&raquo;</button>';
}
function renderGroups(){
  const c=C;
  $('gh').textContent=c.hopn===null?'#':c.hopn;
  if(c.hopn===null){$('groups').innerHTML='<p class="small">Enter a Hop # above to group targets by the IP that answered at that hop.</p>';return}
  const g=new Map();
  D.forEach(function(d){
    if(!pass(d,c,true))return;
    const x=hopAt(d,c.hopn);
    const k=!x?'(path ends before this hop)':(x.ips.length?x.ips.join(','):'*');
    let o=g.get(k);if(!o){o={ts:new Set(),rs:new Set()};g.set(k,o)}
    o.ts.add(d.t);
    if(d.s==='REACHED')o.rs.add(d.t);
  });
  const rows=Array.from(g.entries()).sort(function(a,b){return b[1].ts.size-a[1].ts.size}).slice(0,300);
  const max=rows.length?rows[0][1].ts.size:1;
  if(!rows.length){$('groups').innerHTML='<p class="small">Nothing to group.</p>';return}
  $('groups').innerHTML='<div class="tablewrap" style="max-height:560px;overflow-y:auto"><table><tr><th>IP at hop '+c.hopn+'</th><th>Targets</th><th>Reached</th><th></th></tr>'+
    rows.map(function(r){
      const n=r[1].ts.size,rr=r[1].rs.size;
      return '<tr class="grp" data-g="'+esc(r[0])+'"><td class="ip">'+esc(r[0])+'</td><td>'+n+'</td><td>'+rr+'</td><td style="width:90px"><div class="bar" style="width:'+Math.max(2,Math.round(n/max*90))+'px"></div></td></tr>';
    }).join('')+'</table></div><p class="small">Click a row to filter the table to that IP.</p>';
}
function refresh(reset){
  C=cfg();
  const k=S.sort,dir=S.dir,arr=[];
  for(let n=0;n<D.length;n++){const d=D[n];if(pass(d,C,false))arr.push([key(d,k,C),d])}
  arr.sort(function(a,b){const x=a[0],y=b[0];if(x<y)return -dir;if(x>y)return dir;return a[1].i-b[1].i});
  VIEW=arr.map(function(a){return a[1]});
  if(reset)S.page=0;
  $('c_show').textContent=VIEW.length.toLocaleString();
  renderTable();renderGroups();
}

/* ---- static parts ---- */
(function(){
  const cnt={};D.forEach(function(d){cnt[d.s]=(cnt[d.s]||0)+1});
  let h='<div class="card"><b>'+D.length.toLocaleString()+'</b><span>records in report</span></div>';
  STAT.forEach(function(s){h+='<div class="card"><b class="'+esc(s)+'">'+(cnt[s]||0).toLocaleString()+'</b><span>'+esc(s)+'</span></div>'});
  h+='<div class="card"><b id="c_show">0</b><span>shown after filters</span></div>';
  $('cards').innerHTML=h;
  $('chips').innerHTML=STAT.map(function(s){return '<label class="chip"><input type="checkbox" class="stc" value="'+esc(s)+'" checked> <span class="'+esc(s)+'">'+esc(s)+'</span></label>'}).join('')+
    (PROTOS.length>1?'<span class="small" style="margin-left:6px">Protocol:</span>'+PROTOS.map(function(p){return '<label class="chip"><input type="checkbox" class="prc" value="'+esc(p)+'" checked> <span>'+esc(p)+'</span></label>'}).join(''):'')+
    '<label class="chip"><input type="checkbox" id="f_hs"> Hop # is silent (*)</label><label class="chip"><input type="checkbox" id="f_as"> Path has any * hop</label>';
  $('metaline').textContent='protocols '+(META.protocols||[]).join(', ')+' | hop window '+META.window[0]+'-'+META.window[1]+' | '+META.probes+' probes/hop | generated '+META.generated;
  let b='';
  if(META.truncated)b+='<div class="banner">Showing '+META.shown.toLocaleString()+' of '+META.total.toLocaleString()+' records (reached ones first). Full data is in results.csv / hops.csv.</div>';
  if(!META.complete)b+='<div class="banner">Scan is not finished (paused or running). Run the script again to resume, then reopen this report.</div>';
  $('banner').innerHTML=b;
  $('hopn').value=DEF;
})();

/* ---- events ---- */
let tm=null;
function later(){clearTimeout(tm);tm=setTimeout(function(){refresh(true)},150)}
['q','hmin','hmax','hopn','hopip','rttmin'].forEach(function(id){$(id).addEventListener('input',later)});
['scope','size'].forEach(function(id){$(id).addEventListener('change',function(){refresh(true)})});
$('chips').addEventListener('change',function(){refresh(true)});
$('thead').addEventListener('click',function(e){
  const th=e.target.closest('th[data-k]');if(!th)return;
  const k=th.dataset.k;
  if(S.sort===k)S.dir=-S.dir;else{S.sort=k;S.dir=1}
  refresh(false);
});
function onIp(e){
  const t=e.target;
  if(t.classList.contains('tg')){
    const i=+t.dataset.i;if(S.exp.has(i))S.exp.delete(i);else S.exp.add(i);
    renderTable();return;
  }
  if(t.classList.contains('ip')&&t.dataset.ip){
    $('hopip').value=t.dataset.ip;$('scope').value='any';refresh(true);
  }
}
$('tbody').addEventListener('click',onIp);
$('pager').addEventListener('click',function(e){
  const p=e.target.dataset.p;if(!p)return;
  const pages=Math.max(1,Math.ceil(VIEW.length/(+$('size').value)));
  if(p==='first')S.page=0;else if(p==='prev')S.page--;else if(p==='next')S.page++;else S.page=pages-1;
  renderTable();
});
$('groups').addEventListener('click',function(e){
  const tr=e.target.closest('tr.grp');if(!tr)return;
  const g=tr.dataset.g;
  if(g==='*'){$('f_hs').checked=true;$('hopip').value=''}
  else if(g.charAt(0)==='('){return}
  else{$('f_hs').checked=false;$('hopip').value=g.split(',')[0];$('scope').value='at'}
  refresh(true);
});
$('expall').addEventListener('click',function(){
  const size=+$('size').value;
  VIEW.slice(S.page*size,(S.page+1)*size).forEach(function(d){S.exp.add(d.i)});
  renderTable();
});
$('colall').addEventListener('click',function(){S.exp.clear();renderTable()});
$('reset').addEventListener('click',function(){
  ['q','hmin','hmax','hopip','rttmin'].forEach(function(id){$(id).value=''});
  $('hopn').value=DEF;$('scope').value='at';
  document.querySelectorAll('.stc').forEach(function(x){x.checked=true});
  document.querySelectorAll('.prc').forEach(function(x){x.checked=true});
  $('f_hs').checked=false;$('f_as').checked=false;S.exp.clear();refresh(true);
});
function esv(v){v=String(v);return /[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}
$('csv').addEventListener('click',function(){
  const c=C;
  const lines=[['target','protocol','status','hops_to_target','hop'+(c.hopn===null?'':c.hopn)+'_ip','last_responding_hop','final_rtt_ms','path'].join(',')];
  VIEW.forEach(function(d){
    const x=c.hopn!==null?hopAt(d,c.hopn):null;
    const hip=x?(x.ips.length?x.ips.join(';'):'*'):'';
    const path=d.path.map(function(p){return p.ips.length?p.ips.join('|'):'*'}).join(' > ');
    lines.push([d.t,d.pr||'',d.s,d.h===null?'':d.h,hip,d.l,d.rtt===null?'':d.rtt.toFixed(1),path].map(esv).join(','));
  });
  const blob=new Blob([lines.join('\r\n')],{type:'text/csv'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='filtered_targets.csv';
  document.body.appendChild(a);a.click();a.remove();
});
$('theme').addEventListener('click',function(){
  const root=document.documentElement;
  const cur=root.dataset.theme||(window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
  root.dataset.theme=cur==='dark'?'light':'dark';
});

refresh(true);
})();
</script>
</body>
</html>
"""


def _js_safe(s):
    return s.replace("</", "<\\/").replace("<!--", "<\\!--")


def export_html(jsonl, html_path, meta):
    recs = []
    with open(jsonl, "r", encoding="utf-8") as f:
        for line in f:
            try:
                recs.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    total = len(recs)
    truncated = False
    if HTML_MAX_TARGETS and total > HTML_MAX_TARGETS:
        recs.sort(key=lambda r: 0 if r.get("in_hop_range") else 1)
        recs = recs[:HTML_MAX_TARGETS]
        truncated = True
    out = []
    for r in recs:
        path = []
        for h in r["path"]:
            ips = h.get("ips") or ([h["ip"]] if h.get("ip") else [])
            rtts = [None if x is None else round(x, 1) for x in (h.get("rtts_ms") or [])]
            path.append([h["ttl"], ips, rtts, h["status"]])
        out.append({"t": r["target"], "pr": r.get("protocol", ""), "s": r["status"],
                    "h": r["hops_to_target"], "l": r["last_responding_hop"], "p": path})
    meta = dict(meta, total=total, shown=len(out), truncated=truncated)
    page = HTML_TEMPLATE.replace("__META__", _js_safe(json.dumps(meta)))
    page = page.replace("__DATA__", _js_safe(json.dumps(out, separators=(",", ":"))))
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(page)


def print_hop_summary(jsonl, hops=6, top=3):
    from collections import Counter
    ctr = {}
    with open(jsonl, "r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            for h in r["path"]:
                if h["ttl"] > hops:
                    continue
                ips = h.get("ips") or ([h["ip"]] if h.get("ip") else [])
                ctr.setdefault(h["ttl"], Counter())[ips[0] if ips else "*"] += 1
    if not ctr:
        return
    print("\nMost common IP at each hop (all records):")
    for ttl in sorted(ctr):
        print("  hop %-2d  %s" % (ttl, "   ".join("%s x%d" % kv for kv in ctr[ttl].most_common(top))))


def load_done(path):
    done, counts = set(), {"REACHED": 0, "NOT_REACHED": 0, "UNREACHABLE": 0, "TOO_CLOSE": 0, "MATCH": 0}
    if not os.path.exists(path):
        return done, counts
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            done.add((r["target"], r.get("protocol", "")))
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            if r.get("in_hop_range"):
                counts["MATCH"] += 1
    return done, counts


def export_csv(jsonl, csv_path, matches_path):
    rows, matches, hop_rows = [], [], []
    with open(jsonl, "r", encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            path = " > ".join("%s [%s ms]" % (h["ip"] or "*", "/".join("*" if x is None else str(x) for x in h.get("rtts_ms", [])))
                             for h in r["path"])
            rows.append([r["target"], r["protocol"], r["status"], r["hops_to_target"],
                         r["in_hop_range"], r["last_responding_hop"], path, r["time"]])
            for h in r["path"]:
                ips = h.get("ips") or ([h["ip"]] if h.get("ip") else [])
                rtts = h.get("rtts_ms") or []
                hop_rows.append([r["target"], r["protocol"], h["ttl"], ";".join(ips) if ips else "*",
                                 "/".join("*" if x is None else str(x) for x in rtts),
                                 h.get("sent", ""), h.get("lost", ""), h["status"]])
            if r.get("in_hop_range"):
                matches.append("%s  [%s]  (hops=%s)" % (r["target"], r["protocol"], r["hops_to_target"]))
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "protocol", "status", "hops_to_target", "in_hop_range",
                    "last_responding_hop", "path", "time"])
        w.writerows(rows)
    with open(matches_path, "w", encoding="utf-8") as f:
        f.write("\n".join(matches) + ("\n" if matches else ""))
    hops_path = os.path.join(os.path.dirname(csv_path), "hops.csv")
    with open(hops_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "protocol", "ttl", "hop_ip", "rtts_ms", "probes_sent", "probes_lost", "status"])
        w.writerows(hop_rows)


# ----------------------------------------------------------------------------- main
def main():
    protocols = parse_protocols(PROTOCOLS)
    rid, cfg = run_id(protocols)
    out_dir = os.path.join(OUTPUT_ROOT, rid)
    os.makedirs(out_dir, exist_ok=True)
    jsonl = os.path.join(out_dir, "results.jsonl")
    csv_path = os.path.join(out_dir, "results.csv")
    matches_path = os.path.join(out_dir, "matches.txt")
    state_path = os.path.join(out_dir, "state.json")
    html_path = os.path.join(out_dir, "report.html")

    plan = build_target_plan()
    num_targets = count_targets(plan)
    total = num_targets * len(protocols)        # expected records
    done, counts = load_done(jsonl)

    print("Run folder : %s" % out_dir)
    print("Protocols  : %s" % ", ".join("%s(%d)" % (n, num) for n, num in protocols))
    print("Hop window : %d..%d   probes/hop: %d   (per target per protocol)"
          % (START_TTL, MAX_HOPS, PROBES_PER_HOP))
    print("Targets    : %d unique, %d protocols -> %d records total"
          % (num_targets, len(protocols), total))
    print("Resume     : %d records already done" % len(done))
    print("Concurrency: THREADS=%d (global cap on concurrent (target,protocol) probes)" % THREADS)
    if num_targets > 100000 and not SAMPLE_SIZE:
        print("WARNING: very large scan - consider SAMPLE_SIZE.")

    # ICMP engine (Windows built-in API for protocol 1 only)
    winicmp = None
    if IS_WINDOWS and USE_WINDOWS_ICMP_API and any(num == 1 for _, num in protocols):
        try:
            winicmp = WinIcmp()
            print("ICMP engine: Windows ICMP API (used for protocol 1 only)")
        except Exception as e:
            print("Windows ICMP API not available (%s) - ICMP will use raw sockets" % e)
            winicmp = None

    # Raw receiver needed unless EVERY protocol is protocol 1 handled by WinIcmp.
    need_raw = any(not (num == 1 and winicmp is not None) for _, num in protocols)
    rx = None
    if need_raw:
        if not is_admin():
            sys.exit("Raw sockets need privileges: run as root (Linux) or Administrator (Windows).")
        first = next(iter_targets(plan), "8.8.8.8")
        rx = Receiver(local_ip_for(first))
        rx.start()
        print("Engine: raw sockets")

    # One Prober per protocol, all sharing the receiver / WinIcmp
    probers = {}
    for name, num in protocols:
        w = winicmp if (num == 1 and winicmp is not None) else None
        probers[name] = Prober(name, num, rx, w)

    stop_event = threading.Event()
    out_lock = threading.Lock()
    fout = open(jsonl, "a", encoding="utf-8")
    started = time.time()
    finished = len(done)          # records already done from previous runs
    initial_finished = finished
    warned = [False]

    def total_answered():
        return sum(p.answered for p in probers.values())

    def save_state(final=False):
        st = {"run_id": rid, "config": cfg, "total_records": total, "finished": finished,
              "counts": counts, "complete": final, "started": started,
              "updated": time.strftime("%Y-%m-%d %H:%M:%S")}
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, indent=2)
        os.replace(tmp, state_path)

    def work_record(dst, pname, pnum):
        """One (target, protocol) pair -> one record. Called from the shared pool."""
        nonlocal finished
        if stop_event.is_set():
            return
        prober = probers[pname]
        r = trace_target(prober, dst, stop_event)
        if r is None:
            return
        with out_lock:
            fout.write(json.dumps(r) + "\n")
            fout.flush()
            os.fsync(fout.fileno())
            finished += 1
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            if r["in_hop_range"]:
                counts["MATCH"] += 1
            tag = r["status"]
            if r["in_hop_range"]:
                tag += " *MATCH*"
            hop = r["hops_to_target"] if r["hops_to_target"] else "-"
            print("[%d/%d] %-15s %-8s hops=%-3s %s" % (
                finished, total, r["target"], r["protocol"], hop, tag))
            if SHOW_HOPS:
                for hop_line in fmt_hops(r):
                    print(hop_line)
            if not warned[0] and finished - initial_finished >= 30 and total_answered() == 0:
                warned[0] = True
                print("WARNING: 30+ records done and NO probe got any reply. "
                      "If Wireshark shows replies, the OS is not delivering them to Python "
                      "(Windows firewall / adapter) - see notes.")
            if finished % SAVE_EVERY == 0:
                save_state()

    # ---- Submit one task per (target, protocol) pair; THREADS caps total in-flight ----
    pending = set()
    submitted = set()

    try:
        with ThreadPoolExecutor(max_workers=THREADS) as ex:
            for dst in iter_targets(plan):
                for pname, pnum in protocols:
                    pair = (dst, pname)
                    if pair in done or pair in submitted:
                        continue
                    submitted.add(pair)
                    pending.add(ex.submit(work_record, dst, pname, pnum))
                # Back-pressure: keep at most 2*THREADS tasks queued
                while len(pending) >= THREADS * 2:
                    d, pending = wait(pending, return_when=FIRST_COMPLETED)
            wait(pending)
        complete = not stop_event.is_set()
    except KeyboardInterrupt:
        print("\nCtrl+C - stopping, saving progress ...")
        stop_event.set()
        complete = False
        for f in pending:
            f.cancel()
    finally:
        if rx is not None:
            rx.stop_flag = True
        fout.close()
        save_state(final=complete)
        export_csv(jsonl, csv_path, matches_path)
        try:
            export_html(jsonl, html_path, {
                "protocols": [n for n, _ in protocols],
                "window": [START_TTL, MAX_HOPS],
                "probes": PROBES_PER_HOP,
                "run_id": rid,
                "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                "complete": bool(complete)})
        except Exception as e:
            print("HTML report failed: %s" % e)

    print("\n%s" % ("DONE" if complete else "PAUSED - run again to resume"))
    print("Matched (reached in TTL %d..%d): %d | Too close: %d | Not reached: %d | Unreachable: %d"
          % (START_TTL, MAX_HOPS, counts.get("MATCH", 0), counts.get("TOO_CLOSE", 0),
             counts.get("NOT_REACHED", 0), counts.get("UNREACHABLE", 0)))
    print("Saved: %s | %s | %s | %s" % (jsonl, csv_path, os.path.join(out_dir, "hops.csv"), matches_path))
    print("HTML report: %s" % os.path.abspath(html_path))
    try:
        print_hop_summary(jsonl, min(MAX_HOPS, 6))
    except Exception:
        pass
    if AUTO_OPEN_REPORT and os.path.exists(html_path):
        try:
            webbrowser.open(Path(html_path).resolve().as_uri())
        except Exception:
            pass
    print("Probes answered: %d" % total_answered())
    if rx is not None:
        print("ICMP packets seen by raw receiver: %s" % (rx.seen or "none"))
        if not rx.seen:
            print("  -> receiver got NO ICMP at all: check admin rights, firewall, and the network adapter in use.")


if __name__ == "__main__":
    main()

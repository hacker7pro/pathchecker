#!/usr/bin/env python3
"""
ip_mismatch_scan.py — short output + pad modes

IPv4 IP-options (LSRR/SSRR) + IHL + IP-total-length mismatch scanner
with padding modes.

Pad modes:
  pad<N>_exact   pad N bytes, declared len = actual (with pad)
  pad<N>_minus   pad N bytes, declared len = actual - 10
  pad<N>_plus    pad N bytes, declared len = actual + 10
  pad<N>_zero    pad N bytes, declared len = 0
  mingled        expands to all pad1/pad40/pad100/pad256 variants

Padding placement:
  N <= 40         via IP options NOP padding (aligned to 4 bytes)
  N > 40          up to 40 bytes IP options, rest as L4 payload padding
  1-byte pad      goes to payload (options must be 4-byte aligned)
"""

import copy, os, platform, random, re, socket, struct, subprocess, sys, time


def _is_admin() -> bool:
    if platform.system() == "Windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


if not _is_admin():
    print("[!] run as Administrator / sudo", file=sys.stderr)
    sys.exit(1)

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, Raw, Ether, srp1, sendp, conf,
        AsyncSniffer, IPOption_LSRR, IPOption_SSRR,
    )
except ImportError as exc:
    print(f"[!] scapy error: {exc}", file=sys.stderr)
    sys.exit(1)

conf.verb = 0
OS_NAME = platform.system()
if OS_NAME == "Windows":
    try:
        conf.use_pcap = True
    except Exception:
        pass

# ═══════════════════ CONFIG ═══════════════════
TARGET_IP        = "192.31.242.45"
TARGET_PORT      = 443
TTL_LIST         = [2, 3, 4,5,6,7,8]
PROTOCOLS        = [6]           # "all" or list/range
LSRR_ROUTERS     = ("63.218.229.6",)
SSRR_ROUTERS     = ("10.0.0.1", "10.0.0.2")
OPTIONS          = ["lsrr"]          # none/lsrr/ssrr/rr/ts/ra/nop/eol/malformed/unknown/all
IHL_MODES        = ["auto"]          # auto | min | max | int 5..15

# Length modes (all supported):
#   actual, minus4, plus4, zero, header20, max
#   pad<N>_exact, pad<N>_minus, pad<N>_plus, pad<N>_zero   (N=1..∞)
#   mingled = expand to all pad variants
LENGTH_MODES     = ["plus4", "pad100_exact", "pad100_minus", "pad100_plus", "pad100_zero",
                    "pad1_exact", "pad1_zero"]

AUTO_LSRR_SWAP   = False
PROBES_PER_PROTOCOL = 1
MAX_TOTAL_PROBES_PER_PROTOCOL = None
AUTO_TCP_OPTIONS = True
TIMEOUT          = 1.5
WAIT_TIME        = 2
QUIET_EXIT       = 0.5
DELAY            = 0.0
IFACE            = None
DRY_RUN          = False
SHOW_HINTS       = True
# ══════════════════════════════════════════════

SCAPY_OK = False
GW_MAC = None
GW_IP = None


# ─── helpers ───
def get_mac_from_os(ip):
    try:
        if OS_NAME == "Windows":
            out = subprocess.check_output(f"arp -a {ip}", shell=True).decode("utf-8", errors="ignore")
            m = re.search(r"([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})", out)
            if m: return m.group(0).replace("-", ":").lower()
        else:
            out = subprocess.check_output(f"ip neigh show {ip}", shell=True).decode("utf-8", errors="ignore")
            m = re.search(r"([0-9a-fA-F]{2}:){5}([0-9a-fA-F]{2})", out)
            if m: return m.group(0).lower()
    except Exception:
        pass
    return None


def init_network():
    global SCAPY_OK, IFACE, GW_MAC, GW_IP
    try:
        IFACE, _, GW_IP = conf.route.route(TARGET_IP)
        if GW_IP == "0.0.0.0": GW_IP = TARGET_IP
        GW_MAC = get_mac_from_os(GW_IP)
        SCAPY_OK = True
    except Exception as exc:
        print(f"[!] scapy init: {exc}")


_TCP_OPTIONS_MODE = None
_TCP_NOP_VALUE = None


def _build_tcp_options_bytes(tsval):
    return (b"\x02\x04\x05\xb4" + b"\x04\x02" +
            b"\x08\x0a" + struct.pack("!II", tsval & 0xFFFFFFFF, 0) +
            b"\x01" + b"\x03\x03\x07")


def _detect_tcp_options_mode():
    global _TCP_OPTIONS_MODE, _TCP_NOP_VALUE
    if _TCP_OPTIONS_MODE is not None: return _TCP_OPTIONS_MODE
    try:
        _ = bytes(TCP(options=_build_tcp_options_bytes(123456789)))
        _TCP_OPTIONS_MODE = "bytes"; return _TCP_OPTIONS_MODE
    except Exception: pass
    for nop_val in (None, b""):
        try:
            _ = bytes(TCP(options=[("MSS", 1460), ("SAckOK", b""),
                                   ("Timestamp", (123456789, 0)),
                                   ("NOP", nop_val), ("WScale", 7)]))
            _TCP_OPTIONS_MODE = "tuples"; _TCP_NOP_VALUE = nop_val
            return _TCP_OPTIONS_MODE
        except Exception: continue
    _TCP_OPTIONS_MODE = "none"; return _TCP_OPTIONS_MODE


def get_realistic_tcp_opts():
    if not AUTO_TCP_OPTIONS: return []
    mode = _detect_tcp_options_mode()
    tsval = int(time.time() * 1000) & 0xFFFFFFFF
    if mode == "bytes":  return _build_tcp_options_bytes(tsval)
    if mode == "tuples":
        return [("MSS", 1460), ("SAckOK", b""),
                ("Timestamp", (tsval, 0)), ("NOP", _TCP_NOP_VALUE),
                ("WScale", 7)]
    return []


def _rand_port(): return random.randint(1024, 65535)
def _rand_bytes(n): return bytes(random.getrandbits(8) for _ in range(n))


def _inet_checksum(data):
    if len(data) % 2: data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _crc32c(data):
    poly = 0x82F63B78; crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
    return (~crc) & 0xFFFFFFFF


def _local_ip(target):
    try:
        src = conf.route.route(target)[1]
        if src and src != "0.0.0.0": return src
    except Exception: pass
    return "10.0.0.1"


def _make_tcp_syn(dport=None):
    sport = _rand_port(); seq = random.randint(1, 0xFFFFFFFF)
    window = random.choice([64240, 65535, 5840, 29200])
    kw = dict(sport=sport, dport=dport or TARGET_PORT, flags="S",
              seq=seq, window=window)
    opts = get_realistic_tcp_opts()
    if opts:
        try: return TCP(options=opts, **kw)
        except Exception: pass
    return TCP(**kw)


def _icmp_echo():
    return ICMP(type=8, code=0, id=random.randint(0, 0xFFFF),
                seq=random.randint(1, 0xFFFF)) / Raw(
        struct.pack("!d", time.time()) + bytes(i & 0xFF for i in range(24)))


def _igmp_report():
    raw = b"\x16\x00\x00\x00\xe0\x00\x00\x01"
    return Raw(raw[:2] + struct.pack("!H", _inet_checksum(raw)) + raw[4:])


def _udp_dns():
    try:
        from scapy.layers.dns import DNS, DNSQR
        return UDP(sport=_rand_port(), dport=53) / DNS(
            id=random.randint(0, 0xFFFF), rd=1,
            qd=DNSQR(qname=random.choice(["www.example.com", "example.com", "google.com"]),
                     qtype="A", qclass="IN"))
    except Exception:
        txid = random.randint(0, 0xFFFF)
        dns = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + \
              b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        return UDP(sport=_rand_port(), dport=53) / Raw(dns)


def _ip_in_ip(target):
    return Raw(bytes(IP(src="10.0.0.1", dst=target, ttl=64, proto=6) / _make_tcp_syn()))


def _gre_ip(target):
    return Raw(b"\x00\x00\x08\x00" + bytes(IP(src="10.0.0.1", dst=target, ttl=64, proto=1) / _icmp_echo()))


def _esp_payload():
    return Raw(struct.pack("!II", random.getrandbits(32), random.getrandbits(32)) + _rand_bytes(24))


def _ah_payload(target):
    ah = struct.pack("!BBHII", 6, 4, 0, random.getrandbits(32), random.getrandbits(32)) + _rand_bytes(12)
    inner = IP(src=_local_ip(target), dst=target, ttl=64, proto=6) / _make_tcp_syn()
    return Raw(ah + bytes(inner)[20:])


def _ospf_hello():
    rid = bytes([10, 0, 0, 1])
    pkt = (struct.pack("!BBH", 2, 1, 44) + rid + b"\x00\x00\x00\x00" +
           b"\x00\x00\x00\x00" + b"\x00" * 8 +
           struct.pack("!IHBBI", 0xFFFFFF00, 10, 0x02, 1, 40) + rid + b"\x00\x00\x00\x00")
    return Raw(pkt[:12] + struct.pack("!H", _inet_checksum(pkt)) + pkt[14:])


def _pim_hello():
    body = (b"\x20\x00\x00\x00" + struct.pack("!HHH", 1, 2, 105) +
            struct.pack("!HHI", 19, 4, 1) + struct.pack("!HHI", 20, 4, random.getrandbits(32)))
    return Raw(body[:2] + struct.pack("!H", _inet_checksum(body)) + body[4:])


def _vrrp():
    body = struct.pack("!BBBBBBH", 0x21, 1, 100, 1, 0, 1, 0) + bytes([10, 0, 0, 1])
    return Raw(body[:6] + struct.pack("!H", _inet_checksum(body)) + body[8:])


def _sctp_init():
    common = struct.pack("!HHII", _rand_port(), 80, random.getrandbits(32), 0)
    chunk = struct.pack("!BBHIIHHI", 1, 0, 20, random.getrandbits(32), 65535, 10, 10, random.getrandbits(32))
    pkt = common + chunk
    return Raw(pkt[:8] + struct.pack("!I", _crc32c(pkt)) + pkt[12:])


def _udplite_dns():
    try:
        from scapy.layers.inet import UDPLite
        return UDPLite(sport=_rand_port(), dport=53, cov=8) / Raw(b"\x00" * 8)
    except Exception:
        return Raw(struct.pack("!HHHH", _rand_port(), 53, 8, 0) + b"\x00" * 8)


def _icmpv6_raw():
    return Raw(b"\x80\x00\x00\x00" + struct.pack("!HH", random.randint(0, 0xFFFF), 1) + b"SCAN")


def _ipv6_icmp6(target):
    try:
        from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
        return Raw(bytes(IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=64) /
                         ICMPv6EchoRequest(id=random.randint(0, 0xFFFF), seq=1, data=b"SCAN")))
    except Exception:
        return Raw(b"\x60" + b"\x00" * 39)


def protocol_payload(proto, target):
    if proto == 0:  return Raw(b"\x3b\x00\x01\x04\x00\x00\x00\x00")
    if proto == 1:  return _icmp_echo()
    if proto == 2:  return _igmp_report()
    if proto == 4:  return _ip_in_ip(target)
    if proto == 6:  return _make_tcp_syn(dport=TARGET_PORT)
    if proto == 17: return _udp_dns()
    if proto == 41: return _ipv6_icmp6(target)
    if proto == 47: return _gre_ip(target)
    if proto == 50: return _esp_payload()
    if proto == 51: return _ah_payload(target)
    if proto == 58: return _icmpv6_raw()
    if proto == 59: return Raw(b"")
    if proto == 89: return _ospf_hello()
    if proto == 103: return _pim_hello()
    if proto == 112: return _vrrp()
    if proto == 132: return _sctp_init()
    if proto == 136: return _udplite_dns()
    return Raw(_rand_bytes(random.choice([8, 12, 16, 24, 32])))


def _pad4(d):
    return d + b"\x00" * ((4 - len(d) % 4) % 4)


_STATIC_OPTIONS = {
    "none":      b"",
    "nop":       _pad4(b"\x01" * 4),
    "eol":       _pad4(b"\x00" * 4),
    "rr":        _pad4(b"\x07\x07\x04" + b"\x00" * 4),
    "ts":        _pad4(b"\x44\x08\x05\x00" + b"\x00" * 4),
    "ra":        _pad4(b"\x94\x04\x00\x00"),
    "malformed": _pad4(b"\x44\xff" + b"A" * 6),
    "unknown":   _pad4(b"\x44\x28" + b"A" * 38),
}

_DYNAMIC_OPTION_NAMES = ("lsrr", "ssrr")


def prepare_option(name, target, lsrr, ssrr, auto_swap):
    n = name.lower()
    if n in _STATIC_OPTIONS: return target, _STATIC_OPTIONS[n]
    if n == "lsrr":
        r = list(lsrr)
        if not r: return target, _pad4(bytes(IPOption_LSRR(routers=[])))
        if auto_swap: ip_dst, opt = target, r
        else:         ip_dst, opt = r[0], [target] + r[1:]
        return ip_dst, _pad4(bytes(IPOption_LSRR(routers=opt)))
    if n == "ssrr":
        r = list(ssrr)
        if not r: return target, _pad4(bytes(IPOption_SSRR(routers=[])))
        if auto_swap: ip_dst, opt = target, r
        else:         ip_dst, opt = r[0], [target] + r[1:]
        return ip_dst, _pad4(bytes(IPOption_SSRR(routers=opt)))
    raise ValueError(f"unknown option: {name}")


def compute_ihl(mode, opt_bytes):
    if mode == "auto": return 5 + (len(opt_bytes) + 3) // 4
    if mode == "min":  return 5
    if mode == "max":  return 15
    if isinstance(mode, int): return mode
    raise ValueError(f"IHL: {mode}")


# ═══ PAD / LENGTH MODE PARSING ═══

def parse_length_mode(mode):
    """
    Returns (pad_bytes, length_fn) where length_fn(actual_len) -> declared_len.
    pad_bytes: number of bytes to pad (0 if none).
    """
    simple_fns = {
        "actual":   lambda n: n,
        "minus4":   lambda n: max(0, n - 4),
        "plus4":    lambda n: min(65535, n + 4),
        "zero":     lambda n: 0,
        "header20": lambda n: 20,
        "max":      lambda n: 65535,
    }
    if mode in simple_fns:
        return 0, simple_fns[mode]

    m = re.match(r"^pad(\d+)_(exact|minus|plus|zero)$", mode)
    if m:
        n = int(m.group(1))
        adjust = m.group(2)
        adj_fns = {
            "exact": lambda L: L,
            "minus": lambda L: max(0, L - 10),
            "plus":  lambda L: min(65535, L + 10),
            "zero":  lambda L: 0,
        }
        return n, adj_fns[adjust]

    raise ValueError(f"Unknown length mode: {mode}")


def apply_pad(opt_bytes, pad_bytes):
    """
    Apply padding: try IP options first (up to 40 bytes total), then payload.
    Returns (final_opt_bytes, payload_pad_bytes).
    """
    if pad_bytes <= 0:
        return opt_bytes, 0
    room = 40 - len(opt_bytes)
    if room >= 4 and pad_bytes >= 4:
        to_opt = min(pad_bytes, room)
        to_opt = (to_opt // 4) * 4
        if to_opt > 0:
            return opt_bytes + b"\x01" * to_opt, pad_bytes - to_opt
    return opt_bytes, pad_bytes


def expand_length_modes(modes):
    """Expand 'mingled' into full pad suite."""
    out = []
    for m in modes:
        if m == "mingled":
            out.extend([
                "pad1_exact", "pad1_minus", "pad1_plus", "pad1_zero",
                "pad40_exact", "pad40_minus", "pad40_plus", "pad40_zero",
                "pad100_exact", "pad100_minus", "pad100_plus", "pad100_zero",
                "pad256_exact", "pad256_plus", "pad256_zero",
            ])
        else:
            out.append(m)
    return out


# ═══ TCP HANDSHAKE + RAW SEND ═══

def tcp_handshake(ip_dst, ttl, opt_final, ihl_mode, payload_pad, length_fn):
    if not GW_MAC: return None
    dport = TARGET_PORT
    sport = random.randint(20000, 60000)
    ihl = compute_ihl(ihl_mode, opt_final)
    ip_kw = dict(dst=ip_dst, ttl=ttl, options=opt_final, ihl=ihl)

    syn_ip = IP(**ip_kw) / TCP(sport=sport, dport=dport, flags='S', seq=1000,
                                window=64240, options=get_realistic_tcp_opts())
    if payload_pad > 0:
        syn_ip = syn_ip / Raw(load=b"P" * payload_pad)

    actual_len = len(syn_ip)
    syn_ip[IP].len = length_fn(actual_len)
    syn_ip[IP].ihl = ihl

    try:
        r = srp1(Ether(dst=GW_MAC) / syn_ip, iface=IFACE, timeout=TIMEOUT)
    except Exception:
        return None
    if r and r.haslayer(ICMP):
        return ("ICMP", r[IP].src if r.haslayer(IP) else "?",
                r[ICMP].type, r[ICMP].code)
    if r is None or not r.haslayer(TCP) or (r[TCP].flags & 0x12) != 0x12:
        return None

    ack_ip = IP(**ip_kw) / TCP(sport=sport, dport=dport, flags='A',
                                seq=1001, ack=r[TCP].seq + 1)
    ack_ip[IP].len = length_fn(len(ack_ip))
    sendp(Ether(dst=GW_MAC) / ack_ip, iface=IFACE, verbose=False)
    return (sport, 1001, r[TCP].seq + 1)


def send_raw(payload, state, ip_kw=None, payload_pad=0, length_fn=None):
    sport, my_seq, their_seq = state
    ip_p = dict(dst=TARGET_IP)
    if ip_kw: ip_p.update(ip_kw)
    captured = []
    def _cb(p): captured.append(p)
    sniffer = AsyncSniffer(iface=IFACE,
                           filter=f"icmp or src host {TARGET_IP}",
                           prn=_cb, store=False)
    sniffer.start(); time.sleep(0.05)

    if payload:
        full_payload = payload + (b"P" * payload_pad if payload_pad > 0 else b"")
        ip_pkt = IP(**ip_p) / TCP(sport=sport, dport=TARGET_PORT,
                                   flags='PA', seq=my_seq, ack=their_seq) / Raw(load=full_payload)
        if length_fn is not None:
            ip_pkt[IP].len = length_fn(len(ip_pkt))
        sendp(Ether(dst=GW_MAC) / ip_pkt, iface=IFACE, verbose=False)
        my_seq += len(full_payload)

    segments = {}; last_rx = 0.0; rst = fin = icmp = False; icmp_list = []
    def contig(start):
        cur = start
        while cur in segments: cur += len(segments[cur])
        return cur
    t0 = time.time()
    while time.time() - t0 < WAIT_TIME:
        time.sleep(0.05)
        while captured:
            p = captured.pop(0)
            if p.haslayer(ICMP):
                icmp = True
                icmp_list.append((p[IP].src if p.haslayer(IP) else "?",
                                  p[ICMP].type, p[ICMP].code)); continue
            if not p.haslayer(TCP) or p[TCP].dport != sport: continue
            if p[TCP].flags & 0x04: rst = True
            if p[TCP].flags & 0x01: fin = True
            if p.haslayer(Raw) and p[Raw].load:
                s = p[TCP].seq; d = bytes(p[Raw].load)
                if s not in segments:
                    segments[s] = d; last_rx = time.time()
                    ack = Ether(dst=GW_MAC) / IP(**ip_p) / TCP(
                        sport=sport, dport=TARGET_PORT, flags='A',
                        seq=my_seq, ack=contig(their_seq))
                    sendp(ack, iface=IFACE, verbose=False)
        if segments and (time.time() - last_rx) > QUIET_EXIT:
            if contig(their_seq) >= max(s + len(segments[s]) for s in segments):
                break
    sniffer.stop()
    resp = b""; cur = their_seq
    while cur in segments:
        resp += segments[cur]; cur += len(segments[cur])
    if rst and not resp:  return b"RST", icmp_list
    if fin and not resp:  return b"FIN", icmp_list
    if icmp and not resp: return b"ICMP", icmp_list
    return resp, icmp_list


# ═══ NON-TCP PROBE BUILD ═══

def build_probe(ip_dst, proto, ttl, opt_final, ihl, payload_pad, length_fn):
    pl = protocol_payload(proto, TARGET_IP)
    pkt = IP(dst=ip_dst, ttl=ttl, proto=proto,
             options=opt_final, ihl=ihl) / copy.deepcopy(pl)
    if payload_pad > 0:
        pkt = pkt / Raw(load=b"P" * payload_pad)
    actual_len = len(pkt)
    declared = length_fn(actual_len)
    pkt[IP].len = declared
    pkt[IP].ihl = ihl
    return pkt, actual_len, declared, ihl


# ═══ NORMALISERS ═══

def _norm_protocols(v):
    if v == "all": return list(range(256))
    if isinstance(v, str):
        out = []
        for t in v.replace(",", " ").split():
            if "-" in t: a, b = t.split("-", 1); out.extend(range(int(a), int(b)+1))
            else: out.append(int(t))
        return sorted(set(out))
    return sorted(set(int(x) for x in v))


def _norm_options(v):
    valid = set(_STATIC_OPTIONS.keys()) | set(_DYNAMIC_OPTION_NAMES)
    if v == "all": return sorted(valid)
    items = [t for t in v.replace(",", " ").split() if t] if isinstance(v, str) else list(v)
    for it in items:
        if it.lower() not in valid: raise ValueError(f"unknown option: {it}")
    return [it.lower() for it in items]


def _norm_lengths(v):
    simple = {"actual", "minus4", "plus4", "zero", "header20", "max"}
    def is_valid(m):
        if m in simple: return True
        if m == "mingled": return True
        return bool(re.match(r"^pad\d+_(exact|minus|plus|zero)$", m))

    if v == "all":
        return sorted(simple) + ["mingled"]

    items = [t for t in v.replace(",", " ").split() if t] if isinstance(v, str) else list(v)
    for it in items:
        if not is_valid(it): raise ValueError(f"Unknown length mode: {it}")
    return items


def _probes_count(proto):
    c = PROBES_PER_PROTOCOL
    if isinstance(c, dict):
        n = c.get(proto, c.get(str(proto), c.get("default", 1)))
    else:
        n = c
    return max(1, int(n))


def _fmt_icmp(t, c):
    m = {0: "NET_UNREACH", 1: "HOST_UNREACH", 3: "PORT_UNREACH",
         11: "TTL_EXPIRED", 12: "PARAM_PROBLEM"}
    return f"ICMP {t}/{c} {m.get(t, '')}".strip()


# ═══ MAIN ═══

def main():
    print(f"[*] {TARGET_IP}:{TARGET_PORT}  ttls={TTL_LIST}  protos={PROTOCOLS}  "
          f"opts={OPTIONS}  ihl={IHL_MODES}")
    print(f"[*] len_modes={LENGTH_MODES}")

    if SHOW_HINTS:
        print("    legend: [+] ok  [!] icmp/rst  [ ] timeout  "
              "11=ttl_expired  12=param_problem  3/x=unreachable")
        print("    pad modes: pad<N>_<exact|minus|plus|zero>  "
              "(N<=40 via IP options, N>40 via payload; mingled=all)")

    init_network()
    if not SCAPY_OK:
        print("[!] scapy failed"); return
    print(f"[*] iface={IFACE}  gw={GW_IP}  mac={GW_MAC or '?'}\n")

    protocols = _norm_protocols(PROTOCOLS)
    options = _norm_options(OPTIONS)
    ihls = [int(m) if isinstance(m, str) and m.isdigit() else m for m in IHL_MODES]
    lengths = expand_length_modes(_norm_lengths(LENGTH_MODES))

    total = responded = 0
    sent_per_proto = {p: 0 for p in protocols}

    try:
        for ttl in TTL_LIST:
            for proto in protocols:
                for opt_name in options:
                    try:
                        ip_dst, opt_bytes = prepare_option(
                            opt_name, TARGET_IP, LSRR_ROUTERS, SSRR_ROUTERS,
                            AUTO_LSRR_SWAP)
                    except Exception as exc:
                        print(f"[-] opt {opt_name}: {exc}"); continue

                    for ihl_mode in ihls:
                        for length_mode in lengths:
                            try:
                                pad_bytes, length_fn = parse_length_mode(length_mode)
                            except ValueError as exc:
                                print(f"[-] len {length_mode}: {exc}"); continue

                            opt_final, payload_pad = apply_pad(opt_bytes, pad_bytes)
                            ihl = compute_ihl(ihl_mode, opt_final)

                            count = _probes_count(proto)
                            for idx in range(1, count + 1):
                                if (MAX_TOTAL_PROBES_PER_PROTOCOL is not None and
                                        sent_per_proto[proto] >= MAX_TOTAL_PROBES_PER_PROTOCOL):
                                    break
                                total += 1
                                sent_per_proto[proto] += 1

                                pref = f"ttl={ttl} p={proto:3d} {opt_name}"
                                if ihl_mode != "auto": pref += f" ihl={ihl}"
                                pref += f" len={length_mode}"

                                if DRY_RUN:
                                    print(f"[dry] {pref}"); continue

                                if proto == 6:
                                    st = tcp_handshake(ip_dst, ttl, opt_final,
                                                        ihl_mode, payload_pad,
                                                        length_fn)
                                    if st is None:
                                        print(f"[ ] {pref} -> timeout")
                                    elif isinstance(st, tuple) and st and st[0] == "ICMP":
                                        _, src, t, c = st
                                        print(f"[!] {pref} -> {_fmt_icmp(t, c)} from {src}")
                                    else:
                                        payload = b"\x16\x03\x01\x00\x2f" + _rand_bytes(47)
                                        ip_kw = dict(dst=ip_dst, ttl=ttl,
                                                     options=opt_final, ihl=ihl)
                                        resp, il = send_raw(
                                            payload, st, ip_kw=ip_kw,
                                            payload_pad=payload_pad,
                                            length_fn=length_fn)
                                        if resp == b"RST":
                                            print(f"[!] {pref} -> TCP RST")
                                        elif resp == b"FIN":
                                            print(f"[!] {pref} -> TCP FIN")
                                        elif resp == b"ICMP":
                                            if il:
                                                src, t, c = il[-1]
                                                print(f"[!] {pref} -> {_fmt_icmp(t, c)} from {src}")
                                            else:
                                                print(f"[!] {pref} -> ICMP")
                                        elif resp:
                                            responded += 1
                                            print(f"[+] {pref} -> TCP {len(resp)}B")
                                        else:
                                            print(f"[ ] {pref} -> timeout")
                                else:
                                    try:
                                        pkt, actual_len, declared, _ = build_probe(
                                            ip_dst, proto, ttl, opt_final, ihl,
                                            payload_pad, length_fn)
                                    except Exception as exc:
                                        print(f"[-] build: {exc}"); continue

                                    pref2 = f"{pref} act={actual_len}"

                                    try:
                                        if GW_MAC:
                                            resp = srp1(Ether(dst=GW_MAC) / pkt,
                                                        iface=IFACE, timeout=TIMEOUT)
                                        else:
                                            resp = srp1(pkt, timeout=TIMEOUT,
                                                        verbose=0, iface=IFACE)
                                    except Exception as exc:
                                        print(f"[-] send: {exc}"); continue

                                    if resp is None:
                                        print(f"[ ] {pref2} -> timeout")
                                    elif resp.haslayer(ICMP):
                                        responded += 1
                                        src = resp[IP].src if resp.haslayer(IP) else "?"
                                        t, c = resp[ICMP].type, resp[ICMP].code
                                        print(f"[!] {pref2} -> {_fmt_icmp(t, c)} from {src}")
                                    elif resp.haslayer(TCP):
                                        responded += 1
                                        print(f"[+] {pref2} -> TCP flags={resp[TCP].flags}")
                                    elif resp.haslayer(UDP):
                                        responded += 1
                                        print(f"[+] {pref2} -> UDP")
                                    else:
                                        responded += 1
                                        print(f"[+] {pref2} -> {resp.summary().split()[0]}")

                                    if DELAY > 0: time.sleep(DELAY)

    except KeyboardInterrupt:
        print("\n[!] interrupted")

    print(f"\n[*] sent={total}  resp={responded}  per_proto={sent_per_proto}")


if __name__ == "__main__":
    main()

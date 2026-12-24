#!/usr/bin/env python3
"""
ip_mismatch_scan.py — IP-options mismatch + tunneling-protocol scanner

IPv4 IP-options (LSRR/SSRR + all 26 IANA option types) + IHL + IP-total-length
mismatch scanner, extended with tunneling protocols:

    ipinip (4), etherip (97), gre (47), l2tp (115),
    ipsec (50) / ipsec_ah (51),
    vxlan (UDP 4789), gtp (UDP 2152), geneve (UDP 6081), fou/gue (UDP FOU_PORT),
    mpls (proto 137, RFC 4023),
    mpls_gre (proto 47, GRE proto type 0x8847),
    mpls_udp (proto 17, UDP dst port 6635, RFC 7510)

Features:
  * Inner IP addresses support: single IP | CIDR | list | tuple
  * Inner TTLs are ARRAYS per tunnel family (iterated independently)
  * TTL_MATRIX_MODE controls how outer TTL_LIST × inner *_INNER_TTLS combine
  * THREADS accepts int (global pool) OR dict (per-protocol pool)
  * Separate INNER_OPTIONS section
  * ICMP Quoted Proto: identifies which outer IP proto triggered each ICMP
  * Startup preview: TTL matrix + threads matrix + optional full dump
  * HTML "TTL Matrix" tab + "Destination Reachability" tab
  * _sr1_tunnel(): captures router ICMP 3/11/12 replies
  * TTL_LIST accepts: [1,2,3,4] | "1,2,3,4" | "1-10,32,64,128,255" | 64
    | [1, "2-5", 8, "128-130"]
  * PROTOCOLS accepts: [1] | "1,6,17" | ["ipinip","mpls","mpls_gre","mpls_udp"]
"""

import copy, csv, ipaddress, itertools, json, os, platform, random, re
import struct, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed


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
        IP, TCP, UDP, ICMP, Raw, Ether, srp1, send, sendp, conf,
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


# ═══════════════════════════════════════════════════════════════════════════
#  1. SCAN BASICS
# ═══════════════════════════════════════════════════════════════════════════

# VALID: IPv4 string, CIDR, or list/tuple of either
# EXAMPLE: "192.31.242.45" or "192.31.242.0/24" or ["1.2.3.4","10.0.0.0/30"]
# EFFECT: dest IP(s) of every probe — subnet expands per-IP
# PITFALL: private IP may not route; CIDR capped by MAX_TARGET_HOSTS
TARGET_IP        = "192.31.242.65"

# VALID: 1-65535 | EFFECT: TCP dport for proto 6 | PITFALL: closed -> RST / ICMP 3/3
TARGET_PORT      = 443

# VALID: list int, comma string, or range string — values 0-255 (IPv4 8-bit TTL)
# EXAMPLE: [1,2,3,4] or "1,2,3,4" or "1-10,32,64,128,255" or "1-8,64" or 64
# EFFECT:  one probe set per TTL; hop replies via ICMP 11/0
# PITFALL: TTL=1 only hits gateway; higher TTL needed for far hops; max 255
TTL_LIST         = "1-10"

# VALID: "all" | list of ints | comma string | list mixing ints and named aliases
# ALIASES: ipinip(4) mpls(137) mpls_gre(3001) mpls_udp(3002)
#          etherip(97) gre(47) l2tp(115) ipsec(50) ipsec_ah(51)
#          vxlan(4789) gtp(2152) geneve(6081) fou/gue(7001)
# EXAMPLE: [1] | "1,6,17" | ["ipinip","mpls"] | ["mpls_gre","mpls_udp"]
# EFFECT:  auto L4 payload per proto; named aliases route to tunnel builders
# PITFALL: "all" = slow; UDP tunnels use pseudo-proto IDs
PROTOCOLS        = [1]

# VALID: auto | one_by_one | combined
# EFFECT: non-cross-product expansion of router sets
# PITFALL: combined rejects CIDR
ROUTER_MODE      = "auto"

# VALID: int >=1 | EFFECT: cap hosts per router CIDR | PITFALL: too high on /8 = slow
MAX_ROUTER_HOSTS = 100000

# VALID: int >=1 | EFFECT: cap hosts per target CIDR | PITFALL: too high on /16 = slow
MAX_TARGET_HOSTS = 100000

# VALID: int >=1 | EFFECT: cap hosts per inner IP CIDR | PITFALL: too high on /8 = slow
MAX_INNER_HOSTS  = 100000

# VALID: "cross" | "outer_only"
# EXAMPLE: "cross"      -> tunnel probes iterate outer_ttl × inner_ttl (full matrix)
#          "outer_only" -> tunnel probes use outer TTL only; inner TTL collapsed
# EFFECT:  how TTL_LIST and tunnel *_INNER_TTLS combine for TUNNEL protocols
#          (non-tunnel protocols always use outer TTL only)
# PITFALL: "cross" multiplies probes = |TTL_LIST| × |inner_ttls| × |opts| × |src| × |dst|
TTL_MATRIX_MODE  = "cross"

# VALID: True/False | EFFECT: print TTL matrix preview (grouped per outer_ttl) at startup
PRINT_TTL_MATRIX = True

# VALID: True/False
# EFFECT: if True, dump the FULL TTL matrix (every pair) at startup.
#         Leave False for large matrices — the grouped summary is usually enough.
# PITFALL: a 20×20 matrix = 400 lines
PRINT_TTL_MATRIX_FULL = False

# VALID: True/False | EFFECT: print threads matrix at startup (per proto threads + matrix size)
PRINT_THREADS_MATRIX = True


# ═══════════════════════════════════════════════════════════════════════════
#  2. OUTER IPv4 OPTIONS  (apply to OUTER IP header of every probe)
# ═══════════════════════════════════════════════════════════════════════════

# VALID: list of option names or "all":
#   IP-address dynamic: lsrr, ssrr, rr, ts_ip, tr, eip, sdb, ump, cipso
#   Padding:            none, nop, eol, eool
#   Measurement:        ts (68, timestamps only — flag=0), zsu (10)
#   Active prod:        ra (148 Router Alert)
#   Security:           sec (130), esec (133)
#   Flow:               finn (205), imitd (144), qs (25)
#   Experimental:       exp30, exp94, exp158, exp222
#   Deprecated:         sid, mtup, mtur, visa, encode, addext, dps
#   Unassigned:         unassigned150
#   Malformed:          malformed, unknown
OPTIONS          = ["lsrr"]

# VALID: auto|min|max|int 5..15 | EFFECT: header length | PITFALL: min/max with options = mismatch
IHL_MODES        = ["auto"]

# VALID: actual|minus4|plus4|zero|header20|max|pad<N>_exact/minus/plus/zero|mingled
LENGTH_MODES     = ["pad500_zero"]

# VALID: True/False | EFFECT: False keeps wire dst=TARGET_IP | PITFALL: True swaps dst
AUTO_LSRR_SWAP   = False

# VALID: tuple/list IPv4 or CIDR | EFFECT: LSRR (131) router list | PITFALL: CIDR expands per ROUTER_MODE
LSRR_ROUTERS     = ("62.115.124.0/24",)

# VALID: tuple/list IPv4 or CIDR | EFFECT: SSRR (137) router list | PITFALL: must match adjacency
SSRR_ROUTERS     = ("10.0.0.1", "10.0.0.2")

# VALID: tuple of IPv4 strings, max 9 slots | EFFECT: RR (7) Record Route initial slots
RR_ADDRESSES     = ("0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0",
                    "0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0")

# VALID: tuple of IPv4 strings, max 4 slots | EFFECT: TS (68) flag=3 prespecified IP slots
TS_IP_ADDRESSES  = ("192.168.1.1", "192.168.1.2")

# VALID: single IPv4 string | EFFECT: TR (82, RFC 1393) Traceroute originator IP
TR_ORIGINATOR_IP = "192.168.1.1"

# VALID: IPv4-format string | EFFECT: EIP (145, RFC 1385) address field | PITFALL: routers reject -> ICMP 12
EIP_EXTENDED_IP  = "0.0.0.0"

# VALID: True/False | EFFECT: True = partial (2-byte) EIP, False = full (4-byte) EIP
EIP_PARTIAL      = False

# VALID: tuple of IPv4 strings, max 9 | EFFECT: SDB (149) Selective Directed Broadcast destinations
SDB_ADDRESSES    = ("10.0.0.1", "10.0.0.2")

# VALID: single IPv4 string | EFFECT: UMP (152) Upstream Multicast Packet upstream neighbor
UMP_UPSTREAM_IP  = "10.0.0.1"

# VALID: tuple of IPv4 strings, max 7 | EFFECT: CIPSO (134) tag 5 (Routing) gateway IPs
CIPSO_GATEWAYS   = ("10.0.0.1", "10.0.0.2")


# ═══════════════════════════════════════════════════════════════════════════
#  3. TUNNELING PROTOCOLS
#
#  Add aliases to PROTOCOLS:
#    ipinip, mpls, mpls_gre, mpls_udp, etherip, gre, l2tp,
#    ipsec, ipsec_ah, vxlan, gtp, geneve, fou, gue
#
#  *_INNER_SRC / *_INNER_DST accept: single IP | CIDR | list | tuple
#  *_INNER_TTLS are ARRAYS — each value is a separate inner TTL.
# ═══════════════════════════════════════════════════════════════════════════

# ─── IP-in-IP (proto 4, RFC 2003) ───

# VALID: IPv4 string, CIDR, or list/tuple of either
# EXAMPLE: "10.0.0.1" | "10.0.0.0/30" | ("10.0.0.1","10.0.0.2")
# EFFECT: inner IP src(s); CIDR expands per-IP (capped by MAX_INNER_HOSTS)
# PITFALL: private may not route; too-wide CIDR is slow
IPINIP_INNER_SRC     = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple of either, or None
# EXAMPLE: None | "10.0.0.2" | "10.0.0.0/30"
# EFFECT: inner IP dst(s); None -> use target_ip
# PITFALL: CIDR expands per-IP
IPINIP_INNER_DST     = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try | PITFALL: 0 dies at sender
IPINIP_INNER_TTLS    = [64]

# VALID: 0-255 | EFFECT: inner IP proto | PITFALL: 4 = nested IP-in-IP (depth-limited)
IPINIP_INNER_PROTO   = 6

# ─── MPLS-in-IP (IP proto 137, RFC 4023) ───
# Wire format:  IP(proto=137) / [MPLS label stack] / IP(inner)

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
MPLS_INNER_SRC       = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
MPLS_INNER_DST       = None

# VALID: list of ints 0..2^20-1 | EFFECT: MPLS label stack | PITFALL: bottom-of-stack auto-set
MPLS_LABELS          = [100]

# VALID: 0-7 | EFFECT: MPLS traffic class (3-bit) | PITFALL: ignored by most routers
MPLS_TC              = 0

# VALID: 0-255 | EFFECT: MPLS label TTL (8-bit) | PITFALL: 0 dies at first hop
MPLS_LABEL_TTL       = 64

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try | PITFALL: 0 dies at sender
MPLS_INNER_TTLS      = [64]

# VALID: 0-255 | EFFECT: inner IP proto after MPLS stack | PITFALL: 4=IP-in-IP, 6=TCP
MPLS_INNER_PROTO     = 4

# ─── MPLS-over-GRE (IP proto 47, GRE proto type 0x8847) ───
# Wire format:  IP(proto=47) / GRE(proto_type=0x8847) / [MPLS label stack] / IP(inner)
# GRE Protocol Type 0x8847 = MPLS unicast; 0x8848 = MPLS multicast

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
MPLS_GRE_INNER_SRC     = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
MPLS_GRE_INNER_DST     = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try | PITFALL: 0 dies at sender
MPLS_GRE_INNER_TTLS    = [64]

# VALID: 0-255 | EFFECT: inner IP proto after MPLS stack | PITFALL: 4=IP-in-IP, 6=TCP
MPLS_GRE_INNER_PROTO   = 4

# VALID: 32-bit int or None | EFFECT: GRE Key field | PITFALL: None = omit Key field
MPLS_GRE_KEY           = 0x00000001

# VALID: 32-bit int or None | EFFECT: GRE Sequence field | PITFALL: None = omit Seq field
MPLS_GRE_SEQ           = None

# VALID: list of ints 0..2^20-1 | EFFECT: MPLS label stack for MPLS-over-GRE
MPLS_GRE_LABELS        = [100]

# VALID: 0-7 | EFFECT: MPLS traffic class (3-bit)
MPLS_GRE_TC            = 0

# VALID: 0-255 | EFFECT: MPLS label TTL (8-bit) | PITFALL: 0 dies at first hop
MPLS_GRE_LABEL_TTL     = 64

# ─── MPLS-over-UDP (IP proto 17, UDP dst port 6635, RFC 7510) ───
# Wire format:  IP(proto=17) / UDP(dport=6635) / [MPLS label stack] / IP(inner)

# VALID: 1-65535 | EFFECT: UDP destination port | PITFALL: 6635 = RFC 7510 default
MPLS_UDP_PORT          = 6635

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
MPLS_UDP_INNER_SRC     = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
MPLS_UDP_INNER_DST     = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try | PITFALL: 0 dies at sender
MPLS_UDP_INNER_TTLS    = [64]

# VALID: 0-255 | EFFECT: inner IP proto after MPLS stack | PITFALL: 4=IP-in-IP, 6=TCP
MPLS_UDP_INNER_PROTO   = 4

# VALID: list of ints 0..2^20-1 | EFFECT: MPLS label stack for MPLS-over-UDP
MPLS_UDP_LABELS        = [100]

# VALID: 0-7 | EFFECT: MPLS traffic class (3-bit)
MPLS_UDP_TC            = 0

# VALID: 0-255 | EFFECT: MPLS label TTL (8-bit) | PITFALL: 0 dies at first hop
MPLS_UDP_LABEL_TTL     = 64

# ─── EtherIP (proto 97, RFC 3378) ───

# VALID: MAC address string | EFFECT: inner Ethernet src MAC
ETHERIP_INNER_SRC_MAC   = "00:11:22:33:44:55"

# VALID: MAC address string | EFFECT: inner Ethernet dst MAC
ETHERIP_INNER_DST_MAC   = "66:77:88:99:aa:bb"

# VALID: 0x0000-0xFFFF | EFFECT: inner EtherType | PITFALL: 0x0800=IPv4
ETHERIP_INNER_ETHERTYPE = 0x0800

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
ETHERIP_INNER_IP_SRC    = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
ETHERIP_INNER_IP_DST    = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
ETHERIP_INNER_IP_TTLS   = [64]

# VALID: 0-255 | EFFECT: inner IP proto (6=TCP, 17=UDP, 4=IP-in-IP)
ETHERIP_INNER_IP_PROTO  = 6

# ─── GRE (proto 47, RFC 2784 / 2890, GRE proto type 0x0800 IPv4) ───

# VALID: 32-bit int or None | EFFECT: GRE Key field | PITFALL: None = omit Key field
GRE_KEY         = 0x00000001

# VALID: 32-bit int or None | EFFECT: GRE Sequence field | PITFALL: None = omit Seq field
GRE_SEQ         = None

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
GRE_INNER_SRC   = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
GRE_INNER_DST   = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
GRE_INNER_TTLS  = [64]

# VALID: 0-255 | EFFECT: inner IP proto | PITFALL: 4=IP-in-IP, 6=TCP, 17=UDP
GRE_INNER_PROTO = 6

# ─── VXLAN (UDP 4789, RFC 7348) ───

# VALID: 0..2^24-1 | EFFECT: VXLAN Network Identifier | PITFALL: 24-bit
VXLAN_VNI              = 100

# VALID: MAC address string | EFFECT: inner Ethernet src MAC
VXLAN_INNER_SRC_MAC    = "00:11:22:33:44:55"

# VALID: MAC address string | EFFECT: inner Ethernet dst MAC
VXLAN_INNER_DST_MAC    = "66:77:88:99:aa:bb"

# VALID: 0x0000-0xFFFF | EFFECT: inner EtherType | PITFALL: 0x0800=IPv4
VXLAN_INNER_ETHERTYPE  = 0x0800

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
VXLAN_INNER_IP_SRC     = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
VXLAN_INNER_IP_DST     = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
VXLAN_INNER_IP_TTLS    = [64]

# VALID: 0-255 | EFFECT: inner IP proto (6=TCP)
VXLAN_INNER_IP_PROTO   = 6

# ─── GTP-U (UDP 2152, 3GPP TS 29.281) ───

# VALID: 32-bit int | EFFECT: Tunnel Endpoint ID | PITFALL: 0 = default TEID
GTP_TEID        = 0x00000001

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
GTP_INNER_SRC   = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
GTP_INNER_DST   = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
GTP_INNER_TTLS  = [64]

# VALID: 0-255 | EFFECT: inner IP proto | PITFALL: 6=TCP, 17=UDP
GTP_INNER_PROTO = 6

# ─── L2TPv3 (proto 115, RFC 3931) ───

# VALID: 32-bit int | EFFECT: Session ID | PITFALL: 0 = control connection
L2TP_SESSION_ID  = 0x00000001

# VALID: None or hex string (4/8 bytes) | EFFECT: Cookie field | PITFALL: "01020304" = 4 bytes
L2TP_COOKIE      = None

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
L2TP_INNER_SRC   = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
L2TP_INNER_DST   = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
L2TP_INNER_TTLS  = [64]

# VALID: 0-255 | EFFECT: inner IP proto | PITFALL: 6=TCP
L2TP_INNER_PROTO = 6

# ─── IPsec ESP (proto 50) / AH (proto 51) — no visible inner IP ───

# VALID: 32-bit int | EFFECT: Security Parameters Index
IPSEC_SPI         = 0x00001001

# VALID: 32-bit int | EFFECT: Sequence number
IPSEC_SEQ         = 1

# VALID: IPv4 string | EFFECT: inner IP src
IPSEC_INNER_SRC   = "10.0.0.1"

# VALID: IPv4 string or None | EFFECT: inner IP dst
IPSEC_INNER_DST   = None

# VALID: 0-255 | EFFECT: inner IP proto
IPSEC_INNER_PROTO = 6

# ─── Geneve (UDP 6081, RFC 8926) ───

# VALID: 0..2^24-1 | EFFECT: Geneve VNI
GENEVE_VNI              = 100

# VALID: 0x0000-0xFFFF | EFFECT: inner protocol | PITFALL: 0x6558=Ethernet, 0x0800=IPv4
GENEVE_PROTO            = 0x6558

# VALID: MAC address string | EFFECT: inner Ethernet src MAC
GENEVE_INNER_SRC_MAC    = "00:11:22:33:44:55"

# VALID: MAC address string | EFFECT: inner Ethernet dst MAC
GENEVE_INNER_DST_MAC    = "66:77:88:99:aa:bb"

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
GENEVE_INNER_IP_SRC     = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
GENEVE_INNER_IP_DST     = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
GENEVE_INNER_IP_TTLS    = [64]

# VALID: 0-255 | EFFECT: inner IP proto
GENEVE_INNER_IP_PROTO   = 6

# ─── FOU / GUE (UDP FOU_PORT, RFC 6951) ───

# VALID: 1-65535 | EFFECT: UDP destination port
FOU_PORT        = 5555

# VALID: "fou" | "gue" | EFFECT: encapsulation style
FOU_ENCAP       = "fou"

# VALID: IPv4 string, CIDR, list/tuple | EFFECT: inner IP src(s)
FOU_INNER_SRC   = "10.0.0.1"

# VALID: IPv4 string, CIDR, list/tuple, or None | EFFECT: inner IP dst(s)
FOU_INNER_DST   = None

# VALID: list of int 0-255 | EFFECT: inner IP TTLs to try
FOU_INNER_TTLS  = [64]

# VALID: 0-255 | EFFECT: inner IP proto
FOU_INNER_PROTO = 6


# ═══════════════════════════════════════════════════════════════════════════
#  4. INNER IP OPTIONS  (for tunnel inner IP — COMPLETELY SEPARATE from outer)
# ═══════════════════════════════════════════════════════════════════════════

# VALID: list of option names | empty list [] or ["none"] = plain inner IP
# EXAMPLE: [] -> no inner options (plain inner IP)
#          ["lsrr"] -> inner IP carries LSRR option (uses INNER_LSRR_ROUTERS)
#          ["lsrr", "rr"] -> inner IP carries both (concatenated)
# PITFALL: option bytes capped at 40 bytes and 4-byte aligned; IHL auto-recomputed (5..15)
INNER_OPTIONS = []

# VALID: tuple/list IPv4 | EFFECT: inner LSRR (131) router list
# EXAMPLE: ("10.0.0.1", "192.168.99.2")
# PITFALL: for a proper LSRR route, the LAST entry should be the inner IP dst
INNER_LSRR_ROUTERS     = ("10.0.0.1", "10.0.0.2")

# VALID: tuple/list IPv4 | EFFECT: inner SSRR (137) router list
INNER_SSRR_ROUTERS     = ("10.0.0.1", "10.0.0.2")

# VALID: tuple of IPv4 strings, max 9 slots | EFFECT: inner RR (7) initial slots
INNER_RR_ADDRESSES     = ("0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0",
                          "0.0.0.0","0.0.0.0","0.0.0.0","0.0.0.0")

# VALID: tuple of IPv4 strings, max 4 slots | EFFECT: inner TS (68) flag=3 slots
INNER_TS_IP_ADDRESSES  = ("192.168.1.1", "192.168.1.2")

# VALID: single IPv4 string | EFFECT: inner TR (82) originator IP
INNER_TR_ORIGINATOR_IP = "192.168.1.1"

# VALID: IPv4-format string | EFFECT: inner EIP (145) address field
INNER_EIP_EXTENDED_IP  = "0.0.0.0"

# VALID: True/False | EFFECT: True = partial (2-byte) EIP
INNER_EIP_PARTIAL      = False

# VALID: tuple of IPv4 strings, max 9 | EFFECT: inner SDB (149) destinations
INNER_SDB_ADDRESSES    = ("10.0.0.1", "10.0.0.2")

# VALID: single IPv4 string | EFFECT: inner UMP (152) upstream neighbor
INNER_UMP_UPSTREAM_IP  = "10.0.0.1"

# VALID: tuple of IPv4 strings, max 7 | EFFECT: inner CIPSO (134) tag 5 gateway IPs
INNER_CIPSO_GATEWAYS   = ("10.0.0.1", "10.0.0.2")


# ═══════════════════════════════════════════════════════════════════════════
#  5. PROBE BEHAVIOUR
# ═══════════════════════════════════════════════════════════════════════════

# VALID: int>=1 or dict | EFFECT: probes per proto combo
PROBES_PER_PROTOCOL = 1

# VALID: None or int | EFFECT: hard cap per proto
MAX_TOTAL_PROBES_PER_PROTOCOL = None

# VALID: True/False | EFFECT: realistic SYN options
AUTO_TCP_OPTIONS = True

# VALID: float sec | EFFECT: sleep between probes
DELAY            = 0.0

# VALID: None or iface name | EFFECT: send/sniff interface
IFACE            = None

# VALID: True/False | EFFECT: print only
DRY_RUN          = False

# VALID: True/False | EFFECT: show legend line
SHOW_HINTS       = True


# ═══════════════════════════════════════════════════════════════════════════
#  6. SPEED / RELIABILITY
# ═══════════════════════════════════════════════════════════════════════════

# VALID: int>=1 or dict
# EXAMPLE:
#   50                                                 (global pool: 50 workers)
#   {"default": 20}                                    (per-proto: 20 for all)
#   {"default": 20, "ipinip": 10, "mpls": 15}          (per-proto override by alias)
#   {"default": 10, 6: 30, 137: 5, "mpls_gre": 5}      (mix alias + proto numbers)
# EFFECT:
#   int  -> single global ThreadPoolExecutor(max_workers=N)
#           one worker unit per (target, option, router_set)
#   dict -> one ThreadPoolExecutor per protocol, each with its own worker count
#           one worker unit per (target, option, router_set, proto)
#           lookup order: exact proto # → alias name → "default"
# PITFALL: with dict, TOTAL concurrent workers = sum of all per-proto counts.
#          Example: {"ipinip": 50, "mpls": 50, "gre": 50} = 150 concurrent probes.
#          Keep per-proto counts moderate to avoid NIC / pcap buffer drops.
# PITFALL: switching between int and dict changes the checkpoint unit key
#          (dict mode appends '|p<proto>') — old checkpoints won't resume cleanly.
THREADS = 50

# VALID: float sec | EFFECT: per-probe reply wait
TIMEOUT = 1.0

# VALID: float sec | EFFECT: raw TCP capture window
WAIT_TIME = 1.5

# VALID: float sec | EFFECT: early capture exit
QUIET_EXIT = 0.5

# VALID: int>=0 (0=off) | EFFECT: skip target after N silent probes
# EXAMPLE: 0 -> disabled (DEFAULT): never give up on timeouts; required for TTL matrix scans
#          4 -> stop after 4 consecutive timeouts (NOT recommended with TTL matrices)
# PITFALL: with LENGTH_MODES like pad500_zero, routers silently drop malformed IP.len=0
#          packets -> timeouts are EXPECTED. If >0 the matrix aborts early.
MAX_CONSECUTIVE_TIMEOUTS = 0


# ═══════════════════════════════════════════════════════════════════════════
#  7. CROSS-PRODUCT MULTI-HOP
# ═══════════════════════════════════════════════════════════════════════════

# VALID: True/False | EFFECT: cross-product multi-hop paths
CROSS_PRODUCT_MULTI_HOP = True

# VALID: int>=1 or None | EFFECT: cap total cross-product paths
MAX_CROSS_PRODUCT_PATHS = 100000


# ═══════════════════════════════════════════════════════════════════════════
#  8. CHECKPOINT / RESUME
# ═══════════════════════════════════════════════════════════════════════════

# VALID: True/False | EFFECT: load checkpoint and skip completed units
RESUME_SCAN = True

# VALID: int>=1 | EFFECT: save every N completed units
CHECKPOINT_EVERY = 10

# VALID: True/False | EFFECT: delete checkpoint on clean finish
CHECKPOINT_DELETE_ON_FINISH = True


# ═══════════════════════════════════════════════════════════════════════════
#  9. OUTPUT DIRECTORY & FILE HANDLING
# ═══════════════════════════════════════════════════════════════════════════

# VALID: path string | EFFECT: base directory for all scan outputs
OUTPUT_DIR              = "scan_outputs"

# VALID: "none" | "timestamp" | "target" | "type" | "type_timestamp"
OUTPUT_ORGANIZE         = "timestamp"

# VALID: "new" | "overwrite" | "append"
OUTPUT_MODE_HTML        = "overwrite"
OUTPUT_MODE_JSON        = "overwrite"
OUTPUT_MODE_CSV         = "append"

# VALID: filenames (no path)
HTML_REPORT_FILENAME    = "scan_report.html"
JSON_REPORT_FILENAME    = "scan_results.json"
CSV_REPORT_FILENAME     = "scan_results.csv"

# Checkpoint at FIXED path
CHECKPOINT_PATH         = "scan_outputs/scan_checkpoint.json"

# VALID: True/False | EFFECT: print extra sorted console list views
PRINT_SORTED_LISTS      = True


# ═══════════════════ PROTOCOL ALIASES ═══════════════════

_PROTOCOL_ALIASES = {
    "ipinip": 4, "ip-in-ip": 4, "ip_in_ip": 4,
    "mpls": 137, "mpls-in-ip": 137, "mpls_in_ip": 137,
    "mpls_gre": 3001, "mpls-over-gre": 3001, "mpls_over_gre": 3001,
    "mpls_udp": 3002, "mpls-over-udp": 3002, "mpls_over_udp": 3002,
    "etherip": 97, "ether-ip": 97,
    "gre": 47,
    "l2tp": 115, "l2tpv3": 115,
    "ipsec": 50, "ipsec_esp": 50, "esp": 50,
    "ipsec_ah": 51, "ah": 51,
    "vxlan": 4789,
    "gtp": 2152, "gtp-u": 2152, "gtp_u": 2152,
    "geneve": 6081,
    "fou": 7001, "gue": 7001, "fou-gue": 7001,
}

_PROTO_FRIENDLY = {
    0: "hopopt", 1: "icmp", 2: "igmp", 4: "ipinip", 6: "tcp", 17: "udp",
    41: "ipv6", 47: "gre", 50: "esp", 51: "ah", 58: "icmpv6",
    59: "no_next", 89: "ospf", 97: "etherip", 103: "pim", 112: "vrrp",
    115: "l2tp", 132: "sctp", 136: "udplite", 137: "mpls",
    2152: "gtp", 3001: "mpls_gre", 3002: "mpls_udp",
    4789: "vxlan", 6081: "geneve", 7001: "fou_gue",
    255: "reserved",
}

_UDP_TUNNEL_PSEUDO_PROTOS = {4789, 2152, 6081, 7001, 3002}

_PSEUDO_OUTER_PROTO = {
    4789: 17, 2152: 17, 6081: 17, 7001: 17,
    3001: 47, 3002: 17,
}

_TUNNEL_PROTOS_WITH_INNER = {
    4, 137, 97, 47, 115, 2152, 4789, 6081, 7001, 3001, 3002,
}

SCAPY_OK = False
GW_MAC = None
GW_IP = None

_PRINT_LOCK = threading.Lock()
_TCP_OPT_LOCK = threading.Lock()
_TCP_OPTIONS_MODE = None
_TCP_NOP_VALUE = None

_SPORT_LOCK = threading.Lock()
_SPORT_HISTORY = []
_SPORT_HISTORY_SIZE = 200

_RECORD_LOCK = threading.Lock()
RESULTS_LOG = []

_PAYLOAD_TLS = threading.local()
_PAYLOAD_DEPTH_MAX = 4
_INNER_CTX_TLS = threading.local()

# Normalized THREADS config (int or {int_proto: count, "default": count})
_THREADS_CFG = None


def _norm_threads_config(v):
    """Normalize THREADS to either int or dict {int_proto: count, 'default': count}."""
    if isinstance(v, int):
        return max(1, int(v))
    if isinstance(v, dict):
        out = {}
        for k, cnt in v.items():
            try:
                cnt = max(1, int(cnt))
            except (ValueError, TypeError):
                continue
            ks = str(k).strip().lower()
            if ks == "default":
                out["default"] = cnt
            elif ks in _PROTOCOL_ALIASES:
                out[_PROTOCOL_ALIASES[ks]] = cnt
            else:
                try:
                    out[int(ks)] = cnt
                except (ValueError, TypeError):
                    print(f"[!] THREADS: bad key '{k}' -> skipping")
        if not out:
            return max(1, int(v.get("default", 50)) if isinstance(v.get("default"), int) else 50)
        return out
    try:
        return max(1, int(v))
    except (ValueError, TypeError):
        return 50


def _get_threads_config():
    global _THREADS_CFG
    if _THREADS_CFG is None:
        _THREADS_CFG = _norm_threads_config(THREADS)
    return _THREADS_CFG


def _is_per_proto_threads():
    return isinstance(_get_threads_config(), dict)


def _get_threads_for_proto(proto):
    cfg = _get_threads_config()
    if isinstance(cfg, int):
        return cfg
    if proto in cfg:
        return cfg[proto]
    if "default" in cfg:
        return cfg["default"]
    return 50


def _total_concurrent_workers(protocols):
    cfg = _get_threads_config()
    if isinstance(cfg, int):
        return cfg
    total = 0
    for p in protocols:
        total += _get_threads_for_proto(p)
    return total


def _payload_depth():
    return getattr(_PAYLOAD_TLS, "depth", 0)


def _payload_push():
    _PAYLOAD_TLS.depth = _payload_depth() + 1


def _payload_pop():
    _PAYLOAD_TLS.depth = max(0, _payload_depth() - 1)


def _set_inner_context(ttl, opt_bytes, src=None, dst=None):
    _INNER_CTX_TLS.ttl = ttl
    _INNER_CTX_TLS.opt_bytes = opt_bytes or b""
    _INNER_CTX_TLS.src = src
    _INNER_CTX_TLS.dst = dst


def _consume_inner_context():
    ttl = getattr(_INNER_CTX_TLS, "ttl", None)
    opt_bytes = getattr(_INNER_CTX_TLS, "opt_bytes", b"")
    src = getattr(_INNER_CTX_TLS, "src", None)
    dst = getattr(_INNER_CTX_TLS, "dst", None)
    _INNER_CTX_TLS.ttl = None
    _INNER_CTX_TLS.opt_bytes = b""
    _INNER_CTX_TLS.src = None
    _INNER_CTX_TLS.dst = None
    return ttl, opt_bytes, src, dst


def _clear_inner_context():
    _INNER_CTX_TLS.ttl = None
    _INNER_CTX_TLS.opt_bytes = b""
    _INNER_CTX_TLS.src = None
    _INNER_CTX_TLS.dst = None


def _resolve_single_ip(val):
    if val is None:
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        if "/" in s:
            return str(ipaddress.ip_network(s, strict=False).network_address)
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def _proto_friendly(proto):
    if proto is None:
        return ""
    try:
        return _PROTO_FRIENDLY.get(int(proto), str(int(proto)))
    except (ValueError, TypeError):
        return str(proto)


def _make_inner_ip(src_default, dst_default, proto):
    ttl, opt_bytes, ctx_src, ctx_dst = _consume_inner_context()
    if ttl is None:
        ttl = 64

    src = ctx_src if ctx_src else _resolve_single_ip(src_default)
    dst = ctx_dst if ctx_dst else _resolve_single_ip(dst_default)
    if not src:
        src = "10.0.0.1"
    if not dst:
        dst = src

    kw = dict(src=src, dst=dst, ttl=ttl, proto=proto)
    if opt_bytes:
        if len(opt_bytes) > 40:
            opt_bytes = opt_bytes[:40]
        pad = (4 - len(opt_bytes) % 4) % 4
        if pad:
            opt_bytes = opt_bytes + b"\x01" * pad
        ihl_val = 5 + (len(opt_bytes) // 4)
        if ihl_val <= 15:
            kw["options"] = opt_bytes
            kw["ihl"] = ihl_val
    return IP(**kw)


def _record(entry):
    entry.setdefault("ts", time.time())
    with _RECORD_LOCK:
        RESULTS_LOG.append(entry)


def _snapshot_results_log():
    with _RECORD_LOCK:
        return list(RESULTS_LOG)


_CHECKPOINT_LOCK = threading.Lock()


def _unit_key(target_ip, opt_name, router_set, proto=None):
    """
    Unique worker-unit key.
      proto=None -> legacy format (used when THREADS is a single int)
      proto=int  -> per-proto format '|p<proto>' (used when THREADS is a dict)
    """
    base = f"{target_ip}|{opt_name}|{','.join(router_set)}"
    if proto is not None:
        return f"{base}|p{proto}"
    return base


def load_checkpoint(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        print(f"[!] checkpoint read failed, ignoring: {exc}")
        return None


def save_checkpoint(path, completed_units, all_results):
    if not path:
        return
    with _CHECKPOINT_LOCK:
        try:
            d = os.path.dirname(path)
            if d:
                os.makedirs(d, exist_ok=True)
            tmp = path + ".tmp"
            payload = {
                "completed_units": sorted(completed_units),
                "all_results": all_results,
                "results_log": _snapshot_results_log(),
                "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f, default=str)
            os.replace(tmp, path)
        except Exception as exc:
            _out(f"[!] checkpoint save failed: {exc}")


def _out(msg):
    with _PRINT_LOCK:
        print(msg, flush=True)


def _next_unique_sport():
    with _SPORT_LOCK:
        for _ in range(500):
            s = random.randint(20000, 60000)
            if s not in _SPORT_HISTORY:
                _SPORT_HISTORY.append(s)
                if len(_SPORT_HISTORY) > _SPORT_HISTORY_SIZE:
                    _SPORT_HISTORY.pop(0)
                return s
        return random.randint(20000, 60000)


# ═══════════════════ OUTPUT PATH RESOLUTION ═══════════════════

def _resolve_one_path(subdir, filename, mode):
    if subdir and subdir != ".":
        os.makedirs(subdir, exist_ok=True)
    p = os.path.join(subdir, filename) if subdir != "." else filename
    if mode in ("overwrite", "append"):
        return p
    if not os.path.exists(p):
        return p
    stem, ext = os.path.splitext(p)
    n = 2
    while os.path.exists(f"{stem}_{n}{ext}"):
        n += 1
    return f"{stem}_{n}{ext}"


def _resolve_output_paths(target_ips):
    organize = OUTPUT_ORGANIZE
    base = OUTPUT_DIR
    timestamp = time.strftime("%Y%m%d_%H%M%S")

    def type_sub(typ):
        if organize == "type":
            return os.path.join(base, typ)
        if organize == "type_timestamp":
            return os.path.join(base, typ, timestamp)
        if organize == "timestamp":
            return os.path.join(base, timestamp)
        if organize == "target":
            tag = target_ips[0].replace(".", "_") if target_ips else "target"
            return os.path.join(base, tag)
        return base if base and base != "." else "."

    paths = {
        "html": _resolve_one_path(type_sub("html"), HTML_REPORT_FILENAME, OUTPUT_MODE_HTML),
        "json": _resolve_one_path(type_sub("json"), JSON_REPORT_FILENAME, OUTPUT_MODE_JSON),
        "csv":  _resolve_one_path(type_sub("csv"),  CSV_REPORT_FILENAME,  OUTPUT_MODE_CSV),
    }
    ckpt = CHECKPOINT_PATH or (
        os.path.join(base, "scan_checkpoint.json")
        if base and base != "." else "scan_checkpoint.json"
    )
    d = os.path.dirname(ckpt)
    if d:
        os.makedirs(d, exist_ok=True)
    paths["checkpoint"] = ckpt
    return paths


# ═══════════════════ TARGET / ROUTER EXPANSION ═══════════════════

def expand_target_ips(target_value, max_hosts):
    if isinstance(target_value, str):
        entries = [target_value]
    elif isinstance(target_value, (list, tuple)):
        entries = list(target_value)
    else:
        entries = [str(target_value)]

    out = []
    for e in entries:
        e = str(e).strip()
        if not e:
            continue
        try:
            if "/" in e:
                net = ipaddress.ip_network(e, strict=False)
                hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
                if len(hosts) > max_hosts:
                    print(f"[!] target {e} -> {len(hosts)} hosts, capped at {max_hosts}")
                    hosts = hosts[:max_hosts]
                out.extend(hosts)
            else:
                out.append(str(ipaddress.ip_address(e)))
        except ValueError as exc:
            print(f"[!] bad target '{e}': {exc}")
    return out


def expand_router_sets(entries, mode, max_hosts, cross_product, max_paths, quiet=False):
    entries = [str(e).strip() for e in (entries or []) if str(e).strip()]
    if not entries:
        return [()]

    if cross_product:
        per_entry = []
        for e in entries:
            try:
                if "/" in e:
                    net = ipaddress.ip_network(e, strict=False)
                    hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
                    if len(hosts) > max_hosts:
                        if not quiet:
                            print(f"[!] {e} -> {len(hosts)} hosts, capped at {max_hosts}")
                        hosts = hosts[:max_hosts]
                    per_entry.append(hosts)
                else:
                    per_entry.append([str(ipaddress.ip_address(e))])
            except ValueError as exc:
                if not quiet:
                    print(f"[!] bad router entry '{e}': {exc}")
                continue
        if not per_entry:
            return [()]
        sets = []
        capped = False
        for combo in itertools.product(*per_entry):
            sets.append(tuple(combo))
            if max_paths is not None and len(sets) >= max_paths:
                capped = True
                break
        if capped and not quiet:
            print(f"[!] cross-product capped at {max_paths} paths")
        return sets

    has_cidr = any("/" in e for e in entries)
    if mode == "combined" or (mode == "auto" and not has_cidr):
        routers = []
        for e in entries:
            if "/" in e:
                if not quiet:
                    print(f"[!] {e}: CIDR not allowed in combined mode")
                continue
            try:
                routers.append(str(ipaddress.ip_address(e)))
            except ValueError as exc:
                if not quiet:
                    print(f"[!] bad IP '{e}': {exc}")
        return [tuple(routers)] if routers else [()]

    sets = []
    for entry in entries:
        try:
            if "/" in entry:
                net = ipaddress.ip_network(entry, strict=False)
                hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
                if len(hosts) > max_hosts:
                    if not quiet:
                        print(f"[!] {entry} -> {len(hosts)} hosts, capped at {max_hosts}")
                    hosts = hosts[:max_hosts]
                for h in hosts:
                    sets.append((h,))
            else:
                sets.append((str(ipaddress.ip_address(entry)),))
        except ValueError as exc:
            if not quiet:
                print(f"[!] bad router entry '{entry}': {exc}")
    return sets


# ═══════════════════ NETWORK DISCOVERY ═══════════════════

def get_mac_from_os(ip):
    try:
        if OS_NAME == "Windows":
            out = subprocess.check_output(f"arp -a {ip}", shell=True).decode("utf-8", errors="ignore")
            m = re.search(r"([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})", out)
            if m:
                return m.group(0).replace("-", ":").lower()
        else:
            out = subprocess.check_output(f"ip neigh show {ip}", shell=True).decode("utf-8", errors="ignore")
            m = re.search(r"([0-9a-fA-F]{2}:){5}([0-9a-fA-F]{2})", out)
            if m:
                return m.group(0).lower()
    except Exception:
        pass
    return None


def init_network(route_target=None):
    global SCAPY_OK, IFACE, GW_MAC, GW_IP
    try:
        rt = route_target if route_target else TARGET_IP
        if isinstance(rt, str) and "/" in rt:
            rt = str(ipaddress.ip_network(rt, strict=False).network_address)
        elif not isinstance(rt, str):
            rt = str(rt[0]) if rt else "8.8.8.8"
        IFACE, _, GW_IP = conf.route.route(rt)
        if GW_IP == "0.0.0.0":
            GW_IP = rt
        GW_MAC = get_mac_from_os(GW_IP)
        SCAPY_OK = True
    except Exception as exc:
        print(f"[!] scapy init: {exc}")


# ═══════════════════ TCP OPTIONS ═══════════════════

def _build_tcp_options_bytes(tsval):
    return (b"\x02\x04\x05\xb4" + b"\x04\x02" +
            b"\x08\x0a" + struct.pack("!II", tsval & 0xFFFFFFFF, 0) +
            b"\x01" + b"\x03\x03\x07")


def _detect_tcp_options_mode():
    global _TCP_OPTIONS_MODE, _TCP_NOP_VALUE
    if _TCP_OPTIONS_MODE is not None:
        return _TCP_OPTIONS_MODE
    with _TCP_OPT_LOCK:
        if _TCP_OPTIONS_MODE is not None:
            return _TCP_OPTIONS_MODE
        try:
            _ = bytes(TCP(options=_build_tcp_options_bytes(123456789)))
            _TCP_OPTIONS_MODE = "bytes"
            return _TCP_OPTIONS_MODE
        except Exception:
            pass
        for nop_val in (None, b""):
            try:
                _ = bytes(TCP(options=[
                    ("MSS", 1460), ("SAckOK", b""),
                    ("Timestamp", (123456789, 0)),
                    ("NOP", nop_val), ("WScale", 7),
                ]))
                _TCP_OPTIONS_MODE = "tuples"
                _TCP_NOP_VALUE = nop_val
                return _TCP_OPTIONS_MODE
            except Exception:
                continue
        _TCP_OPTIONS_MODE = "none"
        return _TCP_OPTIONS_MODE


def get_realistic_tcp_opts():
    if not AUTO_TCP_OPTIONS:
        return []
    mode = _detect_tcp_options_mode()
    tsval = int(time.time() * 1000) & 0xFFFFFFFF
    if mode == "bytes":
        return _build_tcp_options_bytes(tsval)
    if mode == "tuples":
        return [
            ("MSS", 1460), ("SAckOK", b""),
            ("Timestamp", (tsval, 0)), ("NOP", _TCP_NOP_VALUE),
            ("WScale", 7),
        ]
    return []


# ═══════════════════ UTILITIES ═══════════════════

def _rand_port():
    return random.randint(1024, 65535)


def _rand_bytes(n):
    return bytes(random.getrandbits(8) for _ in range(n))


def _inet_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _crc32c(data):
    poly = 0x82F63B78
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
    return (~crc) & 0xFFFFFFFF


def _local_ip(target):
    try:
        src = conf.route.route(target)[1]
        if src and src != "0.0.0.0":
            return src
    except Exception:
        pass
    return "10.0.0.1"


def _make_tcp_syn(dport=None):
    sport = _rand_port()
    seq = random.randint(1, 0xFFFFFFFF)
    window = random.choice([64240, 65535, 5840, 29200])
    kw = dict(sport=sport, dport=dport or TARGET_PORT, flags="S", seq=seq, window=window)
    opts = get_realistic_tcp_opts()
    if opts:
        try:
            return TCP(options=opts, **kw)
        except Exception:
            pass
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
        dns = (struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) +
               b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1))
        return UDP(sport=_rand_port(), dport=53) / Raw(dns)


def _ospf_hello():
    rid = bytes([10, 0, 0, 1])
    pkt = (struct.pack("!BBH", 2, 1, 44) + rid + b"\x00\x00\x00\x00" +
           b"\x00\x00\x00\x00" + b"\x00" * 8 +
           struct.pack("!IHBBI", 0xFFFFFF00, 10, 0x02, 1, 40) +
           rid + b"\x00\x00\x00\x00")
    return Raw(pkt[:12] + struct.pack("!H", _inet_checksum(pkt)) + pkt[14:])


def _pim_hello():
    body = (b"\x20\x00\x00\x00" + struct.pack("!HHH", 1, 2, 105) +
            struct.pack("!HHI", 19, 4, 1) +
            struct.pack("!HHI", 20, 4, random.getrandbits(32)))
    return Raw(body[:2] + struct.pack("!H", _inet_checksum(body)) + body[4:])


def _vrrp():
    body = struct.pack("!BBBBBBH", 0x21, 1, 100, 1, 0, 1, 0) + bytes([10, 0, 0, 1])
    return Raw(body[:6] + struct.pack("!H", _inet_checksum(body)) + body[8:])


def _sctp_init():
    common = struct.pack("!HHII", _rand_port(), 80, random.getrandbits(32), 0)
    chunk = struct.pack("!BBHIIHHI", 1, 0, 20, random.getrandbits(32),
                        65535, 10, 10, random.getrandbits(32))
    pkt = common + chunk
    return Raw(pkt[:8] + struct.pack("!I", _crc32c(pkt)) + pkt[12:])


def _udplite_dns():
    try:
        from scapy.layers.inet import UDPLite
        return UDPLite(sport=_rand_port(), dport=53, cov=8) / Raw(b"\x00" * 8)
    except Exception:
        return Raw(struct.pack("!HHHH", _rand_port(), 53, 8, 0) + b"\x00" * 8)


def _icmpv6_raw():
    return Raw(b"\x80\x00\x00\x00" +
               struct.pack("!HH", random.randint(0, 0xFFFF), 1) + b"SCAN")


def _ipv6_icmp6(target):
    try:
        from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
        return Raw(bytes(IPv6(src="2001:db8::1", dst="2001:db8::2", hlim=64) /
                         ICMPv6EchoRequest(id=random.randint(0, 0xFFFF),
                                           seq=1, data=b"SCAN")))
    except Exception:
        return Raw(b"\x60" + b"\x00" * 39)


# ═══════════════════ TUNNEL PAYLOAD BUILDERS ═══════════════════

def _encode_mpls_label(label, tc=0, bottom=True, ttl=64):
    val = ((int(label) & 0xFFFFF) << 12) | ((int(tc) & 0x7) << 9) | \
          ((1 if bottom else 0) << 8) | (int(ttl) & 0xFF)
    return struct.pack("!I", val)


def _build_mpls_stack(labels, tc, label_ttl):
    stack = b""
    for i, label in enumerate(labels):
        bottom = (i == len(labels) - 1)
        stack += _encode_mpls_label(label, tc, bottom, label_ttl)
    return stack


def _inner_payload_for(proto, target, depth):
    if proto == 4:    return _ip_in_ip(target, depth)
    if proto == 137:  return _mpls_in_ip(target, depth)
    if proto == 47:   return _gre_ip(target, depth)
    if proto == 3001: return _mpls_over_gre(target, depth)
    if proto == 3002: return _mpls_over_udp(target, depth)
    return protocol_payload(proto, target)


def _ip_in_ip(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    inner_dst = IPINIP_INNER_DST if IPINIP_INNER_DST else target
    inner = _make_inner_ip(IPINIP_INNER_SRC, inner_dst, IPINIP_INNER_PROTO)
    inner_pl = _inner_payload_for(IPINIP_INNER_PROTO, inner_dst, _depth + 1)
    return Raw(bytes(inner / inner_pl))


def _mpls_in_ip(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    labels = MPLS_LABELS if MPLS_LABELS else [100]
    stack = _build_mpls_stack(labels, MPLS_TC, MPLS_LABEL_TTL)
    inner_dst = MPLS_INNER_DST if MPLS_INNER_DST else target
    inner = _make_inner_ip(MPLS_INNER_SRC, inner_dst, MPLS_INNER_PROTO)
    inner_pl = _inner_payload_for(MPLS_INNER_PROTO, inner_dst, _depth + 1)
    return Raw(stack + bytes(inner / inner_pl))


def _mpls_over_gre(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    flags = 0
    body = b""
    if MPLS_GRE_KEY is not None:
        flags |= 0x2000
        body += struct.pack("!I", MPLS_GRE_KEY & 0xFFFFFFFF)
    if MPLS_GRE_SEQ is not None:
        flags |= 0x1000
        body += struct.pack("!I", MPLS_GRE_SEQ & 0xFFFFFFFF)

    gre_hdr = struct.pack("!HH", flags, 0x8847) + body
    labels = MPLS_GRE_LABELS if MPLS_GRE_LABELS else [100]
    stack = _build_mpls_stack(labels, MPLS_GRE_TC, MPLS_GRE_LABEL_TTL)

    inner_dst = MPLS_GRE_INNER_DST if MPLS_GRE_INNER_DST else target
    inner = _make_inner_ip(MPLS_GRE_INNER_SRC, inner_dst, MPLS_GRE_INNER_PROTO)
    inner_pl = _inner_payload_for(MPLS_GRE_INNER_PROTO, inner_dst, _depth + 1)
    return Raw(gre_hdr + stack + bytes(inner / inner_pl))


def _mpls_over_udp(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    labels = MPLS_UDP_LABELS if MPLS_UDP_LABELS else [100]
    stack = _build_mpls_stack(labels, MPLS_UDP_TC, MPLS_UDP_LABEL_TTL)

    inner_dst = MPLS_UDP_INNER_DST if MPLS_UDP_INNER_DST else target
    inner = _make_inner_ip(MPLS_UDP_INNER_SRC, inner_dst, MPLS_UDP_INNER_PROTO)
    inner_pl = _inner_payload_for(MPLS_UDP_INNER_PROTO, inner_dst, _depth + 1)
    return Raw(stack + bytes(inner / inner_pl))


def _etherip(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    inner_dst = ETHERIP_INNER_IP_DST if ETHERIP_INNER_IP_DST else target
    inner = _make_inner_ip(ETHERIP_INNER_IP_SRC, inner_dst, ETHERIP_INNER_IP_PROTO)
    inner_pl = _inner_payload_for(ETHERIP_INNER_IP_PROTO, inner_dst, _depth + 1)
    eth = Ether(src=ETHERIP_INNER_SRC_MAC, dst=ETHERIP_INNER_DST_MAC,
                type=ETHERIP_INNER_ETHERTYPE)
    return Raw(b"\x00\x00" + bytes(eth) + bytes(inner / inner_pl))


def _gre_ip(target, _depth=0):
    if _depth > 2:
        return Raw(b"")
    flags = 0
    body = b""
    if GRE_KEY is not None:
        flags |= 0x2000
        body += struct.pack("!I", GRE_KEY & 0xFFFFFFFF)
    if GRE_SEQ is not None:
        flags |= 0x1000
        body += struct.pack("!I", GRE_SEQ & 0xFFFFFFFF)

    gre_hdr = struct.pack("!HH", flags, 0x0800) + body
    inner_dst = GRE_INNER_DST if GRE_INNER_DST else target
    inner = _make_inner_ip(GRE_INNER_SRC, inner_dst, GRE_INNER_PROTO)
    inner_pl = _inner_payload_for(GRE_INNER_PROTO, inner_dst, _depth + 1)
    return Raw(gre_hdr + bytes(inner / inner_pl))


def _vxlan(target):
    flags_word = 0x08000000
    vni_field = (VXLAN_VNI & 0xFFFFFF) << 8
    vxlan_hdr = struct.pack("!II", flags_word, vni_field)
    inner_dst = VXLAN_INNER_IP_DST if VXLAN_INNER_IP_DST else target
    inner = _make_inner_ip(VXLAN_INNER_IP_SRC, inner_dst, VXLAN_INNER_IP_PROTO)
    inner_pl = _inner_payload_for(VXLAN_INNER_IP_PROTO, inner_dst, 1)
    eth = Ether(src=VXLAN_INNER_SRC_MAC, dst=VXLAN_INNER_DST_MAC,
                type=VXLAN_INNER_ETHERTYPE)
    return Raw(vxlan_hdr + bytes(eth) + bytes(inner / inner_pl))


def _gtp_u(target):
    inner_dst = GTP_INNER_DST if GTP_INNER_DST else target
    inner = _make_inner_ip(GTP_INNER_SRC, inner_dst, GTP_INNER_PROTO)
    inner_pl = _inner_payload_for(GTP_INNER_PROTO, inner_dst, 1)
    inner_bytes = bytes(inner / inner_pl)
    gtp_hdr = struct.pack("!BBHI", 0x30, 0xFF, len(inner_bytes),
                          GTP_TEID & 0xFFFFFFFF)
    return Raw(gtp_hdr + inner_bytes)


def _l2tp(target):
    hdr = struct.pack("!I", L2TP_SESSION_ID & 0xFFFFFFFF)
    if L2TP_COOKIE:
        try:
            cookie_bytes = bytes.fromhex(L2TP_COOKIE.replace(" ", ""))
            hdr += cookie_bytes
        except ValueError:
            pass
    inner_dst = L2TP_INNER_DST if L2TP_INNER_DST else target
    inner = _make_inner_ip(L2TP_INNER_SRC, inner_dst, L2TP_INNER_PROTO)
    inner_pl = _inner_payload_for(L2TP_INNER_PROTO, inner_dst, 1)
    return Raw(hdr + bytes(inner / inner_pl))


def _esp_payload(target):
    esp_hdr = struct.pack("!II", IPSEC_SPI & 0xFFFFFFFF, IPSEC_SEQ & 0xFFFFFFFF)
    inner_dst = IPSEC_INNER_DST if IPSEC_INNER_DST else target
    inner_pl = protocol_payload(IPSEC_INNER_PROTO, inner_dst)
    return Raw(esp_hdr + bytes(inner_pl))


def _ah_payload(target):
    ah_hdr = struct.pack("!BBHII", IPSEC_INNER_PROTO, 4, 0,
                         IPSEC_SPI & 0xFFFFFFFF, IPSEC_SEQ & 0xFFFFFFFF)
    icv = _rand_bytes(12)
    inner_dst = IPSEC_INNER_DST if IPSEC_INNER_DST else target
    inner_pl = protocol_payload(IPSEC_INNER_PROTO, inner_dst)
    return Raw(ah_hdr + icv + bytes(inner_pl))


def _geneve(target):
    ver_opt_len = 0x00
    flags = 0x00
    vni_field = (GENEVE_VNI & 0xFFFFFF) << 8
    geneve_hdr = struct.pack("!BBHI", ver_opt_len, flags,
                             GENEVE_PROTO & 0xFFFF, vni_field)
    inner_dst = GENEVE_INNER_IP_DST if GENEVE_INNER_IP_DST else target
    inner = _make_inner_ip(GENEVE_INNER_IP_SRC, inner_dst, GENEVE_INNER_IP_PROTO)
    inner_pl = _inner_payload_for(GENEVE_INNER_IP_PROTO, inner_dst, 1)
    eth = Ether(src=GENEVE_INNER_SRC_MAC, dst=GENEVE_INNER_DST_MAC)
    return Raw(geneve_hdr + bytes(eth) + bytes(inner / inner_pl))


def _fou_gue(target):
    inner_dst = FOU_INNER_DST if FOU_INNER_DST else target
    inner = _make_inner_ip(FOU_INNER_SRC, inner_dst, FOU_INNER_PROTO)
    inner_pl = _inner_payload_for(FOU_INNER_PROTO, inner_dst, 1)
    raw_inner = bytes(inner / inner_pl)
    if FOU_ENCAP == "gue":
        gue_hdr = struct.pack("!BBH", 0x20, FOU_INNER_PROTO & 0xFF, 0)
        return Raw(gue_hdr + raw_inner)
    return Raw(raw_inner)


# ═══════════════════ PROTOCOL PAYLOAD DISPATCH ═══════════════════

def _protocol_payload_dispatch(proto, target):
    if proto == 0:    return Raw(b"\x3b\x00\x01\x04\x00\x00\x00\x00")
    if proto == 1:    return _icmp_echo()
    if proto == 2:    return _igmp_report()
    if proto == 4:    return _ip_in_ip(target)
    if proto == 6:    return _make_tcp_syn(dport=TARGET_PORT)
    if proto == 17:   return _udp_dns()
    if proto == 41:   return _ipv6_icmp6(target)
    if proto == 47:   return _gre_ip(target)
    if proto == 50:   return _esp_payload(target)
    if proto == 51:   return _ah_payload(target)
    if proto == 58:   return _icmpv6_raw()
    if proto == 59:   return Raw(b"")
    if proto == 89:   return _ospf_hello()
    if proto == 97:   return _etherip(target)
    if proto == 103:  return _pim_hello()
    if proto == 112:  return _vrrp()
    if proto == 115:  return _l2tp(target)
    if proto == 132:  return _sctp_init()
    if proto == 136:  return _udplite_dns()
    if proto == 137:  return _mpls_in_ip(target)
    if proto == 4789: return _vxlan(target)
    if proto == 2152: return _gtp_u(target)
    if proto == 6081: return _geneve(target)
    if proto == 7001: return _fou_gue(target)
    if proto == 3001: return _mpls_over_gre(target)
    if proto == 3002: return _mpls_over_udp(target)
    return Raw(_rand_bytes(random.choice([8, 12, 16, 24, 32])))


def protocol_payload(proto, target):
    depth = _payload_depth()
    if depth >= _PAYLOAD_DEPTH_MAX:
        return Raw(_rand_bytes(16))
    _payload_push()
    try:
        return _protocol_payload_dispatch(proto, target)
    finally:
        _payload_pop()


def _pad4(d):
    return d + b"\x00" * ((4 - len(d) % 4) % 4)


# ═══════════════════ INNER OPTIONS ═══════════════════

_INNER_TTL_MAP = {
    4:    lambda: IPINIP_INNER_TTLS,
    137:  lambda: MPLS_INNER_TTLS,
    97:   lambda: ETHERIP_INNER_IP_TTLS,
    47:   lambda: GRE_INNER_TTLS,
    115:  lambda: L2TP_INNER_TTLS,
    2152: lambda: GTP_INNER_TTLS,
    4789: lambda: VXLAN_INNER_IP_TTLS,
    6081: lambda: GENEVE_INNER_IP_TTLS,
    7001: lambda: FOU_INNER_TTLS,
    3001: lambda: MPLS_GRE_INNER_TTLS,
    3002: lambda: MPLS_UDP_INNER_TTLS,
}
_INNER_SRC_MAP = {
    4:    lambda: IPINIP_INNER_SRC,
    137:  lambda: MPLS_INNER_SRC,
    97:   lambda: ETHERIP_INNER_IP_SRC,
    47:   lambda: GRE_INNER_SRC,
    115:  lambda: L2TP_INNER_SRC,
    2152: lambda: GTP_INNER_SRC,
    4789: lambda: VXLAN_INNER_IP_SRC,
    6081: lambda: GENEVE_INNER_IP_SRC,
    7001: lambda: FOU_INNER_SRC,
    3001: lambda: MPLS_GRE_INNER_SRC,
    3002: lambda: MPLS_UDP_INNER_SRC,
}
_INNER_DST_MAP = {
    4:    lambda: IPINIP_INNER_DST,
    137:  lambda: MPLS_INNER_DST,
    97:   lambda: ETHERIP_INNER_IP_DST,
    47:   lambda: GRE_INNER_DST,
    115:  lambda: L2TP_INNER_DST,
    2152: lambda: GTP_INNER_DST,
    4789: lambda: VXLAN_INNER_IP_DST,
    6081: lambda: GENEVE_INNER_IP_DST,
    7001: lambda: FOU_INNER_DST,
    3001: lambda: MPLS_GRE_INNER_DST,
    3002: lambda: MPLS_UDP_INNER_DST,
}


def _ensure_list(v):
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _get_inner_ttls_for_proto(proto):
    fn = _INNER_TTL_MAP.get(proto)
    raw = fn() if fn else None
    return _ensure_list(raw) if raw else [64]


def _get_inner_src_config(proto):
    fn = _INNER_SRC_MAP.get(proto)
    return fn() if fn else None


def _get_inner_dst_config(proto):
    fn = _INNER_DST_MAP.get(proto)
    return fn() if fn else None


def _expand_inner_ips(val, max_hosts):
    if val is None:
        return [None]
    entries = ([val] if isinstance(val, str)
               else list(val) if isinstance(val, (list, tuple))
               else [str(val)])
    out = []
    for e in entries:
        e = str(e).strip()
        if not e:
            continue
        try:
            if "/" in e:
                net = ipaddress.ip_network(e, strict=False)
                hosts = [str(h) for h in net.hosts()] or [str(net.network_address)]
                if len(hosts) > max_hosts:
                    print(f"[!] inner {e} -> {len(hosts)} hosts, capped at {max_hosts}")
                    hosts = hosts[:max_hosts]
                out.extend(hosts)
            else:
                out.append(str(ipaddress.ip_address(e)))
        except ValueError as exc:
            print(f"[!] bad inner IP '{e}': {exc}")
    return out if out else [None]


def _norm_inner_option_names(v):
    if not v:
        return ["none"]
    if v == "all":
        return sorted(set(_STATIC_OPTIONS.keys()) | set(_DYNAMIC_OPTION_NAMES))
    items = ([t for t in v.replace(",", " ").split() if t]
             if isinstance(v, str) else list(v))
    out = []
    for it in items:
        it = str(it).strip().lower()
        if not it:
            continue
        if it in _STATIC_OPTIONS or it in _DYNAMIC_OPTION_NAMES:
            out.append(it)
        else:
            print(f"[!] unknown inner option '{it}', skipping")
    return out or ["none"]


def prepare_inner_option(name):
    n = name.lower()
    if n in _STATIC_OPTIONS:
        return _STATIC_OPTIONS[n]
    if n == "lsrr":
        r = [str(x).strip() for x in INNER_LSRR_ROUTERS if str(x).strip()]
        return _pad4(bytes(IPOption_LSRR(routers=r))) if r else b""
    if n == "ssrr":
        r = [str(x).strip() for x in INNER_SSRR_ROUTERS if str(x).strip()]
        return _pad4(bytes(IPOption_SSRR(routers=r))) if r else b""
    if n == "rr":     return _build_rr_option(INNER_RR_ADDRESSES)
    if n == "ts_ip":  return _build_ts_ip_option(INNER_TS_IP_ADDRESSES)
    if n == "tr":     return _build_tr_option(INNER_TR_ORIGINATOR_IP)
    if n == "eip":    return _build_eip_option(INNER_EIP_EXTENDED_IP, INNER_EIP_PARTIAL)
    if n == "sdb":    return _build_sdb_option(INNER_SDB_ADDRESSES)
    if n == "ump":    return _build_ump_option(INNER_UMP_UPSTREAM_IP)
    if n == "cipso":  return _build_cipso_option(INNER_CIPSO_GATEWAYS)
    raise ValueError(f"unknown inner option: {name}")


def _expand_inner_variants(proto):
    if proto not in _TUNNEL_PROTOS_WITH_INNER:
        return [(None, None, b"", None, None)]

    inner_ttls = _get_inner_ttls_for_proto(proto)
    inner_opt_names = _norm_inner_option_names(INNER_OPTIONS)

    src_list = _expand_inner_ips(_get_inner_src_config(proto), MAX_INNER_HOSTS)
    dst_list = _expand_inner_ips(_get_inner_dst_config(proto), MAX_INNER_HOSTS)

    opt_variants = []
    for opt_name in inner_opt_names:
        try:
            opt_bytes = prepare_inner_option(opt_name)
        except Exception as exc:
            _out(f"[-] inner opt {opt_name}: {exc}")
            continue
        if opt_name in _DYNAMIC_OPTION_NAMES and not opt_bytes:
            opt_name = "none"
        opt_variants.append((opt_name, opt_bytes))
    if not opt_variants:
        opt_variants = [("none", b"")]

    variants = []
    seen = set()
    for ttl_val in inner_ttls:
        try:
            ttl_val = int(ttl_val)
        except (ValueError, TypeError):
            continue
        if not (0 <= ttl_val <= 255):
            print(f"[!] inner TTL {ttl_val} out of 0-255, skipping")
            continue
        for opt_name, opt_bytes in opt_variants:
            for src in src_list:
                for dst in dst_list:
                    key = (ttl_val, opt_name, opt_bytes, src, dst)
                    if key in seen:
                        continue
                    seen.add(key)
                    variants.append((ttl_val, opt_name, opt_bytes, src, dst))

    return variants if variants else [(None, None, b"", None, None)]


# ═══════════════════ TTL MATRIX ═══════════════════

def _build_probe_matrix(outer_ttls, inner_variants, is_tunnel, mode):
    outer = list(outer_ttls) if outer_ttls else [64]

    if not is_tunnel:
        return [(o, None, None, b"", None, None) for o in outer]

    if mode == "outer_only":
        default_inner_ttl = 64
        for v_ttl, _on, _ob, _src, _dst in inner_variants:
            if v_ttl is not None:
                default_inner_ttl = v_ttl
                break
        seen = set()
        matrix = []
        for o in outer:
            for v_ttl, v_opt_name, v_opt_bytes, v_src, v_dst in inner_variants:
                key = (v_opt_name, v_opt_bytes, v_src, v_dst)
                if key in seen:
                    continue
                seen.add(key)
                matrix.append((o, default_inner_ttl,
                               v_opt_name, v_opt_bytes, v_src, v_dst))
        return matrix

    matrix = []
    for o in outer:
        for v_ttl, v_opt_name, v_opt_bytes, v_src, v_dst in inner_variants:
            matrix.append((o, v_ttl, v_opt_name, v_opt_bytes, v_src, v_dst))
    return matrix


def _print_ttl_matrix_preview(protocols, show_all=False):
    if not PRINT_TTL_MATRIX:
        return
    tunnel_protos = [p for p in protocols if p in _TUNNEL_PROTOS_WITH_INNER]
    if not tunnel_protos:
        return
    print(f"[*] TTL matrix preview (mode={TTL_MATRIX_MODE}):")

    for proto in tunnel_protos:
        inner_variants = _expand_inner_variants(proto)
        matrix = _build_probe_matrix(TTL_LIST, inner_variants, True, TTL_MATRIX_MODE)
        inner_ttls = _get_inner_ttls_for_proto(proto)
        proto_name = next((k for k, v in _PROTOCOL_ALIASES.items() if v == proto),
                          str(proto))

        n_ttl = len(inner_ttls) if inner_ttls else 1
        n_opts = len(_norm_inner_option_names(INNER_OPTIONS))
        n_src = len(_expand_inner_ips(_get_inner_src_config(proto), MAX_INNER_HOSTS))
        n_dst = len(_expand_inner_ips(_get_inner_dst_config(proto), MAX_INNER_HOSTS))

        if TTL_MATRIX_MODE == "cross":
            inner_factor = f"ttl={n_ttl} × opt={n_opts} × src={n_src} × dst={n_dst}"
        else:
            inner_factor = f"ttl=1(collapsed) × opt={n_opts} × src={n_src} × dst={n_dst}"

        print(f"    proto={proto}({proto_name}): "
              f"outer_ttls={len(TTL_LIST)} × inner_variants={len(inner_variants)} "
              f"({inner_factor}) = {len(matrix)} pairs")

        if TTL_MATRIX_MODE == "cross" and len(matrix) != len(TTL_LIST) * len(inner_variants):
            print(f"        [!] matrix size mismatch: got {len(matrix)}, "
                  f"expected {len(TTL_LIST) * len(inner_variants)}")

        by_outer = {}
        for o, i, on, ob, src, dst in matrix:
            by_outer.setdefault(o, []).append((i, on, src, dst))

        outer_keys = sorted(by_outer.keys())
        n_show_outer = len(outer_keys) if show_all else min(3, len(outer_keys))

        for o in outer_keys[:n_show_outer]:
            entries = by_outer[o]
            inner_vals = sorted(set(e[0] for e in entries if e[0] is not None))
            if inner_vals:
                row_repr = "inner_ttl=[" + ",".join(str(v) for v in inner_vals) + "]"
            else:
                row_repr = "(no inner TTL)"

            extras = []
            srcs = sorted(set(e[2] for e in entries if e[2]))
            dsts = sorted(set(e[3] for e in entries if e[3]))
            opts = sorted(set(e[1] for e in entries if e[1] and e[1] != "none"))
            if len(srcs) > 1:
                extras.append(f"src={srcs}")
            if len(dsts) > 1:
                extras.append(f"dst={dsts}")
            if opts:
                extras.append(f"opt={opts}")
            extra_str = "  " + " ".join(extras) if extras else ""

            print(f"        outer_ttl={o:<3} -> {row_repr} "
                  f"({len(entries)} pairs){extra_str}")

        if not show_all and len(outer_keys) > n_show_outer:
            print(f"        ... ({len(outer_keys) - n_show_outer} more outer_ttl rows)")

        if show_all and len(matrix) > 0:
            print(f"        full matrix ({len(matrix)} pairs):")
            for o, i, on, ob, src, dst in matrix:
                parts = [f"outer={o}"]
                if i is not None:
                    parts.append(f"inner={i}")
                if src:
                    parts.append(f"src={src}")
                if dst:
                    parts.append(f"dst={dst}")
                if on and on != "none":
                    parts.append(f"opt={on}")
                print(f"          [{', '.join(parts)}]")


def _print_threads_matrix(protocols):
    """Show threads allocation + matrix size per protocol."""
    if not PRINT_THREADS_MATRIX:
        return
    cfg = _get_threads_config()
    if isinstance(cfg, int):
        print(f"[*] threads: global={cfg} (single ThreadPoolExecutor)")
        return

    print(f"[*] threads: per-protocol (dict mode)")
    print(f"    {'proto':<20} {'threads':>7} {'matrix':>8} {'probes':>8} {'extra':<20}")
    print(f"    {'-'*20} {'-'*7} {'-'*8} {'-'*8} {'-'*20}")

    total_conc = 0
    total_probes = 0
    n_ihl = len(IHL_MODES) if isinstance(IHL_MODES, list) else 1
    n_len = len(LENGTH_MODES) if isinstance(LENGTH_MODES, list) else 1

    for proto in protocols:
        n_threads = _get_threads_for_proto(proto)
        total_conc += n_threads

        is_tunnel = proto in _TUNNEL_PROTOS_WITH_INNER
        if is_tunnel:
            inner_variants = _expand_inner_variants(proto)
            matrix = _build_probe_matrix(TTL_LIST, inner_variants, True, TTL_MATRIX_MODE)
            n_pairs = len(matrix)
            extra = f"inner={len(inner_variants)}"
        else:
            n_pairs = len(TTL_LIST) if TTL_LIST else 1
            extra = ""

        probes = n_pairs * n_ihl * n_len
        total_probes += probes

        proto_name = _PROTO_FRIENDLY.get(proto, str(proto))
        print(f"    p{proto:<19} {n_threads:>7} {n_pairs:>8} {probes:>8} {extra:<20}")

    print(f"    {'-'*20} {'-'*7} {'-'*8} {'-'*8} {'-'*20}")
    print(f"    {'TOTAL':<20} {total_conc:>7} {'':>8} {total_probes:>8}")
    print(f"    -> sum of all per-proto workers = {total_conc} concurrent")


# ═══════════════════ OUTER IP OPTIONS ═══════════════════

_STATIC_OPTIONS = {
    "none": b"",
    "nop":  _pad4(b"\x01" * 4),
    "eol":  _pad4(b"\x00" * 4),
    "eool": _pad4(b"\x00" * 4),
    "ts":   _pad4(b"\x44\x08\x05\x00" + b"\x00" * 4),
    "zsu":  _pad4(b"\x0a\x04\x00\x00"),
    "ra":   _pad4(b"\x94\x04\x00\x00"),
    "sec":  _pad4(b"\x82\x0b" + b"\x00" * 9),
    "esec": _pad4(b"\x85\x0b" + b"\x00" * 9),
    "finn": _pad4(b"\xcd\x04\x00\x00"),
    "imitd": _pad4(b"\x90\x04\x00\x00"),
    "qs":   _pad4(b"\x19\x08" + b"\x00" * 6),
    "exp30": _pad4(b"\x1e\x04\x00\x00"),
    "exp94": _pad4(b"\x5e\x04\x00\x00"),
    "exp158": _pad4(b"\x9e\x04\x00\x00"),
    "exp222": _pad4(b"\xde\x04\x00\x00"),
    "sid":  _pad4(b"\x88\x04\x00\x00"),
    "mtup": _pad4(b"\x0b\x04\x00\x00"),
    "mtur": _pad4(b"\x0c\x04\x00\x00"),
    "visa": _pad4(b"\x8e\x04\x00\x00"),
    "encode": _pad4(b"\x0f\x04\x00\x00"),
    "addext": _pad4(b"\x93\x04\x00\x00"),
    "dps":  _pad4(b"\x97\x04\x00\x00"),
    "unassigned150": _pad4(b"\x96\x04\x00\x00"),
    "malformed": _pad4(b"\x44\xff" + b"A" * 6),
    "unknown":   _pad4(b"\x44\x28" + b"A" * 38),
}

_DYNAMIC_OPTION_NAMES = ("lsrr", "ssrr", "rr", "ts_ip", "tr", "eip", "sdb", "ump", "cipso")


def _pack_ipv4(ip_str):
    return ipaddress.IPv4Address(ip_str).packed


def _build_rr_option(addresses):
    addrs = [str(a).strip() for a in (addresses or []) if str(a).strip()][:9]
    if not addrs:
        addrs = ["0.0.0.0"] * 9
    body = b"".join(_pack_ipv4(ip) for ip in addrs)
    return _pad4(bytes([7, 3 + len(body), 4]) + body)


def _build_ts_ip_option(ip_addresses):
    addrs = [str(a).strip() for a in (ip_addresses or []) if str(a).strip()][:4]
    if not addrs:
        addrs = ["0.0.0.0"]
    length = 4 + 8 * len(addrs)
    data = b"".join(_pack_ipv4(ip) + struct.pack("!I", 0) for ip in addrs)
    return _pad4(bytes([68, length, 5, 0x03]) + data)


def _build_tr_option(originator_ip):
    orig = _pack_ipv4(originator_ip)
    id_num = random.randint(0, 0xFFFF)
    return _pad4(struct.pack("!BBH", 82, 12, id_num) + orig + struct.pack("!HH", 0, 0))


def _build_eip_option(extended_ip, partial=False):
    raw = _pack_ipv4(extended_ip)
    if partial:
        return _pad4(bytes([145, 4]) + raw[:2])
    return _pad4(bytes([145, 6]) + raw)


def _build_sdb_option(addresses):
    addrs = [str(a).strip() for a in (addresses or []) if str(a).strip()][:9]
    if not addrs:
        addrs = ["0.0.0.0"]
    body = b"".join(_pack_ipv4(ip) for ip in addrs)
    return _pad4(bytes([149, 3 + len(body), 4]) + body)


def _build_ump_option(upstream_ip):
    up = _pack_ipv4(upstream_ip)
    return _pad4(struct.pack("!BB2s", 152, 8, b"\x00\x00") + up)


def _build_cipso_option(gateways):
    gws = [str(g).strip() for g in (gateways or []) if str(g).strip()][:7]
    if not gws:
        gws = ["0.0.0.0"]
    doi = b"\x00\x00\x00\x01"
    tag_type = b"\x05"
    tag_len = 4 + 4 * len(gws)
    bitmap = struct.pack("!I", (1 << len(gws)) - 1)
    tag_data = bitmap + b"".join(_pack_ipv4(ip) for ip in gws)
    total_len = 2 + 4 + 1 + 1 + len(tag_data)
    return _pad4(bytes([134, total_len]) + doi + tag_type + bytes([tag_len]) + tag_data)


def prepare_option(name, target, router_set, auto_swap):
    n = name.lower()
    if n in _STATIC_OPTIONS:
        return target, _STATIC_OPTIONS[n]

    if n == "lsrr":
        r = list(router_set)
        if not r:
            return target, _pad4(bytes(IPOption_LSRR(routers=[])))
        if auto_swap:
            ip_dst, opt = target, r
        else:
            ip_dst, opt = r[0], [target] + r[1:]
        return ip_dst, _pad4(bytes(IPOption_LSRR(routers=opt)))

    if n == "ssrr":
        r = list(router_set)
        if not r:
            return target, _pad4(bytes(IPOption_SSRR(routers=[])))
        if auto_swap:
            ip_dst, opt = target, r
        else:
            ip_dst, opt = r[0], [target] + r[1:]
        return ip_dst, _pad4(bytes(IPOption_SSRR(routers=opt)))

    if n == "rr":     return target, _build_rr_option(RR_ADDRESSES)
    if n == "ts_ip":  return target, _build_ts_ip_option(TS_IP_ADDRESSES)
    if n == "tr":     return target, _build_tr_option(TR_ORIGINATOR_IP)
    if n == "eip":    return target, _build_eip_option(EIP_EXTENDED_IP, EIP_PARTIAL)
    if n == "sdb":    return target, _build_sdb_option(SDB_ADDRESSES)
    if n == "ump":    return target, _build_ump_option(UMP_UPSTREAM_IP)
    if n == "cipso":  return target, _build_cipso_option(CIPSO_GATEWAYS)
    raise ValueError(f"unknown option: {name}")


def compute_ihl(mode, opt_bytes):
    if mode == "auto":
        return 5 + (len(opt_bytes) + 3) // 4
    if mode == "min":
        return 5
    if mode == "max":
        return 15
    if isinstance(mode, int):
        return mode
    raise ValueError(f"IHL: {mode}")


def parse_length_mode(mode):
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


# ═══════════════════ SEND / CAPTURE ═══════════════════

def _icmp_matches_us(pkt, our_sport):
    try:
        icmp = pkt[ICMP]
        if icmp.type not in (3, 11, 12):
            return True
        inner = icmp.payload
        if hasattr(inner, "sport") and inner.sport != our_sport:
            return False
        inner_pl = getattr(inner, "payload", None)
        if inner_pl is not None and hasattr(inner_pl, "sport"):
            if inner_pl.sport != our_sport:
                return False
    except Exception:
        pass
    return True


def _extract_icmp_quoted_proto(pkt):
    """Extract (proto_num, proto_name) from the quoted IP inside ICMP 3/11/12."""
    try:
        icmp = pkt[ICMP]
        if icmp.type not in (3, 11, 12):
            return None, ""
        quoted = icmp.payload
        q_ip = quoted.getlayer(IP)
        if q_ip is None:
            return None, ""
        pnum = int(q_ip.proto)
        return pnum, _proto_friendly(pnum)
    except Exception:
        return None, ""


def _sr1_tunnel(pkt, timeout):
    captured = []

    def _cb(p):
        captured.append(p)

    sniffer = AsyncSniffer(iface=IFACE, filter="icmp", prn=_cb, store=False)
    sniffer.start()
    time.sleep(0.05)
    try:
        if GW_MAC:
            sendp(Ether(dst=GW_MAC) / pkt, iface=IFACE, verbose=False)
        else:
            send(pkt, iface=IFACE, verbose=False)
    except Exception:
        try:
            sniffer.stop()
        except Exception:
            pass
        return None

    t0 = time.time()
    matched = None
    while time.time() - t0 < timeout:
        time.sleep(0.02)
        while captured:
            p = captured.pop(0)
            if p.haslayer(ICMP):
                icmp = p[ICMP]
                if icmp.type in (3, 11, 12):
                    quoted = icmp.payload
                    try:
                        q_ip = quoted.getlayer(IP)
                        if q_ip is not None:
                            if q_ip.dst == pkt[IP].dst or q_ip.src == pkt[IP].src:
                                matched = p
                                break
                        else:
                            matched = p
                            break
                    except Exception:
                        matched = p
                        break
                elif icmp.type == 0:
                    matched = p
                    break
            else:
                matched = p
                break
        if matched:
            break
    try:
        sniffer.stop()
    except Exception:
        pass
    return matched


def tcp_handshake(ip_dst, ttl, opt_final, ihl_mode, payload_pad, length_fn):
    """Returns:
        None -> timeout
        ("ICMP", src, type, code, quoted_proto, quoted_proto_name) on ICMP
        (sport, my_seq, their_seq) on TCP SYN-ACK
    """
    if not GW_MAC:
        return None
    dport = TARGET_PORT
    sport = _next_unique_sport()
    ihl = compute_ihl(ihl_mode, opt_final)
    ip_kw = dict(dst=ip_dst, ttl=ttl, options=opt_final, ihl=ihl)

    syn_ip = IP(**ip_kw) / TCP(sport=sport, dport=dport, flags='S', seq=1000,
                                window=64240, options=get_realistic_tcp_opts())
    if payload_pad > 0:
        syn_ip = syn_ip / Raw(load=b"P" * payload_pad)
    syn_ip[IP].len = length_fn(len(syn_ip))
    syn_ip[IP].ihl = ihl

    r = _sr1_tunnel(syn_ip, TIMEOUT)
    if r and r.haslayer(ICMP):
        if not _icmp_matches_us(r, sport):
            return None
        qp, qpn = _extract_icmp_quoted_proto(r)
        return ("ICMP", r[IP].src if r.haslayer(IP) else "?",
                r[ICMP].type, r[ICMP].code, qp, qpn)
    if r is None or not r.haslayer(TCP) or (r[TCP].flags & 0x12) != 0x12:
        return None

    ack_ip = IP(**ip_kw) / TCP(sport=sport, dport=dport, flags='A',
                                seq=1001, ack=r[TCP].seq + 1)
    ack_ip[IP].len = length_fn(len(ack_ip))
    sendp(Ether(dst=GW_MAC) / ack_ip, iface=IFACE, verbose=False)
    return (sport, 1001, r[TCP].seq + 1)


def send_raw(payload, state, target_ip, ip_kw=None, payload_pad=0, length_fn=None):
    sport, my_seq, their_seq = state
    ip_p = dict(dst=target_ip)
    if ip_kw:
        ip_p.update(ip_kw)
    captured = []

    def _cb(p):
        captured.append(p)

    sniffer = AsyncSniffer(iface=IFACE, filter=f"icmp or src host {target_ip}",
                           prn=_cb, store=False)
    sniffer.start()
    time.sleep(0.05)

    if payload:
        full_payload = payload + (b"P" * payload_pad if payload_pad > 0 else b"")
        ip_pkt = (IP(**ip_p) / TCP(sport=sport, dport=TARGET_PORT,
                                   flags='PA', seq=my_seq, ack=their_seq) /
                  Raw(load=full_payload))
        if length_fn is not None:
            ip_pkt[IP].len = length_fn(len(ip_pkt))
        sendp(Ether(dst=GW_MAC) / ip_pkt, iface=IFACE, verbose=False)
        my_seq += len(full_payload)

    segments = {}
    last_rx = 0.0
    rst = fin = icmp = False
    icmp_list = []

    def contig(start):
        cur = start
        while cur in segments:
            cur += len(segments[cur])
        return cur

    t0 = time.time()
    while time.time() - t0 < WAIT_TIME:
        time.sleep(0.05)
        while captured:
            p = captured.pop(0)
            if p.haslayer(ICMP):
                if not _icmp_matches_us(p, sport):
                    continue
                icmp = True
                qp, qpn = _extract_icmp_quoted_proto(p)
                icmp_list.append((p[IP].src if p.haslayer(IP) else "?",
                                  p[ICMP].type, p[ICMP].code, qp, qpn))
                continue
            if not p.haslayer(TCP) or p[TCP].dport != sport:
                continue
            if p[TCP].flags & 0x04:
                rst = True
            if p[TCP].flags & 0x01:
                fin = True
            if p.haslayer(Raw) and p[Raw].load:
                s = p[TCP].seq
                d = bytes(p[Raw].load)
                if s not in segments:
                    segments[s] = d
                    last_rx = time.time()
                    ack = (Ether(dst=GW_MAC) / IP(**ip_p) / TCP(
                        sport=sport, dport=TARGET_PORT, flags='A',
                        seq=my_seq, ack=contig(their_seq)))
                    sendp(ack, iface=IFACE, verbose=False)
        if segments and (time.time() - last_rx) > QUIET_EXIT:
            if contig(their_seq) >= max(s + len(segments[s]) for s in segments):
                break
    sniffer.stop()

    resp = b""
    cur = their_seq
    while cur in segments:
        resp += segments[cur]
        cur += len(segments[cur])
    if rst and not resp:
        return b"RST", icmp_list
    if fin and not resp:
        return b"FIN", icmp_list
    if icmp and not resp:
        return b"ICMP", icmp_list
    return resp, icmp_list


def build_probe(target_ip, ip_dst, proto, ttl, opt_final, ihl,
                payload_pad, length_fn, inner_ctx=None):
    outer_proto = _PSEUDO_OUTER_PROTO.get(proto, proto)

    if inner_ctx:
        ttl_i, opt_b, src_i, dst_i = inner_ctx
        _set_inner_context(ttl_i, opt_b, src_i, dst_i)
    else:
        _clear_inner_context()

    try:
        pl = protocol_payload(proto, target_ip)
    finally:
        _clear_inner_context()

    if proto in _UDP_TUNNEL_PSEUDO_PROTOS:
        udp_map = {
            4789: 4789, 2152: 2152, 6081: 6081, 7001: FOU_PORT,
            3002: MPLS_UDP_PORT,
        }
        udp_dport = udp_map.get(proto, 4789)
        pl = UDP(sport=_rand_port(), dport=udp_dport) / pl

    pkt = IP(dst=ip_dst, ttl=ttl, proto=outer_proto,
             options=opt_final, ihl=ihl) / copy.deepcopy(pl)
    if payload_pad > 0:
        pkt = pkt / Raw(load=b"P" * payload_pad)
    actual_len = len(pkt)
    declared = length_fn(actual_len)
    pkt[IP].len = declared
    pkt[IP].ihl = ihl
    return pkt, actual_len, declared, ihl


# ═══════════════════ NORMALIZERS ═══════════════════

def _norm_protocols(v):
    def _resolve(tok):
        tl = str(tok).strip().lower()
        return _PROTOCOL_ALIASES[tl] if tl in _PROTOCOL_ALIASES else int(tl)

    if v == "all":
        return list(range(256))

    tokens = []
    if isinstance(v, str):
        tokens = [t for t in v.replace(",", " ").split() if t]
    else:
        for x in v:
            if isinstance(x, str):
                tokens.extend([t for t in x.replace(",", " ").split() if t])
            else:
                tokens.append(str(x))

    out = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        try:
            if "-" in tok and not tok.startswith("-"):
                a, b = tok.split("-", 1)
                a_val = _PROTOCOL_ALIASES.get(a.strip().lower())
                b_val = _PROTOCOL_ALIASES.get(b.strip().lower())
                start = a_val if a_val is not None else int(a.strip())
                end = b_val if b_val is not None else int(b.strip())
                if start > end:
                    start, end = end, start
                out.extend(range(start, end + 1))
            else:
                out.append(_resolve(tok))
        except (ValueError, TypeError):
            print(f"[!] bad protocol value '{tok}', skipping")
    return sorted(set(out))


def _norm_options(v):
    valid = set(_STATIC_OPTIONS.keys()) | set(_DYNAMIC_OPTION_NAMES)
    if v == "all":
        return sorted(valid)
    items = ([t for t in v.replace(",", " ").split() if t]
             if isinstance(v, str) else list(v))
    for it in items:
        if it.lower() not in valid:
            raise ValueError(f"unknown option: {it}")
    return [it.lower() for it in items]


def _norm_lengths(v):
    simple = {"actual", "minus4", "plus4", "zero", "header20", "max"}

    def is_valid(m):
        if m in simple or m == "mingled":
            return True
        return bool(re.match(r"^pad\d+_(exact|minus|plus|zero)$", m))

    if v == "all":
        return sorted(simple) + ["mingled"]

    items = ([t for t in v.replace(",", " ").split() if t]
             if isinstance(v, str) else list(v))
    for it in items:
        if not is_valid(it):
            raise ValueError(f"Unknown length mode: {it}")
    return items


def _norm_ttls(v):
    if isinstance(v, int):
        items = [str(v)]
    elif isinstance(v, str):
        items = [t for t in v.replace(",", " ").split() if t]
    else:
        items = []
        try:
            for x in v:
                if isinstance(x, str):
                    items.extend([t for t in x.replace(",", " ").split() if t])
                else:
                    items.append(str(x))
        except TypeError:
            items = [str(v)]

    out = []
    for tok in items:
        tok = tok.strip()
        if not tok:
            continue
        try:
            if "-" in tok and not tok.startswith("-"):
                a, b = tok.split("-", 1)
                start = int(a.strip())
                end = int(b.strip())
                if start > end:
                    print(f"[!] TTL range '{tok}': start({start}) > end({end}), swapping")
                    start, end = end, start
                for t in range(start, end + 1):
                    if 0 <= t <= 255:
                        out.append(t)
                    else:
                        print(f"[!] TTL {t} out of IPv4 range 0-255, skipping")
            else:
                t = int(tok)
                if 0 <= t <= 255:
                    out.append(t)
                else:
                    print(f"[!] TTL {t} out of IPv4 range 0-255, skipping")
        except (ValueError, TypeError):
            print(f"[!] bad TTL value '{tok}', skipping")

    if not out:
        raise ValueError("TTL_LIST has no valid values (must be 0-255)")
    if 0 in out:
        print("[!] TTL 0 detected — packet dies at sender; usually means 'same host only'")
    return sorted(set(out))


def _probes_count(proto):
    c = PROBES_PER_PROTOCOL
    if isinstance(c, dict):
        n = c.get(proto, c.get(str(proto), c.get("default", 1)))
    else:
        n = c
    return max(1, int(n))


_ICMP_UNREACH_CODES = {
    0: "NET_UNREACH", 1: "HOST_UNREACH", 2: "PROTO_UNREACH", 3: "PORT_UNREACH",
    4: "FRAG_NEEDED_DF_SET", 5: "SRC_ROUTE_FAILED", 6: "DEST_NET_UNKNOWN",
    7: "DEST_HOST_UNKNOWN", 8: "SRC_HOST_ISOLATED", 9: "NET_ADMIN_PROHIBITED",
    10: "HOST_ADMIN_PROHIBITED", 11: "NET_UNREACH_FOR_TOS",
    12: "HOST_UNREACH_FOR_TOS", 13: "COMM_ADMIN_PROHIBITED",
    14: "HOST_PRECEDENCE_VIOLATION", 15: "PRECEDENCE_CUTOFF",
}
_ICMP_TIMEX_CODES = {0: "TTL_EXPIRED_IN_TRANSIT", 1: "FRAG_REASSEMBLY_TIME_EXCEEDED"}
_ICMP_PARAMPROB_CODES = {0: "PTR_INDICATES_ERROR", 1: "MISSING_REQUIRED_OPTION", 2: "BAD_LENGTH"}
_ICMP_TYPE_NAMES = {0: "ECHO_REPLY", 4: "SOURCE_QUENCH", 5: "REDIRECT", 8: "ECHO_REQUEST"}


def _fmt_icmp(t, c):
    if t == 3:
        label = _ICMP_UNREACH_CODES.get(c, f"UNREACH_CODE_{c}")
    elif t == 11:
        label = _ICMP_TIMEX_CODES.get(c, f"TIMEX_CODE_{c}")
    elif t == 12:
        label = _ICMP_PARAMPROB_CODES.get(c, f"PARAMPROB_CODE_{c}")
    else:
        label = _ICMP_TYPE_NAMES.get(t, f"TYPE_{t}")
    return f"ICMP {t}/{c} {label}".strip()


def _bump(d, key, outcome):
    if not key:
        return
    d.setdefault(key, {})
    d[key][outcome] = d[key].get(outcome, 0) + 1


def _scan_one_target(target_ip, opt_name, router_set, proto_list, ihls, lengths):
    sent = 0
    responded = 0
    per_proto = {}
    router_hits = {}
    consecutive_timeouts = 0
    gave_up = False
    opt_l = opt_name.lower()

    router_key = (f"{target_ip}|{','.join(router_set)}" if router_set
                  else f"{target_ip}")
    label = f"tgt={target_ip} {opt_name}" + (
        f"|{','.join(router_set)}" if router_set else "")

    try:
        ip_dst, opt_bytes = prepare_option(
            opt_name, target_ip, router_set, AUTO_LSRR_SWAP)
    except Exception as exc:
        _out(f"[-] opt {opt_name} tgt={target_ip} r={router_set}: {exc}")
        return {"sent": 0, "responded": 0, "per_proto": {},
                "router_hits": {}, "gave_up": False, "label": label}

    chain = [str(GW_IP) if GW_IP else "GW"] + list(router_set) + [target_ip]
    ttl = proto = ihl_mode = length_mode = None
    inner_ttl = inner_opt_name = inner_src = inner_dst = None

    def _rec(outcome, detail="", peer="", extra=None):
        entry = {
            "target": target_ip, "routers": list(router_set), "chain": chain,
            "option": opt_name, "proto": proto, "ttl": ttl,
            "ihl_mode": str(ihl_mode), "length_mode": length_mode,
            "outcome": outcome, "detail": detail, "peer": peer,
        }
        if inner_ttl is not None:
            entry["inner_ttl"] = inner_ttl
        if inner_src is not None:
            entry["inner_src"] = inner_src
        if inner_dst is not None:
            entry["inner_dst"] = inner_dst
        if inner_opt_name is not None and inner_opt_name != "none":
            entry["inner_opt"] = inner_opt_name
        if extra:
            entry.update(extra)
        _record(entry)

    for proto in proto_list:
        if gave_up:
            break
        per_proto.setdefault(proto, 0)

        is_tunnel = proto in _TUNNEL_PROTOS_WITH_INNER
        inner_variants = (_expand_inner_variants(proto) if is_tunnel
                          else [(None, None, b"", None, None)])

        probe_matrix = _build_probe_matrix(
            TTL_LIST, inner_variants, is_tunnel, TTL_MATRIX_MODE)

        for outer_ttl, v_ttl, v_opt_name, v_opt_bytes, v_src, v_dst in probe_matrix:
            if gave_up:
                break
            ttl = outer_ttl
            inner_ttl = v_ttl
            inner_opt_name = v_opt_name
            inner_src = v_src
            inner_dst = v_dst

            inner_ctx = None
            if is_tunnel and v_ttl is not None:
                inner_ctx = (v_ttl, v_opt_bytes, v_src, v_dst)

            for ihl_mode in ihls:
                if gave_up:
                    break
                for length_mode in lengths:
                    if gave_up:
                        break
                    try:
                        pad_bytes, length_fn = parse_length_mode(length_mode)
                    except ValueError as exc:
                        _out(f"[-] len {length_mode}: {exc}")
                        continue

                    opt_final, payload_pad = apply_pad(opt_bytes, pad_bytes)
                    ihl = compute_ihl(ihl_mode, opt_final)
                    count = _probes_count(proto)

                    for _ in range(count):
                        if (MAX_TOTAL_PROBES_PER_PROTOCOL is not None and
                                per_proto[proto] >= MAX_TOTAL_PROBES_PER_PROTOCOL):
                            break
                        sent += 1
                        per_proto[proto] += 1

                        pref = f"tgt={target_ip} ttl={ttl} p={proto:3d} {opt_name}"
                        if opt_l in ("lsrr", "ssrr") and router_set:
                            pref += f" r={','.join(router_set)}"
                        if v_ttl is not None:
                            pref += f" inner_ttl={v_ttl}"
                        if v_src:
                            pref += f" inner_src={v_src}"
                        if v_dst:
                            pref += f" inner_dst={v_dst}"
                        if v_opt_name and v_opt_name != "none":
                            pref += f" inner_opt={v_opt_name}"
                        if ihl_mode != "auto":
                            pref += f" ihl={ihl}"
                        pref += f" len={length_mode}"

                        if DRY_RUN:
                            _out(f"[dry] {pref}")
                            _rec("dry")
                            continue

                        is_timeout = False

                        if proto == 6:
                            st = tcp_handshake(ip_dst, ttl, opt_final,
                                               ihl_mode, payload_pad, length_fn)
                            if st is None:
                                _out(f"[ ] {pref} -> timeout")
                                is_timeout = True
                                _rec("timeout")
                            elif isinstance(st, tuple) and st and st[0] == "ICMP":
                                src = st[1]
                                t = st[2]
                                c = st[3]
                                qp = st[4] if len(st) > 4 else None
                                qpn = st[5] if len(st) > 5 else ""
                                _out(f"[!] {pref} -> {_fmt_icmp(t, c)} from {src}"
                                     + (f" (quoted={qpn})" if qpn else ""))
                                _bump(router_hits, router_key, f"icmp{t}/{c}")
                                _rec("icmp", _fmt_icmp(t, c), src,
                                     extra={"icmp_quoted_proto": qp,
                                            "icmp_quoted_proto_name": qpn})
                            else:
                                payload = b"\x16\x03\x01\x00\x2f" + _rand_bytes(47)
                                ip_kw = dict(dst=ip_dst, ttl=ttl,
                                             options=opt_final, ihl=ihl)
                                resp, il = send_raw(
                                    payload, st, target_ip, ip_kw=ip_kw,
                                    payload_pad=payload_pad, length_fn=length_fn)
                                if resp == b"RST":
                                    _out(f"[!] {pref} -> TCP RST")
                                    _bump(router_hits, router_key, "rst")
                                    _rec("rst", "", target_ip)
                                elif resp == b"FIN":
                                    _out(f"[!] {pref} -> TCP FIN")
                                    _bump(router_hits, router_key, "fin")
                                    _rec("fin", "", target_ip)
                                elif resp == b"ICMP":
                                    if il:
                                        item = il[-1]
                                        if len(item) >= 5:
                                            src, t, c, qp, qpn = item[:5]
                                        else:
                                            src, t, c = item[:3]
                                            qp, qpn = None, ""
                                        _out(f"[!] {pref} -> {_fmt_icmp(t, c)} from {src}"
                                             + (f" (quoted={qpn})" if qpn else ""))
                                        _bump(router_hits, router_key, f"icmp{t}/{c}")
                                        _rec("icmp", _fmt_icmp(t, c), src,
                                             extra={"icmp_quoted_proto": qp,
                                                    "icmp_quoted_proto_name": qpn})
                                    else:
                                        _out(f"[!] {pref} -> ICMP")
                                        _rec("icmp")
                                elif resp:
                                    responded += 1
                                    _out(f"[+] {pref} -> TCP {len(resp)}B")
                                    _bump(router_hits, router_key, "tcp")
                                    _rec("tcp", f"{len(resp)}B", target_ip)
                                else:
                                    _out(f"[ ] {pref} -> timeout")
                                    is_timeout = True
                                    _rec("timeout")
                        else:
                            try:
                                pkt, actual_len, _, _ = build_probe(
                                    target_ip, ip_dst, proto, ttl, opt_final, ihl,
                                    payload_pad, length_fn, inner_ctx=inner_ctx)
                            except Exception as exc:
                                _out(f"[-] build: {exc}")
                                _rec("build_error", str(exc))
                                continue
                            try:
                                resp = _sr1_tunnel(pkt, TIMEOUT)
                            except Exception as exc:
                                _out(f"[-] send: {exc}")
                                _rec("send_error", str(exc))
                                continue

                            if resp is None:
                                _out(f"[ ] {pref} act={actual_len} -> timeout")
                                is_timeout = True
                                _rec("timeout", f"act={actual_len}")
                            elif resp.haslayer(ICMP):
                                responded += 1
                                src = resp[IP].src if resp.haslayer(IP) else "?"
                                t, c = resp[ICMP].type, resp[ICMP].code
                                qp, qpn = _extract_icmp_quoted_proto(resp)
                                _out(f"[!] {pref} act={actual_len} -> "
                                     f"{_fmt_icmp(t, c)} from {src}"
                                     + (f" (quoted={qpn})" if qpn else ""))
                                _bump(router_hits, router_key, f"icmp{t}/{c}")
                                _rec("icmp", _fmt_icmp(t, c), src,
                                     extra={"icmp_quoted_proto": qp,
                                            "icmp_quoted_proto_name": qpn})
                            elif resp.haslayer(TCP):
                                responded += 1
                                _out(f"[+] {pref} act={actual_len} -> TCP flags={resp[TCP].flags}")
                                _bump(router_hits, router_key, "tcp")
                                _rec("tcp", f"flags={resp[TCP].flags}",
                                     resp[IP].src if resp.haslayer(IP) else target_ip)
                            elif resp.haslayer(UDP):
                                responded += 1
                                _out(f"[+] {pref} act={actual_len} -> UDP")
                                _bump(router_hits, router_key, "udp")
                                _rec("udp", "",
                                     resp[IP].src if resp.haslayer(IP) else target_ip)
                            else:
                                responded += 1
                                summary_word = resp.summary().split()[0]
                                _out(f"[+] {pref} act={actual_len} -> {summary_word}")
                                _bump(router_hits, router_key, "other")
                                _rec("other", summary_word,
                                     resp[IP].src if resp.haslayer(IP) else target_ip)

                            if DELAY > 0:
                                time.sleep(DELAY)

                        if is_timeout:
                            consecutive_timeouts += 1
                            if (MAX_CONSECUTIVE_TIMEOUTS > 0 and
                                    consecutive_timeouts >= MAX_CONSECUTIVE_TIMEOUTS):
                                _out(f"[x] {label} -> skipped after "
                                     f"{consecutive_timeouts} consecutive timeouts "
                                     f"(remaining TTL matrix entries skipped; set "
                                     f"MAX_CONSECUTIVE_TIMEOUTS=0 to disable)")
                                _rec("gave_up",
                                     f"after {consecutive_timeouts} consecutive timeouts")
                                gave_up = True
                                break
                        else:
                            consecutive_timeouts = 0

    return {
        "sent": sent, "responded": responded, "per_proto": per_proto,
        "router_hits": router_hits, "gave_up": gave_up, "label": label,
    }


# ═══════════════════ REPORT WRITERS ═══════════════════

def write_json_report(records, meta, path, mode="overwrite"):
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        if mode == "append" and os.path.exists(path) and os.path.getsize(path) > 0:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    old = json.load(f)
                old_records = old.get("records", [])
                merged = old_records + list(records)
                meta["merged_from_prior_run"] = True
                meta["prior_record_count"] = len(old_records)
                with open(path, "w", encoding="utf-8") as f:
                    json.dump({"meta": meta, "records": merged},
                              f, indent=2, default=str)
                print(f"[*] JSON report appended: {path} "
                      f"({len(old_records)} + {len(records)} = {len(merged)})")
                return
            except Exception as exc:
                print(f"[!] JSON append failed ({exc}); overwriting instead")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"meta": meta, "records": list(records)},
                      f, indent=2, default=str)
        print(f"[*] JSON report written: {path}")
    except Exception as exc:
        print(f"[!] JSON report failed: {exc}")


def write_csv_report(records, path, mode="overwrite"):
    fields = ["ts", "target", "chain", "option", "routers", "proto", "ttl",
              "ihl_mode", "length_mode", "outcome", "detail", "peer",
              "inner_ttl", "inner_src", "inner_dst", "inner_opt",
              "icmp_quoted_proto", "icmp_quoted_proto_name"]
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        file_exists = os.path.exists(path) and os.path.getsize(path) > 0
        if mode == "append" and file_exists:
            f_mode, write_header, action = "a", False, "appended"
        else:
            f_mode, write_header, action = "w", True, "written"
        with open(path, f_mode, newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            if write_header:
                w.writeheader()
            for r in records:
                row = dict(r)
                row["chain"] = ">".join(row.get("chain", []))
                row["routers"] = ",".join(row.get("routers", []))
                w.writerow(row)
        print(f"[*] CSV report {action}: {path}")
    except Exception as exc:
        print(f"[!] CSV report failed: {exc}")


def print_sorted_lists(all_results, router_hits):
    if not PRINT_SORTED_LISTS:
        return
    rows = []
    for rk, counts in router_hits.items():
        total_hits = sum(v for v in counts.values())
        rows.append((rk, total_hits, counts))

    print("\n[*] --- sorted by total hits (desc) ---")
    for rk, total_hits, counts in sorted(rows, key=lambda x: x[1], reverse=True)[:40]:
        print(f"    {rk:<50} hits={total_hits:<4} {counts}")

    print("\n[*] --- alphabetical by target|routers ---")
    for rk, total_hits, counts in sorted(rows, key=lambda x: x[0])[:40]:
        print(f"    {rk:<50} {counts}")

    icmp_counts = {}
    for r in RESULTS_LOG:
        if r.get("outcome") == "icmp":
            k = r.get("detail") or "ICMP"
            icmp_counts[k] = icmp_counts.get(k, 0) + 1
    if icmp_counts:
        print("\n[*] --- ICMP types seen (desc) ---")
        for k, c in sorted(icmp_counts.items(), key=lambda x: x[1], reverse=True):
            print(f"    {k:<30} x{c}")


# ═══════════════════ HTML REPORT ═══════════════════

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IP Mismatch Scan Report</title>
<style>
  :root{
    --bg:#0f1117; --panel:#171a23; --border:#2a2f3d; --text:#e4e6eb; --muted:#8b93a7;
    --ok:#3fcf8e; --icmp:#f5a623; --rst:#ef5350; --fin:#ab47bc;
    --timeout:#4a5160; --other:#42a5f5; --dry:#6c7383;
  }
  *{box-sizing:border-box;}
  body{background:var(--bg);color:var(--text);font-family:Consolas,Menlo,monospace;margin:0;padding:0;}
  header{padding:16px 20px;border-bottom:1px solid var(--border);background:var(--panel);}
  header h1{margin:0 0 4px;font-size:18px;}
  header .meta{color:var(--muted);font-size:12px;}
  nav{display:flex;gap:4px;padding:8px 20px;background:var(--panel);border-bottom:1px solid var(--border);flex-wrap:wrap;}
  nav button{background:transparent;border:1px solid var(--border);color:var(--text);padding:6px 12px;border-radius:4px;cursor:pointer;font-size:12px;font-family:inherit;}
  nav button.active{background:var(--ok);color:#0f1117;border-color:var(--ok);font-weight:bold;}
  main{padding:16px 20px;}
  .filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center;}
  .filters input[type=text],.filters select{background:#0c0e13;border:1px solid var(--border);color:var(--text);padding:5px 8px;border-radius:4px;font-size:12px;font-family:inherit;}
  table{border-collapse:collapse;width:100%;font-size:12px;}
  th,td{border:1px solid var(--border);padding:5px 8px;text-align:left;white-space:nowrap;}
  th{background:var(--panel);cursor:pointer;position:sticky;top:0;user-select:none;}
  th.sorted-asc::after{content:" \25B2";}
  th.sorted-desc::after{content:" \25BC";}
  tr:nth-child(even){background:#12151d;}
  .badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-weight:bold;color:#0f1117;}
  .b-tcp,.b-udp,.b-other{background:var(--ok);}
  .b-icmp{background:var(--icmp);}
  .b-rst{background:var(--rst);}
  .b-fin{background:var(--fin);}
  .b-timeout{background:var(--timeout);color:#e4e6eb;}
  .b-dry{background:var(--dry);}
  .b-gave_up{background:var(--rst);}
  .b-yes{background:var(--ok);}
  .b-no{background:var(--timeout);color:#e4e6eb;}
  .b-proto{background:#42a5f5;color:#0f1117;}
  .count{color:var(--muted);font-size:12px;margin-left:8px;}
  svg{background:#0c0e13;border:1px solid var(--border);border-radius:6px;}
  .node-label{fill:var(--text);font-size:11px;font-family:Consolas,Menlo,monospace;}
  .lane-label{fill:var(--muted);font-size:10px;}
  .legend{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0;font-size:11px;color:var(--muted);align-items:center;}
  .legend .sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:middle;}
</style>
</head>
<body>
<header>
  <h1>IP-options Mismatch Scan Report</h1>
  <div class="meta" id="meta-line"></div>
</header>
<nav id="tabs"></nav>
<main id="tab-content"></main>

<script id="records-data" type="application/json">__DATA__</script>
<script id="meta-data" type="application/json">__META__</script>
<script>
const RECORDS = JSON.parse(document.getElementById('records-data').textContent);
const META = JSON.parse(document.getElementById('meta-data').textContent);
const OUTCOME_ORDER = ["tcp","udp","other","icmp","rst","fin","timeout","dry","gave_up"];

function badge(o){
  if(o===true || o==='yes') return '<span class="badge b-yes">YES</span>';
  if(o===false || o==='no') return '<span class="badge b-no">NO</span>';
  return '<span class="badge b-'+o+'">'+o+'</span>';
}
function uniq(arr){ return Array.from(new Set(arr)).sort(); }

function isReach(r){
  if(['timeout','dry','gave_up','build_error','send_error'].includes(r.outcome)) return false;
  const dest = r.inner_dst || r.target;
  if(r.peer && (r.peer === dest || r.peer === r.target)) {
    if(r.outcome === 'icmp' && r.detail && r.detail.indexOf('ECHO_REPLY')>=0) return true;
    if(r.outcome === 'icmp' && r.detail &&
       (r.detail.indexOf('UNREACH')>=0 || r.detail.indexOf('TIMEX')>=0 || r.detail.indexOf('PARAMPROB')>=0)) return false;
    if(['tcp','udp','other'].includes(r.outcome)) return true;
  }
  if(['tcp','udp','other'].includes(r.outcome) && !r.peer) return true;
  return false;
}

function computeReachability(){
  const groups = {};
  RECORDS.forEach(r=>{
    const key = r.target+'|'+r.proto+'|'+r.option+'|'+(r.routers||[]).join(',');
    if(!groups[key]) groups[key] = {
      target:r.target, proto:r.proto, option:r.option,
      routers:r.routers||[], chain:r.chain||[], records:[]
    };
    groups[key].records.push(r);
  });
  const rows = Object.values(groups).map(g=>{
    const recs = g.records.slice();
    recs.sort((a,b)=> (a.ttl-b.ttl) || ((a.inner_ttl||0)-(b.inner_ttl||0)));
    const reachRecs = recs.filter(isReach);
    const reached = reachRecs.length > 0;
    let ttl_reached = null;
    if(reached) ttl_reached = Math.min(...reachRecs.map(r=>r.ttl));
    let hop_before = null;
    if(reached && ttl_reached !== null){
      const before = recs.filter(r=> r.ttl < ttl_reached);
      if(before.length){
        const last = before[before.length-1];
        hop_before = {
          ip: last.peer,
          detail: last.detail,
          outcome: last.outcome,
          ttl: last.ttl,
          inner_ttl: last.inner_ttl,
          quoted_proto_name: last.icmp_quoted_proto_name || ''
        };
      }
    }
    const lastRec = recs[recs.length-1] || {};
    const outcomes = {};
    recs.forEach(r=> outcomes[r.outcome]=(outcomes[r.outcome]||0)+1);
    return {
      target: g.target,
      proto: g.proto,
      option: g.option,
      routers: (g.routers||[]).join(','),
      chain: (g.chain||[]).join(' > '),
      reached: reached,
      ttl_reached: ttl_reached===null?'':ttl_reached,
      hop_before_ip: hop_before && hop_before.ip ? hop_before.ip : '',
      hop_before_detail: hop_before ? (hop_before.outcome + (hop_before.detail?' '+hop_before.detail:'')) : '',
      hop_before_ttl: hop_before ? hop_before.ttl : '',
      hop_before_quoted_proto: hop_before ? hop_before.quoted_proto_name : '',
      last_peer: lastRec.peer || '',
      last_outcome: lastRec.outcome || '',
      sent: recs.length,
      outcomes: Object.entries(outcomes).map(([k,v])=>k+':'+v).join(' ')
    };
  });
  rows.sort((a,b)=> a.target.localeCompare(b.target) || a.proto-b.proto);
  return rows;
}

const REACH_ROWS = computeReachability();
const REACHED_COUNT = REACH_ROWS.filter(r=>r.reached).length;

document.getElementById('meta-line').textContent =
  'target='+JSON.stringify(META.config.target_ip)+
  '  gw='+META.config.gw_ip+
  '  probes='+META.totals.sent+
  '  responded='+META.totals.responded+
  '  ttl_matrix='+META.config.ttl_matrix_mode+
  '  reached='+REACHED_COUNT+'/'+REACH_ROWS.length+
  '  generated='+META.generated_at;

const TABS = [
  {id:'topo', label:'Topology Diagram', render: renderTopology},
  {id:'reach', label:'Destination Reachability', render: renderReachability},
  {id:'pathmap', label:'Path Mapping', render: renderPathMapping},
  {id:'ttlmatrix', label:'TTL Matrix', render: renderTTLMatrix},
  {id:'table', label:'Results Table', render: renderTable},
  {id:'targets', label:'Target Summary', render: renderTargetSummary},
  {id:'routers', label:'Router Hits', render: renderRouterHits},
  {id:'icmp', label:'ICMP Breakdown', render: renderIcmp},
  {id:'skipped', label:'Skipped / Timeouts', render: renderSkipped},
];
const navEl = document.getElementById('tabs');
const contentEl = document.getElementById('tab-content');
TABS.forEach(t=>{
  const b = document.createElement('button');
  b.textContent = t.label;
  b.id = 'nav-'+t.id;
  b.onclick = ()=>showTab(t.id);
  navEl.appendChild(b);
});
function showTab(id){
  TABS.forEach(t=>document.getElementById('nav-'+t.id).classList.toggle('active', t.id===id));
  const t = TABS.find(t=>t.id===id);
  contentEl.innerHTML = '';
  t.render(contentEl);
}
function buildFilterableTable(container, rows, columns, opts){
  opts = opts || {};
  let sortKey = opts.defaultSort || columns[0].key;
  let sortDir = 'desc';
  const filterState = {};

  const wrap = document.createElement('div');
  const filters = document.createElement('div');
  filters.className = 'filters';
  columns.forEach(col=>{
    if(col.filter === 'select'){
      const sel = document.createElement('select');
      const optsList = uniq(rows.map(r=>String(r[col.key])));
      sel.innerHTML = '<option value="">'+col.label+' (all)</option>' +
        optsList.map(v=>'<option value="'+v+'">'+v+'</option>').join('');
      sel.onchange = ()=>{ filterState[col.key]=sel.value; redraw(); };
      filters.appendChild(sel);
    } else if(col.filter !== false){
      const inp = document.createElement('input');
      inp.type = 'text';
      inp.placeholder = 'filter '+col.label;
      inp.oninput = ()=>{ filterState[col.key]=inp.value; redraw(); };
      filters.appendChild(inp);
    }
  });
  const countEl = document.createElement('span');
  countEl.className = 'count';
  filters.appendChild(countEl);
  wrap.appendChild(filters);

  const table = document.createElement('table');
  const thead = document.createElement('thead');
  const trh = document.createElement('tr');
  columns.forEach(col=>{
    const th = document.createElement('th');
    th.textContent = col.label;
    th.onclick = ()=>{
      if(sortKey===col.key){ sortDir = sortDir==='asc'?'desc':'asc'; }
      else { sortKey = col.key; sortDir='asc'; }
      redraw();
    };
    trh.appendChild(th);
  });
  thead.appendChild(trh);
  table.appendChild(thead);
  const tbody = document.createElement('tbody');
  table.appendChild(tbody);
  wrap.appendChild(table);
  container.appendChild(wrap);

  function redraw(){
    let data = rows.filter(r=>{
      return columns.every(col=>{
        const fv = filterState[col.key];
        if(!fv) return true;
        return String(r[col.key]).toLowerCase().includes(fv.toLowerCase());
      });
    });
    data.sort((a,b)=>{
      let av=a[sortKey], bv=b[sortKey];
      if(typeof av==='number' && typeof bv==='number') return sortDir==='asc'? av-bv : bv-av;
      av=String(av); bv=String(bv);
      return sortDir==='asc'? av.localeCompare(bv) : bv.localeCompare(av);
    });
    Array.from(trh.children).forEach((th,i)=>{
      th.classList.remove('sorted-asc','sorted-desc');
      if(columns[i].key===sortKey) th.classList.add(sortDir==='asc'?'sorted-asc':'sorted-desc');
    });
    tbody.innerHTML = data.slice(0, opts.limit||3000).map(r=>{
      return '<tr>'+columns.map(col=>{
        let v = r[col.key];
        if(col.badge) v = badge(v);
        return '<td>'+v+'</td>';
      }).join('')+'</tr>';
    }).join('');
    countEl.textContent = data.length+' / '+rows.length+' rows';
  }
  redraw();
}

function renderReachability(container){
  const rows = REACH_ROWS.map(r=>({
    target:r.target,
    proto:r.proto,
    option:r.option,
    routers:r.routers,
    chain:r.chain,
    reached:r.reached,
    ttl_reached:r.ttl_reached,
    hop_before_ip:r.hop_before_ip,
    hop_before_detail:r.hop_before_detail,
    hop_before_ttl:r.hop_before_ttl,
    hop_before_quoted_proto:r.hop_before_quoted_proto,
    last_peer:r.last_peer,
    last_outcome:r.last_outcome,
    sent:r.sent,
    outcomes:r.outcomes
  }));
  buildFilterableTable(container, rows, [
    {key:'target', label:'Target'},
    {key:'proto', label:'Proto', filter:'select'},
    {key:'option', label:'Option', filter:'select'},
    {key:'chain', label:'Chain'},
    {key:'reached', label:'Reached', filter:'select', badge:true},
    {key:'ttl_reached', label:'TTL Reached', filter:'select'},
    {key:'hop_before_ip', label:'Hop Before IP'},
    {key:'hop_before_ttl', label:'Hop Before TTL'},
    {key:'hop_before_detail', label:'Hop Before Detail'},
    {key:'hop_before_quoted_proto', label:'Hop Before Quoted Proto', filter:'select'},
    {key:'last_peer', label:'Last Peer'},
    {key:'last_outcome', label:'Last Outcome', filter:'select'},
    {key:'sent', label:'Sent'},
    {key:'outcomes', label:'Outcomes'},
  ], {defaultSort:'target'});
}

function renderTTLMatrix(container){
  const by = {};
  RECORDS.forEach(r=>{
    const key = r.proto+'|'+r.ttl+'|'+(r.inner_ttl==null?'':r.inner_ttl);
    if(!by[key]) by[key] = {
      proto: r.proto, ttl: r.ttl,
      inner_ttl: r.inner_ttl==null?'':r.inner_ttl,
      sent: 0, responded: 0, reached: 0,
      srcs: new Set(), dsts: new Set(), quoted: new Set(), outcomes: {}
    };
    by[key].sent++;
    by[key].outcomes[r.outcome] = (by[key].outcomes[r.outcome]||0)+1;
    if(['tcp','udp','other','icmp'].includes(r.outcome)) by[key].responded++;
    if(isReach(r)) by[key].reached++;
    if(r.peer) by[key].srcs.add(r.peer);
    if(r.target) by[key].dsts.add(r.target);
    if(r.icmp_quoted_proto_name) by[key].quoted.add(r.icmp_quoted_proto_name);
  });
  const rows = Object.values(by).map(r=>({
    proto: r.proto,
    ttl: r.ttl,
    inner_ttl: r.inner_ttl,
    sent: r.sent,
    responded: r.responded,
    reached: r.reached,
    srcs: Array.from(r.srcs).join(', '),
    dsts: Array.from(r.dsts).join(', '),
    quoted: Array.from(r.quoted).join(', '),
    outcomes: Object.entries(r.outcomes).map(([k,v])=>k+':'+v).join(' ')
  }));
  rows.sort((a,b)=>{
    if(a.proto!==b.proto) return a.proto-b.proto;
    if(a.ttl!==b.ttl) return a.ttl-b.ttl;
    return (Number(a.inner_ttl)||0) - (Number(b.inner_ttl)||0);
  });
  buildFilterableTable(container, rows, [
    {key:'proto', label:'Proto', filter:'select'},
    {key:'ttl', label:'Outer TTL', filter:'select'},
    {key:'inner_ttl', label:'Inner TTL', filter:'select'},
    {key:'sent', label:'Sent'},
    {key:'responded', label:'Responded'},
    {key:'reached', label:'Reached'},
    {key:'srcs', label:'Responder IPs'},
    {key:'dsts', label:'Dest IPs'},
    {key:'quoted', label:'ICMP Quoted Proto', filter:'select'},
    {key:'outcomes', label:'Outcomes'},
  ], {defaultSort:'proto'});
}

function renderTable(container){
  const rows = RECORDS.map(r=>({
    target:r.target,
    chain:(r.chain||[]).join(' > '),
    option:r.option,
    proto:r.proto,
    ttl:r.ttl,
    inner_ttl:r.inner_ttl==null?'':r.inner_ttl,
    inner_src:r.inner_src||'',
    inner_dst:r.inner_dst||'',
    inner_opt:r.inner_opt||'',
    src:r.peer||'',
    dest:r.target||'',
    reach:isReach(r),
    icmp_quoted_proto:r.icmp_quoted_proto==null?'':r.icmp_quoted_proto,
    icmp_quoted_proto_name:r.icmp_quoted_proto_name||'',
    ihl_mode:r.ihl_mode,
    length_mode:r.length_mode,
    outcome:r.outcome,
    detail:r.detail||'',
    peer:r.peer||''
  }));
  buildFilterableTable(container, rows, [
    {key:'target', label:'Target'},
    {key:'dest', label:'Dest'},
    {key:'src', label:'Src / Responder'},
    {key:'reach', label:'Reached', filter:'select', badge:true},
    {key:'chain', label:'Path'},
    {key:'option', label:'Option', filter:'select'},
    {key:'proto', label:'Proto', filter:'select'},
    {key:'ttl', label:'TTL', filter:'select'},
    {key:'inner_ttl', label:'Inner TTL', filter:'select'},
    {key:'inner_src', label:'Inner Src'},
    {key:'inner_dst', label:'Inner Dst'},
    {key:'inner_opt', label:'Inner Opt', filter:'select'},
    {key:'icmp_quoted_proto_name', label:'ICMP Quoted Proto', filter:'select'},
    {key:'icmp_quoted_proto', label:'Quoted Proto #'},
    {key:'ihl_mode', label:'IHL'},
    {key:'length_mode', label:'Len Mode', filter:'select'},
    {key:'outcome', label:'Outcome', filter:'select', badge:true},
    {key:'detail', label:'Detail'},
    {key:'peer', label:'Peer'},
  ], {defaultSort:'target'});
}

function renderTargetSummary(container){
  const by = {};
  RECORDS.forEach(r=>{
    if(!by[r.target]) by[r.target] = {target:r.target, sent:0, reached:0};
    by[r.target].sent++;
    if(isReach(r)) by[r.target].reached++;
    by[r.target][r.outcome] = (by[r.target][r.outcome]||0)+1;
  });
  const rows = Object.values(by).map(r=>{
    OUTCOME_ORDER.forEach(o=>{ if(r[o]===undefined) r[o]=0; });
    return r;
  });
  buildFilterableTable(container, rows, [
    {key:'target', label:'Target'},
    {key:'sent', label:'Sent'},
    {key:'reached', label:'Reached Probes'},
    ...OUTCOME_ORDER.map(o=>({key:o, label:o}))
  ], {defaultSort:'sent'});
}

function renderRouterHits(container){
  const rows = Object.entries(META.router_hits||{}).map(([key, counts])=>{
    const total = Object.values(counts).reduce((a,b)=>a+b,0);
    const row = {key, total};
    Object.keys(counts).forEach(k=>{ row[k]=counts[k]; });
    return row;
  });
  const extraCols = uniq(rows.flatMap(r=>Object.keys(r))).filter(k=>k!=='key' && k!=='total');
  buildFilterableTable(container, rows, [
    {key:'key', label:'Target | Routers'},
    {key:'total', label:'Total'},
    ...extraCols.map(o=>({key:o, label:o})),
  ], {defaultSort:'total'});
}

function renderIcmp(container){
  const by = {};
  RECORDS.filter(r=>r.outcome==='icmp').forEach(r=>{
    const qpn = r.icmp_quoted_proto_name || 'unknown';
    const k = (r.detail || 'ICMP')+' | quoted='+qpn;
    if(!by[k]) by[k] = {
      detail:r.detail||'ICMP',
      quoted_proto_name: qpn,
      quoted_proto_num: r.icmp_quoted_proto==null?'':r.icmp_quoted_proto,
      count:0, targets:new Set(), peers:new Set()
    };
    by[k].count++;
    by[k].targets.add(r.target);
    if(r.peer) by[k].peers.add(r.peer);
  });
  const rows = Object.values(by).map(r=>({
    detail:r.detail,
    quoted_proto_name:r.quoted_proto_name,
    quoted_proto_num:r.quoted_proto_num,
    count:r.count,
    targets:Array.from(r.targets).join(', '),
    peers:Array.from(r.peers).join(', ')
  }));
  rows.sort((a,b)=> b.count - a.count);
  buildFilterableTable(container, rows, [
    {key:'detail', label:'ICMP Type/Code'},
    {key:'quoted_proto_name', label:'ICMP Quoted Proto', filter:'select'},
    {key:'quoted_proto_num', label:'Quoted Proto #'},
    {key:'count', label:'Count'},
    {key:'targets', label:'Targets Seen On'},
    {key:'peers', label:'Responders'},
  ], {defaultSort:'count'});
}

function renderSkipped(container){
  const rows = (META.gave_up||[]).map(label=>({type:'gave_up', label}));
  const timeoutCounts = {};
  RECORDS.filter(r=>r.outcome==='timeout').forEach(r=>{
    const k = (r.chain||[]).join(' > ')+' | '+r.option+' | proto='+r.proto;
    timeoutCounts[k] = (timeoutCounts[k]||0)+1;
  });
  Object.entries(timeoutCounts).forEach(([k,c])=>{
    rows.push({type:'timeout', label:k+'  (x'+c+')'});
  });
  buildFilterableTable(container, rows, [
    {key:'type', label:'Type', filter:'select'},
    {key:'label', label:'Detail'},
  ], {defaultSort:'type'});
}

function renderPathMapping(container){
  const by = {};
  RECORDS.forEach(r=>{
    const chain = (r.chain||[]).join(' -> ');
    if(!by[chain]) by[chain] = {chain, option:r.option, total:0, reached:0, quoted:new Set()};
    by[chain].total++;
    if(isReach(r)) by[chain].reached++;
    if(r.icmp_quoted_proto_name) by[chain].quoted.add(r.icmp_quoted_proto_name);
    by[chain][r.outcome] = (by[chain][r.outcome]||0)+1;
  });
  const rows = Object.values(by).map(r=>{
    OUTCOME_ORDER.forEach(o=>{ if(r[o]===undefined) r[o]=0; });
    return {
      chain:r.chain, option:r.option, total:r.total, reached:r.reached,
      quoted: Array.from(r.quoted).join(', '),
      ...Object.fromEntries(OUTCOME_ORDER.map(o=>[o, r[o]||0]))
    };
  });
  buildFilterableTable(container, rows, [
    {key:'chain', label:'Path (gateway > routers > target)'},
    {key:'option', label:'Option', filter:'select'},
    {key:'total', label:'Total'},
    {key:'reached', label:'Reached'},
    {key:'quoted', label:'ICMP Quoted Proto', filter:'select'},
    ...OUTCOME_ORDER.map(o=>({key:o, label:o})),
  ], {defaultSort:'total'});
}

function dominantOutcome(counts){
  for(const o of OUTCOME_ORDER){ if(counts[o]) return o; }
  return 'timeout';
}
const OUTCOME_COLOR = {
  tcp:'#3fcf8e', udp:'#3fcf8e', other:'#3fcf8e',
  icmp:'#f5a623', rst:'#ef5350', fin:'#ab47bc',
  timeout:'#4a5160', dry:'#6c7383', gave_up:'#ef5350'
};

function renderTopology(container){
  const by = {};
  RECORDS.forEach(r=>{
    const chain = r.chain || [];
    const key = chain.join('>')+'|'+r.option;
    if(!by[key]) by[key] = {chain, option:r.option, target:r.target, counts:{}, total:0};
    by[key].counts[r.outcome] = (by[key].counts[r.outcome]||0)+1;
    by[key].total++;
  });
  let lanes = Object.values(by);

  const controls = document.createElement('div');
  controls.className = 'filters';
  const outcomes = uniq(lanes.map(l=>dominantOutcome(l.counts)));
  const optionsList = uniq(lanes.map(l=>l.option));
  const targetFilter = document.createElement('input');
  targetFilter.type='text'; targetFilter.placeholder='filter target';
  const optionSel = document.createElement('select');
  optionSel.innerHTML = '<option value="">option (all)</option>'+
    optionsList.map(o=>'<option value="'+o+'">'+o+'</option>').join('');
  const outcomeSel = document.createElement('select');
  outcomeSel.innerHTML = '<option value="">dominant outcome (all)</option>'+
    outcomes.map(o=>'<option value="'+o+'">'+o+'</option>').join('');
  const sortSel = document.createElement('select');
  sortSel.innerHTML = '<option value="total_desc">sort: total hits (desc)</option>'+
                       '<option value="total_asc">sort: total hits (asc)</option>'+
                       '<option value="target">sort: target (A-Z)</option>'+
                       '<option value="len">sort: path length</option>';
  [targetFilter, optionSel, outcomeSel, sortSel].forEach(el=>{
    el.oninput = el.onchange = draw;
    controls.appendChild(el);
  });
  const legend = document.createElement('div');
  legend.className = 'legend';
  legend.innerHTML = Object.entries(OUTCOME_COLOR).map(([o,c])=>
    '<span><span class="sw" style="background:'+c+'"></span>'+o+'</span>').join('');

  container.appendChild(controls);
  container.appendChild(legend);
  const svgWrap = document.createElement('div');
  container.appendChild(svgWrap);

  function draw(){
    let data = lanes.filter(l=>{
      if(targetFilter.value && !l.target.toLowerCase().includes(targetFilter.value.toLowerCase())) return false;
      if(optionSel.value && l.option!==optionSel.value) return false;
      if(outcomeSel.value && dominantOutcome(l.counts)!==outcomeSel.value) return false;
      return true;
    });
    data.sort((a,b)=>{
      switch(sortSel.value){
        case 'total_desc': return b.total-a.total;
        case 'total_asc': return a.total-b.total;
        case 'target': return a.target.localeCompare(b.target);
        case 'len': return b.chain.length-a.chain.length;
        default: return 0;
      }
    });
    const maxCols = Math.max(2, ...data.map(l=>l.chain.length), 2);
    const colW = 150, rowH = 46, pad = 40;
    const W = pad*2 + colW*(maxCols-1) + 220;
    const H = pad*2 + rowH*Math.max(1,data.length);
    let svg = '<svg width="'+W+'" height="'+H+'" viewBox="0 0 '+W+' '+H+'">';
    data.forEach((lane,i)=>{
      const y = pad + i*rowH + rowH/2;
      const color = OUTCOME_COLOR[dominantOutcome(lane.counts)] || '#4a5160';
      const strokeW = Math.min(8, 1 + Math.log2(lane.total+1));
      lane.chain.forEach((node,ci)=>{
        const x = pad + ci*colW;
        if(ci>0){
          const px = pad + (ci-1)*colW;
          svg += '<line x1="'+px+'" y1="'+y+'" x2="'+x+'" y2="'+y+'" stroke="'+color+'" stroke-width="'+strokeW+'" opacity="0.85"/>';
        }
        svg += '<circle cx="'+x+'" cy="'+y+'" r="5" fill="'+color+'" stroke="#0f1117" stroke-width="1.5"/>';
        svg += '<text class="node-label" x="'+x+'" y="'+(y-10)+'" text-anchor="middle">'+node+'</text>';
      });
      svg += '<text class="lane-label" x="'+(pad+(lane.chain.length-1)*colW+14)+'" y="'+(y+4)+'">'+
             lane.option+' x'+lane.total+' ['+Object.entries(lane.counts).map(([k,v])=>k+':'+v).join(' ')+']</text>';
    });
    svg += '</svg>';
    svgWrap.innerHTML = svg || '<p style="color:var(--muted)">No paths match filters.</p>';
  }
  draw();
}

showTab('reach');
</script>
</body>
</html>
"""


def generate_html_report(records, meta, path):
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        html = (HTML_TEMPLATE
                .replace("__DATA__", json.dumps(records, default=str))
                .replace("__META__", json.dumps(meta, default=str)))
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[*] HTML report written: {path}")
    except Exception as exc:
        print(f"[!] HTML report failed: {exc}")


# ═══════════════════ MAIN ═══════════════════

def main():
    global TTL_LIST

    resume_scan = RESUME_SCAN
    if "--fresh" in sys.argv:
        resume_scan = False
    if "--resume" in sys.argv:
        resume_scan = True

    try:
        TTL_LIST = _norm_ttls(TTL_LIST)
    except ValueError as exc:
        print(f"[!] TTL config error: {exc}")
        return

    target_ips = expand_target_ips(TARGET_IP, MAX_TARGET_HOSTS)
    if not target_ips:
        print("[!] no valid target IPs")
        return

    output_paths = _resolve_output_paths(target_ips)
    html_path = output_paths["html"]
    json_path = output_paths["json"]
    csv_path  = output_paths["csv"]
    ckpt_path = output_paths["checkpoint"]

    print(f"[*] TARGET_IP={TARGET_IP}  TARGET_PORT={TARGET_PORT}")
    print(f"[*] ttls={TTL_LIST}  protos={PROTOCOLS}")
    print(f"[*] opts={OPTIONS}  ihl={IHL_MODES}  len={LENGTH_MODES}")
    print(f"[*] router_mode={ROUTER_MODE}  "
          f"cross_product_multi_hop={CROSS_PRODUCT_MULTI_HOP}")
    print(f"[*] timeout={TIMEOUT}s  "
          f"max_consecutive_timeouts={MAX_CONSECUTIVE_TIMEOUTS}")
    print(f"[*] ttl_matrix_mode={TTL_MATRIX_MODE}")
    print(f"[*] output organize={OUTPUT_ORGANIZE}  dir={OUTPUT_DIR}")
    print(f"[*]   html : {html_path}  (mode={OUTPUT_MODE_HTML})")
    print(f"[*]   json : {json_path}  (mode={OUTPUT_MODE_JSON})")
    print(f"[*]   csv  : {csv_path}  (mode={OUTPUT_MODE_CSV})")
    print(f"[*]   ckpt : {ckpt_path}")

    if SHOW_HINTS:
        print("    legend: [+] ok  [!] icmp/rst  [ ] timeout  [x] gave up  "
              "11=ttl 12=param 3/x=unreach")

    init_network(target_ips[0])
    if not SCAPY_OK:
        print("[!] scapy failed")
        return

    if not GW_MAC and not DRY_RUN:
        print("[!] GW MAC unknown — TCP handshake path will not work; "
              "set IFACE explicitly or use non-TCP protocols only")

    _detect_tcp_options_mode()

    protocols = _norm_protocols(PROTOCOLS)
    options = _norm_options(OPTIONS)
    ihls = [int(m) if isinstance(m, str) and m.isdigit() else m for m in IHL_MODES]
    lengths = expand_length_modes(_norm_lengths(LENGTH_MODES))

    # Print threads matrix + TTL matrix previews (before any scanning)
    _print_threads_matrix(protocols)
    _print_ttl_matrix_preview(protocols, show_all=PRINT_TTL_MATRIX_FULL)

    lsrr_sets = expand_router_sets(LSRR_ROUTERS, ROUTER_MODE, MAX_ROUTER_HOSTS,
                                    CROSS_PRODUCT_MULTI_HOP, MAX_CROSS_PRODUCT_PATHS)
    ssrr_sets = expand_router_sets(SSRR_ROUTERS, ROUTER_MODE, MAX_ROUTER_HOSTS,
                                    CROSS_PRODUCT_MULTI_HOP, MAX_CROSS_PRODUCT_PATHS)

    print(f"[*] iface={IFACE}  gw={GW_IP}  mac={GW_MAC or '?'}")
    print(f"[*] expanded targets: {len(target_ips)} IPs "
          f"(from TARGET_IP={TARGET_IP})")
    if len(target_ips) > 1:
        print(f"    targets sample: {', '.join(target_ips[:5])}"
              f"{'...' if len(target_ips) > 5 else ''}")
    print(f"[*] protocols expanded: {protocols}")
    print(f"[*] router sets: lsrr={len(lsrr_sets)}  ssrr={len(ssrr_sets)}")

    targets = []
    for target_ip in target_ips:
        for opt_name in options:
            opt_l = opt_name.lower()
            if opt_l == "lsrr":
                for rs in lsrr_sets:
                    targets.append((target_ip, opt_name, rs))
            elif opt_l == "ssrr":
                for rs in ssrr_sets:
                    targets.append((target_ip, opt_name, rs))
            else:
                targets.append((target_ip, opt_name, ()))

    targets_all = targets
    completed_units = set()
    prior_all_results = []
    interrupted = False
    ckpt_loaded = False

    if resume_scan:
        ckpt = load_checkpoint(ckpt_path)
        if ckpt:
            completed_units = set(ckpt.get("completed_units", []))
            prior_all_results = ckpt.get("all_results", [])
            prior_records = ckpt.get("results_log", [])
            if prior_records:
                with _RECORD_LOCK:
                    RESULTS_LOG.extend(prior_records)
            ckpt_loaded = True
            print(f"[*] checkpoint found (saved {ckpt.get('saved_at', '?')}): "
                  f"{len(completed_units)} worker units already completed — resuming")
    elif os.path.exists(ckpt_path):
        print(f"[*] --fresh / RESUME_SCAN=False: ignoring existing checkpoint "
              f"at {ckpt_path}")

    # ---- Build task list ----
    per_proto = _is_per_proto_threads()
    if per_proto:
        # One task per (target, opt, router_set, proto)
        tasks = []
        total_units_planned = len(targets) * len(protocols)
        skipped_units = 0
        for target_ip, opt_name, rs in targets:
            for proto in protocols:
                key = _unit_key(target_ip, opt_name, rs, proto=proto)
                if key in completed_units:
                    skipped_units += 1
                    continue
                tasks.append((target_ip, opt_name, rs, proto))
        total_worker_units = total_units_planned
        total_concurrent = _total_concurrent_workers(protocols)
        print(f"[*] threads: PER-PROTOCOL mode  "
              f"(total concurrent workers = {total_concurrent})")
        print(f"[*] total worker units: {total_worker_units}  "
              f"(targets={len(targets)} × protos={len(protocols)})")
        if skipped_units:
            print(f"[*] skipping {skipped_units} already-completed worker units (resume)")
        if tasks:
            sample = []
            for tgt, opt, rs, p in tasks[:5]:
                base = f"{tgt}|{opt}" + (f"|{','.join(rs)}" if rs else "")
                sample.append(f"{base}|p{p}")
            print(f"    sample: {', '.join(sample)}"
                  f"{'...' if len(tasks) > 5 else ''}")
    else:
        # Legacy: one task per (target, opt, router_set)
        filtered = []
        for target_ip, opt_name, rs in targets:
            key = _unit_key(target_ip, opt_name, rs)
            if key in completed_units:
                continue
            filtered.append((target_ip, opt_name, rs))
        skipped_units = len(targets) - len(filtered)
        tasks = [(t, o, rs, None) for (t, o, rs) in filtered]
        total_worker_units = len(targets)
        gthreads = _get_threads_config()
        print(f"[*] threads: GLOBAL mode = {gthreads} (single ThreadPoolExecutor)")
        print(f"[*] total worker units: {len(tasks)}  "
              f"workers: {min(gthreads, max(1, len(tasks)))}")
        if skipped_units:
            print(f"[*] skipping {skipped_units} already-completed worker units (resume)")
        if tasks:
            sample = []
            for tgt, opt, rs, _ in tasks[:5]:
                sample.append(f"{tgt}|{opt}" + (f"|{','.join(rs)}" if rs else ""))
            print(f"    sample: {', '.join(sample)}"
                  f"{'...' if len(tasks) > 5 else ''}")
    print(flush=True)

    all_results = []

    def _checkpoint_tick():
        if CHECKPOINT_EVERY and len(completed_units) % CHECKPOINT_EVERY == 0:
            save_checkpoint(ckpt_path, completed_units,
                             prior_all_results + all_results)

    def _record_result(unit_key, res):
        all_results.append(res)
        completed_units.add(unit_key)
        _checkpoint_tick()

    try:
        if per_proto:
            # One executor per protocol
            proto_groups = {p: [] for p in protocols}
            for target_ip, opt_name, rs, proto in tasks:
                proto_groups[proto].append((target_ip, opt_name, rs))

            executors = {}
            futures = []  # (future, unit_key, proto)
            for proto, grp in proto_groups.items():
                if not grp:
                    continue
                n_threads = _get_threads_for_proto(proto)
                ex = ThreadPoolExecutor(max_workers=n_threads)
                executors[proto] = ex
                for target_ip, opt_name, rs in grp:
                    uk = _unit_key(target_ip, opt_name, rs, proto=proto)
                    fut = ex.submit(_scan_one_target, target_ip, opt_name, rs,
                                    [proto], ihls, lengths)
                    futures.append((fut, uk, proto, target_ip, opt_name, rs))

            print(f"[*] launched {len(futures)} per-proto worker tasks "
                  f"across {len(executors)} pools", flush=True)

            for fut, uk, proto, target_ip, opt_name, rs in futures:
                try:
                    r = fut.result()
                    _record_result(uk, r)
                except Exception as exc:
                    _out(f"[-] worker error (proto={proto} tgt={target_ip} "
                         f"opt={opt_name} rs={rs}): {exc}")

            for ex in executors.values():
                ex.shutdown(wait=True)

        else:
            gthreads = _get_threads_config()
            if gthreads <= 1 or len(tasks) <= 1:
                for target_ip, opt_name, rs, _ in tasks:
                    try:
                        r = _scan_one_target(target_ip, opt_name, rs,
                                             protocols, ihls, lengths)
                        _record_result(_unit_key(target_ip, opt_name, rs), r)
                    except Exception as exc:
                        _out(f"[-] target {target_ip} {opt_name} {rs}: {exc}")
            else:
                with ThreadPoolExecutor(max_workers=gthreads) as ex:
                    future_map = {}
                    for target_ip, opt_name, rs, _ in tasks:
                        uk = _unit_key(target_ip, opt_name, rs)
                        fut = ex.submit(_scan_one_target, target_ip, opt_name, rs,
                                        protocols, ihls, lengths)
                        future_map[fut] = (uk, target_ip, opt_name, rs)
                    for fut in as_completed(future_map):
                        uk, target_ip, opt_name, rs = future_map[fut]
                        try:
                            r = fut.result()
                            _record_result(uk, r)
                        except Exception as exc:
                            _out(f"[-] worker error: {exc}")
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        interrupted = True

    save_checkpoint(ckpt_path, completed_units, prior_all_results + all_results)

    if CHECKPOINT_DELETE_ON_FINISH and not interrupted:
        try:
            if os.path.exists(ckpt_path):
                os.remove(ckpt_path)
                print(f"[*] checkpoint cleared (scan completed): {ckpt_path}")
        except Exception as exc:
            print(f"[!] could not remove checkpoint: {exc}")
    elif interrupted:
        print(f"[*] checkpoint kept for resume: {ckpt_path} "
              f"({len(completed_units)} / {total_worker_units} worker units done so far)")

    final_all_results = prior_all_results + all_results

    total = sum(r["sent"] for r in final_all_results)
    responded = sum(r["responded"] for r in final_all_results)
    per_proto_counts = {}
    for r in final_all_results:
        for p, c in r["per_proto"].items():
            per_proto_counts[p] = per_proto_counts.get(p, 0) + c

    router_hits = {}
    for r in final_all_results:
        for rk, counts in r["router_hits"].items():
            if rk not in router_hits:
                router_hits[rk] = {}
            for k, v in counts.items():
                router_hits[rk][k] = router_hits[rk].get(k, 0) + v

    gave_up = [r for r in final_all_results if r.get("gave_up")]
    gave_up_labels = [r["label"] for r in gave_up]

    print(f"\n[*] sent={total}  resp={responded}  per_proto={per_proto_counts}")
    print(f"[*] gave up: {len(gave_up)} / {total_worker_units} worker units")

    responded_keys = {rk: c for rk, c in router_hits.items()
                      if any(k != "timeout" for k in c)}
    if responded_keys:
        print(f"[*] per-target outcomes ({len(responded_keys)} targets responded):")
        for rk, counts in list(responded_keys.items())[:40]:
            print(f"    {rk:<50} {counts}")
        if len(responded_keys) > 40:
            print(f"    ... ({len(responded_keys) - 40} more)")

    if gave_up_labels and len(gave_up_labels) <= 10:
        print(f"[*] skipped targets: {', '.join(gave_up_labels)}")
    elif gave_up_labels:
        print(f"[*] skipped targets: {', '.join(gave_up_labels[:10])} "
              f"(+{len(gave_up_labels) - 10} more)")

    meta = {
        "config": {
            "target_ip": TARGET_IP if isinstance(TARGET_IP, str) else list(TARGET_IP),
            "target_port": TARGET_PORT,
            "ttl_list": TTL_LIST,
            "protocols": PROTOCOLS,
            "protocols_expanded": protocols,
            "options": OPTIONS,
            "inner_options": INNER_OPTIONS,
            "ihl_modes": IHL_MODES,
            "length_modes": LENGTH_MODES,
            "router_mode": ROUTER_MODE,
            "cross_product_multi_hop": CROSS_PRODUCT_MULTI_HOP,
            "ttl_matrix_mode": TTL_MATRIX_MODE,
            "threads_mode": "per_proto" if per_proto else "global",
            "threads": (THREADS if not per_proto else
                        {str(k): v for k, v in _get_threads_config().items()}),
            "gw_ip": GW_IP,
            "iface": str(IFACE),
        },
        "totals": {"sent": total, "responded": responded, "per_proto": per_proto_counts},
        "router_hits": router_hits,
        "gave_up": gave_up_labels,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    eff_json_mode = "overwrite" if (ckpt_loaded and completed_units) else OUTPUT_MODE_JSON
    eff_csv_mode = "overwrite" if (ckpt_loaded and completed_units) else OUTPUT_MODE_CSV

    generate_html_report(RESULTS_LOG, meta, html_path)
    write_json_report(RESULTS_LOG, meta, json_path, mode=eff_json_mode)
    write_csv_report(RESULTS_LOG, csv_path, mode=eff_csv_mode)
    print_sorted_lists(final_all_results, router_hits)


if __name__ == "__main__":
    main()

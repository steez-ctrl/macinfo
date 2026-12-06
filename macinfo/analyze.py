"""MAC address parsing, bit-level analysis and derived representations."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .oui_db import Assignment, Database

HEX_RE = re.compile(r"[0-9a-fA-F]")

# ---------------------------------------------------------------------------
# Well-known / reserved addresses and group ranges
# ---------------------------------------------------------------------------

WELL_KNOWN = {
    "FFFFFFFFFFFF": ("Broadcast", "Layer-2 broadcast to every station on the segment"),
    "000000000000": ("Null / unspecified", "Used as a placeholder, invalid as a source address"),
    "0180C2000000": ("802.1D Spanning Tree (STP/RSTP/MSTP)", "Nearest customer bridge group"),
    "0180C2000001": ("802.3x PAUSE / flow control", "MAC control frames, never forwarded"),
    "0180C2000002": ("Slow protocols (LACP, 802.3ad / OAM)", "Link Aggregation Control Protocol"),
    "0180C2000003": ("802.1X EAPOL (nearest non-TPMR bridge)", "Port-based network access control"),
    "0180C200000E": ("LLDP - 802.1AB", "Link Layer Discovery Protocol, nearest bridge"),
    "0180C2000008": ("802.1D provider bridge STP", "Provider bridge group address"),
    "0180C2000021": ("GVRP / MVRP", "VLAN registration protocol"),
    "0180C2000010": ("All LANs bridge management", "802.1D reserved"),
    "01000CCCCCCC": ("Cisco CDP / VTP / DTP / PAgP / UDLD", "Cisco discovery + trunk protocols"),
    "01000CCCCCCD": ("Cisco PVST+ / SSTP", "Per-VLAN Spanning Tree"),
    "01000CDDDDDD": ("Cisco CGMP / UplinkFast", "Group management"),
    "011B19000000": ("IEEE 1588 PTP", "Precision Time Protocol, non-forwardable"),
    "333300000001": ("IPv6 all-nodes (ff02::1)", "Every IPv6 host on the link"),
    "333300000002": ("IPv6 all-routers (ff02::2)", "Every IPv6 router on the link"),
    "3333000000FB": ("IPv6 mDNS (ff02::fb)", "Multicast DNS / Bonjour"),
    "01005E000001": ("IPv4 all-hosts (224.0.0.1)", "Every IPv4 host on the subnet"),
    "01005E000002": ("IPv4 all-routers (224.0.0.2)", "Every IPv4 router on the subnet"),
    "01005E000005": ("OSPF all-routers (224.0.0.5)", "OSPF AllSPFRouters"),
    "01005E000006": ("OSPF DR routers (224.0.0.6)", "OSPF AllDRouters"),
    "01005E00000A": ("EIGRP (224.0.0.10)", "Cisco EIGRP routers"),
    "01005E000012": ("VRRP (224.0.0.18)", "Virtual Router Redundancy Protocol"),
    "01005E0000FB": ("mDNS (224.0.0.251)", "Multicast DNS / Bonjour / Avahi"),
    "01005E0000FC": ("LLMNR (224.0.0.252)", "Link-Local Multicast Name Resolution"),
    "01005E7FFFFA": ("SSDP / UPnP (239.255.255.250)", "Simple Service Discovery Protocol"),
    "01000CCDCDCD": ("Cisco STP Uplink Fast", ""),
    "0180C2000030": ("802.1ag CFM / Ethernet OAM", "Connectivity fault management"),
}

# Vendor prefixes worth calling out beyond the registry name.
PLATFORM_PREFIXES = [
    ("005056", "VMware vSphere / ESXi / Workstation", "vmware"),
    ("000C29", "VMware Workstation/ESXi auto-generated", "vmware"),
    ("000569", "VMware (legacy)", "vmware"),
    ("001C14", "VMware (legacy)", "vmware"),
    ("080027", "Oracle VirtualBox", "virtualbox"),
    ("0A0027", "Oracle VirtualBox host-only adapter", "virtualbox"),
    ("00155D", "Microsoft Hyper-V", "hyperv"),
    ("001DD8", "Microsoft Hyper-V / SCVMM pool", "hyperv"),
    ("525400", "QEMU / KVM virtual NIC", "kvm"),
    ("525400", "QEMU / KVM virtual NIC", "kvm"),
    ("FA163E", "OpenStack Nova instance", "openstack"),
    ("00163E", "Xen / XenServer virtual NIC", "xen"),
    ("001C42", "Parallels Desktop VM", "parallels"),
    ("0242AC", "Docker container (docker0 bridge range)", "docker"),
    ("024242", "Docker / libvirt style local address", "docker"),
    ("001600", "Cadmus/QEMU legacy", "kvm"),
    ("00A0B0", "Proxmox/veth style", ""),
    ("B8272B", "Raspberry Pi Foundation", "rpi"),
    ("DCA632", "Raspberry Pi Trading", "rpi"),
    ("E45F01", "Raspberry Pi Trading", "rpi"),
    ("D83ADD", "Raspberry Pi Trading", "rpi"),
    ("2CCF67", "Raspberry Pi Trading", "rpi"),
]

IEEE_802_1_TABLE = {
    0x00: "Spanning Tree (STP/RSTP/MSTP) - nearest customer bridge",
    0x01: "802.3x PAUSE / MAC control",
    0x02: "Slow protocols: LACP, Link OAM",
    0x03: "802.1X EAPOL - nearest non-TPMR bridge",
    0x04: "IEEE 802.1 reserved",
    0x05: "IEEE 802.1 reserved",
    0x06: "IEEE 802.1 reserved",
    0x07: "MEF / E-LMI",
    0x08: "Provider bridge STP group",
    0x09: "IEEE 802.1 reserved",
    0x0A: "IEEE 802.1 reserved",
    0x0B: "IEEE 802.1 reserved",
    0x0C: "IEEE 802.1 reserved",
    0x0D: "Provider bridge MVRP",
    0x0E: "LLDP - 802.1AB nearest bridge",
    0x0F: "IEEE 802.1 reserved",
    0x10: "All-LANs bridge management group",
    0x20: "802.1D MMRP",
    0x21: "802.1Q MVRP / GVRP",
}


@dataclass
class Row:
    key: str
    value: str = ""
    kind: str = "kv"  # kv | text | good | warn | bad | dim | bar


@dataclass
class Section:
    title: str
    rows: list[Row] = field(default_factory=list)

    def kv(self, k, v, kind="kv"):
        self.rows.append(Row(str(k), str(v), kind))
        return self

    def text(self, t, kind="text"):
        self.rows.append(Row("", str(t), kind))
        return self


class ParseError(ValueError):
    pass


@dataclass
class Mac:
    raw: str
    data: bytes           # 6 or 8 bytes
    partial_nibbles: int  # >0 when only a prefix was supplied
    from_ipv6: str | None = None
    eui64_input: bool = False

    @property
    def hex12(self) -> str:
        return self.data[:6].hex().upper()

    @property
    def int48(self) -> int:
        return int.from_bytes(self.data[:6], "big")


_HEX_PREFIX_RE = re.compile(r"(?<![0-9a-fA-F])0[xX]")


def _clean(s: str) -> str:
    """Hex digits only, after dropping 0x markers and a trailing IPv6 zone."""
    s = _HEX_PREFIX_RE.sub("", s)
    return "".join(HEX_RE.findall(s))


def mac_from_ipv6(addr: str) -> tuple[bytes, str] | None:
    """Recover an EUI-64 derived MAC from an IPv6 address, if it embeds one."""
    try:
        ip = ipaddress.IPv6Address(addr.strip())
    except ValueError:
        return None
    iid = ip.packed[8:]
    if iid[3] == 0xFF and iid[4] == 0xFE:
        mac = bytes([iid[0] ^ 0x02]) + iid[1:3] + iid[5:8]
        return mac, str(ip)
    return None


def parse(text: str) -> Mac:
    """Parse ~any MAC notation, an EUI-64, a prefix, or an IPv6 address."""
    s = (text or "").strip()
    if not s:
        raise ParseError("empty input")

    if ":" in s and ("::" in s or s.count(":") > 5 or re.search(r"[0-9a-fA-F]{5,}", s)):
        got = mac_from_ipv6(s)
        if got:
            return Mac(raw=s, data=got[0], partial_nibbles=0, from_ipv6=got[1])

    if re.fullmatch(r"\d{10,15}", s):  # decimal integer form
        val = int(s)
        if val < (1 << 48):
            return Mac(raw=s, data=val.to_bytes(6, "big"), partial_nibbles=0)

    h = _clean(s)
    if not h:
        raise ParseError(f"no hex digits in {text!r}")
    h = h.upper()

    if len(h) == 16:
        return Mac(raw=s, data=bytes.fromhex(h), partial_nibbles=0, eui64_input=True)
    if len(h) == 12:
        return Mac(raw=s, data=bytes.fromhex(h), partial_nibbles=0)
    if len(h) in (6, 7, 9):  # MA-L / MA-M / MA-S prefix
        padded = (h + "0" * 12)[:12]
        return Mac(raw=s, data=bytes.fromhex(padded), partial_nibbles=len(h))
    if len(h) < 12:
        padded = (h + "0" * 12)[:12]
        return Mac(raw=s, data=bytes.fromhex(padded), partial_nibbles=len(h))
    raise ParseError(f"{len(h)} hex digits - expected 12 (EUI-48) or 16 (EUI-64)")


# ---------------------------------------------------------------------- forms

def fmt(data: bytes, sep=":", upper=True, group=1) -> str:
    h = data.hex().upper() if upper else data.hex()
    chunks = [h[i:i + group * 2] for i in range(0, len(h), group * 2)]
    return sep.join(chunks)


def bit_reverse_byte(b: int) -> int:
    return int(f"{b:08b}"[::-1], 2)


def bit_reversed(data: bytes) -> bytes:
    return bytes(bit_reverse_byte(b) for b in data)


def modified_eui64(mac6: bytes) -> bytes:
    return bytes([mac6[0] ^ 0x02]) + mac6[1:3] + b"\xff\xfe" + mac6[3:6]


def link_local(mac6: bytes) -> ipaddress.IPv6Address:
    return ipaddress.IPv6Address(b"\xfe\x80" + b"\x00" * 6 + modified_eui64(mac6))


def solicited_node(addr: ipaddress.IPv6Address) -> ipaddress.IPv6Address:
    p = addr.packed
    return ipaddress.IPv6Address(bytes.fromhex("ff0200000000000000000001ff") + p[13:16])


def ipv6_mcast_mac(addr: ipaddress.IPv6Address) -> str:
    return fmt(b"\x33\x33" + addr.packed[12:16])


# ------------------------------------------------------------------- analysis

def analyse(mac: Mac, db: Database | None = None, sysinfo=None) -> list[Section]:
    data = mac.data
    mac6 = data[:6] if not mac.eui64_input else _eui64_to_48(data)
    b0 = mac6[0]
    multicast = bool(b0 & 0x01)
    local = bool(b0 & 0x02)
    broadcast = mac6 == b"\xff" * 6
    hex12 = mac6.hex().upper()
    secs: list[Section] = []

    # --- Input / identity -------------------------------------------------
    s = Section("Input")
    s.kv("Given", mac.raw)
    if mac.from_ipv6:
        s.kv("Source", f"IPv6 {mac.from_ipv6} (modified EUI-64 interface ID)", "good")
    if mac.eui64_input:
        if data[3] == 0xFF and data[4] in (0xFE, 0xFF):
            s.kv("Source", "EUI-64 with FF:FE padding - collapsed back to EUI-48", "good")
        else:
            s.kv("Source", "True EUI-64 (not derived from a 48-bit MAC)", "warn")
    if mac.partial_nibbles:
        kind = "good" if mac.partial_nibbles in (6, 7, 9) else "warn"
        label = {6: "MA-L / OUI-24", 7: "MA-M / OUI-28", 9: "MA-S / OUI-36"}.get(
            mac.partial_nibbles, "partial")
        s.kv("Mode", f"prefix only ({mac.partial_nibbles} hex digits = {label}); "
                     f"remaining bits zero-filled", kind)
    s.kv("Valid", "yes - 48 bits" if not mac.eui64_input else "yes - from 64 bits", "good")
    secs.append(s)

    # --- Representations --------------------------------------------------
    s = Section("Representations")
    s.kv("Colon (upper)", fmt(mac6, ":", True))
    s.kv("Colon (lower)", fmt(mac6, ":", False))
    s.kv("Hyphen (IEEE)", fmt(mac6, "-", True))
    s.kv("Cisco dotted", fmt(mac6, ".", False, group=2))
    s.kv("Bare hex", mac6.hex().upper())
    s.kv("0x notation", "0x" + mac6.hex().upper())
    s.kv("Decimal", f"{int.from_bytes(mac6,'big'):,}".replace(",", " "))
    s.kv("Binary", " ".join(f"{b:08b}" for b in mac6), "dim")
    s.kv("Bit-reversed", fmt(bit_reversed(mac6), ":", True),
         "dim")
    s.rows.append(Row("", "(bit-reversed = non-canonical / MSB-first token-ring form)", "dim"))
    if mac.eui64_input:
        s.kv("EUI-64 given", fmt(data, ":", True))
    secs.append(s)

    # --- Bit analysis -----------------------------------------------------
    s = Section("Bit analysis - first octet")
    bits = f"{b0:08b}"
    spaced = " ".join(bits)
    s.kv("Octet 0", f"0x{b0:02X}   {spaced}")
    pad = " " * 30
    s.text(pad + "\u2502 \u2502 \u2502 \u2502 \u2502 \u2502 \u2502 \u2514\u2500 I/G bit = "
           f"{bits[7]}  " + ("multicast / group" if multicast else "unicast"), "pre")
    s.text(pad + "\u2502 \u2502 \u2502 \u2502 \u2502 \u2502 \u2514\u2500\u2500\u2500 U/L bit = "
           f"{bits[6]}  " + ("locally administered" if local
                             else "universally administered"), "pre")
    s.text(pad + "\u2514\u2500\u2534\u2500\u2534\u2500\u2534\u2500\u2534\u2500\u2534"
           "\u2500\u2500\u2500\u2500\u2500 remaining 6 bits of the OUI", "pre")
    s.text("")
    if broadcast:
        s.kv("I/G = 1", "BROADCAST - all 48 bits set", "warn")
    elif multicast:
        s.kv("I/G = 1", "MULTICAST / group address - delivered to a set of stations", "warn")
    else:
        s.kv("I/G = 0", "unicast - identifies a single interface", "good")
    if local:
        s.kv("U/L = 1", "LOCALLY administered (LAA) - no IEEE assignment applies", "warn")
    else:
        s.kv("U/L = 0", "UNIVERSALLY administered (UAA) - IEEE OUI applies", "good")
    s.kv("Bit transmission", "LSB-first within each octet (802.3 canonical order)", "dim")
    s.kv("All 48 bits", " ".join(f"{b:08b}" for b in mac6), "dim")
    secs.append(s)

    # --- Randomisation / privacy -----------------------------------------
    if local and not multicast:
        s = Section("Locally administered address")
        nib = b0 & 0x0F
        s.kv("Low nibble", f"0x{nib:X}")
        if nib in (0x2, 0x6, 0xA, 0xE):
            s.kv("Assessment", "matches the x2/x6/xA/xE pattern used by randomised "
                               "(privacy) MACs", "warn")
            s.text("iOS 8+/14+, Android 10+, Windows 10+ and most modern Wi-Fi stacks emit", "dim")
            s.text("these when probing or associating. Vendor lookup is meaningless; the", "dim")
            s.text("address usually rotates per SSID, per session or per day.", "dim")
        else:
            s.kv("Assessment", "locally administered but not the common randomisation "
                               "pattern - likely hand-set, VM, bridge or container", "warn")
        base = bytes([b0 & ~0x02]) + mac6[1:]
        s.kv("If U/L cleared", fmt(base) + "  (the address it would be as a UAA)", "dim")
        secs.append(s)

    # --- Special non-group addresses --------------------------------------
    if hex12 == "000000000000":
        sp = Section("Special address")
        sp.kv("Meaning", "null / unspecified address", "warn")
        sp.text("Used as a placeholder by drivers, in DHCP/ARP before an address is "
                "known, and by the loopback interface. Illegal as a frame source "
                "address. The 00-00-00 OUI genuinely belongs to Xerox, so a registry "
                "hit here is usually meaningless.", "dim")
        secs.append(sp)

    # --- Registry ---------------------------------------------------------
    s = Section("IEEE registry")
    hit: Assignment | None = None
    if db:
        chain = db.lookup_chain(hex12)
        hit = chain[-1] if chain else None
    if local and not multicast:
        s.kv("Lookup", "skipped - locally administered addresses carry no IEEE assignment",
             "warn")
        if hit:
            s.kv("Note", f"prefix nevertheless matches {hit.org} ({hit.prefix}) - coincidence "
                         f"or a spoofed/derived address", "dim")
    elif not hit:
        s.kv("Result", "no registry entry for this prefix", "warn")
        s.text("Unassigned block, a very new allocation, or a stale local database.", "dim")
        s.text("Press u in the TUI to refresh the registries from IEEE.", "dim")
    else:
        for a in chain:
            tag = {"MA-L": "MA-L (24-bit OUI)", "MA-M": "MA-M (28-bit)",
                   "MA-S": "MA-S (36-bit OUI-36)", "IAB": "IAB (36-bit, legacy)"}.get(
                       a.registry, a.registry)
            s.kv(tag, f"{a.prefix}  {a.org or '(no name)'}",
                 "good" if a is hit else "dim")
        s.kv("Organisation", hit.org or "(unnamed)", "good")
        if hit.is_private:
            s.kv("Privacy", "registered as PRIVATE - the holder asked IEEE to hide the name",
                 "warn")
        if hit.address:
            s.kv("Address", hit.address)
        c = hit.country
        if c:
            s.kv("Country", f"{c[1]} ({c[0]})")
        s.kv("Registry source", hit.source if hit.source != "IEEE" else f"IEEE {hit.registry}")
        lo, hi = hit.range()
        s.kv("Block", f"{hit.bits}-bit prefix -> {hit.size():,} addresses".replace(",", " "))
        s.kv("Range", f"{fmt(lo.to_bytes(6,'big'))}  ...  {fmt(hi.to_bytes(6,'big'))}")
        off = int.from_bytes(mac6, "big") - lo
        s.kv("Offset in block", f"{off:,} of {hit.size():,}".replace(",", " "))
        if hit.registry == "IAB":
            s.text("IAB blocks were discontinued by IEEE in 2014; MA-S replaced them.", "dim")
        if db:
            sibs = db.blocks_for_org(hit.org)
            if len(sibs) > 1:
                s.kv("Other blocks by org", f"{len(sibs)} total, e.g. " +
                     ", ".join(x.prefix for x in sibs[:8] if x.prefix != hit.prefix))
    secs.append(s)

    # --- Platform / device hints -----------------------------------------
    hints = []
    for pfx, label, _tag in PLATFORM_PREFIXES:
        if hex12.startswith(pfx):
            hints.append(label)
    if hex12.startswith("005056"):
        third = mac6[3]
        if third <= 0x3F:
            hints.append("VMware range 00:50:56:00-3F:xx:xx -> assigned by vCenter")
        elif 0x80 <= third <= 0xBF:
            hints.append("VMware range 00:50:56:80-BF:xx:xx -> vCenter managed VM")
        else:
            hints.append("VMware range -> manually set in the .vmx file")
    if hints:
        s = Section("Platform hints")
        for h in hints:
            s.text("* " + h, "good")
        secs.append(s)

    # --- Group address decoding ------------------------------------------
    if multicast or broadcast:
        s = Section("Group address decoding")
        wk = WELL_KNOWN.get(hex12)
        if broadcast:
            s.kv("Meaning", "FF:FF:FF:FF:FF:FF - broadcast", "warn")
            s.text("Delivered to every station in the broadcast domain. Used by ARP "
                   "requests, DHCP discovery and Wake-on-LAN.", "dim")
        elif wk:
            s.kv("Well known", wk[0], "good")
            if wk[1]:
                s.text(wk[1], "dim")
        if hex12.startswith("01005E"):
            low23 = int.from_bytes(mac6[3:6], "big") & 0x7FFFFF
            oct2 = (low23 >> 16) & 0x7F
            oct3 = (low23 >> 8) & 0xFF
            oct4 = low23 & 0xFF
            s.kv("IPv4 group", f"[224-239].[{oct2}|{oct2+128}].{oct3}.{oct4}"
                               "   (RFC 1112 mapping)")
            s.text("Only 23 of the 28 group bits fit in the MAC, so 32 different IPv4 "
                   "groups collide on this one L2 address - NICs must still filter in "
                   "software.", "dim")
            s.kv("Likely groups", ", ".join(
                f"{first}.{o2}.{oct3}.{oct4}"
                for first, o2 in ((224, oct2), (239, oct2 + 128))))
            if mac6[2] != 0x5E or (mac6[3] & 0x80):
                s.kv("Warning", "bit 24 set or wrong prefix - not a valid IPv4 multicast MAC",
                     "bad")
        if hex12.startswith("3333"):
            grp = mac6[2:6].hex()
            s.kv("IPv6 group", f"ff??::...:{grp[0:4]}:{grp[4:8]}")
            s.text("RFC 2464 copies only the low 32 bits of the IPv6 group into the MAC, "
                   "so the scope and the rest of the group address are not recoverable.",
                   "dim")
            if mac6[2] == 0xFF:
                s.kv("Type", "solicited-node multicast "
                             f"ff02::1:ff{mac6[3]:02x}:{mac6[4]:02x}{mac6[5]:02x}", "good")
                s.text("Used by IPv6 neighbour discovery instead of ARP broadcast.", "dim")
        if hex12.startswith("0180C2"):
            last = mac6[5]
            meaning = IEEE_802_1_TABLE.get(last)
            s.kv("802.1 reserved", f"01:80:C2:00:00:{last:02X} -> " +
                 (meaning or "reserved / unassigned"))
            s.text("Frames to 01:80:C2:00:00:0x are link-constrained: a conformant "
                   "bridge must not forward them.", "dim")
        if hex12.startswith("00005E0001"):
            s.kv("VRRP", f"IPv4 virtual router, VRID = {mac6[5]}", "good")
        if hex12.startswith("00005E0002"):
            s.kv("VRRP", f"IPv6 virtual router, VRID = {mac6[5]}", "good")
        if hex12.startswith("00000C07AC"):
            s.kv("HSRP", f"Cisco HSRPv1, group = {mac6[5]}", "good")
        secs.append(s)
    else:
        # VRRP/HSRP virtual addresses are unicast-looking
        if hex12.startswith("00005E0001"):
            secs.append(Section("Virtual router").kv(
                "VRRP", f"IPv4 virtual router MAC, VRID = {mac6[5]} (RFC 5798)", "good"))
        if hex12.startswith("00000C07AC"):
            secs.append(Section("Virtual router").kv(
                "HSRP", f"Cisco HSRPv1 virtual MAC, group = {mac6[5]}", "good"))
        if hex12.startswith("00000C9FF"):
            secs.append(Section("Virtual router").kv(
                "HSRP", f"Cisco HSRPv2 virtual MAC, group = {int(hex12[9:12],16)}", "good"))

    # --- Derived addresses ------------------------------------------------
    s = Section("Derived addresses")
    e64 = modified_eui64(mac6)
    ll = link_local(mac6)
    s.kv("Modified EUI-64", fmt(e64))
    s.kv("Interface ID", ":".join(e64.hex()[i:i+4] for i in range(0, 16, 4)))
    s.kv("IPv6 link-local", str(ll))
    sn = solicited_node(ll)
    s.kv("Solicited-node", str(sn))
    s.kv("  -> its L2 MAC", ipv6_mcast_mac(sn))
    s.kv("SLAAC 2001:db8::/64", str(ipaddress.IPv6Address(
        bytes.fromhex("20010db8000000000000000000000000")[:8] + e64)), "dim")
    s.text("U/L bit is inverted when forming the interface ID (RFC 4291 appendix A).", "dim")
    secs.append(s)

    # --- Frames / packets -------------------------------------------------
    s = Section("On the wire")
    s.kv("Wake-on-LAN payload", "FF*6 + MAC*16 = 102 bytes, UDP/9")
    magic = "FF" * 6 + mac6.hex().upper() * 16
    s.kv("Magic packet", magic[:48] + " ...", "dim")
    s.kv("ARP target field", f"ar$tha = {fmt(mac6)}")
    s.kv("802.11 addr fields", "usable as addr1/2/3 (BSSID when this is an AP)")
    if not multicast:
        s.kv("BSSID note", "APs commonly derive per-SSID BSSIDs by incrementing the "
                           "last octet or setting the LAA bit", "dim")
        near = []
        base = int.from_bytes(mac6, "big")
        for d in (-2, -1, 1, 2):
            near.append(fmt(((base + d) & 0xFFFFFFFFFFFF).to_bytes(6, "big")))
        s.kv("Neighbouring MACs", ", ".join(near), "dim")
    secs.append(s)

    # --- Local system correlation ----------------------------------------
    if sysinfo is not None:
        matches = sysinfo.find(hex12)
        s = Section("This machine")
        if matches:
            for m in matches:
                s.kv(m["where"], m["detail"], "good")
        else:
            s.kv("Match", "not seen on any local interface, neighbour table, Wi-Fi scan "
                          "or Bluetooth list", "dim")
        secs.append(s)

    return secs


def _eui64_to_48(data8: bytes) -> bytes:
    if data8[3] == 0xFF and data8[4] in (0xFE, 0xFF):
        return bytes([data8[0] ^ 0x02]) + data8[1:3] + data8[5:8]
    return data8[:6]


# --------------------------------------------------------------- generators

def random_mac(kind: str = "laa", db: Database | None = None) -> str:
    import random
    if kind == "laa":
        b0 = (random.getrandbits(8) & 0xFE) | 0x02
        return fmt(bytes([b0]) + bytes(random.getrandbits(8) for _ in range(5)))
    if kind == "privacy":
        b0 = (random.getrandbits(8) & 0xF0) | random.choice([0x2, 0x6, 0xA, 0xE])
        return fmt(bytes([b0]) + bytes(random.getrandbits(8) for _ in range(5)))
    if kind == "vendor" and db and db.total:
        prefix = random.choice(db.prefixes(6))
        rest = bytes(random.getrandbits(8) for _ in range(3))
        hit = db.lookup(prefix + rest.hex().upper())
        return fmt(bytes.fromhex(prefix) + rest) + f"   ({hit.org if hit else '?'})"
    if kind == "multicast":
        return fmt(bytes([0x01, 0x00, 0x5E, random.getrandbits(7),
                          random.getrandbits(8), random.getrandbits(8)]))
    return fmt(bytes(random.getrandbits(8) for _ in range(6)))

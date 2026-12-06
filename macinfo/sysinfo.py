"""Local host state: interfaces, neighbour table, Wi-Fi scan, Bluetooth."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path


def _run(cmd: list[str], timeout=6) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except Exception:
        return ""


def _norm(mac: str) -> str:
    return re.sub(r"[^0-9A-F]", "", (mac or "").upper())[:12]


@dataclass
class Entry:
    mac: str          # normalised 12 hex
    display: str      # pretty MAC
    kind: str         # interface | neighbour | wifi | bluetooth
    name: str         # ifname / ip / ssid
    detail: str       # extra columns
    extra: dict = field(default_factory=dict)


class SysInfo:
    def __init__(self):
        self.entries: list[Entry] = []
        self.errors: list[str] = []
        self.collected_at: float = 0.0

    # ------------------------------------------------------------ collectors
    def interfaces(self) -> list[Entry]:
        out: list[Entry] = []
        perm: dict[str, str] = {}
        raw = _run(["ip", "-d", "-j", "link", "show"])
        parsed = []
        if raw:
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = []
        if parsed:
            for link in parsed:
                mac = link.get("address") or ""
                if not mac or len(_norm(mac)) != 12:
                    continue
                name = link.get("ifname", "?")
                flags = ",".join(link.get("flags", []))
                state = link.get("operstate", "?")
                kindinfo = link.get("link_type", "")
                if link.get("linkinfo", {}).get("info_kind"):
                    kindinfo = link["linkinfo"]["info_kind"]
                pm = link.get("permaddr")
                if pm:
                    perm[name] = pm
                mtu = link.get("mtu", "")
                detail = f"state={state} mtu={mtu} type={kindinfo} flags={flags}"
                if pm and _norm(pm) != _norm(mac):
                    detail += f"  [SPOOFED - permanent {pm}]"
                out.append(Entry(_norm(mac), mac.upper(), "interface", name, detail,
                                 {"permaddr": pm, "state": state, "type": kindinfo}))
        else:
            for p in sorted(Path("/sys/class/net").glob("*")):
                try:
                    mac = (p / "address").read_text().strip()
                    state = (p / "operstate").read_text().strip()
                except Exception:
                    continue
                if len(_norm(mac)) != 12:
                    continue
                out.append(Entry(_norm(mac), mac.upper(), "interface", p.name,
                                 f"state={state}", {}))
        # IP addresses per interface
        ipraw = _run(["ip", "-j", "addr", "show"])
        addrmap: dict[str, list[str]] = {}
        try:
            for link in json.loads(ipraw or "[]"):
                addrmap[link.get("ifname", "")] = [
                    f"{a.get('local')}/{a.get('prefixlen')}"
                    for a in link.get("addr_info", []) if a.get("local")
                ]
        except Exception:
            pass
        for e in out:
            ips = addrmap.get(e.name)
            if ips:
                e.detail += "  ip=" + ",".join(ips[:4])
        return out

    def neighbours(self) -> list[Entry]:
        out: list[Entry] = []
        raw = _run(["ip", "-j", "neigh", "show"])
        rows = []
        try:
            rows = json.loads(raw or "[]")
        except Exception:
            rows = []
        if rows:
            for n in rows:
                mac = n.get("lladdr")
                if not mac:
                    continue
                out.append(Entry(_norm(mac), mac.upper(), "neighbour",
                                 n.get("dst", "?"),
                                 f"dev={n.get('dev','?')} state={','.join(n.get('state',[]))}",
                                 dict(n)))
        else:
            try:
                for line in Path("/proc/net/arp").read_text().splitlines()[1:]:
                    f = line.split()
                    if len(f) >= 6 and _norm(f[3]) not in ("", "000000000000"):
                        out.append(Entry(_norm(f[3]), f[3].upper(), "neighbour", f[0],
                                         f"dev={f[5]} flags={f[2]}"))
            except Exception:
                pass
        return out

    def wifi(self) -> list[Entry]:
        out: list[Entry] = []
        if not shutil.which("nmcli"):
            return out
        raw = _run(["nmcli", "-t", "-e", "no", "-f",
                    "BSSID,SSID,CHAN,FREQ,SIGNAL,RATE,SECURITY,IN-USE",
                    "device", "wifi", "list"], timeout=12)
        for line in raw.splitlines():
            # nmcli escapes the colons inside BSSID as \:
            parts = re.split(r"(?<!\\):", line)
            parts = [p.replace("\\:", ":") for p in parts]
            if len(parts) < 7:
                continue
            bssid = parts[0]
            if len(_norm(bssid)) != 12:
                continue
            ssid, chan, freq, signal, rate, sec = parts[1:7]
            inuse = parts[7] if len(parts) > 7 else ""
            detail = (f"ch={chan} {freq} signal={signal}% rate={rate} sec={sec or 'open'}"
                      + ("  [CONNECTED]" if inuse.strip() == "*" else ""))
            out.append(Entry(_norm(bssid), bssid.upper(), "wifi", ssid or "<hidden>", detail))
        return out

    def bluetooth(self) -> list[Entry]:
        out: list[Entry] = []
        if not shutil.which("bluetoothctl"):
            return out
        raw = _run(["bluetoothctl", "devices"], timeout=6)
        for line in raw.splitlines():
            m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.*)", line.strip())
            if m:
                out.append(Entry(_norm(m.group(1)), m.group(1).upper(), "bluetooth",
                                 m.group(2), "paired/known device"))
        return out

    def dhcp_leases(self) -> list[Entry]:
        out: list[Entry] = []
        candidates = [
            "/var/lib/dhcp/dhcpd.leases", "/var/lib/dhcpd/dhcpd.leases",
            "/var/lib/misc/dnsmasq.leases", "/var/lib/dnsmasq/dnsmasq.leases",
        ]
        for c in candidates:
            p = Path(c)
            if not p.exists() or not os.access(c, os.R_OK):
                continue
            try:
                txt = p.read_text(errors="replace")
            except Exception:
                continue
            if "dnsmasq" in c:
                for line in txt.splitlines():
                    f = line.split()
                    if len(f) >= 4 and len(_norm(f[1])) == 12:
                        out.append(Entry(_norm(f[1]), f[1].upper(), "dhcp", f[2],
                                         f"host={f[3]} lease-file={c}"))
            else:
                cur_ip = None
                for line in txt.splitlines():
                    line = line.strip()
                    m = re.match(r"lease ([\d.]+)", line)
                    if m:
                        cur_ip = m.group(1)
                    m = re.match(r"hardware ethernet ([0-9a-fA-F:]+);", line)
                    if m and cur_ip:
                        out.append(Entry(_norm(m.group(1)), m.group(1).upper(), "dhcp",
                                         cur_ip, f"lease-file={c}"))
        return out

    # ---------------------------------------------------------------- driver
    def refresh(self, include_wifi=True, include_bt=True) -> "SysInfo":
        self.entries = []
        self.errors = []
        for fn, enabled in ((self.interfaces, True), (self.neighbours, True),
                            (self.wifi, include_wifi), (self.bluetooth, include_bt),
                            (self.dhcp_leases, True)):
            if not enabled:
                continue
            try:
                self.entries.extend(fn())
            except Exception as exc:
                self.errors.append(f"{fn.__name__}: {exc}")
        self.collected_at = time.time()
        return self

    def find(self, hex12: str) -> list[dict]:
        h = _norm(hex12)
        hits = []
        for e in self.entries:
            if e.mac == h:
                label = {"interface": "Local interface", "neighbour": "ARP/ND neighbour",
                         "wifi": "Wi-Fi BSSID", "bluetooth": "Bluetooth device",
                         "dhcp": "DHCP lease"}.get(e.kind, e.kind)
                hits.append({"where": label, "detail": f"{e.name}  {e.detail}", "entry": e})
        return hits

    def by_kind(self) -> dict[str, list[Entry]]:
        out: dict[str, list[Entry]] = {}
        for e in self.entries:
            out.setdefault(e.kind, []).append(e)
        return out

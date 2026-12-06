"""Curses TUI for macinfo."""
from __future__ import annotations

import curses
import shutil
import sys
import subprocess
import threading
import time
from pathlib import Path

from . import analyze
from .analyze import ParseError, Section, parse, random_mac
from .oui_db import Database, download_registries
from .sysinfo import SysInfo

TABS = ["Lookup", "Vendors", "Local", "Tools", "Help"]

# figlet-style banner (max ~57 cols); shown on the empty Lookup screen.
BANNER = [
    " \u2588\u2588\u2588\u2557   \u2588\u2588\u2588\u2557 \u2588\u2588\u2588\u2588\u2588\u2557  \u2588\u2588\u2588\u2588\u2588\u2588\u2557\u2588\u2588\u2557\u2588\u2588\u2588\u2557   \u2588\u2588\u2557\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2557 \u2588\u2588\u2588\u2588\u2588\u2588\u2557",
    " \u2588\u2588\u2588\u2588\u2557 \u2588\u2588\u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u2588\u2588\u2557\u2588\u2588\u2554\u2550\u2550\u2550\u2550\u255d\u2588\u2588\u2551\u2588\u2588\u2588\u2588\u2557  \u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u2550\u2550\u255d\u2588\u2588\u2554\u2550\u2550\u2550\u2588\u2588\u2557",
    " \u2588\u2588\u2554\u2588\u2588\u2588\u2588\u2554\u2588\u2588\u2551\u2588\u2588\u2588\u2588\u2588\u2588\u2588\u2551\u2588\u2588\u2551     \u2588\u2588\u2551\u2588\u2588\u2554\u2588\u2588\u2557 \u2588\u2588\u2551\u2588\u2588\u2588\u2588\u2588\u2557  \u2588\u2588\u2551   \u2588\u2588\u2551",
    " \u2588\u2588\u2551\u255a\u2588\u2588\u2554\u255d\u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u2588\u2588\u2551\u2588\u2588\u2551     \u2588\u2588\u2551\u2588\u2588\u2551\u255a\u2588\u2588\u2557\u2588\u2588\u2551\u2588\u2588\u2554\u2550\u2550\u255d  \u2588\u2588\u2551   \u2588\u2588\u2551",
    " \u2588\u2588\u2551 \u255a\u2550\u255d \u2588\u2588\u2551\u2588\u2588\u2551  \u2588\u2588\u2551\u255a\u2588\u2588\u2588\u2588\u2588\u2588\u2557\u2588\u2588\u2551\u2588\u2588\u2551 \u255a\u2588\u2588\u2588\u2588\u2551\u2588\u2588\u2551     \u255a\u2588\u2588\u2588\u2588\u2588\u2588\u2554\u255d",
    " \u255a\u2550\u255d     \u255a\u2550\u255d\u255a\u2550\u255d  \u255a\u2550\u255d \u255a\u2550\u2550\u2550\u2550\u2550\u255d\u255a\u2550\u255d\u255a\u2550\u255d  \u255a\u2550\u2550\u2550\u255d\u255a\u2550\u255d      \u255a\u2550\u2550\u2550\u2550\u2550\u255d",
]
BANNER_SMALL = [
    " \u2510\u252c\u2510\u250c\u2510\u2510   \u250c\u2510\u2510\u2510\u2510 \u2510\u252c\u2510\u250c\u2510\u252c\u2510",
    " \u2502\u2502\u2502\u2502\u2502\u2502\u2502\u252c\u2518 \u2502 \u251c\u2524 \u2502\u2502\u2502\u2514\u2510\u2502",
    " \u2534 \u2534\u2534\u2518\u2534\u2534\u2518\u2518 \u2534 \u2534 \u2534\u2534 \u2534\u2518",
]

KEYHINTS = {
    0: "type a MAC · ↑↓/PgUp/PgDn scroll · ^P/^N history · F3 copy · F2 save · Tab · ^D quit",
    1: "type a vendor · ↑↓ select · Enter analyse · F3 copy prefix · Tab · ^D quit",
    2: "j/k select · Enter analyse · r rescan · w Wi-Fi · b Bluetooth · F3 copy · Tab · q quit",
    3: "a laa · p privacy · v vendor · m multicast · x any · r reroll · u update DB · Tab · q",
    4: "j/k scroll · Tab next · q quit",
}


class Pal:
    def __init__(self):
        self.ok = curses.has_colors()
        if not self.ok:
            self.map = {k: curses.A_NORMAL for k in
                        ("title", "key", "good", "warn", "bad", "dim", "bar",
                         "hdr", "tab", "tabsel", "input", "sel", "err", "accent",
                         "logo0", "logo1", "logo2", "logo3", "logo4", "logo5")}
            for k in ("title", "bar", "accent", "logo0", "logo1", "logo2",
                      "logo3", "logo4", "logo5"):
                self.map[k] = curses.A_BOLD
            self.map["hdr"] = curses.A_REVERSE
            self.map["tabsel"] = curses.A_REVERSE
            self.map["sel"] = curses.A_REVERSE
            return
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK
        many = curses.COLORS >= 256
        def c(n256, n8):
            return n256 if many else n8
        GRN = c(46, curses.COLOR_GREEN)
        defs = {
            "title": (c(46, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "key":   (c(78, curses.COLOR_CYAN), bg, 0),
            "good":  (c(82, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "warn":  (c(214, curses.COLOR_YELLOW), bg, curses.A_BOLD),
            "bad":   (c(196, curses.COLOR_RED), bg, curses.A_BOLD),
            "dim":   (c(65, curses.COLOR_GREEN), bg, curses.A_DIM),
            "bar":   (c(231, curses.COLOR_WHITE), bg, curses.A_BOLD),
            "hdr":   (c(16, curses.COLOR_BLACK), GRN, curses.A_BOLD),
            "tab":   (c(71, curses.COLOR_GREEN), bg, curses.A_DIM),
            "tabsel": (c(16, curses.COLOR_BLACK), GRN, curses.A_BOLD),
            "input": (c(118, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "sel":   (c(16, curses.COLOR_BLACK), c(40, curses.COLOR_GREEN), curses.A_BOLD),
            "err":   (c(196, curses.COLOR_RED), bg, curses.A_BOLD),
            "accent": (c(51, curses.COLOR_CYAN), bg, curses.A_BOLD),
            "logo0": (c(48, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "logo1": (c(46, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "logo2": (c(40, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "logo3": (c(34, curses.COLOR_GREEN), bg, curses.A_BOLD),
            "logo4": (c(28, curses.COLOR_GREEN), bg, 0),
            "logo5": (c(22, curses.COLOR_GREEN), bg, 0),
        }
        self.map = {}
        for i, (name, (fg, b, attr)) in enumerate(defs.items(), start=1):
            try:
                curses.init_pair(i, fg, b)
                self.map[name] = curses.color_pair(i) | attr
            except curses.error:
                self.map[name] = attr

    def __call__(self, name: str) -> int:
        return self.map.get(name, curses.A_NORMAL)


class Editor:
    """Minimal single-line editor."""

    def __init__(self, text=""):
        self.text = text
        self.pos = len(text)

    def key(self, ch) -> bool:
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            if self.pos:
                self.text = self.text[:self.pos - 1] + self.text[self.pos:]
                self.pos -= 1
        elif ch == curses.KEY_DC:
            self.text = self.text[:self.pos] + self.text[self.pos + 1:]
        elif ch == curses.KEY_LEFT:
            self.pos = max(0, self.pos - 1)
        elif ch == curses.KEY_RIGHT:
            self.pos = min(len(self.text), self.pos + 1)
        elif ch in (curses.KEY_HOME, 1):
            self.pos = 0
        elif ch in (curses.KEY_END, 5):
            self.pos = len(self.text)
        elif ch == 21:  # ^U
            self.text, self.pos = "", 0
        elif ch == 23:  # ^W
            head = self.text[:self.pos].rstrip()
            cut = max(head.rfind(" "), head.rfind(":"), head.rfind("-")) + 1
            self.text = self.text[:cut] + self.text[self.pos:]
            self.pos = cut
        elif ch == 11:  # ^K
            self.text = self.text[:self.pos]
        elif 32 <= ch < 127:
            self.text = self.text[:self.pos] + chr(ch) + self.text[self.pos:]
            self.pos += 1
        else:
            return False
        return True

    def set(self, text):
        self.text = text
        self.pos = len(text)


def clip(win, y, x, text, attr=0, width=None):
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x >= w:
        return
    space = (width if width is not None else w - x)
    space = min(space, w - x)
    if space <= 0:
        return
    s = str(text)[:space]
    try:
        win.addstr(y, x, s, attr)
    except curses.error:
        pass


def wrap(text: str, width: int) -> list[str]:
    if width <= 4:
        return [text[:max(1, width)]]
    out, line = [], ""
    for word in str(text).split(" "):
        while len(word) > width:
            if line:
                out.append(line)
                line = ""
            out.append(word[:width])
            word = word[width:]
        if not line:
            line = word
        elif len(line) + 1 + len(word) <= width:
            line += " " + word
        else:
            out.append(line)
            line = word
    if line or not out:
        out.append(line)
    return out


def sections_to_lines(secs: list[Section], width: int) -> list[tuple[str, str]]:
    """Flatten sections into (style, text) display lines."""
    lines: list[tuple[str, str]] = []
    keyw = 22
    for s in secs:
        if lines:
            lines.append(("dim", ""))
        bar = f"\u2501\u2501\u2529 {s.title.upper()} \u252a" + "\u2501" * max(0, width - len(s.title) - 6)
        lines.append(("title", bar[:width]))
        for r in s.rows:
            if not r.key:
                if r.kind == "pre":
                    lines.append(("dim", ("  " + r.value)[:width]))
                    continue
                for ln in wrap(r.value, max(4, width - 3)):
                    lines.append((r.kind if r.kind != "kv" else "text", "   " + ln))
                continue
            style = r.kind if r.kind in ("good", "warn", "bad", "dim", "bar") else "value"
            avail = max(10, width - keyw - 3)
            chunks = wrap(r.value, avail)
            lines.append(("kv:" + style, f"  {r.key[:keyw].ljust(keyw)} {chunks[0]}"))
            for extra in chunks[1:]:
                lines.append(("kv:" + style, " " * (keyw + 3) + extra))
    return lines


def copy_to_clipboard(text: str) -> str:
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-ib"]):
        if shutil.which(cmd[0]):
            try:
                subprocess.run(cmd, input=text, text=True, timeout=5, check=True)
                return f"copied to clipboard via {cmd[0]}"
            except Exception as exc:
                return f"clipboard failed: {exc}"
    return "no clipboard tool (install wl-clipboard, xclip or xsel)"


class App:
    def __init__(self, stdscr, db: Database):
        self.scr = stdscr
        self.db = db
        self.pal = Pal()
        self.tab = 0
        self.status = f"{db.total:,} registry entries loaded ({db.data_age})".replace(",", " ")
        self.status_kind = "dim"
        self.sticky_until = 0.0

        self.lookup = Editor("")
        self.history: list[str] = []
        self.hist_idx = 0
        self.secs: list[Section] = []
        self.err: str | None = None
        self.scroll = 0

        self.vsearch = Editor("")
        self.vhits: list = []
        self.vsel = 0
        self.vscroll = 0

        self.sys = SysInfo()
        self.sys_loaded = False
        self.lsel = 0
        self.lscroll = 0
        self.wifi_on = False
        self.bt_on = False

        self.gen_kind = "laa"
        self.gen: list[str] = []
        self.tscroll = 0
        self.hscroll = 0
        self.busy: str | None = None

    # ------------------------------------------------------------- helpers
    def set_status(self, msg, kind="dim", sticky=4.0):
        self.status, self.status_kind = msg, kind
        self.sticky_until = time.time() + sticky if kind != "dim" else 0.0

    def set_idle_status(self, msg, kind="dim"):
        """Status written while drawing - never overrides a fresh message."""
        if time.time() < getattr(self, "sticky_until", 0.0):
            return
        self.status, self.status_kind = msg, kind

    def refresh_sys(self):
        self.set_status("collecting local network state ...", "warn")
        self.draw()
        self.scr.refresh()
        self.sys.refresh(include_wifi=self.wifi_on, include_bt=self.bt_on)
        self.sys_loaded = True
        kinds = {k: len(v) for k, v in self.sys.by_kind().items()}
        self.set_status("local: " + ", ".join(f"{k}={v}" for k, v in kinds.items()), "good")

    def analyse_current(self):
        text = self.lookup.text.strip()
        self.err = None
        self.secs = []
        if not text:
            return
        try:
            mac = parse(text)
        except ParseError as exc:
            self.err = str(exc)
            return
        self.secs = analyze.analyse(mac, self.db, self.sys if self.sys_loaded else None)

    def set_lookup(self, text):
        self.lookup.set(text)
        self.tab = 0
        self.scroll = 0
        self.analyse_current()

    def body_geom(self):
        h, w = self.scr.getmaxyx()
        top = 4 if self.tab in (0, 1) else 3
        return top, h - 2 - top, w

    # -------------------------------------------------------------- drawing
    def draw(self):
        self.scr.erase()
        h, w = self.scr.getmaxyx()
        p = self.pal
        title = "\u2591\u2592\u2593 M A C I N F O \u2593\u2592\u2591"
        right = (f" \u2687 {self.db.total:,} OUIs \u00b7 IEEE {self.db.data_age} \u2687 "
                 .replace(",", " "))
        clip(self.scr, 0, 0, " " * w, p("hdr"))
        clip(self.scr, 0, 1, title, p("hdr"))
        clip(self.scr, 0, max(0, w - len(right)), right, p("hdr"))

        x = 0
        for i, name in enumerate(TABS):
            key = "?" if i == 4 else str(i + 1)
            inner = f" {key} {name.upper()} "
            if i == self.tab:
                clip(self.scr, 1, x, "\u258c", p("accent"))
                clip(self.scr, 1, x + 1, inner, p("tabsel"))
                clip(self.scr, 1, x + 1 + len(inner), "\u2590", p("accent"))
            else:
                clip(self.scr, 1, x + 1, inner, p("tab"))
            x += len(inner) + 2
        if self.busy:
            b = "\u2699 " + self.busy
            clip(self.scr, 1, max(0, w - len(b) - 2), b, p("warn"))

        if self.tab == 0:
            self.draw_lookup()
        elif self.tab == 1:
            self.draw_vendors()
        elif self.tab == 2:
            self.draw_local()
        elif self.tab == 3:
            self.draw_tools()
        else:
            self.draw_help()

        clip(self.scr, h - 2, 0, "\u2500" * w, p("dim"))
        hint = KEYHINTS.get(self.tab, "")
        clip(self.scr, h - 1, 0, " " * (w - 1), p("dim"))
        clip(self.scr, h - 1, 0, " \u25b8 ", p("accent"))
        clip(self.scr, h - 1, 3, self.status[:max(0, w - len(hint) - 6)],
             p(self.status_kind))
        clip(self.scr, h - 1, max(0, w - len(hint) - 1), hint, p("dim"))

    def _draw_input(self, row, label, ed: Editor, hint=""):
        h, w = self.scr.getmaxyx()
        p = self.pal
        clip(self.scr, row, 0, label[:-2], p("good"))
        clip(self.scr, row, max(0, len(label) - 2), label[-2:], p("accent"))
        vis = w - len(label) - 2
        text = ed.text
        start = max(0, ed.pos - vis + 1)
        clip(self.scr, row, len(label), text[start:start + vis], p("input"))
        if not text and hint:
            clip(self.scr, row, len(label), hint, p("dim"))
        clip(self.scr, row + 1, 0, "\u2500" * w, p("dim"))
        try:
            self.scr.move(row, min(w - 1, len(label) + ed.pos - start))
        except curses.error:
            pass

    def _draw_lines(self, lines, top, height, width, scroll, x=0):
        p = self.pal
        for i in range(height):
            idx = scroll + i
            if idx >= len(lines):
                break
            style, text = lines[idx]
            if style.startswith("kv:"):
                vstyle = style[3:]
                keypart = text[:24]
                rest = text[24:]
                clip(self.scr, top + i, x, keypart, p("key"))
                clip(self.scr, top + i, x + 24, rest,
                     p(vstyle) if vstyle != "value" else curses.A_NORMAL)
            else:
                clip(self.scr, top + i, x, text, p(style if style != "text" else "dim")
                     if style in ("title", "good", "warn", "bad", "dim") else curses.A_NORMAL)
        if len(lines) > height:
            frac = scroll / max(1, len(lines) - height)
            pos = int(frac * (height - 1))
            for i in range(height):
                clip(self.scr, top + i, width - 1, "│", p("dim"))
            clip(self.scr, top + pos, width - 1, "█", p("title"))

    def draw_lookup(self):
        top, height, w = self.body_geom()
        self._draw_input(2, " mac \u276f ", self.lookup,
                         "aa:bb:cc:dd:ee:ff · aabb.ccdd.eeff · 001C42 · fe80::... · EUI-64")
        if self.err:
            clip(self.scr, top, 2, f"✗ {self.err}", self.pal("err"))
            clip(self.scr, top + 2, 2, "Accepted: 12 hex digits in any notation, a 6/7/9 digit "
                 "OUI prefix,", self.pal("dim"))
            clip(self.scr, top + 3, 2, "a 16 digit EUI-64, an IPv6 address with an embedded "
                 "MAC, or a decimal integer.", self.pal("dim"))
            return
        if not self.secs:
            self.draw_splash(top, height, w)
            return
        lines = sections_to_lines(self.secs, w - 2)
        self.scroll = max(0, min(self.scroll, max(0, len(lines) - height)))
        self._draw_lines(lines, top, height, w, self.scroll, x=1)

    def draw_splash(self, top, height, w):
        p = self.pal
        y = top
        # --- ASCII banner, gradient-shaded, centred ---
        if w >= 62:
            banner, logos = BANNER, ["logo1", "logo0", "logo1", "logo2", "logo3", "logo4"]
        else:
            banner, logos = BANNER_SMALL, ["logo0", "logo1", "logo2"]
        if height > len(banner) + 8:
            bw = max(len(b) for b in banner)
            bx = max(1, (w - bw) // 2)
            for i, row in enumerate(banner):
                clip(self.scr, y + i, bx, row, p(logos[i % len(logos)]))
            y += len(banner)
            tag = "\u2500\u2500\u2500\u2500\u2500[ offline MAC address intelligence ]\u2500\u2500\u2500\u2500\u2500"
            clip(self.scr, y, max(1, (w - len(tag)) // 2), tag, p("dim"))
            y += 2
        else:
            clip(self.scr, y, 2, "\u2591\u2592\u2593 MACINFO \u2593\u2592\u2591  offline MAC address intelligence",
                 p("logo0"))
            y += 2

        status = f"[ \u25cf ONLINE ]  {self.db.total:,} OUIs loaded  \u00b7  IEEE {self.db.data_age}  \u00b7  0 packets phoned home".replace(",", " ")
        clip(self.scr, y, 2, status, p("good"))
        y += 2

        caps = [
            "every notation \u2014 colon/hyphen/Cisco/bare/decimal/binary/bit-reversed",
            "I/G + U/L bit dissection \u2014 unicast vs multicast, universal vs local",
            "randomised privacy-MAC detection (iOS / Android / Windows)",
            "IEEE registry \u2014 MA-L/M/S + IAB, org, postal address, country, block map",
            "virtualisation fingerprints \u2014 VMware ESXi/KVM/Hyper-V/VBox/Xen/Docker",
            "group decode \u2014 v4/v6 multicast, 802.1 reserved, VRRP, HSRP, sol-node",
            "derived EUI-64 / link-local / SLAAC + Wake-on-LAN magic packet",
            "live host recon \u2014 your NICs, ARP/ND table, Wi-Fi BSSIDs, Bluetooth",
        ]
        clip(self.scr, y, 2, "\u250c\u2500[ CAPABILITIES ]" + "\u2500" * max(0, w - 20), p("accent"))
        y += 1
        for cap in caps:
            if y >= top + height - 4:
                break
            clip(self.scr, y, 2, "\u2502 ", p("accent"))
            clip(self.scr, y, 4, "\u25b8 ", p("good"))
            clip(self.scr, y, 6, cap, curses.A_NORMAL, width=w - 8)
            y += 1
        clip(self.scr, y, 2, "\u2514" + "\u2500" * max(0, w - 6), p("accent"))
        y += 2

        if y < top + height - 1:
            clip(self.scr, y, 2, "\u25b8 inject a target: ", p("accent"))
            clip(self.scr, y, 21,
                 "98:01:a7:97:10:f7   01:00:5e:7f:ff:fa   fe80::250:56ff:fe12:3456",
                 p("good"))

    def draw_vendors(self):
        top, height, w = self.body_geom()
        p = self.pal
        self._draw_input(2, " vendor \u276f ", self.vsearch,
                         "apple · cisco · raspberry · 0050C2 · private")
        if not self.vsearch.text.strip():
            clip(self.scr, top + 1, 2, "Search 51k+ IEEE assignments by organisation name or "
                 "prefix.", p("dim"))
            clip(self.scr, top + 2, 2, "Enter on a result loads it into the Lookup tab.",
                 p("dim"))
            return
        if not self.vhits:
            clip(self.scr, top + 1, 2, "no match", p("warn"))
            return
        listw = min(52, max(30, w // 2))
        self.vsel = max(0, min(self.vsel, len(self.vhits) - 1))
        if self.vsel < self.vscroll:
            self.vscroll = self.vsel
        if self.vsel >= self.vscroll + height:
            self.vscroll = self.vsel - height + 1
        for i in range(height):
            idx = self.vscroll + i
            if idx >= len(self.vhits):
                break
            a = self.vhits[idx]
            cc = a.country
            row = f" {a.prefix:<10}{a.registry:<5}{a.org[:listw-20]}"
            row = row.ljust(listw - 3) + (cc[0] if cc else "")
            sel = idx == self.vsel
            clip(self.scr, top + i, 0, row.ljust(listw), p("sel") if sel else curses.A_NORMAL,
                 width=listw)
        for i in range(height):
            clip(self.scr, top + i, listw, "│", p("dim"))
        a = self.vhits[self.vsel]
        lo, hi = a.range()
        cc = a.country
        det = Section(a.org[:40] or "(unnamed)")
        det.kv("Prefix", a.prefix)
        det.kv("Registry", a.registry)
        det.kv("Organisation", a.org or "(unnamed)")
        if a.address:
            det.kv("Address", a.address)
        if cc:
            det.kv("Country", f"{cc[1]} ({cc[0]})")
        det.kv("Prefix bits", str(a.bits))
        det.kv("Block size", f"{a.size():,}".replace(",", " ") + " addresses")
        det.kv("First", analyze.fmt(lo.to_bytes(6, "big")))
        det.kv("Last", analyze.fmt(hi.to_bytes(6, "big")))
        det.kv("Example", analyze.fmt(lo.to_bytes(6, "big")[:3] +
                                      b"\x12\x34\x56") if a.bits == 24 else
               analyze.fmt(((lo + 0x123456) & 0xFFFFFFFFFFFF).to_bytes(6, "big")))
        sibs = self.db.blocks_for_org(a.org)
        if len(sibs) > 1:
            det.kv("Blocks by org", str(len(sibs)))
            det.text(", ".join(s.prefix for s in sibs[:40]), "dim")
        det.text("")
        det.text("Enter → analyse this prefix in the Lookup tab", "good")
        lines = sections_to_lines([det], w - listw - 3)
        self._draw_lines(lines, top, height, w, 0, x=listw + 2)
        self.set_idle_status(f"{len(self.vhits)} match(es) · showing {self.vsel+1}", "dim")

    def draw_local(self):
        top, height, w = self.body_geom()
        p = self.pal
        if not self.sys_loaded:
            clip(self.scr, top, 2, "press r to scan this machine", p("warn"))
            return
        rows = []
        order = ["interface", "neighbour", "wifi", "bluetooth", "dhcp"]
        groups = self.sys.by_kind()
        flat = []
        for kind in order:
            items = groups.get(kind, [])
            if not items:
                continue
            rows.append(("title", f"─ {kind} ({len(items)}) " +
                         "─" * max(0, w - len(kind) - 12), None))
            for e in items:
                hit = self.db.lookup(e.mac)
                vendor = (hit.org if hit else "")[:24]
                if e.mac == "000000000000":
                    vendor = "(null address)"
                if e.mac[1] in "26AE" and int(e.mac[:2], 16) & 0x02:
                    vendor = vendor or "(randomised LAA)"
                rows.append(("item", (e, vendor), len(flat)))
                flat.append(e)
        self.flat_local = flat
        self.lsel = max(0, min(self.lsel, max(0, len(flat) - 1)))
        # keep selection visible
        sel_line = next((i for i, r in enumerate(rows)
                         if r[0] == "item" and r[2] == self.lsel), 0)
        if sel_line < self.lscroll:
            self.lscroll = sel_line
        if sel_line >= self.lscroll + height:
            self.lscroll = sel_line - height + 1
        for i in range(height):
            idx = self.lscroll + i
            if idx >= len(rows):
                break
            kind, payload, num = rows[idx]
            if kind == "title":
                clip(self.scr, top + i, 1, payload, p("title"))
                continue
            e, vendor = payload
            sel = num == self.lsel
            line = (f" {e.display:<18}{vendor:<26}{e.name[:24]:<25}{e.detail}")
            clip(self.scr, top + i, 1, line.ljust(w - 2), p("sel") if sel else curses.A_NORMAL,
                 width=w - 2)
            if not sel:
                clip(self.scr, top + i, 2, e.display, p("bar"))
                clip(self.scr, top + i, 20, vendor, p("good"))
                clip(self.scr, top + i, 46, e.name[:24], curses.A_NORMAL)
                clip(self.scr, top + i, 71, e.detail, p("dim"), width=max(0, w - 72))
        extra = (f"wifi:{'on' if self.wifi_on else 'off'} "
                 f"bt:{'on' if self.bt_on else 'off'}")
        self.set_idle_status(f"{len(flat)} local MACs · {extra} · "
                        f"scanned {time.strftime('%H:%M:%S', time.localtime(self.sys.collected_at))}",
                        "dim")

    def draw_tools(self):
        top, height, w = self.body_geom()
        if not self.gen:
            self.reroll()
        secs = []
        s = Section(f"Random MAC generator — kind: {self.gen_kind}")
        for g in self.gen:
            s.text("  " + g, "good")
        s.text("")
        s.text("a = locally administered unicast   p = privacy/randomised pattern", "dim")
        s.text("v = real vendor prefix + random tail   m = IPv4 multicast   x = any", "dim")
        s.text("Enter = send the first one to the Lookup tab", "dim")
        secs.append(s)

        d = Section("Database")
        d.kv("Entries", f"{self.db.total:,}".replace(",", " "))
        for k, v in self.db.stats.items():
            d.kv(k, f"{v:,}".replace(",", " "))
        d.kv("IEEE data", self.db.data_age)
        d.kv("Load", f"{self.db.load_seconds*1000:.0f} ms "
                     f"({'cache' if self.db.loaded_from_cache else 'parsed'})")
        for src in self.db.sources:
            d.text(src, "dim")
        d.text("")
        d.kv("u", "download fresh registries from standards-oui.ieee.org", "warn")
        secs.append(d)

        if self.lookup.text.strip():
            try:
                mac = parse(self.lookup.text)
                m6 = mac.data[:6]
                c = Section("Current address")
                c.kv("MAC", analyze.fmt(m6))
                c.kv("WoL magic packet", ("FF" * 6 + m6.hex().upper() * 16)[:60] + "...")
                c.kv("tcpdump filter", f"ether host {analyze.fmt(m6, ':', False)}")
                c.kv("tshark filter", f"eth.addr == {analyze.fmt(m6, ':', False)}")
                c.kv("nmcli clone", f"nmcli con mod <name> 802-3-ethernet.cloned-mac-address "
                                    f"{analyze.fmt(m6)}")
                c.kv("ip link set", f"ip link set dev <if> address {analyze.fmt(m6, ':', False)}")
                c.kv("macchanger", f"macchanger --mac={analyze.fmt(m6, ':', False)} <if>")
                c.kv("wakeonlan", f"wakeonlan {analyze.fmt(m6, ':', False)}")
                c.kv("arp-scan grep", f"arp-scan -l | grep -i {analyze.fmt(m6, ':', False)}")
                secs.append(c)
            except ParseError:
                pass
        lines = sections_to_lines(secs, w - 2)
        self.tscroll = max(0, min(self.tscroll, max(0, len(lines) - height)))
        self._draw_lines(lines, top, height, w, self.tscroll, x=1)

    def draw_help(self):
        top, height, w = self.body_geom()
        s = Section("Keys")
        for k, v in [
            ("1 2 3 4 ?", "switch tab (Tab / Shift-Tab also cycle)"),
            ("j / k, ↑ ↓", "scroll or move the selection"),
            ("PgUp/PgDn, g/G", "page and jump to top/bottom"),
            ("Enter", "commit the lookup / open the selected item"),
            ("^P / ^N", "previous / next lookup from history"),
            ("F3 / ^Y", "copy the current report (or selected MAC) to the clipboard"),
            ("F2 / ^S", "save the current report as a text file in the working directory"),
            ("F5 / ^R", "rescan this machine"),
            ("F6", "download fresh IEEE registries"),
            ("y / s / u / r", "same, on the tabs where the keyboard is not an input field"),
            ("r", "Local tab: rescan · Tools tab: reroll generator"),
            ("w / b", "Local tab: toggle Wi-Fi scan / Bluetooth listing"),
            ("u", "download fresh IEEE registries (needs network)"),
            ("^U ^W ^K ← →", "line editing in the input field"),
            ("q / ^D / ^C", "quit (q types a character while an input field has focus)"),
        ]:
            s.kv(k, v)

        i = Section("Accepted input")
        for k, v in [
            ("Colon / hyphen", "98:01:a7:97:10:f7, 98-01-A7-97-10-F7"),
            ("Cisco", "9801.a797.10f7"),
            ("Bare / 0x", "9801a79710f7, 0x9801A79710F7"),
            ("Prefix", "9801A7 (MA-L), C85CE27 (MA-M), 0050C2F71 (MA-S/IAB)"),
            ("EUI-64", "9a01:a7ff:fe97:10f7 or 9A-01-A7-FF-FE-97-10-F7"),
            ("IPv6", "fe80::9a01:a7ff:fe97:10f7 — the MAC is recovered from the IID"),
            ("Decimal", "167132874084599"),
        ]:
            i.kv(k, v)

        a = Section("About the data")
        a.text("Registry data comes from the IEEE public listings: MA-L (24-bit OUI),", "dim")
        a.text("MA-M (28-bit), MA-S (36-bit OUI-36) and the retired IAB blocks. Local", "dim")
        a.text("copies ship with the ieee-data package; u re-downloads them into", "dim")
        a.text("~/.local/share/macinfo. The nmap and arp-scan vendor lists fill gaps for", "dim")
        a.text("old prefixes the IEEE listing no longer carries. A parsed copy is cached", "dim")
        a.text("in ~/.cache/macinfo so startup after the first run is instant.", "dim")
        a.text("")
        a.text("Nothing is sent anywhere: every lookup is local unless you press u.", "good")
        lines = sections_to_lines([s, i, a], w - 2)
        self.hscroll = max(0, min(self.hscroll, max(0, len(lines) - height)))
        self._draw_lines(lines, top, height, w, self.hscroll, x=1)

    # --------------------------------------------------------------- actions
    def reroll(self):
        self.gen = [random_mac(self.gen_kind, self.db) for _ in range(10)]

    def report_text(self) -> str:
        from .cli import render_text
        return render_text(self.secs, color=False)

    def do_copy(self):
        if self.tab == 1 and self.vhits:
            a = self.vhits[self.vsel]
            self.set_status(copy_to_clipboard(a.prefix), "good")
            return
        if self.tab == 2 and getattr(self, "flat_local", None):
            e = self.flat_local[self.lsel]
            self.set_status(copy_to_clipboard(e.display), "good")
            return
        if not self.secs:
            self.set_status("nothing to copy", "warn")
            return
        self.set_status(copy_to_clipboard(self.report_text()), "good")

    def do_save(self):
        if not self.secs:
            self.set_status("nothing to save", "warn")
            return
        try:
            mac = parse(self.lookup.text)
            name = Path.cwd() / f"macinfo-{mac.hex12}.txt"
            name.write_text(self.report_text())
            self.set_status(f"saved {name}", "good")
        except Exception as exc:
            self.set_status(f"save failed: {exc}", "bad")

    def do_update(self):
        if self.busy:
            return

        def worker():
            self.busy = "updating…"
            log = download_registries(progress=lambda m: setattr(self, "busy", m[:28]))
            try:
                self.db = Database.load(use_cache=False)
                ok = sum(1 for line in log if line.startswith("OK"))
                self.set_status(f"registries updated: {ok}/{len(log)} files · "
                                f"{self.db.total:,} entries".replace(",", " "), "good")
            except Exception as exc:
                self.set_status(f"update failed: {exc}", "bad")
            self.busy = None
            self.analyse_current()

        threading.Thread(target=worker, daemon=True).start()
        self.set_status("downloading from standards-oui.ieee.org ...", "warn")

    def scroll_by(self, delta):
        if self.tab == 0:
            self.scroll = max(0, self.scroll + delta)
        elif self.tab == 1:
            self.vsel = max(0, min(len(self.vhits) - 1, self.vsel + delta))
        elif self.tab == 2:
            self.lsel = max(0, min(len(getattr(self, "flat_local", [])) - 1,
                                   self.lsel + delta))
        elif self.tab == 3:
            self.tscroll = max(0, self.tscroll + delta)
        else:
            self.hscroll = max(0, self.hscroll + delta)

    def on_enter(self):
        if self.tab == 0:
            text = self.lookup.text.strip()
            if text and (not self.history or self.history[-1] != text):
                self.history.append(text)
            self.hist_idx = len(self.history)
            self.analyse_current()
            self.set_status("analysed " + text, "good")
        elif self.tab == 1 and self.vhits:
            self.set_lookup(self.vhits[self.vsel].prefix)
        elif self.tab == 2 and getattr(self, "flat_local", None):
            self.set_lookup(self.flat_local[self.lsel].display)
        elif self.tab == 3 and self.gen:
            self.set_lookup(self.gen[0].split()[0])

    # ------------------------------------------------------------------ loop
    def boot(self):
        """Animated fake-BIOS startup. Does the real sysinfo probe as it goes."""
        import os as _os
        p = self.pal
        scr = self.scr
        h, w = scr.getmaxyx()
        if _os.environ.get("MACINFO_NO_BOOT") or h < 16 or w < 50:
            self.sys.refresh(include_wifi=False, include_bt=False)
            self.sys_loaded = True
            return
        curses.curs_set(0)
        scr.nodelay(True)

        banner = BANNER if w >= 62 else BANNER_SMALL
        logos = (["logo1", "logo0", "logo1", "logo2", "logo3", "logo4"]
                 if w >= 62 else ["logo0", "logo1", "logo2"])
        bw = max(len(b) for b in banner)
        bx = max(1, (w - bw) // 2)
        by = 1

        def skip_pressed():
            try:
                return scr.getch() != -1
            except curses.error:
                return False

        def pause(ms):
            end = time.time() + ms / 1000.0
            while time.time() < end:
                if skip_pressed():
                    return True
                time.sleep(0.01)
            return False

        # reveal the banner line-by-line
        scr.erase()
        skipped = False
        for i, row in enumerate(banner):
            clip(scr, by + i, bx, row, p(logos[i % len(logos)]))
            scr.refresh()
            if pause(70):
                skipped = True
                break
        for i, row in enumerate(banner):
            clip(scr, by + i, bx, row, p(logos[i % len(logos)]))
        subtitle = "v%s  \u2014  boot sequence" % __import__("macinfo").__version__
        clip(scr, by + len(banner), max(1, (w - len(subtitle)) // 2), subtitle, p("dim"))
        scr.refresh()

        # build the real boot steps
        uname = _os.uname()
        pyver = "%d.%d.%d" % sys.version_info[:3]
        clip_tool = next((t for t in ("wl-copy", "xclip", "xsel")
                          if shutil.which(t)), None)

        steps = []
        steps.append(("ok", "initializing macinfo core"))
        steps.append(("ok", f"runtime  python {pyver} on {uname.sysname} {uname.machine}"))
        steps.append(("ok", f"host     {uname.nodename}"))
        src = "cache" if self.db.loaded_from_cache else "parsed"
        steps.append(("work", "mounting IEEE OUI registry",
                      f"{self.db.total:,} assignments  [{src} {self.db.load_seconds*1000:.0f}ms]"
                      .replace(",", " ")))
        st = self.db.stats
        steps.append(("ok", "registry  MA-L:%s  MA-M:%s  MA-S:%s  IAB:%s" % (
            st.get("MA-L", 0), st.get("MA-M", 0), st.get("MA-S", 0), st.get("IAB", 0))))
        fb = [k for k in ("nmap", "arp-scan") if st.get(k)]
        steps.append(("ok", "fallback vendor lists  " + (", ".join(fb) or "none")))
        steps.append(("scan", "probing local interfaces", "sysinfo"))
        steps.append(("ok", f"clipboard  {clip_tool or 'none (install xclip/wl-clipboard)'}"))
        steps.append(("warn", "telemetry  DISABLED  \u2014  0 packets phoned home"))

        row0 = by + len(banner) + 2
        maxrows = h - row0 - 2
        bar_row = h - 2
        n = len(steps)

        def draw_bar(done):
            barw = min(w - 14, 40)
            filled = int(barw * done / n)
            bar = "\u2588" * filled + "\u2591" * (barw - filled)
            pct = int(100 * done / n)
            clip(scr, bar_row, 2, "\u25b8 ", p("accent"))
            clip(scr, bar_row, 4, "[", p("dim"))
            clip(scr, bar_row, 5, bar, p("good"))
            clip(scr, bar_row, 5 + barw, "]", p("dim"))
            clip(scr, bar_row, 7 + barw, f"{pct:3d}%", p("accent"))

        def put(idx, kind, label, value=""):
            y = row0 + (idx % max(1, maxrows))
            clip(scr, y, 2, " " * (w - 3), curses.A_NORMAL)
            if kind == "ok":
                tag, tstyle = "  OK  ", "good"
            elif kind == "warn":
                tag, tstyle = " WARN ", "warn"
            elif kind == "done":
                tag, tstyle = " DONE ", "good"
            else:
                tag, tstyle = "  ..  ", "accent"
            clip(scr, y, 2, "[", p("dim"))
            clip(scr, y, 3, tag, p(tstyle))
            clip(scr, y, 9, "]", p("dim"))
            clip(scr, y, 11, label, curses.A_NORMAL, width=w - 13)
            if value:
                vx = 11 + len(label) + 2
                clip(scr, y, vx, value, p("good"), width=max(0, w - vx - 1))

        for idx, step in enumerate(steps):
            kind = step[0]
            label = step[1]
            value = step[2] if len(step) > 2 else ""
            if not skipped:
                if kind in ("work", "scan"):
                    put(idx, "pending", label + " " + "." * 3)
                    draw_bar(idx)
                    scr.refresh()
                    if pause(160):
                        skipped = True
            # perform real work for the scan step
            if kind == "scan":
                self.sys.refresh(include_wifi=False, include_bt=False)
                self.sys_loaded = True
                groups = self.sys.by_kind()
                value = "%d NIC · %d neigh · %d lease" % (
                    len(groups.get("interface", [])),
                    len(groups.get("neighbour", [])),
                    len(groups.get("dhcp", [])))
                kind = "ok"
            elif kind == "work":
                kind = "ok"
            put(idx, kind, label, value)
            draw_bar(idx + 1)
            scr.refresh()
            if not skipped and pause(110):
                skipped = True

        if not self.sys_loaded:
            self.sys.refresh(include_wifi=False, include_bt=False)
            self.sys_loaded = True

        draw_bar(n)
        ready = "[ DONE ]  all systems nominal \u2014 press any key to jack in"
        clip(scr, row0 + min(len(steps), maxrows) + 1, 2, ready, p("good"))
        scr.refresh()
        # wait for a keypress (or ~2.5s autostart)
        end = time.time() + 2.5
        while time.time() < end:
            if skip_pressed():
                break
            time.sleep(0.02)
        scr.nodelay(False)
        curses.flushinp()

    def run(self):
        curses.curs_set(1)
        self.scr.keypad(True)
        try:
            curses.mousemask(curses.BUTTON4_PRESSED | curses.BUTTON5_PRESSED)
        except curses.error:
            pass
        self.scr.timeout(250)
        while True:
            self.draw()
            self.scr.refresh()
            ch = self.scr.getch()
            if ch == -1:
                continue
            if ch == curses.KEY_RESIZE:
                continue
            if ch == curses.KEY_MOUSE:
                try:
                    _id, _x, _y, _z, bstate = curses.getmouse()
                    self.scroll_by(-3 if bstate & curses.BUTTON4_PRESSED else 3)
                except curses.error:
                    pass
                continue

            editing = self.tab in (0, 1)
            ed = self.lookup if self.tab == 0 else self.vsearch

            # global keys
            if ch in (9,):  # Tab
                self.tab = (self.tab + 1) % len(TABS)
                continue
            if ch == curses.KEY_BTAB:
                self.tab = (self.tab - 1) % len(TABS)
                continue
            if ch in (curses.KEY_F1,) or (not editing and ch == ord("?")):
                self.tab = 4
                continue
            if ch == 27:  # ESC
                if editing and ed.text:
                    ed.set("")
                    if self.tab == 0:
                        self.analyse_current()
                    else:
                        self.vhits = []
                    continue
                return
            if ch in (10, 13, curses.KEY_ENTER):
                self.on_enter()
                continue
            if ch == curses.KEY_UP:
                self.scroll_by(-1)
                continue
            if ch == curses.KEY_DOWN:
                self.scroll_by(1)
                continue
            if ch == curses.KEY_NPAGE:
                self.scroll_by(10)
                continue
            if ch == curses.KEY_PPAGE:
                self.scroll_by(-10)
                continue
            if ch == 16:  # ^P
                if self.history:
                    self.hist_idx = max(0, self.hist_idx - 1)
                    self.set_lookup(self.history[self.hist_idx])
                continue
            if ch == 14:  # ^N
                if self.history:
                    self.hist_idx = min(len(self.history) - 1, self.hist_idx + 1)
                    self.set_lookup(self.history[self.hist_idx])
                continue
            if ch in (25, curses.KEY_F3):  # ^Y / F3 copy
                self.do_copy()
                continue
            if ch in (19, curses.KEY_F2):  # ^S / F2 save
                self.do_save()
                continue
            if ch in (18, curses.KEY_F5):  # ^R / F5 rescan this machine
                self.refresh_sys()
                continue
            if ch == curses.KEY_F6:
                self.do_update()
                continue
            if ch == 4:  # ^D quit from anywhere
                return

            if editing and ed.key(ch):
                if self.tab == 0:
                    self.scroll = 0
                    self.analyse_current()
                else:
                    self.vhits = self.db.search(self.vsearch.text)
                    self.vsel = 0
                    self.vscroll = 0
                continue

            # non-editing single-key commands
            if ch in (ord("q"),):
                return
            if ch in [ord(str(n)) for n in range(1, 5)]:
                self.tab = int(chr(ch)) - 1
                continue
            if ch == ord("j"):
                self.scroll_by(1)
            elif ch == ord("k"):
                self.scroll_by(-1)
            elif ch == ord("g"):
                self.scroll = self.tscroll = self.hscroll = 0
                self.vsel = self.lsel = 0
            elif ch == ord("G"):
                self.scroll_by(10_000)
            elif ch == ord("y"):
                self.do_copy()
            elif ch == ord("s"):
                self.do_save()
            elif ch == ord("u"):
                self.do_update()
            elif ch == ord("r"):
                if self.tab == 2:
                    self.refresh_sys()
                elif self.tab == 3:
                    self.reroll()
            elif ch == ord("w") and self.tab == 2:
                self.wifi_on = not self.wifi_on
                self.refresh_sys()
            elif ch == ord("b") and self.tab == 2:
                self.bt_on = not self.bt_on
                self.refresh_sys()
            elif self.tab == 3 and ch in (ord("a"), ord("p"), ord("v"), ord("m"), ord("x")):
                self.gen_kind = {"a": "laa", "p": "privacy", "v": "vendor",
                                 "m": "multicast", "x": "any"}[chr(ch)]
                self.reroll()


def _release_flow_control():
    """Stop the tty eating ^S / ^Q so they can be used as keys. Returns undo."""
    import termios
    try:
        fd = 0
        saved = termios.tcgetattr(fd)
        attrs = termios.tcgetattr(fd)
        attrs[0] &= ~(termios.IXON | termios.IXOFF)
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        return lambda: termios.tcsetattr(fd, termios.TCSANOW, saved)
    except Exception:
        return lambda: None


def run(db: Database | None = None) -> int:
    db = db or Database.load()
    restore = _release_flow_control()

    def _main(stdscr):
        app = App(stdscr, db)
        app.boot()
        app.run()

    try:
        curses.wrapper(_main)
    except KeyboardInterrupt:
        pass
    finally:
        restore()
    return 0

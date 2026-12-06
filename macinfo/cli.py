"""Command line front-end (non-interactive) for macinfo."""
from __future__ import annotations

import argparse
import json
import sys

from . import analyze
from .oui_db import Database, download_registries
from .sysinfo import SysInfo

C = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "title": "\033[1;36m", "key": "\033[38;5;110m", "good": "\033[38;5;114m",
    "warn": "\033[38;5;214m", "bad": "\033[38;5;203m", "bar": "\033[1;37m",
}


def _c(name: str, txt: str, enable: bool) -> str:
    return f"{C[name]}{txt}{C['reset']}" if enable else txt


def render_text(secs: list[analyze.Section], color=True) -> str:
    out = []
    for s in secs:
        out.append("")
        out.append(_c("title", f"== {s.title} " + "=" * max(0, 60 - len(s.title)), color))
        for r in s.rows:
            if r.kind == "pre":
                out.append("  " + _c("dim", r.value, color))
                continue
            if r.kind == "text" or not r.key:
                style = {"dim": "dim", "good": "good", "warn": "warn", "bad": "bad"}.get(
                    r.kind, "reset")
                out.append("   " + _c(style, r.value, color))
            else:
                style = {"good": "good", "warn": "warn", "bad": "bad",
                         "dim": "dim", "bar": "bar"}.get(r.kind, "key")
                key = _c("key", f"{r.key:<22}", color)
                out.append(f"  {key} {_c(style, r.value, color) if style != 'key' else r.value}")
    return "\n".join(out)


def to_dict(secs: list[analyze.Section]) -> dict:
    out: dict = {}
    for s in secs:
        d: dict = {}
        notes = []
        for r in s.rows:
            if r.key:
                d[r.key] = r.value
            elif r.value:
                notes.append(r.value)
        if notes:
            d["_notes"] = notes
        out[s.title] = d
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="macinfo",
        description="MAC address lookup and analysis (TUI by default).")
    ap.add_argument("mac", nargs="*", help="MAC address, OUI prefix, EUI-64 or IPv6 address")
    ap.add_argument("-j", "--json", action="store_true", help="JSON output")
    ap.add_argument("-n", "--no-color", action="store_true")
    ap.add_argument("-v", "--vendor", metavar="TERM", help="search vendors by name/prefix")
    ap.add_argument("-l", "--local", action="store_true",
                    help="list local interfaces, neighbours, Wi-Fi and Bluetooth MACs")
    ap.add_argument("-r", "--random", metavar="KIND", nargs="?", const="laa",
                    choices=["laa", "privacy", "vendor", "multicast", "any"],
                    help="generate a random MAC of the given kind")
    ap.add_argument("-u", "--update", action="store_true",
                    help="download fresh registries from IEEE")
    ap.add_argument("--no-sysinfo", action="store_true",
                    help="skip local host correlation")
    ap.add_argument("--db-info", action="store_true", help="show database sources")
    args = ap.parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color

    if args.update:
        for line in download_registries(progress=lambda m: print(m, file=sys.stderr)):
            print(line)
        return 0

    db = Database.load()

    if args.db_info:
        print(f"entries      : {db.total:,}")
        print(f"registry date: {db.data_age}")
        print(f"load         : {db.load_seconds*1000:.0f} ms "
              f"({'cache' if db.loaded_from_cache else 'parsed'})")
        for s in db.sources:
            print("source       :", s)
        return 0

    if args.random:
        for _ in range(10):
            print(analyze.random_mac(args.random, db))
        return 0

    if args.vendor:
        hits = db.search(args.vendor)
        if args.json:
            print(json.dumps([{"prefix": h.prefix, "registry": h.registry, "org": h.org,
                               "address": h.address,
                               "country": (h.country or ("", ""))[0]} for h in hits], indent=2))
        else:
            print(f"{len(hits)} assignment(s) matching {args.vendor!r}\n")
            for h in hits[:200]:
                cc = h.country
                print(f"  {h.prefix:<10} {h.registry:<5} {h.org[:46]:<46} "
                      f"{cc[0] if cc else '  '}")
            if len(hits) > 200:
                print(f"  ... {len(hits)-200} more")
        return 0

    sysi = None if args.no_sysinfo else SysInfo().refresh(include_wifi=False, include_bt=False)

    if args.local:
        sysi = SysInfo().refresh()
        rows = []
        for e in sysi.entries:
            hit = db.lookup(e.mac)
            vendor = hit.org if hit else ""
            rows.append((e.kind, e.display, e.name, vendor, e.detail))
        if args.json:
            print(json.dumps([dict(zip(("kind", "mac", "name", "vendor", "detail"), r))
                              for r in rows], indent=2))
        else:
            for kind, mac, name, vendor, detail in rows:
                print(f"{_c('key', kind[:9].ljust(9), color)} {mac}  "
                      f"{_c('good', (vendor or '-')[:28].ljust(28), color)} "
                      f"{name[:28].ljust(28)} {_c('dim', detail, color)}")
        return 0

    if not args.mac:
        from .tui import run as run_tui
        return run_tui(db)

    results = []
    for raw in args.mac:
        try:
            mac = analyze.parse(raw)
        except analyze.ParseError as exc:
            print(f"error: {raw!r}: {exc}", file=sys.stderr)
            results.append({"input": raw, "error": str(exc)})
            continue
        secs = analyze.analyse(mac, db, sysi)
        if args.json:
            results.append({"input": raw, "result": to_dict(secs)})
        else:
            print(render_text(secs, color))
            print()
    if args.json:
        print(json.dumps(results if len(results) != 1 else results[0], indent=2))
    return 0

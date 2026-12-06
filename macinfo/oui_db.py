"""IEEE registry database (MA-L / MA-M / MA-S / IAB) with offline sources.

Loads the IEEE CSV registries shipped by the `ieee-data` package (or downloaded
into the user data dir) and falls back to the nmap / arp-scan vendor lists for
prefixes the registries no longer carry.
"""
from __future__ import annotations

import csv
import os
import pickle
import re
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

CACHE_VERSION = 4

# (registry label, filename, prefix bits, nibbles)
SOURCES = (
    ("MA-L", "oui.csv", 24, 6),
    ("MA-M", "mam.csv", 28, 7),
    ("MA-S", "oui36.csv", 36, 9),
    ("IAB", "iab.csv", 36, 9),
)

IEEE_URLS = {
    "oui.csv": "https://standards-oui.ieee.org/oui/oui.csv",
    "mam.csv": "https://standards-oui.ieee.org/oui28/mam.csv",
    "oui36.csv": "https://standards-oui.ieee.org/oui36/oui36.csv",
    "iab.csv": "https://standards-oui.ieee.org/iab/iab.csv",
}

SUPPLEMENTAL = (
    ("nmap", "/usr/share/nmap/nmap-mac-prefixes"),
    ("arp-scan", "/usr/share/arp-scan/ieee-oui.txt"),
)


def user_data_dir() -> Path:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return Path(base) / "macinfo"


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "macinfo"


def data_dirs() -> list[Path]:
    dirs = []
    env = os.environ.get("MACINFO_DATA_DIR")
    if env:
        dirs.append(Path(env))
    dirs += [user_data_dir(), Path("/usr/share/ieee-data"), Path("/var/lib/ieee-data")]
    return dirs


COUNTRIES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AI": "Anguilla", "AL": "Albania", "AM": "Armenia", "AO": "Angola", "AR": "Argentina",
    "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba", "AX": "Åland Islands",
    "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina", "BB": "Barbados", "BD": "Bangladesh",
    "BE": "Belgium", "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi",
    "BJ": "Benin", "BM": "Bermuda", "BN": "Brunei", "BO": "Bolivia", "BR": "Brazil", "BS": "Bahamas",
    "BT": "Bhutan", "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada",
    "CD": "DR Congo", "CF": "Central African Republic", "CG": "Congo", "CH": "Switzerland",
    "CI": "Côte d'Ivoire", "CK": "Cook Islands", "CL": "Chile", "CM": "Cameroon", "CN": "China",
    "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba", "CV": "Cabo Verde", "CW": "Curaçao",
    "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti", "DK": "Denmark",
    "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia",
    "EG": "Egypt", "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji",
    "FM": "Micronesia", "FO": "Faroe Islands", "FR": "France", "GA": "Gabon",
    "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia", "GF": "French Guiana",
    "GG": "Guernsey", "GH": "Ghana", "GI": "Gibraltar", "GL": "Greenland", "GM": "Gambia",
    "GN": "Guinea", "GP": "Guadeloupe", "GQ": "Equatorial Guinea", "GR": "Greece", "GT": "Guatemala",
    "GU": "Guam", "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong", "HN": "Honduras",
    "HR": "Croatia", "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IM": "Isle of Man", "IN": "India", "IQ": "Iraq", "IR": "Iran", "IS": "Iceland",
    "IT": "Italy", "JE": "Jersey", "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya",
    "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros", "KN": "St Kitts & Nevis",
    "KP": "North Korea", "KR": "South Korea", "KW": "Kuwait", "KY": "Cayman Islands",
    "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon", "LC": "Saint Lucia", "LI": "Liechtenstein",
    "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania", "LU": "Luxembourg",
    "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco", "MD": "Moldova",
    "ME": "Montenegro", "MG": "Madagascar", "MH": "Marshall Islands", "MK": "North Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao", "MQ": "Martinique",
    "MR": "Mauritania", "MT": "Malta", "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi",
    "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique", "NA": "Namibia", "NC": "New Caledonia",
    "NE": "Niger", "NG": "Nigeria", "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway",
    "NP": "Nepal", "NZ": "New Zealand", "OM": "Oman", "PA": "Panama", "PE": "Peru",
    "PF": "French Polynesia", "PG": "Papua New Guinea", "PH": "Philippines", "PK": "Pakistan",
    "PL": "Poland", "PR": "Puerto Rico", "PS": "Palestine", "PT": "Portugal", "PY": "Paraguay",
    "QA": "Qatar", "RE": "Réunion", "RO": "Romania", "RS": "Serbia", "RU": "Russia", "RW": "Rwanda",
    "SA": "Saudi Arabia", "SB": "Solomon Islands", "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden",
    "SG": "Singapore", "SI": "Slovenia", "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino",
    "SN": "Senegal", "SO": "Somalia", "SR": "Suriname", "SV": "El Salvador", "SY": "Syria",
    "SZ": "Eswatini", "TC": "Turks and Caicos", "TD": "Chad", "TG": "Togo", "TH": "Thailand",
    "TJ": "Tajikistan", "TL": "Timor-Leste", "TM": "Turkmenistan", "TN": "Tunisia", "TO": "Tonga",
    "TR": "Türkiye", "TT": "Trinidad and Tobago", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine",
    "UG": "Uganda", "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan",
    "VA": "Vatican City", "VC": "St Vincent", "VE": "Venezuela", "VG": "British Virgin Islands",
    "VI": "US Virgin Islands", "VN": "Vietnam", "VU": "Vanuatu", "WS": "Samoa", "YE": "Yemen",
    "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

@dataclass(slots=True)
class Assignment:
    """One IEEE registry assignment."""

    registry: str
    prefix: str  # uppercase hex nibbles, no separators
    bits: int
    org: str
    address: str = ""
    source: str = "IEEE"

    @property
    def country(self) -> tuple[str, str] | None:
        """(code, name) guessed from the registered address, if recognisable."""
        parts = [p for p in re.split(r"[\s,]+", self.address.strip()) if p]
        for tok in reversed(parts[-4:]):
            tok = tok.strip(".,")
            if len(tok) == 2 and tok.isupper() and tok in COUNTRIES:
                return tok, COUNTRIES[tok]
        return None

    @property
    def is_private(self) -> bool:
        return self.org.strip().lower() in ("private", "ieee registration authority")

    def range(self) -> tuple[int, int]:
        """First and last 48-bit address of the block."""
        host_bits = 48 - self.bits
        base = int(self.prefix, 16) << host_bits
        return base, base | ((1 << host_bits) - 1)

    def size(self) -> int:
        return 1 << (48 - self.bits)


class Database:
    """Prefix tables held as plain tuples so the pickle cache loads in ~35 ms.

    Records are (registry, bits, org, address, source); Assignment objects are
    materialised only for results actually handed back to a caller.
    """

    __slots__ = ("by_len", "extra", "stats", "sources", "loaded_from_cache",
                 "load_seconds", "data_age")

    def __init__(self):
        self.by_len: dict[int, dict[str, tuple]] = {6: {}, 7: {}, 9: {}}
        self.extra: dict[str, tuple] = {}
        self.stats: dict[str, int] = {}
        self.sources: list[str] = []
        self.loaded_from_cache = False
        self.load_seconds = 0.0
        self.data_age = "unknown"

    # ------------------------------------------------------------ pickling
    def __getstate__(self):
        return {k: getattr(self, k) for k in self.__slots__}

    def __setstate__(self, state):
        for k in self.__slots__:
            setattr(self, k, state.get(k))

    # -------------------------------------------------------------- records
    @staticmethod
    def _make(prefix: str, rec: tuple) -> Assignment:
        registry, bits, org, address, source = rec
        return Assignment(registry=registry, prefix=prefix, bits=bits, org=org,
                          address=address, source=source)

    def iter_assignments(self):
        for n in (6, 7, 9):
            for prefix, rec in self.by_len[n].items():
                yield self._make(prefix, rec)

    def prefixes(self, nibbles: int = 6) -> list[str]:
        return list(self.by_len.get(nibbles, {}).keys())

    @property
    def total(self) -> int:
        return sum(len(d) for d in self.by_len.values())

    # ---------------------------------------------------------------- lookup
    def lookup(self, hex12: str) -> Assignment | None:
        """Longest-prefix match: MA-S/IAB (36b) > MA-M (28b) > MA-L (24b)."""
        h = hex12.upper()
        for n in (9, 7, 6):
            rec = self.by_len[n].get(h[:n])
            if rec:
                return self._make(h[:n], rec)
        rec = self.extra.get(h[:6])
        return self._make(h[:6], rec) if rec else None

    def lookup_chain(self, hex12: str) -> list[Assignment]:
        """Every registry entry covering this address, coarsest first."""
        h = hex12.upper()
        out = []
        for n in (6, 7, 9):
            rec = self.by_len[n].get(h[:n])
            if rec:
                out.append(self._make(h[:n], rec))
        if not out:
            rec = self.extra.get(h[:6])
            if rec:
                out.append(self._make(h[:6], rec))
        return out

    def search(self, term: str, limit: int = 500) -> list[Assignment]:
        """Substring search over organisation names, or a prefix search."""
        t = term.strip().lower()
        if not t:
            return []
        hexterm = re.sub(r"[^0-9a-f]", "", t)
        prefix_search = hexterm == t and len(hexterm) >= 2
        head: list[Assignment] = []
        tail: list[Assignment] = []
        for n in (6, 7, 9):
            for prefix, rec in self.by_len[n].items():
                org = rec[2]
                low = org.lower()
                if t in low:
                    (head if low.startswith(t) else tail).append(self._make(prefix, rec))
                elif prefix_search and prefix.lower().startswith(hexterm):
                    head.append(self._make(prefix, rec))
                if len(head) + len(tail) >= limit:
                    return head + tail
        return head + tail

    def blocks_for_org(self, org: str, limit: int = 200) -> list[Assignment]:
        key = org.strip().lower()
        if not key or key == "private":
            return []
        out = []
        for n in (6, 7, 9):
            for prefix, rec in self.by_len[n].items():
                if rec[2].strip().lower() == key:
                    out.append(self._make(prefix, rec))
                    if len(out) >= limit:
                        return out
        return out

    # ------------------------------------------------------------------ load
    def _ingest_csv(self, path: Path, registry: str, bits: int, nibbles: int) -> int:
        count = 0
        table = self.by_len[nibbles]
        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                prefix = (row.get("Assignment") or "").strip().upper()
                if not prefix or len(prefix) != nibbles:
                    continue
                if prefix in table:
                    continue
                table[prefix] = (
                    registry, bits,
                    (row.get("Organization Name") or "").strip(),
                    re.sub(r"\s+", " ", (row.get("Organization Address") or "").strip()),
                    "IEEE",
                )
                count += 1
        return count

    def _ingest_supplemental(self, path: Path, label: str) -> int:
        count = 0
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = re.split(r"\s+", line, maxsplit=1)
                if len(parts) != 2:
                    continue
                prefix, org = parts[0].upper(), parts[1].strip()
                if not re.fullmatch(r"[0-9A-F]{6,9}", prefix):
                    continue
                if prefix[:6] not in self.extra:
                    self.extra[prefix[:6]] = ("legacy", 24, org, "", label)
                    count += 1
        return count

    @staticmethod
    def _fingerprint() -> tuple:
        fp = []
        for d in data_dirs():
            for _reg, name, _b, _n in SOURCES:
                p = d / name
                if p.exists():
                    st = p.stat()
                    fp.append((str(p), int(st.st_mtime), st.st_size))
        for label, p in SUPPLEMENTAL:
            pp = Path(p)
            if pp.exists():
                st = pp.stat()
                fp.append((label, int(st.st_mtime), st.st_size))
        return (CACHE_VERSION, tuple(fp))

    @classmethod
    def load(cls, progress=None, use_cache: bool = True) -> "Database":
        t0 = time.time()
        fp = cls._fingerprint()
        cache = cache_dir() / "db.pickle"
        if use_cache and cache.exists():
            try:
                with cache.open("rb") as fh:
                    blob = pickle.load(fh)
                if blob.get("fingerprint") == fp:
                    db = blob["db"]
                    db.loaded_from_cache = True
                    db.load_seconds = time.time() - t0
                    return db
            except Exception:
                pass

        db = cls()
        seen_files: set[str] = set()
        for d in data_dirs():
            for registry, name, bits, nibbles in SOURCES:
                path = d / name
                if not path.exists() or name in seen_files:
                    continue
                if progress:
                    progress(f"parsing {path}")
                try:
                    n = db._ingest_csv(path, registry, bits, nibbles)
                except Exception:
                    continue
                seen_files.add(name)
                db.stats[registry] = n
                db.sources.append(f"{path} ({n:,} {registry})")
                lu = d / ".lastupdate"
                if db.data_age == "unknown":
                    try:
                        if lu.exists():
                            db.data_age = time.strftime(
                                "%Y-%m-%d", time.localtime(int(lu.read_text().strip())))
                        else:
                            db.data_age = time.strftime(
                                "%Y-%m-%d", time.localtime(path.stat().st_mtime))
                    except Exception:
                        pass

        for label, p in SUPPLEMENTAL:
            path = Path(p)
            if path.exists():
                if progress:
                    progress(f"parsing {path}")
                try:
                    n = db._ingest_supplemental(path, label)
                    db.stats[label] = n
                    db.sources.append(f"{path} ({n:,} fallback)")
                except Exception:
                    pass

        db.load_seconds = time.time() - t0
        try:
            cache_dir().mkdir(parents=True, exist_ok=True)
            tmp = cache_dir() / "db.pickle.tmp"
            with tmp.open("wb") as fh:
                pickle.dump({"fingerprint": fp, "db": db}, fh, protocol=5)
            tmp.replace(cache_dir() / "db.pickle")
        except Exception:
            pass
        return db


def download_registries(progress=None) -> list[str]:
    """Fetch fresh CSVs from IEEE into the user data dir. Returns log lines."""
    out = []
    dest = user_data_dir()
    dest.mkdir(parents=True, exist_ok=True)
    for name, url in IEEE_URLS.items():
        if progress:
            progress(f"downloading {name} ...")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "macinfo/1.0"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            (dest / name).write_bytes(data)
            out.append(f"OK   {name}  {len(data):,} bytes -> {dest/name}")
        except Exception as exc:  # network optional
            out.append(f"FAIL {name}: {exc}")
    try:
        (cache_dir() / "db.pickle").unlink(missing_ok=True)
    except Exception:
        pass
    return out

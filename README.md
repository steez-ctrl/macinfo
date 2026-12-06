# macinfo

An offline terminal UI for looking up and dissecting MAC addresses — everything
you can know about 48 bits, in one screen.

No dependencies beyond the Python 3 standard library, no network calls unless
you explicitly ask for a registry refresh.

```bash
./macinfo-tui                       # TUI
./macinfo-tui 98:01:a7:97:10:f7     # one-shot report
./macinfo-tui -v raspberry          # vendor search
./macinfo-tui -l                    # every MAC this machine can see
./macinfo-tui -j 08:00:27:12:34:56  # JSON
```

## What it tells you

| Area | Detail |
|---|---|
| Notations | colon, hyphen, Cisco dotted, bare, `0x`, decimal, binary, bit-reversed (non-canonical / token-ring order) |
| Bit analysis | annotated diagram of octet 0 — I/G bit (unicast vs multicast), U/L bit (universal vs local), all 48 bits |
| Privacy MACs | detects the `x2/x6/xA/xE` randomisation pattern used by iOS, Android, Windows and most modern Wi-Fi stacks, and shows what the address would be with U/L cleared |
| IEEE registry | longest-prefix match across MA-L (24-bit), MA-M (28-bit), MA-S (36-bit) and the retired IAB blocks — organisation, postal address, country, block size, first/last address of the block, the offset of this address inside it, and the organisation's other blocks |
| Platform hints | VMware (including the vCenter-assigned sub-ranges), VirtualBox, Hyper-V, QEMU/KVM, Xen, OpenStack, Parallels, Docker, Raspberry Pi |
| Group addresses | broadcast, RFC 1112 IPv4 multicast mapping (with the 32 colliding groups), RFC 2464 IPv6 mapping, solicited-node multicast, the 802.1 reserved `01:80:C2:00:00:0x` table, CDP/PVST, LLDP, PTP, VRRP VRIDs, HSRP groups |
| Derived | modified EUI-64, IPv6 interface ID, link-local address, its solicited-node group and that group's L2 MAC, a sample SLAAC address |
| On the wire | Wake-on-LAN magic packet, ARP field value, neighbouring addresses, ready-made `tcpdump`, `tshark`, `ip link`, `macchanger`, `nmcli` and `wakeonlan` command lines |
| This machine | whether the address matches one of your interfaces (flagging a spoofed one against `permaddr`), your ARP/ND neighbour table, a Wi-Fi BSSID in range, a paired Bluetooth device or a DHCP lease |

## Input it accepts

```
98:01:a7:97:10:f7      98-01-A7-97-10-F7      9801.a797.10f7      9801a79710f7
0x9801A79710F7         167132874084599        9801A7    C85CE27   0050C2F71
9A-01-A7-FF-FE-97-10-F7            fe80::9a01:a7ff:fe97:10f7
```

Prefixes are treated as OUI blocks (6 / 7 / 9 hex digits = MA-L / MA-M / MA-S).
An EUI-64 with the `FF:FE` padding is collapsed back to 48 bits. An IPv6 address
with a modified-EUI-64 interface ID has the MAC recovered from it.

## Keys

| Key | Action |
|---|---|
| `1` `2` `3` `4` `?` / `Tab` | Lookup, Vendors, Local, Tools, Help |
| `j` `k` `↑` `↓` `PgUp` `PgDn` `g` `G` | scroll / move selection |
| `Enter` | commit lookup, or open the selected vendor block / local device |
| `^P` `^N` | lookup history |
| `F3` / `^Y` | copy the report (or the selected MAC) to the clipboard |
| `F2` / `^S` | save the report as a text file in the working directory |
| `F5` / `^R` | rescan this machine |
| `F6` | download fresh registries from IEEE |
| `r` | Local: rescan · Tools: reroll the generator |
| `w` `b` | Local: include Wi-Fi scan / Bluetooth devices |
| `u` | update registries (Tools/Local/Help tabs) |
| `^U` `^W` `^K` `←` `→` `Home` `End` | line editing |
| `q` / `^D` / `Esc` | quit — `q` types a character while an input field has focus, so use `^D` there; `Esc` clears a non-empty input first |

The Lookup and Vendors tabs are input fields, so letter keys type into them —
the function keys and control keys above work on every tab. The Lookup tab
re-analyses on every keystroke.

## Data

Registry data is read from, in order: `$MACINFO_DATA_DIR`,
`~/.local/share/macinfo`, `/usr/share/ieee-data`, `/var/lib/ieee-data` — the
`ieee-data` package ships the four CSVs (`oui.csv`, `mam.csv`, `oui36.csv`,
`iab.csv`). The nmap and arp-scan vendor lists are used as a fallback for old
prefixes the current IEEE listing no longer carries.

Pressing `u` (or `--update`) downloads the current CSVs from
`standards-oui.ieee.org` into `~/.local/share/macinfo`. That is the only time
the program touches the network.

A parsed copy of the database is cached in `~/.cache/macinfo/db.pickle`, keyed
by the source files' mtimes, so the first run takes ~0.7 s and later runs are
instant.

## Startup

On launch the TUI plays a short animated boot sequence (registry mount, local
recon, clipboard probe) — press any key to skip it, or it auto-continues after
a couple of seconds. Set `MACINFO_NO_BOOT=1` to disable it entirely:

```bash
MACINFO_NO_BOOT=1 ~/Desktop/macinfo/macinfo-tui
```

## Install

Nothing to build. Optionally put it on your path:

```bash
ln -s "$PWD/macinfo-tui" ~/.local/bin/macinfo
```

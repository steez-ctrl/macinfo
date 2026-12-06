#!/usr/bin/env bash
# Open macinfo in a terminal window (auto-detects the available emulator).
here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
run="$here/macinfo-tui"
for term in konsole x-terminal-emulator xterm; do
  if command -v "$term" >/dev/null 2>&1; then
    case "$term" in
      konsole) exec "$term" --separate -e "$run" ;;
      *)       exec "$term" -e "$run" ;;
    esac
  fi
done
# No GUI terminal found - just run it inline.
exec "$run"

#!/bin/sh
# Installs this folder for the current user, without administrator rights.
#
#   ./install.sh            copies the program, adds it to the menu and its commands to ~/.local/bin
#   ./install.sh --remove   removes what this script installed. The workspaces are kept.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
share=${XDG_DATA_HOME:-$HOME/.local/share}
program=$HOME/.local/lib/rux-netmap
commands=$HOME/.local/bin

ours() { [ "$(readlink -- "$commands/$1" || true)" = "$program/$1" ]; }

remove() {
  for name in rux-netmap ruxnetmap; do
    if ours "$name"; then rm -- "$commands/$name"; fi
  done
  (cd -- "$1/share" && find . -type f) | while IFS= read -r file; do rm -f -- "$share/$file"; done
  rm -rf -- "$program"
}

install() {
  if [ "$here" = "$program" ]; then
    echo "The program is already installed in this folder."
    exit 1
  fi
  mkdir -p -- "$(dirname -- "$program")" "$commands"
  rm -rf -- "$program.new"
  cp -R -- "$here" "$program.new"
  if [ -d "$program/share" ]; then remove "$program"; fi
  mv -- "$program.new" "$program"
  for name in rux-netmap ruxnetmap; do
    if [ -e "$commands/$name" ] || [ -L "$commands/$name" ]; then
      echo "$commands/$name already belongs to something else and is kept."
    else
      ln -s -- "$program/$name" "$commands/$name"
    fi
  done
  mkdir -p -- "$share"
  cp -R -- "$program/share/." "$share"
  # The menu does not search ~/.local/bin on every system.
  {
    grep -v '^Exec=' "$program/share/applications/rux-netmap.desktop"
    printf 'Exec="%s"\n' "$program/rux-netmap"
  } > "$share/applications/rux-netmap.desktop"
  echo "Rux-NetMap is in the menu. Its files are in $program."
  case ":$PATH:" in
    *":$commands:"*) echo "Command line: ruxnetmap --help" ;;
    *) echo "Command line: $commands/ruxnetmap --help" ;;
  esac
}

case "${1:-}" in
  "") install ;;
  --remove)
    if [ ! -d "$program/share" ]; then echo "Nothing is installed in $program."; exit 1; fi
    remove "$program"
    echo "Rux-NetMap is removed. Your workspaces are kept in $share/RUX." ;;
  *) sed -n '2,5s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac

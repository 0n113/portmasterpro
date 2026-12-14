#!/usr/bin/env bash
# Niemals den gebauten Dienst starten. Die Angaben aus dem ELF lesen.
set -euo pipefail
[[ $# == 1 && -f $1 && -x $1 && ! -L $1 ]] || { echo "Reguläre Kerndatei erwartet" >&2; exit 2; }
info=$(go version -m -- "$1")
for feld in $'path\tgithub.com/safing/portmaster/cmds/portmaster-core' \
            $'build\t-tags=lukisaos' $'build\tGOOS=linux' $'build\tCGO_ENABLED=0'; do
    if ! grep -Fxq -- $'\t'"$feld" <<<"$info"; then
        echo "Bauangabe fehlt oder weicht ab: $feld" >&2
        exit 1
    fi
done
echo "OK lukisaOS-Kern für Linux mit genau dem vorgesehenen Build-Tag"

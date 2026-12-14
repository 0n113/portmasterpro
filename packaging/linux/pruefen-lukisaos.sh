#!/usr/bin/env bash
# Die mit dem lukisaOS-Kern gelieferten Units müssen auch ohne Nachbearbeiten
# im RPM zusammenpassen. Nur die Dateien lesen, keine Dienste aufrufen.
set -euo pipefail
cd "$(dirname -- "$0")"
kern=portmaster.service
wache=portmaster-boot-guard.service
grep -Fxq 'Requires=portmaster-boot-guard.service' "$kern"
grep -Fxq 'After=portmaster-boot-guard.service' "$kern"
grep -Fxq 'Before=network-pre.target shutdown.target' "$wache"
grep -Fxq 'DefaultDependencies=no' "$wache"
grep -Fxq 'RemainAfterExit=yes' "$wache"
for unit in "$kern" "$wache"; do
    grep -Fxq 'WantedBy=multi-user.target' "$unit"
    if grep -Eq '^[[:space:]]*Condition' "$unit"; then
        exit 1
    fi
done
# shellcheck disable=SC2016
test "$(grep -E '^[[:space:]]*Exec' "$kern")" = 'ExecStart=/usr/lib/portmaster/portmaster-core --log=${LOGLEVEL} --log-dir=/var/lib/portmaster/log
ExecStopPost=/usr/lib/portmaster/portmaster-core boot-guard'
test "$(grep -E '^[[:space:]]*Exec' "$wache")" = 'ExecStart=/usr/lib/portmaster/portmaster-core boot-guard'
echo 'OK Startwächter, Reihenfolge und Übergabe bei Dienstende'

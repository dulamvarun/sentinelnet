#!/bin/bash
set -euo pipefail

IFACE="${SURICATA_IFACE:-eth0}"

mkdir -p /var/log/suricata
touch /var/log/suricata/eve.json

if [ "${SURICATA_UPDATE_ON_START:-false}" = "true" ]; then
    echo "[suricata] Refreshing ET Open ruleset via suricata-update..."
    suricata-update --no-test || echo "[suricata] WARNING: suricata-update failed, using baked rules."
fi

# Ensure RX/TX checksum offloading does not interfere with AF_PACKET inspection
if command -v ethtool >/dev/null 2>&1; then
    ethtool -K "$IFACE" rx off tx off gro off lro off 2>/dev/null || true
fi

echo "[suricata] Validating Suricata configuration..."
suricata -T -c /etc/suricata/suricata.yaml

echo "[suricata] Starting Suricata IDS on interface ${IFACE}..."
exec suricata -c /etc/suricata/suricata.yaml -i "$IFACE"
